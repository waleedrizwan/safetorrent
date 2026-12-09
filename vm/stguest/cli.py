"""The command-line parser and entry point."""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
from typing import NoReturn

from . import commands, disarming, display, isolated, releasing, store, upkeep, yara_rules

UNPRIVILEGED = {
    "yara-scan": yara_rules.cmd_yara_scan,
    "disarm-pdf": disarming.cmd_disarm_pdf,
    "parse-torrent": isolated.cmd_parse_torrent,
    "inspect": isolated.cmd_inspect,
}


def _terminate(_sig: int, _frame: object) -> NoReturn:
    """Turn SIGTERM into KeyboardInterrupt so cleanup code runs."""
    raise KeyboardInterrupt


def build_parser() -> argparse.ArgumentParser:
    """Return the command-line parser for every st-guest command."""
    p = argparse.ArgumentParser(prog="st-guest")
    p.add_argument("--json", action="store_true", help="machine-readable output (for the GUI)")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("get", "add"):
        g = sub.add_parser(name)
        g.add_argument("source")
        g.add_argument("--category", choices=["media", "software", "docs", "iso"])
        g.add_argument("--sha256")
        g.add_argument("--no-auto-release", action="store_true")
        if name == "get":
            g.add_argument("--yes", action="store_true")
            g.add_argument("--force", action="store_true")
    st = sub.add_parser("start")
    st.add_argument("id")
    st.add_argument("--force", action="store_true")
    st.add_argument("--scan-only", action="store_true")
    rn = sub.add_parser("run")
    rn.add_argument("id")
    rn.add_argument("--scan-only", action="store_true")
    for name in ("resume", "rescan", "report", "release-info", "manifest", "send", "purge", "stop", "item", "lookups"):
        sub.add_parser(name).add_argument("id")
    al = sub.add_parser("apply-lookups")
    al.add_argument("id")
    al.add_argument("--stage", choices=["vt", "ai"], required=True)
    mr = sub.add_parser("mark-released")
    mr.add_argument("id")
    mr.add_argument("dest")
    for name in ("list", "items", "last", "vpn", "update", "health", "doctor", "refresh-defs"):
        sub.add_parser(name)
    dp = sub.add_parser("disarm-pdf")
    dp.add_argument("src")
    dp.add_argument("dest")
    pt = sub.add_parser("parse-torrent")
    pt.add_argument("--file", required=True)
    ins = sub.add_parser("inspect")
    ins.add_argument("--root", required=True)
    ins.add_argument("--category", required=True, choices=["media", "software", "docs", "iso"])
    ins.add_argument("--name", default="")
    ins.add_argument("--inner", action="store_true")
    ins.add_argument("--prefix", default="")
    ys = sub.add_parser("yara-scan")
    ys.add_argument("rules")
    ys.add_argument("roots", nargs="+")
    return p


def main() -> int:
    """Command-line entry point for the VM agent."""
    signal.signal(signal.SIGTERM, _terminate)
    args = build_parser().parse_args()
    if args.cmd in UNPRIVILEGED:  # run by root as the torrent user, on hostile files: no root setup
        if os.geteuid() == 0 and args.cmd in ("parse-torrent", "inspect"):
            print(json.dumps({"error": "parsing steps never run as root"}))
            return 1
        return UNPRIVILEGED[args.cmd](args, {})
    handlers = {
        "get": commands.cmd_get,
        "add": commands.cmd_add,
        "start": commands.cmd_start,
        "run": commands.cmd_run,
        "stop": commands.cmd_stop,
        "items": commands.cmd_items,
        "item": commands.cmd_item,
        "health": commands.cmd_health,
        "doctor": commands.cmd_health,
        "resume": commands.cmd_resume,
        "rescan": commands.cmd_rescan,
        "report": commands.cmd_report,
        "release-info": releasing.cmd_release_info,
        "manifest": releasing.cmd_manifest,
        "send": releasing.cmd_send,
        "mark-released": releasing.cmd_mark_released,
        "purge": releasing.cmd_purge,
        "list": commands.cmd_list,
        "last": commands.cmd_last,
        "vpn": upkeep.cmd_vpn,
        "update": upkeep.cmd_update,
        "refresh-defs": upkeep.cmd_refresh_defs,
        "lookups": releasing.cmd_lookups,
        "apply-lookups": releasing.cmd_apply_lookups,
    }
    try:
        if os.geteuid() != 0:
            display.die("must run as root inside the VM")
        upkeep.secure_layout()
        upkeep.agent_readable()
        return handlers[args.cmd](args, store.load_config())
    except display.StError as e:
        if args.json:
            display.emit({"error": str(e)})
        else:
            print(display.paint(f"error: {e}", "31"), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\ninterrupted")
        return 130
