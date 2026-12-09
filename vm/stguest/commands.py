"""Commands for adding, starting and following downloads."""

from __future__ import annotations

import argparse
import os
import shutil
import signal
import sys
import time
from pathlib import Path
from typing import Any

from . import display, fetching, filekinds, network, pipeline, readiness, settings, store, system

# ---------------------------------------------------------------- commands


def cmd_get(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Precheck, download and scan a torrent from the inbox (the CLI's get command)."""
    health = readiness.enforce(cfg)
    vpn = next(c for c in health["checks"] if c["id"] == "vpn")
    print(("✓ " if vpn["state"] == "ok" else "⚠ ") + vpn["title"] + ": " + vpn["detail"])
    meta, info, existed = pipeline.precheck(
        store.inbox() / args.source, cfg, args.category, args.sha256, not args.no_auto_release
    )
    d = settings.QUARANTINE / meta["id"]
    if existed:
        print(f"Already have this torrent (id {meta['id']}).")
        pipeline.print_report(meta)
        if meta["status"] in ("incomplete", "vpn-failed", "downloaded"):
            print(f"Resume it with: safetorrent resume {meta['id']}")
        return 0

    print(f"\n{display.paint(display.shown(info['name']), '1')}  [{meta['id']}]")
    auto = "" if args.category else " (auto-detected; override with --category)"
    print(f"  {display.human(info['total'])} in {len(info['files'])} file(s), category: {meta['category']}{auto}")
    for f in meta["files"][:12]:
        print(f"    {display.human(f['size']):>9}  {display.shown(f['path'])}")
    if len(info["files"]) > 12:
        print(f"    … and {len(info['files']) - 12} more")
    v = meta["precheck"]["verdict"]
    level = display.max_level(meta["precheck"]["findings"])
    print(f"\nPre-download check: {display.paint(v, display.VERDICT_COLOR[v])}")
    display.print_findings(meta["precheck"]["findings"])

    if level >= settings.DANGER and not args.force:
        print(
            "\nNothing was downloaded. If you're sure, re-run with --force "
            "(it will still be scanned and won't be released unless you force that too)."
        )
        return 0
    if level == settings.WARN and not args.yes:  # noqa: SIM102 - reads better as a gate then a prompt
        if not sys.stdin.isatty() or input("\nDownload it into quarantine anyway? [y/N] ").strip().lower() != "y":
            meta["status"] = "skipped"
            store.save_meta(d, meta)
            print("Skipped.")
            return 0
    meta["forced"] = level >= settings.DANGER
    pipeline.check_space(meta)
    if fetching.download(d, meta, cfg):
        pipeline.scan(d, meta, cfg)
    return 0


def cmd_add(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Precheck a torrent from the inbox and add it, without starting it."""
    readiness.enforce(cfg)
    meta, _info, existed = pipeline.precheck(
        store.inbox() / args.source, cfg, args.category, args.sha256, not args.no_auto_release
    )
    meta["existed"] = existed
    display.emit(meta)
    return 0


def cmd_start(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Start (or with --scan-only, rescan) a download as a background job."""
    d = store.item_dir(args.id)
    meta = store.load_meta(d)
    if pipeline.is_running(meta, pipeline.active_units()):
        display.die("That download is already running.")
    if args.scan_only:
        network.sync_inbox()
        cfg.update(store.load_config())
        if meta["status"] not in ("downloaded", "scanned", "released"):
            display.die("It hasn't finished downloading yet, so there's nothing complete to scan.")
    else:
        readiness.enforce(cfg)
        if meta["status"] in ("scanned", "released"):
            display.die("It's already downloaded and scanned.")
        if meta["precheck"]["verdict"] == "REJECTED":
            if not args.force:
                display.die("The pre-check rejected this torrent. Force it only if you're sure.")
            meta["forced"] = True
        pipeline.check_space(meta)
    meta.update(status="queued", phase="Starting", queued_at=time.time())
    meta.pop("error", None)
    store.save_meta(d, meta)
    cmd = [
        "systemd-run",
        f"--unit={pipeline.unit_name(meta['id'])}",
        "--collect",
        "--quiet",
        "/usr/bin/python3",
        "/opt/safetorrent/st-guest.py",
        "run",
        meta["id"],
    ]
    res = system.run(cmd + (["--scan-only"] if args.scan_only else []), capture_output=True, text=True)
    if res.returncode != 0:
        meta.update(status="incomplete", phase="", error="Couldn't start: " + res.stderr.strip())
        store.save_meta(d, meta)
        display.die(meta["error"])
    if args.json:
        display.emit({"ok": True})
    else:
        print("Started in the background.")
    return 0


def cmd_run(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Background job (systemd): download with watchdog, then scan."""
    d = store.item_dir(args.id)
    meta = store.load_meta(d)
    try:
        if not args.scan_only:
            readiness.enforce(cfg)
            if not fetching.download(d, meta, cfg, background=True):
                return 0
        pipeline.scan(d, meta, cfg, quiet=True)
    except display.StError as e:
        meta.update(status="blocked" if not args.scan_only else "downloaded", phase="", error=str(e))
        store.save_meta(d, meta)
    except Exception as e:  # keep the item in an honest state for the GUI
        meta.update(
            status="incomplete" if meta["status"] != "scanning" else "downloaded",
            phase="",
            error=f"Unexpected error: {e}",
        )
        store.save_meta(d, meta)
        raise
    return 0


def cmd_stop(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Stop a download's job."""
    d = store.item_dir(args.id)
    meta = store.load_meta(d)
    system.run(["systemctl", "stop", pipeline.unit_name(meta["id"])], capture_output=True)
    system.stop_steps(meta["id"])
    if meta["status"] in pipeline.BUSY and pipeline.worker_alive(meta):  # running from a terminal, not systemd
        os.kill(meta["worker"]["pid"], signal.SIGTERM)  # it stops aria2 and saves its state
        for _ in range(60):
            if not pipeline.worker_alive(meta):
                break
            time.sleep(0.5)
    meta = store.load_meta(d)
    # "incomplete" too: a status refresh can race us and mark it interrupted first.
    if meta["status"] in ("queued", "downloading", "incomplete"):
        meta.update(status="incomplete", phase="", error="Paused. Resume it to continue where it left off.")
    elif meta["status"] == "scanning" or (meta["status"] == "downloaded" and "Interrupted" in meta.get("error", "")):
        meta.update(status="downloaded", phase="", error="Scan was stopped before finishing.")
    store.save_meta(d, meta)
    if args.json:
        display.emit({"ok": True})
    else:
        print("Stopped.")
    return 0


def safe_item_view(d: Path, running: set[str]) -> dict[str, Any]:
    """item_view, but one unreadable record shows as a broken item you can delete
    instead of failing the whole list.
    """
    try:
        return pipeline.item_view(d, running)
    except (OSError, ValueError, KeyError) as e:
        return {
            "id": d.name,
            "name": d.name,
            "status": "broken",
            "phase": "",
            "total": 0,
            "file_count": 0,
            "files": [],
            "category": "",
            "added": "",
            "running": False,
            "error": f"Its record couldn't be read ({e}). Delete it and add the torrent again.",
            "precheck": {"verdict": "WARNING", "findings": []},
        }


def cmd_items(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Print every download as JSON for the app."""
    running = pipeline.active_units()
    items = [safe_item_view(m.parent, running) for m in settings.QUARANTINE.glob("*/meta.json")]
    items.sort(key=lambda m: m["added"], reverse=True)
    display.emit({"items": items, "free": shutil.disk_usage(settings.QUARANTINE).free})
    return 0


def cmd_item(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Print one download as JSON for the app."""
    display.emit(pipeline.item_view(store.item_dir(args.id), pipeline.active_units()))
    return 0


def cmd_health(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Print the health checks (as JSON with --json)."""
    health = readiness.check_health(cfg)
    if args.json:
        display.emit(health)
        return 0
    marks = {"ok": display.paint("✓", "32"), "warn": display.paint("⚠", "33"), "block": display.paint("✖", "31")}
    for c in health["checks"]:
        print(f"  {marks[c['state']]} {c['title']}: {c['detail']}")
    print(
        "\n"
        + (
            display.paint("Downloads are blocked until the ✖ items are fixed.", "31")
            if health["blocked"]
            else display.paint("Downloads allowed.", "32")
        )
    )
    return 1 if health["blocked"] else 0


def cmd_resume(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Resume an interrupted download in the foreground."""
    readiness.enforce(cfg)
    d = store.item_dir(args.id)
    meta = store.load_meta(d)
    (settings.QUARANTINE / ".last").write_text(meta["id"])
    if pipeline.is_running(meta, pipeline.active_units()):
        display.die("It's already running (see the GUI, or `safetorrent stop`).")
    if meta["status"] in ("scanned", "released"):
        print("Already downloaded and scanned.")
        pipeline.print_report(meta)
        return 0
    if meta["status"] != "downloaded":
        pipeline.check_space(meta)
        if not fetching.download(d, meta, cfg):
            return 0
    pipeline.scan(d, meta, cfg)
    return 0


def cmd_rescan(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Scan an already-downloaded item again."""
    network.sync_inbox()
    cfg.update(store.load_config())
    d = store.item_dir(args.id)
    meta = store.load_meta(d)
    (settings.QUARANTINE / ".last").write_text(meta["id"])
    if pipeline.is_running(meta, pipeline.active_units()):
        display.die("It's already running (see the GUI, or `safetorrent stop`).")
    if meta["status"] not in ("downloaded", "scanned", "released"):
        display.die(f"can't scan: download status is '{meta['status']}'")
    pipeline.scan(d, meta, cfg)
    return 0


def cmd_list(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Print a table of the downloads."""
    running = pipeline.active_units()
    items = [safe_item_view(m.parent, running) for m in settings.QUARANTINE.glob("*/meta.json")]
    if not items:
        print("Quarantine is empty.")
        return 0
    items.sort(key=lambda m: m["added"])
    print(f"{'ID':<11} {'RESULT':<11} {'STATUS':<12} {'SIZE':>9}  NAME")
    for m in items:
        v = (m.get("scan") or {}).get("verdict") or m["precheck"]["verdict"]
        verdict = display.paint(f"{v:<11}", display.VERDICT_COLOR[v])
        print(f"{m['id']:<11} {verdict} {m['status']:<12} {display.human(m['total']):>9}  {display.shown(m['name'])}")
    print(f"\nVM free space: {display.human(shutil.disk_usage(settings.QUARANTINE).free)}")
    return 0


def cmd_report(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Print a download's scan report."""
    pipeline.print_report(store.load_meta(store.item_dir(args.id)))
    return 0


def cmd_last(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Print the id of the last download added."""
    last = settings.QUARANTINE / ".last"
    print(last.read_text().strip() if last.exists() else "")
    return 0
