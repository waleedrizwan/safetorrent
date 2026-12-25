"""Commands that hand a scanned download to the Mac, or remove it."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tarfile
from pathlib import Path
from typing import Any

from . import ai, display, filekinds, pipeline, reputation, settings, store, system

NAME_MAX = 120


def safe_folder_name(name: str, fallback: str) -> str:
    """A torrent's name as a single, harmless folder name on the Mac."""
    cleaned = re.sub(r"[\x00-\x1f\x7f/\\:]", "_", filekinds.BIDI_RE.sub("", name)).strip(". ")
    if len(cleaned) > NAME_MAX:
        # Cut the middle, never the end: "….terminal.txt" cut at the end became a .terminal,
        # after every check had seen a .txt.
        ext = re.search(r"\.[A-Za-z0-9]{1,10}$", cleaned)
        tail = ext.group() if ext else ""
        cut = cleaned[: NAME_MAX - len(tail)].rstrip(". ")
        # With no extension to keep, the cut mustn't create one.
        cleaned = cut + tail if tail or not filekinds.ext_of(cut) else cut.replace(".", "_")
    return cleaned or fallback


def release_verdict(meta: dict[str, Any]) -> str:
    """The verdict the CLI and the app decide copying on. A WARNING where part of the
    download was never scanned (too big for ClamAV, or an archive that wouldn't unpack)
    is UNSCANNED; one with a program no antivirus has a verdict on (brand-new malware
    looks exactly like this) is UNVOUCHED. Both need --force like SUSPICIOUS.
    trust_checksum() has already lowered anything the publisher's checksum vouches for to INFO.
    """
    scan_ = meta.get("scan") or {}
    v: str = scan_.get("verdict", "-")
    held = [f for f in scan_.get("findings", []) if f["level"] >= settings.WARN]
    if v == "WARNING" and any(f.get("unscanned") for f in held):
        return "UNSCANNED"
    if v == "WARNING" and any(f.get("unvouched") for f in held):
        return "UNVOUCHED"
    return v


def scanned_meta(item_id: str) -> tuple[Path, dict[str, Any]]:
    """Return a download's folder and meta.json; exits unless it has been scanned."""
    d = store.item_dir(item_id)
    meta = store.load_meta(d)
    if meta["status"] not in ("scanned", "released") or "base" not in (meta.get("scan") or {}):
        display.die("it hasn't been scanned yet (or was scanned by an older version: rescan it)")
    if pipeline.is_running(meta, pipeline.active_units()):
        display.die("It's already running (see the GUI, or `safetorrent stop`).")
    return d, meta


def cmd_lookups(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """What the Mac should look up for this scan (the API keys never enter the VM)."""
    d, _meta = scanned_meta(args.id)
    display.emit({"vt": reputation.vt_wanted(d, cfg)})
    return 0


def cmd_apply_lookups(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Fold in the Mac's answers. --stage=vt reads {"nokey", "results"} and prints the AI
    review request (or {}); --stage=ai reads the API's reply.
    """
    d, meta = scanned_meta(args.id)
    try:
        answer = json.loads(sys.stdin.read(8 << 20))
    except ValueError:
        display.die("the Mac's lookup answers couldn't be read")
    if args.stage == "vt":
        if not isinstance(answer, dict) or not isinstance(answer.get("results", {}), dict):
            display.die("the Mac's lookup answers couldn't be read")
        base = json.loads(json.dumps(meta["scan"]["base"]))
        vt = reputation.virustotal(d, cfg, meta["category"], answer.get("results", {}), bool(answer.get("nokey")))
        findings = pipeline.after_lookups(d, meta, base + vt, cfg)
        pipeline.set_findings(d, meta, findings, "ai" if ai.ai_enabled(cfg) else "done")
        display.emit(ai.ai_request(meta, findings, ai.program_facts(d)) if ai.ai_enabled(cfg) else {})
    else:
        if meta["scan"].get("lookups") != "ai":
            display.die("send the VirusTotal answers first")
        findings = meta["scan"]["findings"]
        pipeline.set_findings(d, meta, findings + ai.ai_review(meta, findings, d, answer), "done")
    return 0


def cmd_release_info(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Print what a release of this download would copy, and its verdict, as JSON."""
    meta = store.load_meta(store.item_dir(args.id))
    verdict = release_verdict(meta)
    auto = "auto" if meta.get("auto_release", True) else "manual"
    # The scan time last: the Mac asks again after copying, and a rescan in between must abort the copy.
    scanned_at = re.sub(r"\s", "", str((meta.get("scan") or {}).get("at", "-")))
    print(
        "\t".join([meta["id"], meta["status"], verdict, auto, safe_folder_name(meta["name"], meta["id"]), scanned_at])
    )
    return 0


def cmd_manifest(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Print the scanned files' sizes and hashes, after checking nothing changed since the scan."""
    d = store.item_dir(args.id)
    want = (store.load_meta(d).get("scan") or {}).get("manifest")
    if not want:
        display.die(
            "there's no record of what was scanned (it was scanned by an older version). "
            f"Scan it again first: safetorrent rescan {args.id}"
        )
    try:
        with store.open_nofollow(d / "manifest.json") as fh:
            data = fh.read()
    except OSError:
        display.die("the record of what was scanned is missing; scan it again first")
    if hashlib.sha256(data).hexdigest() != want:
        display.die("the record of what was scanned has been changed since the scan; not trusting it")
    sys.stdout.write(data.decode() + "\n")
    return 0


def cmd_send(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """The download's files as a tar stream on stdout, for the Mac's receiver. Only
    regular files and folders: anything else was flagged in the scan and never leaves.
    """
    d = store.item_dir(args.id)
    if store.load_meta(d)["status"] not in ("scanned", "released"):
        display.die("it hasn't finished downloading and scanning")
    root = d / "files"
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|", format=tarfile.PAX_FORMAT) as tar:
        for dirpath, dirs, names in os.walk(root):  # doesn't follow links to folders
            dirs.sort()
            for n in dirs + sorted(names):
                p = Path(dirpath) / n
                rel = str(p.relative_to(root))
                if p.is_symlink():
                    continue
                if p.is_dir():
                    ti = tarfile.TarInfo(rel)
                    ti.type, ti.mode = tarfile.DIRTYPE, 0o755
                    tar.addfile(ti)
                    continue
                try:
                    fh = store.open_nofollow(p)
                except OSError:
                    continue  # FIFO, socket or device
                with fh:
                    st_ = os.fstat(fh.fileno())
                    ti = tarfile.TarInfo(rel)
                    ti.size, ti.mtime = st_.st_size, int(st_.st_mtime)
                    ti.mode = 0o755 if st_.st_mode & 0o100 else 0o644
                    tar.addfile(ti, fh)
    sys.stdout.buffer.flush()
    return 0


def cmd_mark_released(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Record where a download was released to on the Mac."""
    d = store.item_dir(args.id)
    meta = store.load_meta(d)
    meta.update(status="released", released_to=args.dest, released_at=system.now())
    meta.pop("error", None)
    store.save_meta(d, meta)
    return 0


def cmd_purge(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Delete a download (or all of them) from the quarantine."""
    targets = (
        [p.parent for p in settings.QUARANTINE.glob("*/meta.json")] if args.id == "all" else [store.item_dir(args.id)]
    )
    for d in targets:
        system.run(["systemctl", "stop", pipeline.unit_name(d.name)], capture_output=True)
        system.stop_steps(d.name)
        shutil.rmtree(d)
        if not args.json:
            print(f"removed {d.name}")
    if args.json:
        display.emit({"ok": True, "removed": [d.name for d in targets]})
    return 0
