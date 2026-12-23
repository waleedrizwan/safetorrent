"""Parsing steps that run on hostile files as the unprivileged torrent user."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

from . import containers, filekinds, filetypes, settings, store, system, torrentfile

# ---------------------------------------------------------------- unprivileged parsing
#
# Root never parses torrent data or file contents itself. These steps run as the
# torrent user, offline and sandboxed, and print one JSON document; root only checks
# that document against a strict shape before using it.

FINDING_FLAGS = {"unscanned", "unvouched", "encrypted"}
MAX_JSON_BYTES = 64 * 1024**2
MAX_TORRENT_BYTES = 64 * 1024**2


def cmd_parse_torrent(args: argparse.Namespace, _cfg: filekinds.Config) -> int:
    """Parse a .torrent (as the torrent user) and print it as JSON."""
    with store.open_nofollow(Path(args.file)) as fh:
        data = fh.read(MAX_TORRENT_BYTES + 1)
    if len(data) > MAX_TORRENT_BYTES:
        print(json.dumps({"error": "the .torrent file is too big"}))
        return 0
    try:
        info = torrentfile.parse_torrent(data)
    except ValueError as e:
        print(json.dumps({"error": str(e)}))
        return 0
    print(
        json.dumps(
            {
                **info,
                "files": [[p, s] for p, s in info["files"]],
                "category": filekinds.detect_category(info["files"], info["name"]),
            }
        )
    )
    return 0


def cmd_inspect(args: argparse.Namespace, _cfg: filekinds.Config) -> int:
    """Name and content-type rules for every file under root (heads read as this user)."""
    root = Path(args.root)
    files = store.walk_files(root)
    shown_as = [(str(Path(args.prefix) / p) if args.prefix else p, s) for p, s in files]
    findings = filekinds.check_names(shown_as, args.category, args.name, inner=args.inner)
    for (rel, _s), (as_rel, _) in zip(files, shown_as):
        try:
            findings += filetypes.sniff(as_rel, store.read_head(root / rel), args.category)
            findings += containers.content_findings(as_rel, root / rel, args.category)
        except OSError:
            findings.append(filekinds.finding(settings.DANGER, as_rel, "couldn't be read to check what it really is"))
    print(json.dumps({"findings": findings}))
    return 0


def unprivileged(sub: list[str], kind: str, item_id: str = "") -> dict[str, Any]:
    """Run one of the parsing steps above as the torrent user; its JSON answer."""
    res = system.run_step(
        ["/usr/bin/python3", "-I", str(settings.AGENT), *sub],
        system.step_unit(kind, item_id),
        "RuntimeMaxSec=600",
        *system.offline_sandbox("1G"),
        capture_output=True,
        text=True,
        errors="replace",
    )
    lines = (res.stdout or "").strip().splitlines()
    if res.returncode != 0 or not lines or len(res.stdout) > MAX_JSON_BYTES:
        why = ((res.stderr or "").strip().splitlines() or [f"exit code {res.returncode}"])[-1][:200]
        raise ValueError(f"the {kind} step failed ({why})")
    try:
        out = json.loads(lines[-1])
    except ValueError:
        raise ValueError(f"the {kind} step's answer couldn't be read") from None
    if not isinstance(out, dict):
        raise ValueError(f"the {kind} step's answer has the wrong shape")
    return out


def checked_findings(value: object) -> list[dict[str, Any]]:
    """Return findings from the unprivileged helper after checking their shape; raises ValueError."""
    if not isinstance(value, list):
        raise ValueError("findings aren't a list")
    out = []
    for f in value:
        if not (
            isinstance(f, dict)
            and type(f.get("level")) is int
            and settings.INFO <= f["level"] <= settings.INFECTED
            and isinstance(f.get("path"), str)
            and isinstance(f.get("msg"), str)
            and set(f) - {"level", "path", "msg"} <= FINDING_FLAGS
            and all(f[k] is True for k in set(f) & FINDING_FLAGS)
        ):
            raise ValueError("a finding has the wrong shape")
        out.append(f)
    return out


def checked_torrent(value: dict[str, Any]) -> dict[str, Any]:
    """Return parsed torrent data from the unprivileged helper after checking its shape; raises ValueError."""
    files = value.get("files")
    ok = (
        isinstance(value.get("name"), str)
        and isinstance(value.get("infohash"), str)
        and re.fullmatch(r"[0-9a-f]{40}", value["infohash"]) is not None
        and isinstance(value.get("category"), str)
        and value["category"] in ("media", "software", "docs", "iso")
        and isinstance(value.get("private"), bool)
        and isinstance(files, list)
        and all(
            isinstance(f, list) and len(f) == 2 and isinstance(f[0], str) and type(f[1]) is int and f[1] >= 0
            for f in files
        )
        and type(value.get("total")) is int
        and value["total"] == sum(f[1] for f in files)
    )
    if not ok or not isinstance(files, list):
        raise ValueError("not a valid .torrent file (the parser's answer has the wrong shape)")
    return {**value, "files": [(p, sz) for p, sz in files]}


def parse_torrent_unprivileged(data: bytes, item_hint: str = "") -> dict[str, Any]:
    """parse_torrent(), as the torrent user, on a root-written copy it can only read."""
    work = Path(tempfile.mkdtemp(prefix="parse-", dir=settings.STATE_DIR))
    try:
        os.chmod(work, 0o755)  # noqa: S103 - a directory the torrent user may read, not write
        src = work / "source.torrent"
        src.write_bytes(data)
        os.chmod(src, 0o644)
        out = unprivileged(["parse-torrent", f"--file={src}"], "parse", item_hint)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if "error" in out:
        raise ValueError(str(out["error"])[:300])
    return checked_torrent(out)


def inspect_unprivileged(
    root: Path, category: str, name: str, item_id: str, *, inner: bool = False, prefix: str = ""
) -> list[dict[str, Any]]:
    """Run the content checks on a folder as the torrent user and return their findings."""
    if not store.walk_files(root):  # nothing to read: the name rules alone (no content to parse)
        return filekinds.check_names([], category, name, inner=inner)
    sub = [
        "inspect",
        f"--root={root}",
        f"--category={category}",
        f"--name={name}",
        *(["--inner"] if inner else []),
        *([f"--prefix={prefix}"] if prefix else []),
    ]
    try:
        return checked_findings(unprivileged(sub, "inspect", item_id).get("findings"))
    except ValueError as e:
        return [
            filekinds.finding(settings.DANGER, prefix, f"couldn't check file names and types ({e})", unscanned=True)
        ]
