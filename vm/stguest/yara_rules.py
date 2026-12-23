"""YARA rules: keeping them current and scanning with them."""

from __future__ import annotations

import argparse
import io
import json
import os
import shutil
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from . import filekinds, filetypes, settings, store, system

# ---------------------------------------------------------------- YARA

# YARA Forge's "core" set: ~5,000 curated, tested rules from public rule repositories,
# rebuilt weekly. Rules only describe what to look for; the worst a bad set can do is
# flag the wrong files.
YARA_URL = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
YARA_DIR = settings.STATE_DIR / "yara"
YARA_RULES = YARA_DIR / "rules.yarc"
YARA_MAX_AGE_DAYS = 30
YARA_MAX_BYTES = 500 * 1024**2  # the same as ClamAV's limit
YARA_DOWNLOAD_LIMIT = 100 * 1024**2


def update_yara_rules() -> str | None:
    """Download and compile the latest rules. Returns what went wrong, or None."""
    try:
        with urllib.request.urlopen(YARA_URL, timeout=120) as r:
            data = r.read(YARA_DOWNLOAD_LIMIT + 1)
        if len(data) > YARA_DOWNLOAD_LIMIT:
            return "the YARA rules download was unexpectedly large"
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            member = next(i for i in z.infolist() if i.filename.endswith(".yar") and i.file_size < YARA_DOWNLOAD_LIMIT)
            source = z.read(member)
    except (OSError, ValueError, StopIteration, zipfile.BadZipFile) as e:
        return f"couldn't download the YARA rules ({e})"
    # Compiled by the unprivileged user, offline: libyara parses the rule text.
    work = Path(tempfile.mkdtemp(prefix="yara-", dir=settings.STATE_DIR))
    try:
        (work / "rules.yar").write_bytes(source)
        os.chmod(work / "rules.yar", 0o644)
        shutil.chown(work, settings.TORRENT_USER, settings.TORRENT_USER)
        res = system.run_step(
            [
                "/usr/bin/python3",
                "-I",
                "-c",
                "import sys, yara; yara.compile(filepath=sys.argv[1]).save(sys.argv[2])",
                str(work / "rules.yar"),
                str(work / "rules.yarc"),
            ],
            system.step_unit("yarac"),
            *system.offline_sandbox("2G", work),
            capture_output=True,
            text=True,
            errors="replace",
        )
        if res.returncode != 0:
            why: str = (res.stderr.strip().splitlines() or ["no details"])[-1]
            return "the YARA rules didn't compile: " + why
        with store.open_nofollow(work / "rules.yarc") as fh:
            compiled = fh.read()
        YARA_DIR.mkdir(mode=0o755, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=YARA_DIR)
        with os.fdopen(fd, "wb") as out:
            out.write(compiled)
        os.chmod(tmp, 0o644)
        os.replace(tmp, YARA_RULES)
        return None
    finally:
        shutil.rmtree(work, ignore_errors=True)


def yara_check() -> tuple[Any, ...]:
    """Return the health check for the YARA rules as (state, title, detail, fix)."""
    if not YARA_RULES.exists():
        return "warn", "YARA rules aren't downloaded yet", "Update downloads them", "update"
    age = (time.time() - YARA_RULES.stat().st_mtime) / 86400
    if age > YARA_MAX_AGE_DAYS:
        return "warn", "YARA rules are out of date", f"Last updated {age:.0f} days ago", "update"
    return "ok", "YARA rules are current", "Updated today" if age < 1 else f"Updated {age:.0f} day(s) ago"


def cmd_yara_scan(args: argparse.Namespace, _cfg: filekinds.Config) -> int:
    """Runs as the torrent user, offline (see yara_scan): one JSON line per file a rule matched."""
    import yara  # only installed in the VM

    rules = yara.load(args.rules)
    for root in map(Path, args.roots):
        for rel, size in store.walk_files(root):
            path = str(root / rel)
            try:
                if filetypes.is_real_media(filekinds.ext_of(rel), store.read_head(root / rel)):
                    continue
                if size > YARA_MAX_BYTES:
                    print(json.dumps({"path": path, "too_big": True}), flush=True)
                    continue
                matches = rules.match(filepath=path, timeout=300)
            except (yara.Error, OSError) as e:
                print(json.dumps({"path": path, "error": str(e)}), flush=True)
                continue
            if matches:
                print(
                    json.dumps(
                        {
                            "path": path,
                            "rules": [
                                {"rule": m.rule, "description": str(m.meta.get("description", ""))} for m in matches
                            ],
                        }
                    ),
                    flush=True,
                )
    return 0


def yara_scan(d: Path, unpacked: frozenset[str] = frozenset()) -> list[dict[str, Any]]:
    """Scan the download's files with the YARA rules, as the torrent user.

    unpacked: folders extract_archives unpacked into; the rules ran on what's inside those.
    """
    if not YARA_RULES.exists():
        return [
            filekinds.finding(
                settings.WARN,
                "",
                "YARA check skipped: its rules aren't downloaded yet (`safetorrent update`, then rescan)",
                unscanned=True,
            )
        ]
    roots = [str(p) for p in (d / "files", d / "extracted") if p.exists()]
    res = system.run_step(
        ["/usr/bin/python3", "-I", str(settings.AGENT), "yara-scan", str(YARA_RULES), *roots],
        system.step_unit("yara", d.name),
        "RuntimeMaxSec=3600",
        *system.offline_sandbox("2G"),
        capture_output=True,
        text=True,
        errors="replace",
    )
    out: list[dict[str, Any]] = []
    for line in res.stdout.splitlines():
        try:
            hit = json.loads(line)
            rel = os.path.relpath(hit["path"], d).split("/", 1)[1]  # drop files/ or extracted/
        except (ValueError, KeyError, TypeError, IndexError, AttributeError):
            continue
        if hit.get("too_big"):
            if rel + ".d" not in unpacked:
                out.append(filekinds.finding(settings.WARN, rel, "too large for the YARA rules", unscanned=True))
            continue
        if hit.get("error"):
            out.append(
                filekinds.finding(settings.WARN, rel, f"YARA couldn't check it ({hit['error']})", unscanned=True)
            )
            continue
        names = [r["rule"] + (f" ({r['description']})" if r.get("description") else "") for r in hit.get("rules", [])]
        out.append(
            filekinds.finding(
                settings.DANGER,
                rel,
                "matches YARA malware rule "
                + "; ".join(names[:3])
                + (f" and {len(names) - 3} more" if len(names) > 3 else ""),
            )
        )
    if res.returncode != 0:
        out.append(
            filekinds.finding(
                settings.WARN,
                "",
                "the YARA check didn't finish: "
                + (res.stderr.strip().splitlines() or [f"exit code {res.returncode}"])[-1],
                unscanned=True,
            )
        )
    return out
