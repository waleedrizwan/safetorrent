"""Getting the .torrent and downloading it with aria2c."""

from __future__ import annotations

import contextlib
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from . import display, filekinds, network, pipeline, settings, store, system

# ---------------------------------------------------------------- pipeline steps


def obtain_torrent(src: Path, cfg: filekinds.Config) -> bytes:
    """Return the .torrent bytes for an inbox file, fetching a magnet link's metadata if needed."""
    if src.suffix == ".torrent":
        return src.read_bytes()
    magnet = src.read_text().strip()
    if not magnet.startswith("magnet:?") or "xt=urn:btih:" not in magnet.lower():
        display.die("that doesn't look like a BitTorrent magnet link (needs xt=urn:btih:)")
    # A fresh folder per fetch, so two at once can't clobber each other. STATE_DIR
    # is root-owned, so the torrent user can't swap it for a symlink before the chown.
    tmp = Path(tempfile.mkdtemp(prefix="metadata-", dir=settings.STATE_DIR))
    try:
        shutil.chown(tmp, settings.TORRENT_USER, settings.TORRENT_USER)
        print("Fetching the torrent's file list from peers (nothing is downloaded yet)…", flush=True)
        timeout = cfg["METADATA_TIMEOUT_SECONDS"]
        system.run_step(
            [
                "aria2c",
                "--bt-metadata-only=true",
                "--bt-save-metadata=true",
                f"--dir={tmp}",
                "--enable-dht=true",
                f"--dht-file-path={settings.TORRENT_HOME / 'dht.dat'}",
                f"--dht-entry-point={settings.DHT_BOOTSTRAP}",
                *system.ARIA2_NET,
                "--console-log-level=error",
                "--summary-interval=0",
                "--quiet=true",
                magnet,
            ],
            system.step_unit("metadata"),
            f"RuntimeMaxSec={timeout}",
            *system.aria2_sandbox(tmp),
        )
        found = sorted(tmp.glob("*.torrent"))
        if not found:
            display.die(
                f"couldn't get the torrent's file list within {timeout}s. The torrent may be dead "
                "(no peers); try again later or use a .torrent file."
            )
        with store.open_nofollow(found[0]) as fh:
            return fh.read()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# Scanning tools beyond the VM's first install: ffmpeg rebuilds media, pikepdf strips
# scripts from PDFs, yara matches YARA rules, osslsigncode checks Windows signatures,
# fangfrisch fetches extra ClamAV signatures.
# `safetorrent update` installs them.
SCAN_PACKAGES = {
    "ffmpeg": "ffmpeg",
    "python3-pikepdf": "pikepdf",
    "python3-yara": "yara",
    "osslsigncode": "osslsigncode",
    "fangfrisch": "fangfrisch",
}


def python_module_ok(name: str) -> bool:
    """Return True if the system Python can import the module."""
    return system.run(["/usr/bin/python3", "-I", "-c", f"import {name}"], capture_output=True).returncode == 0


def missing_packages() -> list[str]:
    """Return the scanning packages that aren't installed."""
    return [
        pkg
        for pkg, what in SCAN_PACKAGES.items()
        if not (shutil.which(what) if pkg == what else python_module_ok(what))
    ]


def tools_check() -> tuple[Any, ...]:
    """Return the health check for the scanning tools as (state, title, detail, fix)."""
    missing = missing_packages()
    if missing:
        return (
            "block",
            "Scanning tools are missing",
            f"Not installed yet: {', '.join(missing)}. Update installs them.",
            "update",
        )
    return "ok", "Scanning tools installed", "ClamAV, YARA, and ffmpeg/pikepdf for rebuilding media"


def set_phase(d: Path, meta: dict[str, Any], phase: str) -> None:
    """Record the job's current phase in its meta.json."""
    meta["phase"] = phase
    store.save_meta(d, meta)


def wait_for_aria2(proc: subprocess.Popen[Any], cfg: filekinds.Config) -> tuple[bool, str | None]:
    """Wait for aria2 to finish, checking the VPN every 15s; returns (succeeded, why it was stopped)."""
    ok, reason = False, None
    try:
        while True:
            try:
                ok = proc.wait(timeout=15) == 0
                break
            except subprocess.TimeoutExpired:
                if network.vpn_enabled(cfg) and not network.vpn_healthy():
                    reason = "The VPN stopped passing traffic, so the download was stopped. " + network.vpn_help(
                        network.handshake_age()
                    )
                    break
    except KeyboardInterrupt:
        reason = "Stopped."
    return ok, reason


def stop_aria2(proc: subprocess.Popen[Any], unit: str) -> None:
    """Stop aria2 (letting it save its resume state) and everything left in its unit."""
    if proc.poll() is None:
        # aria2c saves its resume state on SIGTERM.
        system.run(["systemctl", "kill", "--signal=SIGTERM", unit], capture_output=True)
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=20)
    # Always, even when aria2 exited by itself: kills anything it left behind, so
    # nothing can hold a file open for writing once files/ is locked below.
    system.stop_unit(unit)
    if proc.poll() is None:
        proc.kill()
        proc.wait()


def all_there(files_dir: Path, total: int) -> bool:
    """Whether aria2 really finished. Its exit status alone doesn't say: systemd-run exits 0
    when a signal such as SIGPIPE or SIGTERM killed it (closing Terminal can do that).

    aria2 keeps <name>.aria2 next to a download until every piece is verified. Sizes alone
    don't say either: a file written out of order has its full size before it has no holes.
    """
    unfinished = any((files_dir / p.stem).exists() for p in files_dir.glob("*.aria2"))
    return not unfinished and sum(size for _, size in store.walk_files(files_dir)) >= total


def download(d: Path, meta: dict[str, Any], cfg: filekinds.Config, background: bool = False) -> bool:
    """Run aria2c. In the background, log progress to a file for the GUI.

    A watchdog checks the VPN every 15s; if the tunnel dies and can't be
    revived, the download is stopped (the kill switch already blocks traffic).
    """
    files_dir = d / "files"
    # A finished download is root-owned (see below); aria2 needs it back to resume or re-check it.
    system.run(["chown", "-R", "--no-dereference", f"{settings.TORRENT_USER}:{settings.TORRENT_USER}", str(files_dir)])
    resuming = bool(store.walk_files(files_dir))
    if not background:
        print(
            display.paint(f"\nDownloading into the VM's quarantine ({display.human(meta['total'])})…", "1"), flush=True
        )
    meta.update(status="downloading", phase="Connecting to peers")
    meta.pop("error", None)
    # Resuming re-checks the pieces and fetches the originals of anything rebuilt, so rebuild again.
    meta.pop("disarmed", None)
    meta.pop("disarm_findings", None)
    pipeline.claim(meta)
    store.save_meta(d, meta)
    log = d / "aria2.log"
    unit = system.step_unit("aria2", meta["id"])
    cmd = system.torrent_unit(
        [
            "aria2c",
            f"--dir={files_dir}",
            f"--seed-time={cfg['SEED_MINUTES']}",
            f"--bt-stop-timeout={int(cfg['STALL_TIMEOUT_MINUTES']) * 60}",
            "--file-allocation=none",
            f"--check-integrity={str(resuming).lower()}",
            *system.ARIA2_NET,
            "--enable-dht=true",
            f"--dht-file-path={settings.TORRENT_HOME / 'dht.dat'}",
            f"--dht-entry-point={settings.DHT_BOOTSTRAP}",
            "--auto-file-renaming=false",
            "--allow-overwrite=true",
            "--console-log-level=warn",
            f"--summary-interval={2 if background else 0}",
            f"--show-console-readout={'false' if background else 'true'}",
            str(d / "source.torrent"),
        ],
        unit,
        *system.aria2_sandbox(files_dir),
        pty=not background and sys.stdout.isatty(),
    )  # a pty keeps aria2's live readout
    out = open(log, "w") if background else None  # noqa: SIM115 - closed below, after aria2 exits
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT if out else None)
    ok, reason = wait_for_aria2(proc, cfg)
    stop_aria2(proc, unit)
    ok = ok and all_there(files_dir, meta["total"])
    if out:
        out.close()
    if ok:
        # Finished: nothing running as the torrent user may change what gets scanned and released.
        system.run(["chown", "-R", "--no-dereference", "root:root", str(files_dir)])
    system.run(["chmod", "-R", "a+rX", str(files_dir)])
    if ok:
        meta.update(status="downloaded", phase="")
    else:
        meta.update(
            status="vpn-failed" if reason and "VPN" in reason else "incomplete",
            phase="",
            error=reason or "The download stopped before finishing (no peers, or stalled).",
        )
    store.save_meta(d, meta)
    if not ok and not background:
        print(display.paint("\n" + meta["error"], "33"))
        print(f"Resume it with:  safetorrent resume {meta['id']}")
    return ok


PROGRESS_RE = re.compile(r"\[#\w+ ([\d.]+\w+)/([\d.]+\w+)\((\d+)%\)([^\]]*)\]")
SEEDING_RE = re.compile(r"\[#\w+ SEED\(([\d.]+)\)([^\]]*)\]")


def download_progress(d: Path) -> dict[str, Any] | None:
    """Return aria2's latest progress line for a download, parsed, or None."""
    log = d / "aria2.log"
    if not log.exists():
        return None
    with open(log, "rb") as fh:
        fh.seek(max(0, log.stat().st_size - 8192))
        tail = fh.read().decode("utf-8", "replace")
    line = (re.findall(r"\[#\w+ [^\]]*\]", tail) or [""])[-1]

    def field(name: str) -> str | None:
        """Return the value after name: in the progress line, or None."""
        m = re.search(name + r":([\w.]+)", line)
        return m.group(1) if m else None

    seeding = SEEDING_RE.match(line)
    if seeding:  # finished; aria2 prints only the share ratio while seeding
        return {"seeding": True, "ratio": seeding.group(1), "percent": 100, "peers": field("CN")}
    m = PROGRESS_RE.match(line)
    if not m:
        return None
    done, total, pct, _rest = m.groups()
    return {
        "done": done,
        "total": total,
        "percent": int(pct),
        "peers": field("CN"),
        "speed": field("DL"),
        "eta": field("ETA"),
    }
