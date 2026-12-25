"""The scan pipeline, the pre-check and a download's job state."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

from . import (
    archives,
    clamav,
    codesign,
    disarming,
    display,
    fetching,
    filekinds,
    filetypes,
    isolated,
    network,
    readiness,
    releasing,
    reputation,
    settings,
    store,
    system,
    yara_rules,
)


def verify_checksum(d: Path, expected: str) -> list[dict[str, Any]]:
    """Check the publisher's checksum against the download's files."""
    expected = expected.lower().strip()
    files = sorted(store.walk_files(d / "files"), key=lambda f: -f[1])
    for rel, _ in files:
        if store.sha256_file(d / "files" / rel) == expected:
            return [filekinds.finding(settings.INFO, rel, "matches the publisher's SHA-256 checksum ✓", verified=True)]
    return [
        filekinds.finding(
            settings.DANGER, "", "no file matches the SHA-256 checksum you provided; the download may be tampered with"
        )
    ]


def trust_checksum(findings: list[dict[str, Any]], unpacked: frozenset[str] | set[str] = frozenset()) -> None:
    """A file that matches the publisher's checksum is the publisher's file, so ClamAV
    skipping it (or files inside it) for size, or VirusTotal never having seen a program
    inside it, isn't a reason to hold it back. Detections and other warnings still count.
    "Inside it" means in the folder extract_archives unpacked it into (unpacked), never a
    torrent folder that merely has the same name.
    """
    for v in [f["path"] for f in findings if f.get("verified")]:
        inside = v + ".d/" if v + ".d" in unpacked else None
        for f in findings:
            if (f.get("unscanned") or f.get("unvouched")) and (
                f["path"] == v or (inside and f["path"].startswith(inside))
            ):
                f.update(level=settings.INFO, msg=f["msg"] + "; matches the publisher's checksum")


HOLD_SECONDS = 24 * 3600


def write_manifest(d: Path) -> str:
    """Size and SHA-256 of every file that was scanned, so the Mac can check that what
    it received is exactly that. Root's, in root's folder. Returns its own SHA-256.
    """
    files = store.walk_files(d / "files")
    data = json.dumps(
        {rel: [size, store.sha256_file(d / "files" / rel)] for rel, size in files}, sort_keys=True
    ).encode()
    fd, tmp = tempfile.mkstemp(prefix=".manifest-", suffix=".tmp", dir=d)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.chmod(tmp, 0o644)
    os.replace(tmp, d / "manifest.json")
    return hashlib.sha256(data).hexdigest()


def scan(d: Path, meta: dict[str, Any], cfg: filekinds.Config, quiet: bool = False) -> int:
    """Run every scan on a download and record the verdict; returns the exit status."""
    # 7z and ClamAV run as the torrent user on hostile files, so the torrent user's
    # network limits must be up first. Rules don't survive a VM reboot, and rescan
    # and --scan-only don't go through prepare().
    readiness.ensure_firewall(network.vpn_enabled(cfg))
    if not quiet:
        print(display.paint("\nScanning…", "1"), flush=True)
    meta["status"] = "scanning"
    claim(meta)
    shutil.rmtree(d / "extracted", ignore_errors=True)
    # Safe as root: d is root-owned and extracted/ was just removed, so nothing can be planted here.
    system.run(["install", "-d", "-o", settings.TORRENT_USER, "-g", settings.TORRENT_USER, str(d / "extracted")])
    # Once per download: a rescan checks the rebuilt files and keeps what the rebuild reported.
    if disarming.disarm_enabled(cfg, meta) and not meta.get("disarmed"):
        fetching.set_phase(d, meta, "Rebuilding media files")
        meta.update(disarm_findings=disarming.disarm(d, lambda msg: fetching.set_phase(d, meta, msg)), disarmed=True)
        store.save_meta(d, meta)
    files = store.walk_files(d / "files")
    category = meta["category"]
    fetching.set_phase(d, meta, "Checking what each file really is")
    findings = isolated.inspect_unprivileged(d / "files", category, meta["name"], d.name) + list(
        meta.get("disarm_findings", [])
    )
    findings += [
        filekinds.finding(settings.DANGER, rel, "symlink or special file: not scanned, and won't be copied to your Mac")
        for rel in store.special_entries(d / "files")
    ]
    fetching.set_phase(d, meta, "Unpacking archives")
    unpacked: set[str] = set()
    findings += archives.extract_archives(d, files, d / "files", cfg, category, unpacked=unpacked)
    # Kept for apply-lookups, which runs trust_checksum() later in another process.
    meta["unpacked"] = sorted(unpacked)
    findings += filetypes.packed_programs(d)
    # 7z restores the modes stored in the archive, so a file can arrive unreadable
    # (mode 000) and ClamAV, running as the torrent user, would silently skip it.
    # Take extracted/ away from the torrent user and make everything readable, so
    # nothing running as that user can change or hide what ClamAV reads.
    system.run(["chown", "-R", "--no-dereference", "root:root", str(d / "extracted")])
    system.run(["chmod", "-R", "a+rX,go-w", str(d / "extracted")])  # -R doesn't follow symlinks
    fetching.set_phase(d, meta, "Virus scan (ClamAV)")

    def wait_for_other_scan() -> None:
        fetching.set_phase(d, meta, "Waiting for another virus scan to finish")
        if not quiet:
            print("Waiting for another virus scan to finish…", flush=True)

    locked = frozenset(f["path"] for f in findings if f.get("encrypted"))
    findings += clamav.clamav_scan(d, on_wait=wait_for_other_scan, flagged=locked, unpacked=frozenset(unpacked))
    fetching.set_phase(d, meta, "YARA rules")
    findings += yara_rules.yara_scan(d, frozenset(unpacked))
    # VirusTotal and the AI review run when the Mac sends their answers (apply-lookups);
    # until then programs carry a stand-in that keeps them from being called clean.
    base = json.loads(json.dumps(findings))
    findings = after_lookups(d, meta, findings + reputation.vt_pending(d), cfg)
    fetching.set_phase(d, meta, "Recording what was scanned")
    manifest = write_manifest(d)
    level = display.max_level(findings)
    # A rescan of something already copied keeps it "released": rescanning must not
    # make it look new and get it copied again.
    # Nothing CLEAN is copied until a day after the first scan, and then only after
    # fresh definitions and a rescan (the Mac keeps its own record and enforces it too).
    meta.setdefault("hold_until", int(time.time()) + HOLD_SECONDS)
    meta.update(
        status="released" if meta.get("released_to") else "scanned",
        phase="",
        scan={
            "verdict": settings.SCAN_VERDICT[level],
            "findings": findings,
            "at": system.now(),
            "manifest": manifest,
            "base": base,
            "lookups": "pending",
        },
    )
    store.save_meta(d, meta)
    if not quiet:
        print_report(meta)
    return level


def after_lookups(
    d: Path, meta: dict[str, Any], findings: list[dict[str, Any]], cfg: filekinds.Config
) -> list[dict[str, Any]]:
    """The checks that vouch for programs, run on everything found so far."""
    if meta.get("sha256"):
        fetching.set_phase(d, meta, "Checking the publisher's checksum")
        findings += verify_checksum(d, meta["sha256"])
        trust_checksum(findings, frozenset(meta.get("unpacked") or []))
    # After the checksum, so only programs nothing else vouched for are checked or looked up.
    fetching.set_phase(d, meta, "Checking Windows signatures")
    findings += codesign.authenticode_vouch(d, findings)
    fetching.set_phase(d, meta, "Known-software lookup (CIRCL hashlookup)")
    findings += reputation.hashlookup_vouch(d, findings, cfg)
    return findings


def set_findings(d: Path, meta: dict[str, Any], findings: list[dict[str, Any]], lookups: str) -> None:
    """Record the scan's findings, verdict and lookup state."""
    level = display.max_level(findings)
    # "at" stays the scan's time: the files haven't changed, and the app tells scans apart by it.
    meta["scan"].update(verdict=settings.SCAN_VERDICT[level], findings=findings, lookups=lookups)
    store.save_meta(d, meta)


def print_report(meta: dict[str, Any]) -> None:
    """Print a download's scan report."""
    print(f"\n{display.paint(display.shown(meta['name']), '1')}  [{meta['id']}]")
    print(
        f"  {display.human(meta['total'])}, {meta['file_count']} file(s), "
        f"category: {meta['category']}, status: {meta['status']}"
    )
    if meta.get("released_to"):
        print(f"  released to: {display.shown(meta['released_to'])}")
    if meta.get("error"):
        print(display.paint(f"  {display.shown(meta['error'])}", "33"))
    scan_ = meta.get("scan")
    if scan_:
        v = scan_["verdict"]
        print(f"\nScan result: {display.paint(v, display.VERDICT_COLOR[v])}")
        display.print_findings(scan_["findings"])
    else:
        v = meta["precheck"]["verdict"]
        print(f"\nPre-download check: {display.paint(v, display.VERDICT_COLOR[v])}")
        display.print_findings(meta["precheck"]["findings"])


def precheck(
    src: Path, cfg: filekinds.Config, category: str | None, sha256: str | None, auto_release: bool
) -> tuple[dict[str, Any], dict[str, Any], bool]:
    """Fetch the file list and apply name rules. Returns (meta, torrent info, already existed)."""
    if not src.exists():
        display.die(f"missing {src}")
    try:
        data = fetching.obtain_torrent(src, cfg)
    finally:
        src.unlink(missing_ok=True)
    try:
        info = isolated.parse_torrent_unprivileged(data)
    except ValueError as e:
        display.die(str(e))
    item_id = info["infohash"][:10]
    d = settings.QUARANTINE / item_id
    (settings.QUARANTINE / ".last").write_text(item_id)
    if (d / "meta.json").exists():
        meta = store.load_meta(d)
        if meta["status"] not in ("prechecked", "rejected", "skipped"):
            return meta, info, True
    if sha256 and not re.fullmatch(r"[0-9a-fA-F]{64}", sha256.strip()):
        display.die("that checksum isn't a SHA-256 (64 hex characters)")
    auto_category = category is None
    category = category or info["category"]
    # Names only (sizes and strings the parser already checked): no torrent bytes are read here.
    findings = filekinds.check_names(info["files"], category, info["name"])
    level = display.max_level(findings)
    d.mkdir(mode=0o755, exist_ok=True)  # root's: only files/ is the torrent user's
    (d / "source.torrent").write_bytes(data)
    # Safe as root: d is root-owned, so the torrent user can't plant anything at files/.
    system.run(["install", "-d", "-o", settings.TORRENT_USER, "-g", settings.TORRENT_USER, str(d / "files")])
    biggest = sorted(info["files"], key=lambda f: -f[1])
    meta = {
        "id": item_id,
        "name": info["name"],
        "infohash": info["infohash"],
        "total": info["total"],
        "file_count": len(info["files"]),
        "files": [{"path": p, "size": sz} for p, sz in biggest[:200]],
        "category": category,
        "category_auto": auto_category,
        "added": system.now(),
        "sha256": sha256.strip().lower() if sha256 else None,
        "auto_release": auto_release,
        "status": "rejected" if level >= settings.DANGER else "prechecked",
        "phase": "",
        "precheck": {"verdict": settings.PRE_VERDICT[level], "findings": findings},
    }
    store.save_meta(d, meta)
    return meta, info, False


def check_space(meta: dict[str, Any]) -> None:
    """Stop with an error if the quarantine can't hold the rest of the download."""
    have = sum(sz for _, sz in store.walk_files(settings.QUARANTINE / meta["id"] / "files"))
    need = (meta["total"] - have) * 1.05 + 1024**3
    free = shutil.disk_usage(settings.QUARANTINE).free
    if need > free:
        display.die(
            f"Not enough space in the VM ({display.human(free)} free, need {display.human(need)}). "
            "Delete old downloads, or grow the disk (see README)."
        )


def unit_name(item_id: str) -> str:
    """Return the systemd unit name for a download's job."""
    return f"st-{item_id}"


BUSY = ("queued", "downloading", "scanning")


def proc_start_time(pid: int) -> str | None:
    """When a process started (ticks since boot), to tell it from a later one reusing its pid."""
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return None


def claim(meta: dict[str, Any]) -> None:
    """Record this process as the one working on the item. Downloads run from the
    terminal aren't systemd units, so this is how other commands know they're alive.
    """
    meta["worker"] = {"pid": os.getpid(), "start": proc_start_time(os.getpid())}


def worker_alive(meta: dict[str, Any]) -> bool:
    """Return True if the job's worker process is still the one recorded."""
    w = meta.get("worker") or {}
    return w.get("start") is not None and proc_start_time(w.get("pid", 0)) == w["start"]


def is_running(meta: dict[str, Any], units: set[str]) -> bool:
    """Return True if a download's job is running."""
    return meta["id"] in units or (meta["status"] in BUSY and worker_alive(meta))


def active_units() -> set[str]:
    """Return the names of the active st-* units."""
    res = system.run(
        ["systemctl", "list-units", "--type=service", "--state=active,activating", "--plain", "--no-legend", "st-*"],
        capture_output=True,
        text=True,
    )
    names = [line.split()[0] for line in res.stdout.splitlines() if line.strip()]
    return {n[3:].removesuffix(".service") for n in names if not n.startswith(system.STEP_PREFIX)}


def item_view(d: Path, running: set[str]) -> dict[str, Any]:
    """Return a download's meta.json for the app, with its live state filled in."""
    meta = store.load_meta(d)
    alive = is_running(meta, running)
    just_queued = meta["status"] == "queued" and time.time() - meta.get("queued_at", 0) < 15
    if meta["status"] in BUSY and not alive and not just_queued:
        # The background job died (e.g. the VM restarted): make the state honest.
        meta.update(
            status="downloaded" if meta["status"] == "scanning" else "incomplete",
            phase="",
            error=meta.get("error") or "Interrupted (the VM may have restarted). Resume it to continue.",
        )
        store.save_meta(d, meta)
    meta["running"] = alive
    meta["release_verdict"] = releasing.release_verdict(meta)
    if meta["status"] == "downloading":
        meta["progress"] = fetching.download_progress(d)
    return meta
