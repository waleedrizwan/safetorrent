"""Commands that maintain the VM, and the folder layout and permissions they keep."""

from __future__ import annotations

import argparse
import os
import pwd
import shutil
from pathlib import Path

from . import clamav, commands, display, fetching, filekinds, network, readiness, settings, store, system, yara_rules


def cmd_vpn(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Bring the VPN up and print the exit IP and leak test result."""
    try:
        ip = network.prepare(cfg)
        error = None
    except display.StError as e:
        ip, error = None, str(e)
    on = network.vpn_enabled(cfg)
    if args.json:
        display.emit({"on": on, "ip": ip if on else network.public_ip_as_torrent_user(), "error": error})
        return 0
    if error:
        display.die(error)
    if ip:
        print(display.paint("VPN on", "32") + f": torrent traffic exits from {ip} (kill switch active)")
    else:
        direct = network.public_ip_as_torrent_user()
        print(display.paint("VPN off", "33") + f": torrent traffic exits from {direct or 'unknown'} (your real IP)")
        print("Enable it with USE_VPN=yes in ~/.config/safetorrent/config (see README).")
    return 0


def cmd_refresh_defs(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Fresh ClamAV definitions and rules just before a held download's final rescan."""
    system.run(["systemctl", "stop", "clamav-freshclam"])
    res = system.run(["freshclam", "--quiet"])
    system.run(["systemctl", "start", "clamav-freshclam"])
    problems = [p for p in (clamav.update_extra_signatures(), yara_rules.update_yara_rules()) if p]
    if res.returncode not in (0, 1):
        display.die("freshclam couldn't update the virus definitions")
    ok, title, detail = readiness.virusdb_check()[:3]
    if ok == "block":
        display.die(f"{title}: {detail}")
    for p in problems:
        print(display.paint(p, "33"))
    return 0


def cmd_update(args: argparse.Namespace, cfg: filekinds.Config) -> int:
    """Update the virus definitions, YARA rules and scanning packages."""
    # With the VPN on, DNS only works through the tunnel (ST_DNS), so bring it up first.
    try:
        network.prepare(cfg)
    except display.StError as e:
        print(display.paint(f"The VPN isn't up, so updates may fail: {e}", "33"))
    print("Updating virus definitions…", flush=True)
    system.run(["systemctl", "stop", "clamav-freshclam"])
    res = system.run(["freshclam", "--quiet"])
    system.run(["systemctl", "start", "clamav-freshclam"])
    if res.returncode not in (0, 1):
        print(display.paint("freshclam reported a problem; definitions may be stale", "33"))
    print("Installing security updates for the VM's tools…", flush=True)
    # As its own systemd unit: if the Mac side times out or disconnects, apt keeps
    # going instead of being killed halfway through an upgrade.
    res = system.run(
        [
            "systemd-run",
            "--unit=safetorrent-apt",
            "--wait",
            "--collect",
            "--quiet",
            "--setenv=DEBIAN_FRONTEND=noninteractive",
            "/bin/sh",
            "-c",
            "apt-get update -qq && apt-get install -y -qq --no-install-recommends "
            + " ".join(fetching.SCAN_PACKAGES)
            + " && apt-get upgrade -y -qq",
        ],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        detail = (res.stderr.strip().splitlines() or ["see `journalctl -u safetorrent-apt`"])[-1]
        print(display.paint(f"Security updates didn't finish: {detail}", "33"))
    print("Updating extra virus signatures…", flush=True)
    problem = clamav.update_extra_signatures()
    if problem:
        print(display.paint(problem, "33"))
    print("Updating YARA rules…", flush=True)
    problem = yara_rules.update_yara_rules()
    if problem:
        print(display.paint(problem, "33"))
    return commands.cmd_health(args, cfg)


def _remove(p: Path) -> None:
    if p.is_symlink() or not p.is_dir():
        p.unlink(missing_ok=True)
    else:
        shutil.rmtree(p)


def secure_layout() -> None:
    """VMs set up before this version gave the torrent user QUARANTINE, STATE_DIR and
    every download's folder. Take them back for root. Parents first, so the torrent
    user can no longer swap entries while the rest is fixed.
    """
    if (
        all(p.lstat().st_uid == 0 for p in (settings.QUARANTINE, settings.STATE_DIR))
        and settings.TORRENT_HOME.is_dir()
        and not settings.TORRENT_HOME.is_symlink()
    ):
        return
    for p in (settings.QUARANTINE, settings.STATE_DIR):
        os.lchown(p, 0, 0)
        os.chmod(p, 0o755)  # noqa: S103 - root-owned, readable by the torrent user
    # Caches root trusted but the torrent user could have written: start them afresh.
    for p in [settings.STATE_DIR / n for n in ("vpn-state.json", "vt-state.json", "dht.dat", "metadata")] + list(
        settings.STATE_DIR.glob("metadata-*")
    ):
        if p.is_symlink() or p.exists():
            _remove(p)
    if settings.TORRENT_HOME.is_symlink() or (settings.TORRENT_HOME.exists() and not settings.TORRENT_HOME.is_dir()):
        _remove(settings.TORRENT_HOME)
    settings.TORRENT_HOME.mkdir(mode=0o700, exist_ok=True)
    os.lchown(
        settings.TORRENT_HOME, pwd.getpwnam(settings.TORRENT_USER).pw_uid, pwd.getpwnam(settings.TORRENT_USER).pw_gid
    )
    system.run(["usermod", "-d", str(settings.TORRENT_HOME), settings.TORRENT_USER], capture_output=True)
    for d in settings.QUARANTINE.iterdir():
        secure_item_layout(d)


def secure_item_layout(d: Path) -> None:
    """Take one download's folder back for root (see secure_layout)."""
    if d.is_symlink():
        d.unlink()
        return
    os.lchown(d, 0, 0)
    if not d.is_dir():
        return  # .last
    os.chmod(d, 0o755)  # noqa: S103 - root-owned, readable by the torrent user
    for entry in d.iterdir():
        if entry.is_symlink():
            entry.unlink()
        elif entry.name not in ("files", "extracted"):
            os.lchown(entry, 0, 0)
    try:
        finished = store.load_meta(d)["status"] in ("downloaded", "scanned", "released")
    except (OSError, ValueError, KeyError):
        finished = False
    if finished and (d / "files").is_dir():
        system.run(["chown", "-R", "--no-dereference", "root:root", str(d / "files")])


def agent_readable() -> None:
    """The torrent user runs this file for YARA and PDF clean-up (it holds no secrets).
    VMs set up before that made its folder root-only.
    """
    folder = Path("/opt/safetorrent")
    if settings.AGENT.parent == folder and folder.stat().st_mode & 0o777 != 0o755:
        os.chmod(folder, 0o755)  # noqa: S103 - the agent's folder: root-writable only
