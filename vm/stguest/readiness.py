"""Checks that must pass before a download may start."""

from __future__ import annotations

import shutil
import time
from pathlib import Path
from typing import Any

from . import clamav, display, fetching, filekinds, network, settings, store, system, yara_rules

# ---------------------------------------------------------------- health gate


def _normal(rules: list[str]) -> list[str]:
    return [r.strip() for r in rules if r.startswith("-A ")]


def firewall_ok(use_vpn: bool) -> bool:
    """Return True if the loaded firewall rules are exactly the ones they should be."""
    want = network.firewall_rules(use_vpn, network.wg_endpoint(), network.dns_resolver())
    for binary in ("iptables", "ip6tables"):
        rules = system.run([binary, "-w", "-S", "ST_OUT"], capture_output=True, text=True).stdout.splitlines()
        if _normal(rules) != want[binary]:
            return False
        if (
            system.run([binary, "-w", "-C", "OUTPUT", *network.OWNER, "-j", "ST_OUT"], capture_output=True).returncode
            != 0
        ):
            return False
    if use_vpn:
        rules = system.run(["iptables", "-w", "-S", "ST_DNS"], capture_output=True, text=True).stdout.splitlines()
        if _normal(rules) != want["dns"]:
            return False
        for match in network.DNS_MATCHES:
            if (
                system.run(["iptables", "-w", "-C", "OUTPUT", *match, "-j", "ST_DNS"], capture_output=True).returncode
                != 0
            ):
                return False
    return network.ipv6_disabled()


def ensure_firewall(use_vpn: bool) -> None:
    """Load the firewall rules unless the right ones are already loaded."""
    # Reloading is atomic, but a correct firewall is still left alone.
    network.disable_ipv6()
    if not firewall_ok(use_vpn):
        network.apply_firewall(use_vpn)


def virusdb_check() -> tuple[Any, ...]:
    """Return the health check for ClamAV's virus definitions as (state, title, detail, fix)."""
    daily = sorted(settings.CLAMAV_DB.glob("daily.c[lv]d"))
    if not daily:
        return "block", "Virus definitions missing", "ClamAV has nothing to scan with", "update"
    age = (time.time() - daily[0].stat().st_mtime) / 86400
    if age > 7:
        return (
            "block",
            "Virus definitions are out of date",
            f"Last updated {age:.0f} days ago; scans would miss new malware",
            "update",
        )
    if age > 3:
        return "warn", "Virus definitions are getting old", f"Last updated {age:.0f} days ago", "update"
    return "ok", "Virus definitions are current", "Updated today" if age < 1 else f"Updated {age:.0f} day(s) ago"


def disk_check(free: int) -> tuple[Any, ...]:
    """Return the health check for free quarantine space as (state, title, detail, fix)."""
    if free < 5 * 1024**3:
        return "block", "Quarantine is almost full", f"Only {display.human(free)} free; delete old downloads", "purge"
    if free < 20 * 1024**3:
        return "warn", "Quarantine is filling up", f"{display.human(free)} free"
    return "ok", "Space for downloads", f"{display.human(free)} free"


def quarantine_disk_ok(mounts_text: str | None = None) -> bool:
    """/srv/quarantine is its own filesystem, mounted noexec,nosuid,nodev (V-1)."""
    if mounts_text is None:
        try:
            mounts_text = Path("/proc/mounts").read_text()
        except OSError:
            return False
    for ln in mounts_text.splitlines():
        parts = ln.split()
        if len(parts) >= 4 and parts[1] == str(settings.QUARANTINE):
            opts = set(parts[3].split(","))
            return {"noexec", "nosuid", "nodev"} <= opts
    return False


def check_health(cfg: filekinds.Config) -> dict[str, Any]:
    """Every check a download depends on. 'block' results stop all downloads."""
    network.sync_inbox()
    cfg.update(store.load_config())
    checks: list[dict[str, Any]] = []

    def add(key: str, state: str, title: str, detail: str, fix: str | None = None) -> None:
        checks.append({"id": key, "state": state, "title": title, "detail": detail, "fix": fix})

    shared = [
        ln.split()[1]
        for ln in Path("/proc/mounts").read_text().splitlines()
        if ln.split()[2] in ("virtiofs", "9p", "fuse.sshfs")
    ]
    if shared:
        add(
            "isolation",
            "block",
            "Mac folders are shared into the VM",
            "Downloads could reach your files: " + ", ".join(shared),
            "rebuild",
        )
    else:
        add("isolation", "ok", "VM is sealed off", "No Mac folders are shared with it")

    if quarantine_disk_ok():
        add(
            "quarantine_disk",
            "ok",
            "Downloads are on their own disk",
            "Nothing on it can run, and the system disk is restored after every job",
        )
    else:
        add(
            "quarantine_disk",
            "block",
            "The quarantine disk isn't mounted safely",
            "Downloads must go to their own noexec disk at /srv/quarantine",
            "rebuild",
        )

    use_vpn = network.vpn_enabled(cfg)
    ensure_firewall(use_vpn)
    if firewall_ok(use_vpn):
        add(
            "firewall",
            "ok",
            "Firewall is up",
            "The downloader can't reach your Mac or home network" + (" and only uses the VPN" if use_vpn else ""),
        )
    else:
        add("firewall", "block", "Firewall rules are missing", "Couldn't lock down the downloader's network access")

    if use_vpn:
        if not Path("/etc/wireguard/wg0.conf").exists():
            add("vpn", "block", "No VPN config imported", "Import a WireGuard file from Proton", "import_vpn")
        else:
            ip = network.vpn_healthy()
            if ip:
                add("vpn", "ok", "Proton VPN connected", f"Peers see {ip}, not your home IP")
            else:
                add(
                    "vpn",
                    "block",
                    "Proton VPN isn't passing traffic",
                    network.vpn_help(network.handshake_age()),
                    "import_vpn",
                )
    else:
        network.vpn_down()
        add(
            "vpn",
            "block",
            "VPN is off",
            "Downloads need the VPN: other people in the torrent would see your real IP address",
            "enable_vpn",
        )

    add("virusdb", *virusdb_check())
    add("tools", *fetching.tools_check())
    add("yara", *yara_rules.yara_check())
    add("extra_sigs", *clamav.extra_signatures_check())
    add("disk", *disk_check(shutil.disk_usage(settings.QUARANTINE).free))

    blocked = [c for c in checks if c["state"] == "block"]
    return {"checks": checks, "blocked": bool(blocked), "at": system.now()}


def enforce(cfg: filekinds.Config) -> dict[str, Any]:
    """Run the health checks and stop with an error if any of them blocks downloads."""
    health = check_health(cfg)
    if health["blocked"]:
        problems = "; ".join(f"{c['title']} ({c['detail']})" for c in health["checks"] if c["state"] == "block")
        display.die("Downloads are blocked until this is fixed: " + problems)
    return health
