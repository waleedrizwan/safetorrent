"""Running commands, and the systemd units and sandboxes the agent's steps run in."""

from __future__ import annotations

import secrets
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import settings


def now() -> str:
    """Return the current UTC time as an ISO 8601 string."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[Any]:
    """Run a command without a shell and without raising on failure; stdin is empty unless input is given."""
    if "input" not in kw:  # subprocess.run refuses stdin together with input
        kw.setdefault("stdin", subprocess.DEVNULL)
    kw.setdefault("check", False)
    return subprocess.run(cmd, **kw)  # noqa: PLW1510  # pylint: disable=subprocess-run-check  # set just above


def as_torrent_user(cmd: list[str]) -> list[str]:
    """For short commands that don't read untrusted data. Anything that does goes
    through run_step(), so nothing it starts can outlive it.
    """
    return ["runuser", "-u", settings.TORRENT_USER, "--", *cmd]


STEP_PREFIX = "st-step-"  # not items: active_units() leaves these out


def step_unit(kind: str, item_id: str = "") -> str:
    """Return a unique systemd unit name for one step of a job."""
    return f"{STEP_PREFIX}{kind}-{item_id + '-' if item_id else ''}{secrets.token_hex(4)}"


# Every step that touches untrusted data runs with these. A parser compromised by a
# hostile file can't gain privileges, sees the whole filesystem read-only (except the
# ReadWritePaths each step adds), and can't touch devices, the kernel or namespaces.
STEP_SANDBOX = (
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    "ProtectHome=yes",
    "PrivateTmp=yes",
    "PrivateDevices=yes",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectKernelLogs=yes",
    "ProtectControlGroups=yes",
    "RestrictSUIDSGID=yes",
    "RestrictNamespaces=yes",
    "LockPersonality=yes",
    "CapabilityBoundingSet=",
    "SystemCallArchitectures=native",
    "SystemCallFilter=@system-service",
    "TasksMax=64",
    "UMask=0077",
)
# A second layer behind the firewall: aria2 may reach the internet but never the Mac or the LAN.
NO_PRIVATE_NETS = (
    "IPAddressDeny=10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 fc00::/7 fe80::/10"
)


# aria2 binds to the tunnel only (no connections at all without it), never uses IPv6,
# and doesn't announce itself on the local network (N-3, N-6).
ARIA2_NET = ("--interface=wg0", "--disable-ipv6=true", "--enable-dht6=false", "--bt-enable-lpd=false")


def aria2_sandbox(*writable: Path) -> tuple[str, ...]:
    """Return the systemd properties that confine aria2 to its folders and keep it off private networks."""
    return ("ReadWritePaths=" + " ".join(map(str, (*writable, settings.TORRENT_HOME))), NO_PRIVATE_NETS)


def offline_sandbox(memory: str, writable: Path | None = None) -> tuple[str, ...]:
    """7z and ClamAV: no network at all, and write access only to `writable`, if anything."""
    return ("IPAddressDeny=any", f"MemoryMax={memory}", *([f"ReadWritePaths={writable}"] if writable else []))


def torrent_unit(cmd: list[str], unit: str, *props: str, pty: bool = False) -> list[str]:
    """Cmd as the torrent user, in a throwaway, sandboxed systemd unit. runuser leaves a
    forked or setsid() child running (one could keep a scanned file open for writing);
    when a unit ends, systemd kills everything in its cgroup.
    """
    return [
        "systemd-run",
        "--wait",
        "--pty" if pty else "--pipe",
        "--collect",
        "--quiet",
        f"--unit={unit}",
        "-p",
        f"User={settings.TORRENT_USER}",
        "-p",
        f"Group={settings.TORRENT_USER}",
        "-p",
        "KillMode=control-group",
        *[a for p in (*STEP_SANDBOX, *props) for a in ("-p", p)],
        "--",
        *cmd,
    ]


def stop_unit(unit: str) -> None:
    """Stop a systemd unit, ignoring errors."""
    run(["systemctl", "stop", unit], capture_output=True)


def run_step(cmd: list[str], unit: str, *props: str, **kw: Any) -> subprocess.CompletedProcess[Any]:
    """Run a command as the torrent user in its own transient unit, stopping the unit if interrupted."""
    try:
        return run(torrent_unit(cmd, unit, *props), **kw)
    except BaseException:  # e.g. Ctrl-C or `safetorrent stop`: systemd-run is gone, the unit isn't
        stop_unit(unit)
        raise


def stop_steps(item_id: str) -> None:
    """Everything still running as the torrent user for this item."""
    run(["systemctl", "stop", f"{STEP_PREFIX}*-{item_id}-*"], capture_output=True)
