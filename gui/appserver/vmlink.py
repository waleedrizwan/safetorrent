"""Talking to the VM agent and the `safetorrent` CLI."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from . import basics

# ---------------------------------------------------------------- VM + CLI plumbing


def vm_status() -> str:
    """Return Lima's status for the VM (Running, Stopped, ...), or "Missing"."""
    res = subprocess.run(
        ["limactl", "list", "--format", "{{.Status}}", basics.VM], capture_output=True, text=True, check=False
    )
    return res.stdout.strip() or "Missing"


def guest(*args: str, timeout: int = 120) -> Any:
    """Run an st-guest command in the VM and return its JSON answer; raises ApiError on failure."""
    try:
        res = subprocess.run(
            ["limactl", "shell", "--workdir", "/", basics.VM, "--", "sh", "-c", basics.GUEST_SH, "st-guest", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise basics.ApiError("The VM took too long to answer.") from None
    lines = res.stdout.strip().splitlines()
    try:
        out = json.loads(lines[-1])
    except (IndexError, ValueError):
        raise basics.ApiError(
            basics.ANSI.sub("", res.stderr.strip() or res.stdout.strip()) or "The VM command failed."
        ) from None
    if isinstance(out, dict) and out.get("error"):
        raise basics.ApiError(out["error"])
    return out


def cli(*args: str, timeout: int = 900) -> str:
    """Run the safetorrent CLI and return its output; raises ApiError on failure."""
    res = subprocess.run(
        [basics.CLI, *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        stdin=subprocess.DEVNULL,
        check=False,
    )
    text = basics.ANSI.sub("", (res.stdout + res.stderr)).strip()
    if res.returncode != 0:
        msg = [ln for ln in text.splitlines() if ln.startswith("error:")]
        raise basics.ApiError(msg[-1][6:].strip() if msg else text.splitlines()[-1] if text else "Command failed.")
    return text


def push_inbox(path: Path) -> None:
    """Copy a .torrent into the VM's inbox."""
    res = subprocess.run(
        ["limactl", "copy", str(path), f"{basics.VM}:st-in/"], capture_output=True, text=True, check=False
    )
    if res.returncode != 0:
        raise basics.ApiError("Couldn't hand the torrent to the VM: " + res.stderr.strip())
