"""What the app knows right now (VM, health, downloads), shared between threads."""

from __future__ import annotations

import os
import re
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, ClassVar

from . import basics, vmlink

# ---------------------------------------------------------------- shared state + workers


class State:
    """Shared state of the app server, guarded by State.lock."""

    lock = threading.Lock()
    vm = "Unknown"
    health: dict[str, Any] | None = None
    health_error: str | None = None
    items: ClassVar[list[dict[str, Any]]] = []
    free = 0
    items_error: str | None = None
    busy: ClassVar[dict[str, str]] = {}  # operation name -> human label
    release_errors: ClassVar[dict[str, str]] = {}  # item id -> message
    auto_released: ClassVar[set[str]] = set()
    looked_up: ClassVar[set[tuple[str, Any]]] = set()
    wake = threading.Event()


def set_busy(key: str, label: str | None) -> None:
    """Mark an operation as running (with a label for the page) or finished (label None)."""
    with State.lock:
        if label:
            State.busy[key] = label
        else:
            State.busy.pop(key, None)


VM_MAX_AGE_DAYS = 30


def vm_age_check() -> dict[str, Any] | None:
    """How long ago Lima created the VM, measured on the Mac so the VM can't hide it."""
    res = subprocess.run(
        ["limactl", "list", "--format", "{{.Dir}}", basics.VM], capture_output=True, text=True, check=False
    )
    try:
        born: float = getattr(os.stat(Path(res.stdout.strip()) / "lima.yaml"), "st_birthtime")  # noqa: B009 - macOS only
        days = int((time.time() - born) // 86400)
    except (OSError, AttributeError, ValueError):
        return None
    if days > VM_MAX_AGE_DAYS:
        return {
            "id": "vm_age",
            "state": "warn",
            "title": "The VM is due for a rebuild",
            "detail": f"It's {days} days old; if a download ever took it over, that would still be there. "
            "Run `safetorrent rebuild` in Terminal (it empties the quarantine).",
            "fix": None,
        }
    return {
        "id": "vm_age",
        "state": "ok",
        "title": "The VM is fresh",
        "detail": f"Built {days} day(s) ago",
        "fix": None,
    }


CHECK_STATES = {"ok", "warn", "block"}


def sanitize_health(raw: object) -> dict[str, Any]:
    """The VM's health report, checked like sanitize_item: it goes into the page."""
    h: dict[str, Any] = raw if isinstance(raw, dict) else {}
    checks: list[dict[str, Any]] = []
    raw_checks = h.get("checks")
    for c in raw_checks if isinstance(raw_checks, list) else []:
        if isinstance(c, dict):
            checks.append(
                {
                    "id": str(c.get("id") or ""),
                    "state": c["state"] if c.get("state") in CHECK_STATES else "block",
                    "title": str(c.get("title") or ""),
                    "detail": str(c.get("detail") or ""),
                    "fix": c["fix"]
                    if isinstance(c.get("fix"), str) and re.fullmatch(r"[a-z_]{1,32}", c["fix"])
                    else None,
                }
            )
    # Anything unreadable blocks downloads rather than allowing them.
    return {
        **h,
        "checks": checks,
        "blocked": h.get("blocked") is not False or any(c["state"] == "block" for c in checks),
    }


def refresh_health() -> None:
    """Ask the VM for its safety checks and add the Mac-side ones."""
    try:
        health = sanitize_health(vmlink.guest("health", timeout=90))
        age = vm_age_check()
        if isinstance(health, dict) and isinstance(health.get("checks"), list) and age:
            health["checks"].append(age)
        with State.lock:
            State.health, State.health_error = health, None
    except basics.ApiError as e:
        with State.lock:
            State.health_error = str(e)
