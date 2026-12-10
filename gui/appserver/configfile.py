"""Reading and writing ~/.config/safetorrent/config for the app."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from . import basics

# ---------------------------------------------------------------- config file


def config_value(raw: str) -> str:
    """The value in KEY=value. Same rule in the CLI, the app and the VM: a quoted
    value runs to its closing quote; otherwise a comment starts at " #".
    """
    v = raw.strip()
    if v[:1] in ("'", '"'):
        return v[1:].split(v[0], 1)[0]
    return v.split(" #", 1)[0].strip()


def read_config() -> dict[str, Any]:
    """Read ~/.config/safetorrent/config as a dict of strings."""
    cfg = {}
    if basics.CONF.exists():
        for line in basics.CONF.read_text().splitlines():
            s = line.strip()
            if s and not s.startswith("#") and "=" in s:
                k, v = s.split("=", 1)
                cfg[k.strip()] = config_value(v)
    return cfg


def write_config(updates: dict[str, Any]) -> None:
    """Update keys in the config file, keeping its other lines and comments."""
    basics.CONF_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    lines = basics.CONF.read_text().splitlines() if basics.CONF.exists() else []
    for key, value in updates.items():
        for i, line in enumerate(lines):
            if re.match(rf"\s*{key}=", line):
                lines[i] = f"{key}={value}"
                break
        else:
            lines.append(f"{key}={value}")
    tmp = basics.CONF.with_suffix(".tmp")
    tmp.write_text("\n".join(lines) + "\n")
    os.chmod(tmp, 0o600)
    tmp.replace(basics.CONF)


def public_settings() -> dict[str, Any]:
    """Return the settings the page may see (never the VirusTotal key itself)."""
    cfg = read_config()
    key = cfg.get("VT_API_KEY", "")
    return {
        "vt_key_set": bool(key),
        "vt_key_hint": ("…" + key[-4:]) if key else "",
        "use_vpn": cfg.get("USE_VPN", "yes").lower() in ("yes", "true", "1"),
        "vpn_config_present": (basics.CONF_DIR / "wg0.conf").exists(),
        "download_dir": cfg.get("DOWNLOAD_DIR", "~/Downloads/SafeTorrents.noindex"),
        "seed_minutes": cfg.get("SEED_MINUTES", "0"),
    }


def download_dir() -> Path:
    """Return the folder released downloads go to."""
    raw = read_config().get("DOWNLOAD_DIR", "~/Downloads/SafeTorrents.noindex")
    return Path(os.path.expanduser(raw))


def download_dir_problem(d: Path) -> str | None:
    """Why clean downloads can't be copied to `d` right now, or None if they can."""
    if not d.is_absolute():
        return f"The folder must be a full path, not {d}."
    parts = d.parts
    if len(parts) >= 3 and parts[1] == "Volumes" and not Path("/Volumes", parts[2]).is_dir():
        return f"The drive {parts[2]} isn't connected."
    if basics.WSL:
        if len(parts) < 3 or parts[1] != "mnt" or len(parts[2]) != 1:
            return "On Windows the folder must be on a Windows drive, like /mnt/e/SafeTorrents."
        if not os.path.ismount(f"/mnt/{parts[2]}"):
            return f"Drive {parts[2].upper()}: isn't available in WSL. Connect it (see the README)."
    existing = d
    while not existing.exists():
        existing = existing.parent
    if not existing.is_dir() or not os.access(existing, os.W_OK | os.X_OK):
        return f"{existing} can't be written to."
    return None


def download_dir_check() -> dict[str, Any]:
    """Return the health-check entry for the downloads folder."""
    d = download_dir()
    problem = download_dir_problem(d)
    if problem:
        return {
            "id": "download_dir",
            "state": "warn",
            "title": "Download folder isn't available",
            "detail": problem + " Clean downloads stay in the VM until it is.",
            "fix": "settings",
        }
    return {"id": "download_dir", "state": "ok", "title": "Download folder is ready", "detail": str(d), "fix": None}
