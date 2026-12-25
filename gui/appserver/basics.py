"""Paths, limits and the error type shared by the app server's modules."""

from __future__ import annotations

import os
import platform
import re
import subprocess
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent
# Windows, through WSL: the VM runs as its own user, through host/wsl/limactl.
WSL = os.environ.get("SAFETORRENT_HOST_OS") == "wsl" or "microsoft" in platform.release().lower()
if WSL:
    os.environ["SAFETORRENT_HOST_OS"] = "wsl"
    os.environ["PATH"] = f"{ROOT / 'host' / 'wsl'}:" + os.environ.get("PATH", "/usr/bin:/bin")
else:
    os.environ["PATH"] = "/opt/homebrew/bin:/usr/local/bin:" + os.environ.get("PATH", "/usr/bin:/bin")
CLI = str(ROOT / "safetorrent")
CONF_DIR = Path.home() / ".config" / "safetorrent"
CONF = CONF_DIR / "config"
TOKEN_FILE = CONF_DIR / "gui-token"
PORT = int(os.environ.get("SAFETORRENT_PORT", "8765"))
VM = "safetorrent"
MAX_BODY = 12 * 1024 * 1024
ANSI = re.compile(r"\x1b\[[0-9;]*m")
GUEST_SH = (  # installs a freshly pushed agent first, like GUEST_SCRIPT in ../safetorrent
    "cd; ( flock -w 60 9 || exit; if [ -f st-in/st-guest.py ]; then o=/opt/safetorrent; "
    "sudo rm -rf $o/stguest.new && sudo install -d -m 755 $o/stguest.new && "
    "sudo install -m 644 st-in/stguest/*.py $o/stguest.new/ && "
    "sudo rm -rf $o/stguest && sudo mv $o/stguest.new $o/stguest && "
    "sudo install -D -m 755 st-in/st-guest.py $o/st-guest.py && rm -rf st-in/st-guest.py st-in/stguest; fi ) "
    "9> .st-install.lock; "
    'exec sudo python3 /opt/safetorrent/st-guest.py --json "$@"'
)


Body = dict[str, Any]  # a request's JSON body, already checked to be an object


class ApiError(Exception):
    """An error whose message is shown to the user on the page."""


def text_field(body: dict[str, Any], key: str, default: str = "") -> str:
    """Return body[key] as a string, refusing anything that isn't text."""
    value = body.get(key, default)
    if value is None:
        return default
    if not isinstance(value, str):
        raise ApiError("Bad request.")
    return value


def show_in_file_manager(path: Path, select: bool = False) -> None:
    """Open a folder (or reveal a file) in Finder, or in Explorer on Windows. The path is
    absolute and passed as one argument, so it's never read as an option.
    """
    if not WSL:
        subprocess.run(["open", *(["-R"] if select else []), str(path)], check=False)
        return
    win = subprocess.run(["wslpath", "-w", str(path)], capture_output=True, text=True, check=False).stdout.strip()
    if win:
        subprocess.run(["explorer.exe", f"/select,{win}" if select else win], cwd="/mnt/c", check=False)
