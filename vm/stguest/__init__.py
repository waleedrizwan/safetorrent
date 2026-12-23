"""safetorrent guest agent.

Runs as root inside the isolated Lima VM. The macOS `safetorrent` command
copies this file in and calls it; nothing here can reach the Mac's files.

Pipeline for one torrent:
  1. precheck  - read the torrent's file list (no content downloaded yet) and
                 reject classic malware patterns (e.g. an .exe inside a movie).
  2. download  - aria2c, running as the unprivileged `torrent` user, whose
                 network access is firewalled (no LAN/host, VPN-only if enabled).
  3. scan      - real file-type sniffing, archive extraction, ClamAV, and
                 VirusTotal hash lookups.
  4. verdict   - CLEAN downloads are released to the Mac by the host script.
"""

from __future__ import annotations

import importlib
from typing import Any

MODULES = (
    "settings",
    "filekinds",
    "filetypes",
    "torrentfile",
    "display",
    "system",
    "store",
    "network",
    "readiness",
    "fetching",
    "containers",
    "archives",
    "clamav",
    "yara_rules",
    "isolated",
    "reputation",
    "codesign",
    "ai",
    "disarming",
    "pipeline",
    "commands",
    "releasing",
    "upkeep",
    "cli",
)


def __getattr__(name: str) -> Any:
    """Find a name in whichever module defines it, so `stguest.scan` works without
    knowing the module. Tests and the Mac's tools use this; the agent itself imports
    each module by name. The value is looked up live, so patches show through.
    """
    for module in MODULES:
        found = vars(importlib.import_module(f"{__name__}.{module}"))
        if name in found:
            return found[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


for _module in MODULES:  # every module, so `stguest.<module>` always works
    importlib.import_module(f"{__name__}.{_module}")
