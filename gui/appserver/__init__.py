"""Local web GUI for safetorrent.

Listens on 127.0.0.1 only. Every API request must carry the per-install token
(from ~/.config/safetorrent/gui-token) in a custom header, and the Host header
must be localhost, so other websites can't drive it (CSRF / DNS rebinding).
The launcher never puts the token on a command line: it gets a one-time code
for the page to trade for the token (/api/launch-code, /api/session).
All the real work is done by the VM agent and the `safetorrent` CLI.
"""

from __future__ import annotations

import importlib
from typing import Any

MODULES = ("basics", "vmlink", "configfile", "appstate", "workers", "api", "web")


def __getattr__(name: str) -> Any:
    """Find a name in whichever module defines it, so `appserver.cli` works without
    knowing the module (the tests use this). The value is looked up live.
    """
    for module in MODULES:
        found = vars(importlib.import_module(f"{__name__}.{module}"))
        if name in found:
            return found[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


for _module in MODULES:  # every module, so `appserver.<module>` always works
    importlib.import_module(f"{__name__}.{_module}")
