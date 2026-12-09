"""Terminal output, findings levels and the agent's error type."""

from __future__ import annotations

import json
import re
import sys
from typing import Any, NoReturn

from . import filekinds, settings

# ---------------------------------------------------------------- helpers


def human(n: float) -> str:
    """Format a byte count for people, e.g. 1.5 GB."""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n} B"


CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def shown(s: object) -> str:
    """Torrent-controlled text, safe to print in a terminal: no escape sequences (they
    could repaint a REJECTED report as OK, or set the clipboard), no line breaks to fake
    extra lines, and right-to-left tricks made visible. paint() adds the only escapes.
    """
    return CTRL_RE.sub("?", filekinds.BIDI_RE.sub(lambda m: f"<U+{ord(m.group()):04X}>", str(s)))


def paint(text: str, code: str) -> str:
    """Wrap text in an ANSI colour code when printing to a terminal."""
    return f"\033[{code}m{text}\033[0m" if sys.stdout.isatty() else text


VERDICT_COLOR = {
    "OK": "32",
    "CLEAN": "1;32",
    "WARNING": "33",
    "SUSPICIOUS": "1;31",
    "REJECTED": "1;31",
    "INFECTED": "1;41;97",
}
LEVEL_ICON = {
    settings.INFECTED: ("✖", "1;31"),
    settings.DANGER: ("✖", "31"),
    settings.WARN: ("⚠", "33"),
    settings.INFO: ("·", "2"),
}


def print_findings(findings: list[dict[str, Any]], limit: int = 40) -> None:
    """Print findings, worst first, up to limit lines."""
    if not findings:
        print("  no problems found")
        return
    ordered = sorted(findings, key=lambda f: -f["level"])
    for f in ordered[:limit]:
        icon, code = LEVEL_ICON[f["level"]]
        where = f"{shown(f['path'])}: " if f["path"] else ""
        print(f"  {paint(icon, code)} {where}{shown(f['msg'])}")
    if len(ordered) > limit:
        print(f"  … and {len(ordered) - limit} more (see `safetorrent report`)")


def max_level(findings: list[dict[str, Any]]) -> int:
    """Return the worst level among the findings (INFO if there are none)."""
    return max((f["level"] for f in findings), default=settings.INFO)


class StError(Exception):
    """A problem to show the user; main() prints it as text or JSON."""


def die(msg: str) -> NoReturn:
    """Stop the command with an error message for the user."""
    raise StError(msg)


def emit(obj: object) -> None:
    """Print obj as one line of JSON (the app reads the last line)."""
    print(json.dumps(obj))
