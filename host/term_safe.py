"""Pass the VM's output to the terminal with only harmless escape sequences.

    limactl shell … | /usr/bin/python3 -I term_safe.py

The VM is untrusted. A terminal acts on escape sequences in what it prints: they can
move the cursor to repaint a REJECTED report as OK, set the window title, write to
the clipboard (OSC 52), or reach terminal features with a history of bugs. Colours
(SGR, ESC [ … m) and clearing to the end of the line (ESC [ K) pass, as do the line
breaks, tabs and carriage returns a progress readout uses. Every other control
character, including the 8-bit C1 ones, becomes "?". Unbuffered, so live progress and
prompts still show as they're written. Runs on macOS's own Python 3.9.
"""

import os
import re
import sys

ALLOWED = re.compile(rb"\x1b\[[0-9;]{0,32}[mK]")
# A sequence that may be cut off at the end of a read: ESC, ESC [, ESC [ digits.
PARTIAL = re.compile(rb"\x1b(\[[0-9;]{0,32})?\Z")
CONTROL = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\xc2[\x80-\x9f]")


def clean(data: bytes) -> bytes:
    """Return data with every control character but the allowed sequences turned into "?"."""
    out, pos = [], 0
    for m in ALLOWED.finditer(data):
        out.append(CONTROL.sub(b"?", data[pos : m.start()]))
        out.append(m.group())
        pos = m.end()
    out.append(CONTROL.sub(b"?", data[pos:]))
    return b"".join(out)


def write(data: bytes) -> None:
    """Write all of data to stdout, unbuffered."""
    while data:
        data = data[os.write(1, data) :]


def main() -> None:
    """Filter stdin to stdout until end of input, never splitting an escape sequence."""
    carry = b""
    while True:
        chunk = os.read(0, 65536)
        data = carry + chunk
        if not chunk:
            write(clean(data))
            return
        cut = PARTIAL.search(data)
        # A C1 character is two bytes in UTF-8; don't split one either.
        if cut is None and data.endswith(b"\xc2"):
            cut = re.search(rb"\xc2\Z", data)
        carry = data[cut.start() :] if cut else b""
        if cut:
            data = data[: cut.start()]
        if data:
            write(clean(data))


if __name__ == "__main__":
    try:
        main()
    except (BrokenPipeError, KeyboardInterrupt):
        sys.exit(0)
