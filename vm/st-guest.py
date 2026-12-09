#!/usr/bin/env python3
"""Start the safetorrent VM agent: the code lives in the stguest package next to this file.

Installed as /opt/safetorrent/st-guest.py with the package at /opt/safetorrent/stguest,
both root-owned. It is run with `python3 -I` for the parsing steps, which leaves this
file's folder off the import path, so it is added here.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from stguest.cli import main

if __name__ == "__main__":
    sys.exit(main())
