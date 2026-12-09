#!/usr/bin/env python3
"""Start safetorrent's local web app: the code lives in the appserver package next to this file."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from appserver.web import main  # needs the path above

if __name__ == "__main__":
    main()
