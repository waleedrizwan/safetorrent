"""Paths, limits and defaults shared by every part of the VM agent."""

from __future__ import annotations

import re
from pathlib import Path

# Root owns QUARANTINE, STATE_DIR and each download's folder (meta.json, logs).
# The torrent user may write only its home and each download's files/ and
# extracted/, so a compromised aria2/7z/ClamAV can't forge a verdict or make
# root write through a planted symlink.
QUARANTINE = Path("/srv/quarantine")
STATE_DIR = Path("/var/lib/safetorrent")
TORRENT_HOME = STATE_DIR / "torrent"
CONFIG_DIR = Path("/etc/safetorrent")
SCAN_LOCK = Path("/run/safetorrent-scan.lock")
CLAMAV_DB = Path("/var/lib/clamav")
TORRENT_USER = "torrent"
DHT_BOOTSTRAP = "router.bittorrent.com:6881"
WG_FWMARK = "51820"  # wg-quick's default fwmark for wg0's encrypted packets
NOPASS = "-psafetorrent-no-password"  # bogus password so 7z never prompts

INFO, WARN, DANGER, INFECTED = 0, 1, 2, 3
PRE_VERDICT = ["OK", "WARNING", "REJECTED", "REJECTED"]
SCAN_VERDICT = ["CLEAN", "WARNING", "SUSPICIOUS", "INFECTED"]

DEFAULTS = {
    "VT_MAX_LOOKUPS": "20",
    "USE_VPN": "no",
    "SEED_MINUTES": "0",
    "STALL_TIMEOUT_MINUTES": "15",
    "METADATA_TIMEOUT_SECONDS": "300",
    "MAX_EXTRACT_GB": "50",
    "HASHLOOKUP": "yes",
    "DISARM_MEDIA": "yes",
    "AI_REVIEW": "no",
    "DNS_RESOLVER": "1.1.1.1",
}
# K-1: API keys stay on the Mac. A config that still has them (an older Mac side) is
# stored and read without them; the Mac makes the calls that need them.
SECRET_KEYS = ("VT_API_KEY", "ANTHROPIC_API_KEY")
SECRET_LINE = re.compile(r"^\s*(?:export\s+)?(?:" + "|".join(SECRET_KEYS) + r")\s*=")


AGENT = Path(__file__).resolve().parent.parent / "st-guest.py"  # the entry point, run for the parsing steps
