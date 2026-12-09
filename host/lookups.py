"""K-1: the lookups that need API keys, made on the Mac so the keys never enter the VM.

    lookups.py vt  < {"vt": [sha256, ...]}   ->  {"nokey": bool, "results": {sha: [status, stats, dates]}}
    lookups.py ai  < Messages API request    ->  the API's reply, or {"st_error": "..."}

Keys come from the environment (VT_API_KEY, ANTHROPIC_API_KEY), never from argv.
The VM is untrusted, so what it asks for is checked: only well-formed hashes, a capped
number of them, and only a request of the expected shape to the one model.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

VT_URL = "https://www.virustotal.com/api/v3/files/"
VT_MAX = 50
AI_URL = "https://api.anthropic.com/v1/messages"
AI_MODEL = "claude-opus-5-5"
AI_MAX_TOKENS = 16000
AI_MAX_BYTES = 1 << 20
AI_KEYS = {"model", "max_tokens", "output_config", "fallbacks", "system", "messages"}
SHA256 = re.compile(r"[0-9a-f]{64}")


def vt_lookup(sha: str, key: str) -> list:
    req = urllib.request.Request(VT_URL + sha, headers={"x-apikey": key})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            attrs = json.load(r)["data"]["attributes"]
            stats = attrs["last_analysis_stats"]
            dates = {k: attrs[f] for k, f in (("first_seen", "first_submission_date"),
                                               ("last_analysis", "last_analysis_date"))
                     if isinstance(attrs.get(f), int)}
            # A file VT has only just received can come back without results yet.
            return ["found", stats, dates] if isinstance(stats, dict) else ["error", None, {}]
    except urllib.error.HTTPError as e:
        return [{404: "unknown", 401: "badkey", 403: "badkey", 429: "ratelimit"}.get(e.code, "error"), None, {}]
    except (urllib.error.URLError, OSError, KeyError, TypeError, ValueError):
        return ["error", None, {}]


def vt(req, key: str, sleep=time.sleep) -> dict:
    if not key:
        return {"nokey": True, "results": {}}
    wanted = req.get("vt") if isinstance(req, dict) else None
    if not isinstance(wanted, list):
        raise ValueError("the VM sent a malformed lookup request")
    shas = []
    for sha in wanted:
        if not (isinstance(sha, str) and SHA256.fullmatch(sha)):
            raise ValueError("the VM asked to look up something that isn't a SHA-256")
        if sha not in shas:
            shas.append(sha)
    results: dict[str, list] = {}
    for n, sha in enumerate(shas[:VT_MAX]):
        if n:
            sleep(15.5)  # free API tier: 4 lookups per minute
        if sys.stderr.isatty():
            print(f"\rVirusTotal lookup {n + 1}/{min(len(shas), VT_MAX)}…", end="", file=sys.stderr, flush=True)
        ans = vt_lookup(sha, key)
        if ans[0] == "ratelimit":
            sleep(61)
            ans = vt_lookup(sha, key)
        results[sha] = ans
        if ans[0] == "badkey":
            break
    if shas and sys.stderr.isatty():
        print("\r" + " " * 40 + "\r", end="", file=sys.stderr, flush=True)
    return {"nokey": False, "results": results}


def ai_body(req) -> bytes:
    """The request to send, if it is the shape the VM agent builds; raises otherwise."""
    if not isinstance(req, dict) or set(req) - AI_KEYS or req.get("model") != AI_MODEL:
        raise ValueError("the VM sent an unexpected AI review request")
    if not isinstance(req.get("max_tokens"), int) or not 0 < req["max_tokens"] <= AI_MAX_TOKENS:
        raise ValueError("the VM sent an unexpected AI review request")
    msgs = req.get("messages")
    if not (isinstance(msgs, list) and len(msgs) == 1 and isinstance(msgs[0], dict)
            and msgs[0].get("role") == "user" and isinstance(msgs[0].get("content"), str)):
        raise ValueError("the VM sent an unexpected AI review request")
    body = json.dumps(req).encode()
    if len(body) > AI_MAX_BYTES:
        raise ValueError("the VM's AI review request is too big")
    return body


def ai(req, key: str) -> dict:
    if not key:
        return {"st_error": "no ANTHROPIC_API_KEY in the Mac's ~/.config/safetorrent/config"}
    try:
        body = ai_body(req)
    except ValueError as e:
        return {"st_error": str(e)}
    http = urllib.request.Request(AI_URL, data=body, headers={
        "content-type": "application/json", "x-api-key": key,
        "anthropic-version": "2026-10-21", "anthropic-beta": "server-side-fallback-2026-07-01"})
    try:
        with urllib.request.urlopen(http, timeout=300) as r:
            reply = json.load(r)
    except urllib.error.HTTPError as e:
        return {"st_error": f"the API answered {e.code}"}
    except (OSError, ValueError) as e:
        return {"st_error": str(e)}
    return reply if isinstance(reply, dict) else {"st_error": "no answer"}


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in ("vt", "ai"):
        print("usage: lookups.py vt|ai < request.json", file=sys.stderr)
        return 2
    try:
        req = json.loads(sys.stdin.read(AI_MAX_BYTES + 1))
        if argv[1] == "vt":
            out = vt(req, os.environ.get("VT_API_KEY", ""))
        else:
            out = ai(req, os.environ.get("ANTHROPIC_API_KEY", ""))
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    json.dump(out, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
