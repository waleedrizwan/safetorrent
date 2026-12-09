#!/usr/bin/env python3
"""Local web GUI for safetorrent.

Listens on 127.0.0.1 only. Every API request must carry the per-install token
(from ~/.config/safetorrent/gui-token) in a custom header, and the Host header
must be localhost, so other websites can't drive it (CSRF / DNS rebinding).
The launcher never puts the token on a command line: it gets a one-time code
for the page to trade for the token (/api/launch-code, /api/session).
All the real work is done by the VM agent and the `safetorrent` CLI.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, ClassVar

os.environ["PATH"] = "/opt/homebrew/bin:/usr/local/bin:" + os.environ.get("PATH", "/usr/bin:/bin")

ROOT = Path(__file__).resolve().parent.parent
CLI = str(ROOT / "safetorrent")
CONF_DIR = Path.home() / ".config" / "safetorrent"
CONF = CONF_DIR / "config"
TOKEN_FILE = CONF_DIR / "gui-token"
PORT = int(os.environ.get("SAFETORRENT_PORT", "8765"))
VM = "safetorrent"
MAX_BODY = 12 * 1024 * 1024
ANSI = re.compile(r"\x1b\[[0-9;]*m")
GUEST_SH = (
    "cd; if [ -f st-in/st-guest.py ]; then "
    "sudo install -D -m 755 st-in/st-guest.py /opt/safetorrent/st-guest.py && rm st-in/st-guest.py; fi; "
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


# ---------------------------------------------------------------- VM + CLI plumbing


def vm_status() -> str:
    """Return Lima's status for the VM (Running, Stopped, ...), or "Missing"."""
    res = subprocess.run(
        ["limactl", "list", "--format", "{{.Status}}", VM], capture_output=True, text=True, check=False
    )
    return res.stdout.strip() or "Missing"


def guest(*args: str, timeout: int = 120) -> Any:
    """Run an st-guest command in the VM and return its JSON answer; raises ApiError on failure."""
    try:
        res = subprocess.run(
            ["limactl", "shell", "--workdir", "/", VM, "--", "sh", "-c", GUEST_SH, "st-guest", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise ApiError("The VM took too long to answer.") from None
    lines = res.stdout.strip().splitlines()
    try:
        out = json.loads(lines[-1])
    except (IndexError, ValueError):
        raise ApiError(ANSI.sub("", res.stderr.strip() or res.stdout.strip()) or "The VM command failed.") from None
    if isinstance(out, dict) and out.get("error"):
        raise ApiError(out["error"])
    return out


def cli(*args: str, timeout: int = 900) -> str:
    """Run the safetorrent CLI and return its output; raises ApiError on failure."""
    res = subprocess.run(
        [CLI, *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        stdin=subprocess.DEVNULL,
        check=False,
    )
    text = ANSI.sub("", (res.stdout + res.stderr)).strip()
    if res.returncode != 0:
        msg = [ln for ln in text.splitlines() if ln.startswith("error:")]
        raise ApiError(msg[-1][6:].strip() if msg else text.splitlines()[-1] if text else "Command failed.")
    return text


def push_inbox(path: Path) -> None:
    """Copy a .torrent into the VM's inbox."""
    res = subprocess.run(["limactl", "copy", str(path), f"{VM}:st-in/"], capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise ApiError("Couldn't hand the torrent to the VM: " + res.stderr.strip())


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
    if CONF.exists():
        for line in CONF.read_text().splitlines():
            s = line.strip()
            if s and not s.startswith("#") and "=" in s:
                k, v = s.split("=", 1)
                cfg[k.strip()] = config_value(v)
    return cfg


def write_config(updates: dict[str, Any]) -> None:
    """Update keys in the config file, keeping its other lines and comments."""
    CONF_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    lines = CONF.read_text().splitlines() if CONF.exists() else []
    for key, value in updates.items():
        for i, line in enumerate(lines):
            if re.match(rf"\s*{key}=", line):
                lines[i] = f"{key}={value}"
                break
        else:
            lines.append(f"{key}={value}")
    tmp = CONF.with_suffix(".tmp")
    tmp.write_text("\n".join(lines) + "\n")
    os.chmod(tmp, 0o600)
    tmp.replace(CONF)


def public_settings() -> dict[str, Any]:
    """Return the settings the page may see (never the VirusTotal key itself)."""
    cfg = read_config()
    key = cfg.get("VT_API_KEY", "")
    return {
        "vt_key_set": bool(key),
        "vt_key_hint": ("…" + key[-4:]) if key else "",
        "use_vpn": cfg.get("USE_VPN", "yes").lower() in ("yes", "true", "1"),
        "vpn_config_present": (CONF_DIR / "wg0.conf").exists(),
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


# ---------------------------------------------------------------- shared state + workers


class State:
    """Shared state of the app server, guarded by State.lock."""

    lock = threading.Lock()
    vm = "Unknown"
    health: dict[str, Any] | None = None
    health_error: str | None = None
    items: ClassVar[list[dict[str, Any]]] = []
    free = 0
    items_error: str | None = None
    busy: ClassVar[dict[str, str]] = {}  # operation name -> human label
    release_errors: ClassVar[dict[str, str]] = {}  # item id -> message
    auto_released: ClassVar[set[str]] = set()
    looked_up: ClassVar[set[tuple[str, Any]]] = set()
    wake = threading.Event()


def set_busy(key: str, label: str | None) -> None:
    """Mark an operation as running (with a label for the page) or finished (label None)."""
    with State.lock:
        if label:
            State.busy[key] = label
        else:
            State.busy.pop(key, None)


VM_MAX_AGE_DAYS = 30


def vm_age_check() -> dict[str, Any] | None:
    """How long ago Lima created the VM, measured on the Mac so the VM can't hide it."""
    res = subprocess.run(["limactl", "list", "--format", "{{.Dir}}", VM], capture_output=True, text=True, check=False)
    try:
        born: float = getattr(os.stat(Path(res.stdout.strip()) / "lima.yaml"), "st_birthtime")  # noqa: B009 - macOS only
        days = int((time.time() - born) // 86400)
    except (OSError, AttributeError, ValueError):
        return None
    if days > VM_MAX_AGE_DAYS:
        return {
            "id": "vm_age",
            "state": "warn",
            "title": "The VM is due for a rebuild",
            "detail": f"It's {days} days old; if a download ever took it over, that would still be there. "
            "Run `safetorrent rebuild` in Terminal (it empties the quarantine).",
            "fix": None,
        }
    return {
        "id": "vm_age",
        "state": "ok",
        "title": "The VM is fresh",
        "detail": f"Built {days} day(s) ago",
        "fix": None,
    }


CHECK_STATES = {"ok", "warn", "block"}


def sanitize_health(raw: object) -> dict[str, Any]:
    """The VM's health report, checked like sanitize_item: it goes into the page."""
    h: dict[str, Any] = raw if isinstance(raw, dict) else {}
    checks: list[dict[str, Any]] = []
    raw_checks = h.get("checks")
    for c in raw_checks if isinstance(raw_checks, list) else []:
        if isinstance(c, dict):
            checks.append(
                {
                    "id": str(c.get("id") or ""),
                    "state": c["state"] if c.get("state") in CHECK_STATES else "block",
                    "title": str(c.get("title") or ""),
                    "detail": str(c.get("detail") or ""),
                    "fix": c["fix"]
                    if isinstance(c.get("fix"), str) and re.fullmatch(r"[a-z_]{1,32}", c["fix"])
                    else None,
                }
            )
    # Anything unreadable blocks downloads rather than allowing them.
    return {
        **h,
        "checks": checks,
        "blocked": h.get("blocked") is not False or any(c["state"] == "block" for c in checks),
    }


def refresh_health() -> None:
    """Ask the VM for its safety checks and add the Mac-side ones."""
    try:
        health = sanitize_health(guest("health", timeout=90))
        age = vm_age_check()
        if isinstance(health, dict) and isinstance(health.get("checks"), list) and age:
            health["checks"].append(age)
        with State.lock:
            State.health, State.health_error = health, None
    except ApiError as e:
        with State.lock:
            State.health_error = str(e)


ITEM_ID = re.compile(r"[0-9a-f]{6,40}")
STATUSES = {
    "prechecked",
    "rejected",
    "skipped",
    "queued",
    "downloading",
    "incomplete",
    "vpn-failed",
    "blocked",
    "downloaded",
    "scanning",
    "scanned",
    "released",
    "broken",
}
PRE_VERDICTS = {"OK", "WARNING", "REJECTED"}
SCAN_VERDICTS = {"CLEAN", "WARNING", "SUSPICIOUS", "INFECTED"}
RELEASE_VERDICTS = SCAN_VERDICTS | {"UNSCANNED", "UNVOUCHED", "-"}


def count(v: object) -> int:
    """Return v as a non-negative int, or 0 if it isn't one."""
    try:
        n: int = int(v)  # type: ignore[call-overload]  # anything the VM sent; bad values are caught below
    except (TypeError, ValueError, OverflowError):
        return 0
    return max(n, 0)


def clean_findings(findings: object) -> list[dict[str, Any]]:
    """Return only well-formed findings, with fields coerced to the types the page expects."""
    out: list[dict[str, Any]] = []
    for f in findings if isinstance(findings, list) else []:
        if isinstance(f, dict):
            level = min(count(f.get("level")), 3)
            out.append({**f, "level": level, "path": str(f.get("path") or ""), "msg": str(f.get("msg") or "")})
    return out


def sanitize_item(raw: object) -> dict[str, Any] | None:
    """The VM is untrusted (root there can write meta.json). This is where its data
    enters the app, so every field the page or the auto-release relies on is checked
    here. Returns None for an item that can't be identified.
    """
    if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not ITEM_ID.fullmatch(raw["id"]):
        return None
    m: dict[str, Any] = dict(raw)
    m["status"] = m.get("status") if m.get("status") in STATUSES else "broken"
    m["total"], m["file_count"] = count(m.get("total")), count(m.get("file_count"))
    files = m.get("files")
    m["files"] = [
        {"path": str(f.get("path") or ""), "size": count(f.get("size"))}
        for f in (files if isinstance(files, list) else [])
        if isinstance(f, dict)
    ]
    pre = m.get("precheck")
    pre = pre if isinstance(pre, dict) else {}
    m["precheck"] = {
        "verdict": pre["verdict"] if pre.get("verdict") in PRE_VERDICTS else "WARNING",
        "findings": clean_findings(pre.get("findings")),
    }
    if m.get("scan") is not None:
        scan = m["scan"] if isinstance(m["scan"], dict) else {}
        # An unknown verdict is never treated as clean.
        m["scan"] = {
            **scan,
            "verdict": scan.get("verdict") if scan.get("verdict") in SCAN_VERDICTS else "SUSPICIOUS",
            "findings": clean_findings(scan.get("findings")),
        }
    if "release_verdict" in m:  # older agents don't send it; the page then goes by the scan verdict
        m["release_verdict"] = m["release_verdict"] if m["release_verdict"] in RELEASE_VERDICTS else "SUSPICIOUS"
    m["auto_release"] = m.get("auto_release") is not False
    if m.get("progress") is not None:
        p = m["progress"] if isinstance(m["progress"], dict) else {}
        m["progress"] = {
            **{k: str(v) for k, v in p.items() if isinstance(v, (str, int, float))},
            "percent": min(count(p.get("percent")), 100),
            "peers": count(p.get("peers")),
            "seeding": p.get("seeding") is True,
        }
    return m


def refresh_items() -> None:
    """Fetch the VM's downloads, keeping only items that pass sanitize_item()."""
    try:
        data = guest("items", timeout=60)
        items = [i for i in map(sanitize_item, data["items"]) if i is not None]
        with State.lock:
            State.items, State.free, State.items_error = items, count(data["free"]), None
    except ApiError as e:
        with State.lock:
            State.items_error = str(e)


def release(item_id: str, force: bool = False, again: bool = False) -> None:
    """Copy an item to the Mac with the CLI, recording any error for the page."""
    set_busy(f"release:{item_id}", "Copying to your Mac")
    try:
        cli("release", item_id, *(["--force"] if force else []), *(["--again"] if again else []))
        State.release_errors.pop(item_id, None)
    except Exception as e:
        State.release_errors[item_id] = str(e) if isinstance(e, ApiError) else f"Copy failed: {e}"
        raise
    finally:
        set_busy(f"release:{item_id}", None)
        refresh_items()


def ensure_vm_running() -> None:
    """Start the VM if it is stopped."""
    status = vm_status()
    State.vm = status
    if status == "Stopped":
        set_busy("vm", "Starting the VM")
        try:
            subprocess.run(["limactl", "start", VM], capture_output=True, check=False)
        finally:
            set_busy("vm", None)
        State.vm = vm_status()
        if State.vm == "Running":
            with contextlib.suppress(ApiError):
                cli("sync", timeout=120)


HOLD_SECONDS = 86400


def hold_over(item_id: str, verdict: str) -> bool:
    """S-3: the same day-long hold the CLI keeps (its record is "<first seen> <verdict>")."""
    hold_dir = CONF_DIR / "holds"
    path = hold_dir / item_id
    try:
        first = int(path.read_text().split()[0])
    except (OSError, ValueError, IndexError):
        hold_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not path.exists():
            path.write_text(f"{int(time.time())} {verdict}\n")
        return False
    return time.time() >= first + HOLD_SECONDS


def items_worker() -> None:
    """Poll the VM's downloads forever, starting lookups and auto-releases as items finish."""
    while True:
        try:
            State.vm = vm_status()
            if State.vm == "Running":
                before = {m["id"]: m["status"] for m in State.items}
                refresh_items()
                # A download that died of a VPN/safety problem means health changed: recheck now.
                if any(
                    m["status"] in ("vpn-failed", "blocked") and before.get(m["id"]) != m["status"] for m in State.items
                ):
                    threading.Thread(target=refresh_health, daemon=True).start()
                for m in list(State.items):
                    verdict = (m.get("scan") or {}).get("verdict")
                    lookups = (m.get("scan") or {}).get("lookups")
                    # K-1: the Mac makes the VirusTotal/AI calls (the keys never enter the VM).
                    if m["status"] == "scanned" and lookups in ("pending", "ai"):
                        key = (m["id"], (m.get("scan") or {}).get("at"))
                        if key not in State.looked_up:
                            State.looked_up.add(key)
                            threading.Thread(target=lambda i=m["id"]: _quiet(cli, "lookups", i), daemon=True).start()
                    if (
                        m["status"] == "scanned"
                        and verdict == "CLEAN"
                        and lookups == "done"
                        and m.get("auto_release")
                        and m["id"] not in State.auto_released
                        and hold_over(m["id"], verdict)
                    ):
                        State.auto_released.add(m["id"])
                        threading.Thread(target=lambda i=m["id"]: _quiet(release, i), daemon=True).start()
        except Exception:  # noqa: BLE001 - the poller must outlive any one bad refresh
            traceback.print_exc()
        busy = any(m["status"] in ("queued", "downloading", "scanning") for m in State.items)
        State.wake.wait(2.5 if busy else 8)
        State.wake.clear()


def health_worker() -> None:
    """Refresh the safety checks every 30 seconds while the VM runs."""
    while True:
        try:
            if vm_status() == "Running":
                refresh_health()
        except Exception:  # noqa: BLE001 - the health loop must keep running
            traceback.print_exc()
        time.sleep(30)


def _quiet(fn: Callable[..., object], *args: object) -> None:
    try:
        fn(*args)
    except Exception:  # noqa: BLE001 - background thread: log and carry on
        traceback.print_exc()


def background(key: str, label: str, fn: Callable[..., object], *args: object) -> None:
    """Run fn(*args) on a thread, showing label on the page while it runs."""

    def job() -> None:
        set_busy(key, label)
        try:
            fn(*args)
        except ApiError as e:
            with State.lock:
                State.release_errors[key] = str(e)
        finally:
            set_busy(key, None)
            refresh_health()
            State.wake.set()

    threading.Thread(target=job, daemon=True).start()


# ---------------------------------------------------------------- API handlers


def api_state(_body: Body) -> dict[str, Any]:
    """Return everything the page shows."""
    # Checked on every poll (it's a few stat calls), so plugging a drive in shows at once.
    folder = download_dir_check()
    with State.lock:
        health = State.health and {**State.health, "checks": [*State.health["checks"], folder]}
        return {
            "vm": State.vm,
            "health": health,
            "health_error": State.health_error,
            "items": State.items,
            "free": State.free,
            "items_error": State.items_error,
            "busy": dict(State.busy),
            "errors": dict(State.release_errors),
            "settings": public_settings(),
        }


def mac_gate() -> None:
    """The download gates decided on the Mac (host/gates.py via `safetorrent gate`), not
    by the VM agent, whose health answer a compromised VM could fake. Raises if any fail.
    """
    try:
        cli("gate", timeout=300)
    except subprocess.TimeoutExpired:
        raise ApiError("The safety checks took too long; downloads are blocked.") from None


def api_add(body: Body) -> dict[str, Any]:
    """Hand a .torrent (or magnet link) to the VM and run its precheck."""
    if State.health and State.health.get("blocked"):
        raise ApiError("Downloads are blocked until the safety checks pass.")
    # Validate before creating the staging folder so a rejected request leaves nothing behind.
    if text_field(body, "magnet"):
        magnet = text_field(body, "magnet").strip()
        if not magnet.startswith("magnet:?"):
            raise ApiError("That isn't a magnet link. It should start with magnet:?")
        suffix, data = ".magnet", magnet.encode()
    elif text_field(body, "torrent_b64"):
        try:
            suffix, data = ".torrent", base64.b64decode(text_field(body, "torrent_b64"), validate=True)
        except ValueError:
            raise ApiError("That .torrent file couldn't be read.") from None
    else:
        raise ApiError("Paste a magnet link or choose a .torrent file.")
    mac_gate()  # fetching the file list already talks to peers
    stage = Path(tempfile.mkdtemp())
    path = stage / ("src-" + secrets.token_hex(6) + suffix)
    path.write_bytes(data)
    args = ["add", path.name]
    if body.get("category") in ("media", "software", "docs", "iso"):
        args += ["--category", body["category"]]
    if text_field(body, "sha256").strip():
        args += ["--sha256", text_field(body, "sha256").strip()]
    if body.get("auto_release") is False:
        args.append("--no-auto-release")
    set_busy("add", "Reading the torrent's file list")
    try:
        push_inbox(path)
        meta: dict[str, Any] = guest(*args, timeout=400)
    finally:
        set_busy("add", None)
        path.unlink(missing_ok=True)
        stage.rmdir()
    if body.get("auto_start", True) and not meta.get("existed") and meta["precheck"]["verdict"] == "OK":
        guest("start", meta["id"])
        meta["started"] = True
    refresh_items()
    State.wake.set()
    return meta


def item_action(item_id: str, action: str, body: Body) -> dict[str, Any]:
    """Run a per-item action from the page: start, scan, stop, delete, release or reveal."""
    if not re.fullmatch(r"[0-9a-f]{6,40}", item_id):
        raise ApiError("Unknown download.")
    if action == "start":
        mac_gate()
        guest("start", item_id, *(["--force"] if body.get("force") else []))
    elif action == "scan":
        guest("start", item_id, "--scan-only")
    elif action == "stop":
        guest("stop", item_id)
    elif action == "delete":
        guest("purge", item_id)
        State.auto_released.discard(item_id)
    elif action == "release":
        State.auto_released.add(item_id)
        release(item_id, bool(body.get("force")), bool(body.get("again")))
    elif action == "reveal":
        item = next((m for m in State.items if m["id"] == item_id), None)
        target = item and item.get("released_to")
        # From the VM, so untrusted: only ever reveal something inside the downloads folder.
        if not isinstance(target, str) or not target.startswith("/"):
            raise ApiError("That download isn't on your Mac anymore.")
        resolved = Path(target).resolve()
        if download_dir().resolve() not in resolved.parents or not resolved.exists():
            raise ApiError("That download isn't on your Mac anymore.")
        subprocess.run(["open", "-R", str(resolved)], check=False)  # absolute, so never read as an option
    else:
        raise ApiError("Unknown action.")
    refresh_items()
    State.wake.set()
    return {"ok": True}


def checked_download_dir(body: Body) -> str:
    """Return the downloads folder the page asked for, refusing anything unsafe to store."""
    d = text_field(body, "download_dir").strip()
    # One line, no control characters: the value goes into a line-based config file
    # (and Python's splitlines() also breaks on \r, \x1c-\x1e, \x85, \u2028...).
    if not d or d.splitlines() != [d] or any(ord(c) < 32 or ord(c) == 127 for c in d):
        raise ApiError("Choose a folder for finished downloads.")
    if not (d.startswith(("/", "~/")) or d == "~"):
        raise ApiError("Use a full path for the downloads folder, like ~/Downloads/SafeTorrents.noindex.")
    return d


def checked_seed_minutes(body: Body) -> str:
    """Return the seeding time the page asked for, as a string of 0 to 10080 minutes."""
    try:
        minutes = int(body["seed_minutes"])
    except (TypeError, ValueError):
        raise ApiError("Seeding time must be a whole number of minutes.") from None
    if not 0 <= minutes <= 10080:
        raise ApiError("Seeding time must be between 0 and 10080 minutes (a week).")
    return str(minutes)


def api_settings(body: Body) -> dict[str, Any]:
    """Validate and save settings changed on the page."""
    updates = {}
    if "vt_key" in body and body["vt_key"] is not None:
        key = text_field(body, "vt_key").strip()
        if key and not re.fullmatch(r"[0-9a-fA-F]{64}", key):
            raise ApiError("A VirusTotal API key is 64 letters and numbers (0-9, a-f).")
        updates["VT_API_KEY"] = key
    if "use_vpn" in body:
        if body["use_vpn"] and not (CONF_DIR / "wg0.conf").exists():
            raise ApiError("Import a WireGuard file from Proton first.")
        updates["USE_VPN"] = "yes" if body["use_vpn"] else "no"
    if "download_dir" in body:
        updates["DOWNLOAD_DIR"] = checked_download_dir(body)
    if "seed_minutes" in body:
        updates["SEED_MINUTES"] = checked_seed_minutes(body)
    if updates:
        write_config(updates)
        cli("sync", timeout=120)
        refresh_health()
    return public_settings()


def api_vpn_import(body: Body) -> dict[str, Any]:
    """Import a WireGuard config pasted on the page."""
    text = text_field(body, "conf_text")
    if len(text) > 20000 or not all(s in text for s in ("[Interface]", "[Peer]", "PrivateKey", "Endpoint")):
        raise ApiError("That isn't a WireGuard config. On Proton's WireGuard page choose GNU/Linux and a P2P server.")
    fd, tmp = tempfile.mkstemp(suffix=".conf")
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, text.encode())
        os.close(fd)
        set_busy("vpn", "Testing the new VPN config")
        cli("vpn-import", tmp, timeout=180)
    finally:
        set_busy("vpn", None)
        Path(tmp).unlink(missing_ok=True)
        refresh_health()
    return {"ok": True}


def api_update(_body: Body) -> dict[str, Any]:
    """Update the VM's virus definitions in the background."""
    # apt runs as its own unit in the VM, so even this timeout can't cut an upgrade short.
    background("update", "Updating virus definitions", lambda: cli("update", timeout=3600))
    return {"ok": True}


def api_refresh(_body: Body) -> dict[str, Any]:
    """Refresh health and downloads now."""
    refresh_health()
    refresh_items()
    return api_state({})


def api_vm_start(_body: Body) -> dict[str, Any]:
    """Start the VM in the background."""

    def start() -> None:
        ensure_vm_running()
        refresh_health()

    threading.Thread(target=start, daemon=True).start()
    return {"ok": True}


def api_open_downloads(_body: Body) -> dict[str, Any]:
    """Open the downloads folder in Finder."""
    d = download_dir()
    problem = download_dir_problem(d)
    if problem:
        raise ApiError(problem)
    d.mkdir(parents=True, exist_ok=True)
    subprocess.run(["open", str(d)], check=False)
    return {"ok": True}


def api_quit(body: Body) -> dict[str, Any]:
    """Quit the app, optionally stopping the VM first."""

    def bye() -> None:
        time.sleep(0.3)
        if body.get("stop_vm"):
            subprocess.run(["limactl", "stop", VM], capture_output=True, check=False)
        os._exit(0)

    threading.Thread(target=bye, daemon=True).start()
    return {"ok": True}


LAUNCH_CODES: dict[str, Any] = {}  # one-time code -> expiry time
LAUNCH_CODE_TTL = 120


def api_launch_code(_body: Body) -> dict[str, Any]:
    """For the launcher: a short-lived, single-use code to put in the page's URL."""
    code = secrets.token_urlsafe(16)
    with State.lock:
        now = time.time()
        for c in [c for c, expiry in LAUNCH_CODES.items() if expiry < now]:
            del LAUNCH_CODES[c]
        LAUNCH_CODES[code] = now + LAUNCH_CODE_TTL
    return {"code": code}


def api_session(body: Body) -> dict[str, Any]:
    """For the page: trade a launch code for the token. Needs no token itself."""
    code = text_field(body, "code")
    with State.lock:
        expiry = LAUNCH_CODES.pop(code, 0)
    if expiry < time.time():
        raise ApiError("That link has already been used or has expired. Open SafeTorrent from its app icon.")
    return {"token": TOKEN}


def ping_answer(query: str) -> str:
    """With ?nonce=<hex>, prove this server knows the token without revealing it, so the
    launcher only hands the token to SafeTorrent's own server. Any local user can listen
    on the port while this server is down.
    """
    m = re.fullmatch(r"nonce=([0-9a-f]{32,64})", query)
    if not m:
        return "safetorrent"
    return "safetorrent " + hmac.new(TOKEN.encode(), m.group(1).encode(), hashlib.sha256).hexdigest()


ROUTES = {
    ("GET", "/api/state"): api_state,
    ("POST", "/api/refresh"): api_refresh,
    ("POST", "/api/add"): api_add,
    ("POST", "/api/settings"): api_settings,
    ("POST", "/api/vpn/import"): api_vpn_import,
    ("POST", "/api/update"): api_update,
    ("POST", "/api/vm/start"): api_vm_start,
    ("POST", "/api/open-downloads"): api_open_downloads,
    ("POST", "/api/quit"): api_quit,
    ("POST", "/api/launch-code"): api_launch_code,
    ("POST", "/api/session"): api_session,
}
PUBLIC_API = {"/api/session"}
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}


class Handler(BaseHTTPRequestHandler):
    """The app's HTTP handler: static page plus a token-protected JSON API."""

    server_version = "safetorrent"

    def log_message(self, fmt: str, *args: object) -> None:  # pylint: disable=arguments-differ
        """Log requests, except the page's frequent /api/state polls."""
        if "/api/state" not in (str(args[0]) if args else ""):
            sys.stderr.write(f"{self.log_date_time_string()} {fmt % args}\n")

    def send(self, code: int, body: bytes, ctype: str) -> None:
        """Send a response with security headers."""
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src https://fonts.gstatic.com; script-src 'self'; "
            "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'",
        )
        self.end_headers()
        self.wfile.write(body)

    def json(self, code: int, obj: object) -> None:
        """Send obj as a JSON response."""
        self.send(code, json.dumps(obj).encode(), "application/json")

    def allowed(self, path: str) -> bool:
        """Return True if the request may proceed: right Host header and a valid token."""
        host = self.headers.get("Host", "")
        if host not in (f"127.0.0.1:{PORT}", f"localhost:{PORT}"):
            return False
        if path.startswith("/api/") and path not in PUBLIC_API:
            given = self.headers.get("X-Safetorrent-Token", "")
            return hmac.compare_digest(given.encode("utf-8", "replace"), TOKEN.encode())
        return True

    def handle_any(self, method: str) -> None:
        """Serve one request."""
        path, _, query = self.path.partition("?")
        if path == "/ping":
            return self.send(200, ping_answer(query).encode(), "text/plain")
        if not self.allowed(path):
            return self.json(403, {"error": "Not allowed. Open SafeTorrent from its app icon."})
        if method == "GET" and path in STATIC:
            name, ctype = STATIC[path]
            return self.send(200, (ROOT / "gui" / name).read_bytes(), ctype)
        body: Body = {}
        if method == "POST":
            got = self.read_body()
            if isinstance(got, tuple):
                return self.json(got[0], {"error": got[1]})
            body = got
        return self.dispatch(method, path, body)

    def read_body(self) -> Body | tuple[int, str]:
        """Return the POSTed JSON object, or (HTTP status, message) to refuse the request."""
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if length < 0:
            return 400, "Bad request."
        if length > MAX_BODY:
            return 413, "That file is too large to be a .torrent."
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            return 415, "Expected JSON."
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return 400, "Bad request."
        if not isinstance(body, dict):
            return 400, "Bad request."
        return body

    def dispatch(self, method: str, path: str, body: Body) -> None:
        """Run the API handler for the request and send its answer."""
        try:
            m = re.fullmatch(r"/api/items/([0-9a-f]+)/([\w-]+)", path)
            if method == "POST" and m:
                return self.json(200, item_action(m.group(1), m.group(2), body))
            handler = ROUTES.get((method, path))
            if not handler:
                return self.json(404, {"error": "Not found."})
            return self.json(200, handler(body))
        except ApiError as e:
            return self.json(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001 - any bug becomes a 500, never a dropped connection
            traceback.print_exc()
            return self.json(500, {"error": f"Unexpected error: {e}"})

    def do_GET(self) -> None:
        """Serve a GET request."""
        self.handle_any("GET")

    def do_POST(self) -> None:
        """Serve a POST request."""
        self.handle_any("POST")


def load_token() -> str:
    """Return the API token, creating it on first run."""
    CONF_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not TOKEN_FILE.exists():
        TOKEN_FILE.write_text(secrets.token_urlsafe(32))
        os.chmod(TOKEN_FILE, 0o600)
    return TOKEN_FILE.read_text().strip()


TOKEN = load_token()


def main() -> None:
    """Serve the app on 127.0.0.1 until quit."""
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    server.daemon_threads = True

    def boot() -> None:
        ensure_vm_running()
        if State.vm == "Running":
            with contextlib.suppress(ApiError):
                cli("sync", timeout=120)
        threading.Thread(target=items_worker, daemon=True).start()
        threading.Thread(target=health_worker, daemon=True).start()

    threading.Thread(target=boot, daemon=True).start()
    print(f"safetorrent GUI on http://127.0.0.1:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
