"""The JSON API: one function per route."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from . import appstate, basics, configfile, vmlink, web, workers

# ---------------------------------------------------------------- API handlers


def api_state(_body: basics.Body) -> dict[str, Any]:
    """Return everything the page shows."""
    # Checked on every poll (it's a few stat calls), so plugging a drive in shows at once.
    folder = configfile.download_dir_check()
    with appstate.State.lock:
        health = appstate.State.health and {
            **appstate.State.health,
            "checks": [*appstate.State.health["checks"], folder],
        }
        return {
            "vm": appstate.State.vm,
            "health": health,
            "health_error": appstate.State.health_error,
            "items": appstate.State.items,
            "free": appstate.State.free,
            "items_error": appstate.State.items_error,
            "busy": dict(appstate.State.busy),
            "errors": dict(appstate.State.release_errors),
            "settings": configfile.public_settings(),
        }


def mac_gate() -> None:
    """The download gates decided on the Mac (host/gates.py via `safetorrent gate`), not
    by the VM agent, whose health answer a compromised VM could fake. Raises if any fail.
    """
    try:
        vmlink.cli("gate", timeout=300)
    except subprocess.TimeoutExpired:
        raise basics.ApiError("The safety checks took too long; downloads are blocked.") from None


def api_add(body: basics.Body) -> dict[str, Any]:
    """Hand a .torrent (or magnet link) to the VM and run its precheck."""
    if appstate.State.health and appstate.State.health.get("blocked"):
        raise basics.ApiError("Downloads are blocked until the safety checks pass.")
    # Validate before creating the staging folder so a rejected request leaves nothing behind.
    if basics.text_field(body, "magnet"):
        magnet = basics.text_field(body, "magnet").strip()
        if not magnet.startswith("magnet:?"):
            raise basics.ApiError("That isn't a magnet link. It should start with magnet:?")
        suffix, data = ".magnet", magnet.encode()
    elif basics.text_field(body, "torrent_b64"):
        try:
            suffix, data = ".torrent", base64.b64decode(basics.text_field(body, "torrent_b64"), validate=True)
        except ValueError:
            raise basics.ApiError("That .torrent file couldn't be read.") from None
    else:
        raise basics.ApiError("Paste a magnet link or choose a .torrent file.")
    stage = Path(tempfile.mkdtemp())
    path = stage / ("src-" + secrets.token_hex(6) + suffix)
    path.write_bytes(data)
    args = ["add", path.name]
    if body.get("category") in ("media", "software", "docs", "iso"):
        args += ["--category", body["category"]]
    if basics.text_field(body, "sha256").strip():
        args += ["--sha256", basics.text_field(body, "sha256").strip()]
    if body.get("auto_release") is False:
        args.append("--no-auto-release")
    appstate.set_busy("add", "Reading the torrent's file list")
    try:
        mac_gate()  # fetching the file list already talks to peers
        vmlink.push_inbox(path)
        meta: dict[str, Any] = vmlink.guest(*args, timeout=400)
    finally:
        appstate.set_busy("add", None)
        path.unlink(missing_ok=True)
        stage.rmdir()
    if body.get("auto_start", True) and not meta.get("existed") and meta["precheck"]["verdict"] == "OK":
        vmlink.guest("start", meta["id"])
        meta["started"] = True
    workers.refresh_items()
    appstate.State.wake.set()
    return meta


def item_action(item_id: str, action: str, body: basics.Body) -> dict[str, Any]:
    """Run a per-item action from the page: start, scan, stop, delete, release or reveal."""
    if not re.fullmatch(r"[0-9a-f]{6,40}", item_id):
        raise basics.ApiError("Unknown download.")
    if action == "start":
        appstate.set_busy(f"start:{item_id}", "Running the safety checks")
        try:
            mac_gate()
            vmlink.guest("start", item_id, *(["--force"] if body.get("force") else []))
        finally:
            appstate.set_busy(f"start:{item_id}", None)
    elif action == "scan":
        vmlink.guest("start", item_id, "--scan-only")
    elif action == "stop":
        vmlink.guest("stop", item_id)
    elif action == "delete":
        vmlink.guest("purge", item_id)
        appstate.State.auto_released.discard(item_id)
    elif action == "release":
        appstate.State.auto_released.add(item_id)
        workers.release(item_id, [o for o in workers.RELEASE_OPTIONS if body.get(o) is True])
    elif action == "reveal":
        item = next((m for m in appstate.State.items if m["id"] == item_id), None)
        target = item and item.get("released_to")
        # From the VM, so untrusted: only ever reveal something inside the downloads folder.
        if not isinstance(target, str) or not target.startswith("/"):
            raise basics.ApiError("That download isn't on your Mac anymore.")
        resolved = Path(target).resolve()
        if configfile.download_dir().resolve() not in resolved.parents or not resolved.exists():
            raise basics.ApiError("That download isn't on your Mac anymore.")
        subprocess.run(["open", "-R", str(resolved)], check=False)  # absolute, so never read as an option
    else:
        raise basics.ApiError("Unknown action.")
    workers.refresh_items()
    appstate.State.wake.set()
    return {"ok": True}


def checked_download_dir(body: basics.Body) -> str:
    """Return the downloads folder the page asked for, refusing anything unsafe to store."""
    d = basics.text_field(body, "download_dir").strip()
    # One line, no control characters: the value goes into a line-based config file
    # (and Python's splitlines() also breaks on \r, \x1c-\x1e, \x85, \u2028...).
    if not d or d.splitlines() != [d] or any(ord(c) < 32 or ord(c) == 127 for c in d):
        raise basics.ApiError("Choose a folder for finished downloads.")
    if not (d.startswith(("/", "~/")) or d == "~"):
        raise basics.ApiError("Use a full path for the downloads folder, like ~/Downloads/SafeTorrents.noindex.")
    return d


def checked_seed_minutes(body: basics.Body) -> str:
    """Return the seeding time the page asked for, as a string of 0 to 10080 minutes."""
    try:
        minutes = int(body["seed_minutes"])
    except (TypeError, ValueError):
        raise basics.ApiError("Seeding time must be a whole number of minutes.") from None
    if not 0 <= minutes <= 10080:
        raise basics.ApiError("Seeding time must be between 0 and 10080 minutes (a week).")
    return str(minutes)


def api_settings(body: basics.Body) -> dict[str, Any]:
    """Validate and save settings changed on the page."""
    updates = {}
    if "vt_key" in body and body["vt_key"] is not None:
        key = basics.text_field(body, "vt_key").strip()
        if key and not re.fullmatch(r"[0-9a-fA-F]{64}", key):
            raise basics.ApiError("A VirusTotal API key is 64 letters and numbers (0-9, a-f).")
        updates["VT_API_KEY"] = key
    if "use_vpn" in body:
        if body["use_vpn"] and not (basics.CONF_DIR / "wg0.conf").exists():
            raise basics.ApiError("Import a WireGuard file from Proton first.")
        updates["USE_VPN"] = "yes" if body["use_vpn"] else "no"
    if "download_dir" in body:
        updates["DOWNLOAD_DIR"] = checked_download_dir(body)
    if "seed_minutes" in body:
        updates["SEED_MINUTES"] = checked_seed_minutes(body)
    if updates:
        configfile.write_config(updates)
        vmlink.cli("sync", timeout=120)
        appstate.refresh_health()
    return configfile.public_settings()


def api_vpn_import(body: basics.Body) -> dict[str, Any]:
    """Import a WireGuard config pasted on the page."""
    text = basics.text_field(body, "conf_text")
    if len(text) > 20000 or not all(s in text for s in ("[Interface]", "[Peer]", "PrivateKey", "Endpoint")):
        raise basics.ApiError(
            "That isn't a WireGuard config. On Proton's WireGuard page choose GNU/Linux and a P2P server."
        )
    fd, tmp = tempfile.mkstemp(suffix=".conf")
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, text.encode())
        os.close(fd)
        appstate.set_busy("vpn", "Testing the new VPN config")
        vmlink.cli("vpn-import", tmp, timeout=180)
    finally:
        appstate.set_busy("vpn", None)
        Path(tmp).unlink(missing_ok=True)
        appstate.refresh_health()
    return {"ok": True}


def api_update(_body: basics.Body) -> dict[str, Any]:
    """Update the VM's virus definitions in the background."""
    # apt runs as its own unit in the VM, so even this timeout can't cut an upgrade short.
    workers.background("update", "Updating virus definitions", lambda: vmlink.cli("update", timeout=3600))
    return {"ok": True}


def api_refresh(_body: basics.Body) -> dict[str, Any]:
    """Refresh health and downloads now."""
    appstate.refresh_health()
    workers.refresh_items()
    return api_state({})


def api_vm_start(_body: basics.Body) -> dict[str, Any]:
    """Start the VM in the background."""

    def start() -> None:
        workers.ensure_vm_running()
        appstate.refresh_health()

    threading.Thread(target=start, daemon=True).start()
    return {"ok": True}


def api_open_downloads(_body: basics.Body) -> dict[str, Any]:
    """Open the downloads folder in Finder."""
    d = configfile.download_dir()
    problem = configfile.download_dir_problem(d)
    if problem:
        raise basics.ApiError(problem)
    d.mkdir(parents=True, exist_ok=True)
    subprocess.run(["open", str(d)], check=False)
    return {"ok": True}


def api_quit(body: basics.Body) -> dict[str, Any]:
    """Quit the app, optionally stopping the VM first."""

    def bye() -> None:
        time.sleep(0.3)
        if body.get("stop_vm"):
            subprocess.run(["limactl", "stop", basics.VM], capture_output=True, check=False)
        os._exit(0)

    threading.Thread(target=bye, daemon=True).start()
    return {"ok": True}


LAUNCH_CODES: dict[str, Any] = {}  # one-time code -> expiry time
LAUNCH_CODE_TTL = 120


def api_launch_code(_body: basics.Body) -> dict[str, Any]:
    """For the launcher: a short-lived, single-use code to put in the page's URL."""
    code = secrets.token_urlsafe(16)
    with appstate.State.lock:
        now = time.time()
        for c in [c for c, expiry in LAUNCH_CODES.items() if expiry < now]:
            del LAUNCH_CODES[c]
        LAUNCH_CODES[code] = now + LAUNCH_CODE_TTL
    return {"code": code}


def api_session(body: basics.Body) -> dict[str, Any]:
    """For the page: trade a launch code for the token. Needs no token itself."""
    code = basics.text_field(body, "code")
    with appstate.State.lock:
        expiry = LAUNCH_CODES.pop(code, 0)
    if expiry < time.time():
        raise basics.ApiError("That link has already been used or has expired. Open SafeTorrent from its app icon.")
    return {"token": web.TOKEN}


def ping_answer(query: str) -> str:
    """With ?nonce=<hex>, prove this server knows the token without revealing it, so the
    launcher only hands the token to SafeTorrent's own server. Any local user can listen
    on the port while this server is down.
    """
    m = re.fullmatch(r"nonce=([0-9a-f]{32,64})", query)
    if not m:
        return "safetorrent"
    return "safetorrent " + hmac.new(web.TOKEN.encode(), m.group(1).encode(), hashlib.sha256).hexdigest()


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
