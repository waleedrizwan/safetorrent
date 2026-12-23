"""Background threads that keep the download list fresh and release finished items."""

from __future__ import annotations

import contextlib
import re
import subprocess
import threading
import time
import traceback
from collections.abc import Iterable
from typing import Any, Callable

from . import appstate, basics, vmlink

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
        data = vmlink.guest("items", timeout=60)
        items = [i for i in map(sanitize_item, data["items"]) if i is not None]
        with appstate.State.lock:
            appstate.State.items, appstate.State.free, appstate.State.items_error = items, count(data["free"]), None
    except basics.ApiError as e:
        with appstate.State.lock:
            appstate.State.items_error = str(e)


RELEASE_OPTIONS = ("force", "again", "program", "no_wait")


def release(item_id: str, options: Iterable[str] = ()) -> None:
    """Copy an item to the Mac with the CLI, recording any error for the page.
    options: which of RELEASE_OPTIONS the person asked for, passed on as --force and so on.
    """
    appstate.set_busy(f"release:{item_id}", "Copying to your Mac")
    try:
        flags = ["--" + o.replace("_", "-") for o in RELEASE_OPTIONS if o in options]
        vmlink.cli("release", item_id, *flags, timeout=RELEASE_TIMEOUT)
        appstate.State.release_errors.pop(item_id, None)
    except Exception as e:
        if "is held until" in str(e):  # asked for too early: it can still be copied by itself later
            appstate.State.auto_released.discard(item_id)
        appstate.State.release_errors[item_id] = str(e) if isinstance(e, basics.ApiError) else f"Copy failed: {e}"
        raise
    finally:
        appstate.set_busy(f"release:{item_id}", None)
        refresh_items()


def ensure_vm_running() -> None:
    """Start the VM if it is stopped."""
    status = vmlink.vm_status()
    appstate.State.vm = status
    if status == "Stopped":
        appstate.set_busy("vm", "Starting the VM")
        try:
            subprocess.run(["limactl", "start", basics.VM], capture_output=True, check=False)
        finally:
            appstate.set_busy("vm", None)
        appstate.State.vm = vmlink.vm_status()
        if appstate.State.vm == "Running":
            with contextlib.suppress(basics.ApiError):
                vmlink.cli("sync", timeout=120)


HOLD_SECONDS = 86400
RELEASE_TIMEOUT = 3600  # restores the VM, updates its definitions, rescans and copies


def idle() -> bool:
    """A release restores the VM first, so it can't start while anything else is using it."""
    working = any(m["status"] in ("queued", "downloading", "scanning") for m in appstate.State.items)
    looking_up = any(
        m["status"] == "scanned" and (m.get("scan") or {}).get("lookups") in ("pending", "ai")
        for m in appstate.State.items
    )
    return not working and not looking_up and not appstate.State.busy


def hold_over(item_id: str, verdict: str) -> bool:
    """The same day-long hold the CLI keeps (its record is "<first seen> <verdict>")."""
    hold_dir = basics.CONF_DIR / "holds"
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
            appstate.State.vm = vmlink.vm_status()
            if appstate.State.vm == "Running":
                before = {m["id"]: m["status"] for m in appstate.State.items}
                refresh_items()
                # A download that died of a VPN/safety problem means health changed: recheck now.
                if any(
                    m["status"] in ("vpn-failed", "blocked") and before.get(m["id"]) != m["status"]
                    for m in appstate.State.items
                ):
                    threading.Thread(target=appstate.refresh_health, daemon=True).start()
                may_release = idle()
                for m in list(appstate.State.items):
                    verdict = (m.get("scan") or {}).get("verdict")
                    lookups = (m.get("scan") or {}).get("lookups")
                    # The Mac makes the VirusTotal/AI calls, so the keys never enter the VM.
                    if m["status"] == "scanned" and lookups in ("pending", "ai"):
                        key = (m["id"], (m.get("scan") or {}).get("at"))
                        if key not in appstate.State.looked_up:
                            appstate.State.looked_up.add(key)
                            threading.Thread(
                                target=lambda i=m["id"]: _quiet(vmlink.cli, "lookups", i), daemon=True
                            ).start()
                    # The day counts from the scan, whatever it found.
                    held = m["status"] == "scanned" and lookups == "done" and not hold_over(m["id"], str(verdict))
                    if (
                        may_release
                        and not held
                        and m["status"] == "scanned"
                        and verdict == "CLEAN"
                        and lookups == "done"
                        and m.get("auto_release")
                        and m["id"] not in appstate.State.auto_released
                    ):
                        may_release = False  # one at a time
                        appstate.State.auto_released.add(m["id"])
                        threading.Thread(target=lambda i=m["id"]: _quiet(release, i), daemon=True).start()
        except Exception:  # noqa: BLE001 - the poller must outlive any one bad refresh
            traceback.print_exc()
        busy = any(m["status"] in ("queued", "downloading", "scanning") for m in appstate.State.items)
        appstate.State.wake.wait(2.5 if busy else 8)
        appstate.State.wake.clear()


def health_worker() -> None:
    """Refresh the safety checks every 30 seconds while the VM runs."""
    while True:
        try:
            if vmlink.vm_status() == "Running":
                appstate.refresh_health()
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
        appstate.set_busy(key, label)
        try:
            fn(*args)
        except basics.ApiError as e:
            with appstate.State.lock:
                appstate.State.release_errors[key] = str(e)
        finally:
            appstate.set_busy(key, None)
            appstate.refresh_health()
            appstate.State.wake.set()

    threading.Thread(target=job, daemon=True).start()
