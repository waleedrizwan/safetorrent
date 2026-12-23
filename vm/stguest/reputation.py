"""VirusTotal and CIRCL hashlookup answers about a download's files."""

from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from . import filekinds, filetypes, settings, store

# ---------------------------------------------------------------- VirusTotal

VT_TOO_NEW_DAYS = 7  # antivirus engines usually need days to catch up with a new sample
VT_TOO_OLD_DAYS = 365  # "0 detections" from a scan this old says little about today's signatures
VT_MIN_ENGINES = 20  # engines that must have examined a program for "0 detections" to mean anything


VT_STATUSES = ("found", "unknown", "badkey", "ratelimit", "error")


def vt_answer(results: dict[str, Any], sha: str) -> tuple[str, dict[str, Any] | None, dict[str, Any]]:
    """(status, detection stats, {"first_seen", "last_analysis"}) from what the Mac looked up.
    Anything missing or malformed counts as a failed lookup, which never vouches for a file.
    """
    ans = results.get(sha)
    if not (isinstance(ans, list) and len(ans) == 3 and ans[0] in VT_STATUSES):
        return "error", None, {}
    status, stats, dates = ans
    if status == "found" and not (isinstance(stats, dict) and all(isinstance(v, int) for v in stats.values())):
        return "error", None, {}
    dates = {
        k: v
        for k, v in (dates if isinstance(dates, dict) else {}).items()
        if k in ("first_seen", "last_analysis") and isinstance(v, (int, float))
    }
    return status, stats if status == "found" else None, dates


def vt_freshness(kind: str, dates: dict[str, Any]) -> str | None:
    """Why a program's clean VirusTotal result can't vouch for it, if it can't."""
    if kind != "exec":
        return None

    def days(t: int) -> float:
        return (time.time() - t) / 86400

    if "first_seen" in dates and days(dates["first_seen"]) < VT_TOO_NEW_DAYS:
        return (
            f"VirusTotal first saw this program {days(dates['first_seen']):.0f} day(s) ago; too new for "
            "antivirus engines to have caught up, so no real second opinion"
        )
    if "last_analysis" in dates and days(dates["last_analysis"]) > VT_TOO_OLD_DAYS:
        return (
            f"VirusTotal's clean result is {days(dates['last_analysis']) / 365:.1f} years old; today's "
            "engines haven't looked at it"
        )
    return None


VT_RANK = {"exec": 0, "macro": 1, "archive": 2, "disk": 3, "doc": 4, "media": 5}


def vt_candidates(d: Path) -> list[tuple[int, str, Path, str]]:
    """(rank, path, file, kind) for every file worth a second opinion, riskiest first."""
    candidates = []
    # The biggest video, song or picture too: campaigns that booby-trap media files reuse
    # them, and one lookup is cheap. Matched by hash, so a media file never needs uploading.
    media = [
        (s, r)
        for r, s in store.walk_files(d / "files")
        if filekinds.kind_of(filekinds.ext_of(r)) in filekinds.MEDIA_KINDS and s > 0
    ]
    if media:
        _size, rel = max(media)
        candidates.append((VT_RANK["media"], rel, d / "files" / rel, "media"))
    for sub in ("files", "extracted"):
        root = d / sub
        if not root.exists():
            continue
        for rel, size in store.walk_files(root):
            kind = filekinds.kind_of(filekinds.ext_of(rel))
            head = store.read_head(root / rel, 16)
            is_code = any(head.startswith(m) for m, _ in filetypes.EXEC_MAGIC)
            if is_code or filetypes.is_script(filekinds.ext_of(rel), head):
                kind = "exec"
            if kind in VT_RANK and size > 0:
                candidates.append((VT_RANK[kind], rel, root / rel, kind))
    return sorted(candidates)


def vt_wanted(d: Path, cfg: filekinds.Config) -> list[str]:
    """The SHA-256s the Mac should look up on VirusTotal, riskiest first."""
    out: list[str] = []
    for _r, _rel, path, _kind in vt_candidates(d)[: int(cfg["VT_MAX_LOOKUPS"])]:
        sha = store.sha256_file(path)
        if sha not in out:
            out.append(sha)
    return out


def vt_pending(d: Path) -> list[dict[str, Any]]:
    """Stand-ins until the Mac has done the lookups (the key never enters the VM)."""
    return [
        filekinds.finding(
            settings.WARN,
            rel,
            "not looked up on VirusTotal yet (the Mac does that before copying)",
            unvouched=True,
            vt_pending=True,
        )
        for _r, rel, _p, kind in vt_candidates(d)
        if kind == "exec"
    ]


def virustotal(
    d: Path, cfg: filekinds.Config, category: str, results: dict[str, Any], nokey: bool
) -> list[dict[str, Any]]:
    """Turn the Mac's VirusTotal answers into findings for the download's programs."""
    candidates = vt_candidates(d)
    if nokey:
        return vt_not_set_up(candidates)
    if not candidates:
        return []
    limit = int(cfg["VT_MAX_LOOKUPS"])
    out: list[dict[str, Any]] = []
    if len(candidates) > limit:
        out += vt_over_limit(candidates, limit, category)
    seen: dict[str, tuple[str, dict[str, Any] | None, dict[str, Any]]] = {}
    tally = {"clean": 0, "unknown_other": 0}
    for _r, rel, path, kind in candidates[:limit]:
        sha = store.sha256_file(path)
        if sha not in seen:
            seen[sha] = vt_answer(results, sha)
        status, stats, dates = seen[sha]
        if status == "badkey":
            return [*out, filekinds.finding(settings.WARN, "", "VirusTotal rejected the API key; check VT_API_KEY")]
        found, counted = vt_finding(rel, kind, status, stats, dates)
        if found:
            out.append(found)
        if counted:
            tally[counted] += 1
    return out + vt_tally(tally)


def vt_tally(tally: dict[str, int]) -> list[dict[str, Any]]:
    """Summary findings for the files VirusTotal had nothing to say about."""
    out: list[dict[str, Any]] = []
    if tally["clean"]:
        out.append(
            filekinds.finding(settings.INFO, "", f"{tally['clean']} file(s) known to VirusTotal with zero detections")
        )
    if tally["unknown_other"]:
        out.append(
            filekinds.finding(
                settings.INFO, "", f"{tally['unknown_other']} archive/document file(s) not yet seen by VirusTotal"
            )
        )
    return out


def vt_not_set_up(candidates: list[Any]) -> list[dict[str, Any]]:
    """Findings when the Mac has no VirusTotal key: no program gets a second opinion."""
    # Nothing else gives a second opinion on a program, so none is vouched for
    # (hashlookup_vouch() may still recognise some as published software).
    return [
        filekinds.finding(
            settings.INFO, "", "VirusTotal check skipped (no VT_API_KEY in the Mac's ~/.config/safetorrent/config)"
        )
    ] + [
        filekinds.finding(
            settings.WARN, rel, "no second opinion on this program: VirusTotal isn't set up", unvouched=True
        )
        for _r, rel, _p, kind in candidates
        if kind == "exec"
    ]


def vt_over_limit(candidates: list[Any], limit: int, category: str) -> list[dict[str, Any]]:
    """Findings for a download with more files than VT_MAX_LOOKUPS allows looking up."""
    return [
        filekinds.finding(
            settings.WARN if category == "software" else settings.INFO,
            "",
            f"only the {limit} riskiest of {len(candidates)} files were checked on VirusTotal (VT_MAX_LOOKUPS)",
        ),
        *(
            filekinds.finding(
                settings.WARN,
                rel,
                "not looked up on VirusTotal (past VT_MAX_LOOKUPS), so no second opinion",
                unvouched=True,
            )
            for _r, rel, _p, kind in candidates[limit:]
            if kind == "exec"
        ),
    ]


def vt_finding(  # noqa: PLR0911 - one return per verdict
    rel: str, kind: str, status: str, stats: dict[str, Any] | None, dates: dict[str, Any]
) -> tuple[dict[str, Any] | None, str | None]:
    """Return the finding for one VirusTotal answer, or which tally it counts towards instead."""
    if status in ("error", "ratelimit"):
        return filekinds.finding(settings.WARN, rel, "VirusTotal lookup failed (network or rate limit)"), None
    if status == "unknown":
        if kind == "exec":
            msg = "program never seen by VirusTotal: new or rare, so no second opinion"
            return filekinds.finding(settings.WARN, rel, msg, unvouched=True), None
        return None, (None if kind == "media" else "unknown_other")  # a video nobody else has is normal
    stats = stats or {}
    bad, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
    engines = sum(stats.values())
    if bad >= 3:
        return filekinds.finding(
            settings.INFECTED, rel, f"flagged as malicious by {bad}/{engines} antivirus engines on VirusTotal"
        ), None
    if bad >= 1:
        msg = f"flagged by {bad}/{engines} engines on VirusTotal (could be a false positive; be careful)"
        return filekinds.finding(settings.DANGER, rel, msg), None
    if sus >= 2:
        return filekinds.finding(settings.WARN, rel, f"{sus} engines on VirusTotal call it suspicious"), None
    if vt_freshness(kind, dates):
        return filekinds.finding(settings.WARN, rel, str(vt_freshness(kind, dates)), unvouched=True), None
    looked = stats.get("undetected", 0) + stats.get("harmless", 0)
    if kind == "exec" and looked < VT_MIN_ENGINES:
        # "Unsupported type" or "timed out" from every engine is zero detections too.
        msg = (
            f"only {looked} antivirus engine(s) on VirusTotal actually examined this program, so no real second opinion"
        )
        return filekinds.finding(settings.WARN, rel, msg, unvouched=True), None
    return None, "clean"


HASHLOOKUP_URL = "https://hashlookup.circl.lu/bulk/sha1"
HASHLOOKUP_BATCH = 100


def sha1_file(path: Path) -> str:
    """Return a file's SHA-1, the key CIRCL hashlookup uses."""
    h = hashlib.sha1(usedforsecurity=False)  # CIRCL hashlookup is keyed by SHA-1
    with store.open_nofollow(path) as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hashlookup(sha1s: list[str]) -> dict[str, dict[str, Any]] | None:
    """CIRCL hashlookup's records for the hashes it knows (SHA-1, upper case), or None if
    it couldn't be reached. It indexes NSRL (the US government's library of published
    software) and Linux distributions, and notes files known to be malicious.
    """
    known: dict[str, dict[str, Any]] = {}
    for i in range(0, len(sha1s), HASHLOOKUP_BATCH):
        body = json.dumps({"hashes": sha1s[i : i + HASHLOOKUP_BATCH]}).encode()
        req = urllib.request.Request(HASHLOOKUP_URL, data=body, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310 - fixed https:// URL
                records = json.load(r)
        except (OSError, ValueError):
            return None
        for rec in records if isinstance(records, list) else []:
            if isinstance(rec, dict) and isinstance(rec.get("SHA-1"), str):
                known[rec["SHA-1"].upper()] = rec
    return known


def hashlookup_vouch(d: Path, findings: list[dict[str, Any]], cfg: filekinds.Config) -> list[dict[str, Any]]:
    """For programs nothing vouched for: a file NSRL records as part of published software
    is vouched for; one hashlookup lists as known malware is flagged. Returns new findings.
    """
    if cfg.get("HASHLOOKUP", "yes").lower() not in ("yes", "true", "1"):
        return []
    waiting = [f for f in findings if f.get("unvouched") and f["level"] == settings.WARN and f["path"]]
    by_hash: dict[str, list[dict[str, Any]]] = {}
    for f in waiting:
        path = next((p for p in (d / "files" / f["path"], d / "extracted" / f["path"]) if p.is_file()), None)
        if path:
            by_hash.setdefault(sha1_file(path).upper(), []).append(f)
    if not by_hash:
        return []
    known = hashlookup(sorted(by_hash))
    if known is None:
        return [
            filekinds.finding(
                settings.INFO, "", "CIRCL hashlookup couldn't be reached, so it couldn't vouch for any programs"
            )
        ]
    out: list[dict[str, Any]] = []
    for sha, rec in known.items():
        for f in by_hash.get(sha, []):
            if rec.get("KnownMalicious"):
                out.append(
                    filekinds.finding(
                        settings.DANGER,
                        f["path"],
                        f"listed as known malware ({rec['KnownMalicious']}) by CIRCL hashlookup",
                    )
                )
            elif "RDS:package_id" in rec or "ProductCode" in rec:  # NSRL, not a user-uploaded package
                product = (
                    rec.get("ProductCode", {}).get("ProductName", "")
                    if isinstance(rec.get("ProductCode"), dict)
                    else ""
                )
                f.update(
                    level=settings.INFO,
                    msg=f["msg"] + "; but NSRL lists it as a published file" + (f" ({product})" if product else ""),
                )
    return out
