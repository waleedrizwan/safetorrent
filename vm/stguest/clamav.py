"""ClamAV scanning, its extra signatures and reading its output."""

from __future__ import annotations

import collections
import contextlib
import datetime
import fcntl
import os
import re
import sqlite3
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Callable

from . import display, filekinds, filetypes, settings, store, system


@contextlib.contextmanager
def scan_lock(on_wait: Callable[[], object] | None = None) -> Iterator[None]:
    """One ClamAV at a time: each loads ~1.5 GB of signatures and the VM has 3 GB,
    so two at once can get one killed for memory.
    """
    with open(settings.SCAN_LOCK, "w") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if on_wait:
                on_wait()
            fcntl.flock(fh, fcntl.LOCK_EX)
        yield


def too_big_for_clamav(
    skipped: list[str], unpacked: frozenset[str] = frozenset(), real_media: frozenset[str] = frozenset()
) -> list[dict[str, Any]]:
    """Findings for files ClamAV didn't fully scan because of its limits.

    unpacked: the folders extract_archives unpacked into, whose contents ClamAV did scan.
    real_media: files over the size limit whose contents really are video, sound or pictures.
    """
    out: list[dict[str, Any]] = []
    media = 0
    for rel in skipped:
        if rel in real_media:
            media += 1  # big videos are normal
        elif rel + ".d" not in unpacked:  # unpacked: ClamAV scanned what's inside
            out.append(
                filekinds.finding(
                    settings.WARN,
                    rel,
                    "too large or too deeply nested for ClamAV to scan fully; only VirusTotal (if set up) checked it",
                    unscanned=True,
                )
            )
    if media:
        out.append(
            filekinds.finding(
                settings.INFO, "", f"{media} media file(s) too large for ClamAV; checked to be real media"
            )
        )
    return out


# Extra ClamAV signatures from Sanesecurity, kept current by fangfrisch (as the clamav
# user, in its own sandboxed unit). Only the malware lists: most of Sanesecurity is spam
# and phishing rules for email, which would misfire on text in torrents.
FANGFRISCH_CONF = Path("/etc/fangfrisch.conf")
FANGFRISCH_DB = Path("/var/lib/fangfrisch/db.sqlite")
EXTRA_SIGNATURES = (
    "badmacro.ndb",
    "malwarehash.hsb",
    "hackingteam.hsb",
    "rogue.hdb",
    "winnow_malware.hdb",
    "winnow_extended_malware.hdb",
    "winnow_malware_links.ndb",
    "winnow_extended_malware_links.ndb",
    "malware.expert.hdb",
    "malware.expert.ndb",
    "malware.expert.ldb",
)
# .fp lists vouch for files and .ign2 lists switch signatures off, ClamAV's own included:
# from a third-party mirror, one bad update could quietly blind the whole scan.
NEVER_SIGNATURES = ("malware.expert.fp", "sigwhitelist.ign2")
EXTRA_SIGNATURE_PREFIXES = ("Sanesecurity.", "winnow.")
SANESECURITY_MIRROR = "https://mirror.rollernet.us/sanesecurity/"
EXTRA_SIGNATURES_MAX_AGE_DAYS = 7
# fangfrisch skips a list it checked in the last hour, so just after a refresh that
# worked, every list was checked more recently than this.
EXTRA_SIGNATURES_REFRESHED_SECONDS = 2 * 3600


def fangfrisch_conf() -> str:
    """Every Sanesecurity list fangfrisch knows is switched off except EXTRA_SIGNATURES."""
    every = {
        "badmacro.ndb": "badmacro",
        "blurl.ndb": "blurl",
        "bofhland_cracked_URL.ndb": "bofhland_cracked_url",
        "bofhland_malware_attach.hdb": "bofhland_malware_attach",
        "bofhland_malware_URL.ndb": "bofhland_malware_url",
        "bofhland_phishing_URL.ndb": "bofhland_phishing_url",
        "foxhole_filename.cdb": "foxhole_filename",
        "foxhole_generic.cdb": "foxhole_generic",
        "foxhole_js.cdb": "foxhole_js_cdb",
        "foxhole_js.ndb": "foxhole_js_ndb",
        "hackingteam.hsb": "hackingteam",
        "junk.ndb": "junk",
        "jurlbl.ndb": "jurlbl",
        "jurlbla.ndb": "jurlbla",
        "lott.ndb": "lott",
        "malware.expert.fp": "malwareexpert_fp",
        "malware.expert.hdb": "malwareexpert_hdb",
        "malware.expert.ldb": "malwareexpert_ldb",
        "malware.expert.ndb": "malwareexpert_ndb",
        "malwarehash.hsb": "malwarehash",
        "phish.ndb": "phish",
        "phishtank.ndb": "phishtank",
        "porcupine.ndb": "porcupine",
        "rogue.hdb": "rogue",
        "scam.ndb": "scam",
        "shelter.ldb": "shelter",
        "sigwhitelist.ign2": "sigwhitelist",
        "spamattach.hdb": "spamattach",
        "spamimg.hdb": "spamimg",
        "spear.ndb": "spear",
        "spearl.ndb": "spearl",
        "sanesecurity.ftm": "ssftm",
        "winnow.attachments.hdb": "winnow_attachments",
        "winnow_bad_cw.hdb": "winnow_bad_cw",
        "winnow_extended_malware.hdb": "winnow_extended_malware",
        "winnow_extended_malware_links.ndb": "winnow_extended_malware_links",
        "winnow_malware.hdb": "winnow_malware",
        "winnow_malware_links.ndb": "winnow_malware_links",
        "winnow_phish_complete_url.ndb": "winnow_phish_complete_url",
        "winnow_spam_complete.ndb": "winnow_spam_complete",
    }
    off = "".join(f"url_{key} =\n" for name, key in every.items() if name not in EXTRA_SIGNATURES)
    return (
        f"[DEFAULT]\ndb_url = sqlite:///{FANGFRISCH_DB}\nlocal_directory = {settings.CLAMAV_DB}\n\n"
        f"[sanesecurity]\nenabled = yes\nprefix = {SANESECURITY_MIRROR}\n{off}"
    )


def extra_signatures_age() -> float | None:
    """Seconds since every extra list was last checked against the mirror, or None if one never was.

    From fangfrisch's own log, not the files' dates: a list its publisher hasn't changed
    keeps its old date however often it's checked. The oldest check counts, since one
    list can fail while the others work.
    """
    try:
        with contextlib.closing(sqlite3.connect(f"file:{FANGFRISCH_DB}?mode=ro", uri=True)) as log:
            checked = dict(log.execute("SELECT url, updated FROM refreshlog"))
        oldest = min(datetime.datetime.fromisoformat(checked[SANESECURITY_MIRROR + n]) for n in EXTRA_SIGNATURES)
    except (sqlite3.Error, KeyError, TypeError, ValueError):
        return None
    return time.time() - oldest.replace(tzinfo=datetime.timezone.utc).timestamp()


def update_extra_signatures() -> str | None:
    """Configure fangfrisch, keep it refreshing hourly, and refresh now. Returns what went wrong, or None."""
    if not FANGFRISCH_CONF.exists() or FANGFRISCH_CONF.read_text() != fangfrisch_conf():
        FANGFRISCH_CONF.write_text(fangfrisch_conf())
        os.chmod(FANGFRISCH_CONF, 0o644)
    for name in NEVER_SIGNATURES:  # downloaded by earlier versions
        with contextlib.suppress(FileNotFoundError):
            (settings.CLAMAV_DB / name).unlink()
    system.run(["install", "-d", "-o", "clamav", "-g", "clamav", "-m", "770", str(FANGFRISCH_DB.parent)])
    if not FANGFRISCH_DB.exists():
        system.run(
            ["runuser", "-u", "clamav", "--", "fangfrisch", "--conf", str(FANGFRISCH_CONF), "initdb"],
            capture_output=True,
        )
    system.run(["systemctl", "enable", "--now", "fangfrisch.timer"], capture_output=True)
    res = system.run(["systemctl", "start", "fangfrisch.service"], capture_output=True, text=True)
    # fangfrisch exits 0 even when it couldn't reach the mirror, so ask its log too.
    age = extra_signatures_age()
    refreshed = age is not None and age < EXTRA_SIGNATURES_REFRESHED_SECONDS
    if res.returncode != 0 or not refreshed or not (settings.CLAMAV_DB / "badmacro.ndb").exists():
        return "couldn't download Sanesecurity's extra signatures (see `journalctl -u fangfrisch`)"
    return None


def extra_signatures_check() -> tuple[Any, ...]:
    """Return the health check for the extra ClamAV signatures as (state, title, detail, fix)."""
    if not (settings.CLAMAV_DB / "badmacro.ndb").exists():
        return "warn", "Extra virus signatures aren't downloaded yet", "Update downloads Sanesecurity's", "update"
    age = extra_signatures_age()
    if age is None:
        return "warn", "Extra virus signatures may be out of date", "Some were never checked for updates", "update"
    if age > EXTRA_SIGNATURES_MAX_AGE_DAYS * 86400:
        return "warn", "Extra virus signatures are out of date", f"Last checked {age / 86400:.0f} days ago", "update"
    return "ok", "Extra virus signatures are current", "Sanesecurity's malware lists"


def clamav_scan(
    d: Path,
    on_wait: Callable[[], object] | None = None,
    flagged: frozenset[str] = frozenset(),
    unpacked: frozenset[str] = frozenset(),
) -> list[dict[str, Any]]:
    """Scan the download with ClamAV, offline, and fail closed if any file went unscanned.

    flagged: paths already reported as password-protected, so they aren't reported twice.
    unpacked: folders extract_archives unpacked into (see too_big_for_clamav).
    """
    daily = sorted(settings.CLAMAV_DB.glob("daily.c[lv]d"))
    if not daily:
        display.die("the virus database hasn't downloaded yet; run `safetorrent update` and try again")
    out: list[dict[str, Any]] = []
    age_days = (time.time() - daily[0].stat().st_mtime) / 86400
    if age_days > 3:
        out.append(
            filekinds.finding(
                settings.WARN, "", f"virus definitions are {age_days:.0f} days old; run `safetorrent update`"
            )
        )
    if sys.stdout.isatty():
        print("Scanning with ClamAV (loading signatures takes ~30s)…", flush=True)
    roots = [p for p in (d / "files", d / "extracted") if p.exists()]
    with scan_lock(on_wait):
        res = system.run_step(
            clamav_cmd(roots),
            system.step_unit("clamav", d.name),
            *system.offline_sandbox("2G"),
            capture_output=True,
            text=True,
            errors="replace",
        )
    parsed = parse_clamav_output(res.stdout, d, flagged)
    out += parsed.findings
    out += too_big_for_clamav(parsed.skipped, unpacked, confirmed_media(d, parsed.too_large))
    out += unscanned_files(roots, parsed.reported)
    problem = clamav_unfinished(res, parsed)
    if problem:
        out.append(problem)
    return out


def confirmed_media(d: Path, rels: set[str]) -> frozenset[str]:
    """Which of these files have contents that match their video, sound or picture extension."""
    out = set()
    for rel in rels:
        # The same path can exist in both folders: every copy has to pass.
        copies = [p for p in (d / "files" / rel, d / "extracted" / rel) if p.is_file()]
        with contextlib.suppress(OSError):
            if copies and all(filetypes.is_real_media(filekinds.ext_of(rel), store.read_head(p)) for p in copies):
                out.add(rel)
    return frozenset(out)


def clamav_cmd(roots: list[Path]) -> list[str]:
    """Return the clamscan command line for the download's folders."""
    return [
        # --allmatch: ClamAV stops at a file's first match, and an extra (Sanesecurity) hash can
        # match before ClamAV's own signature, hiding it. Every match is reported instead.
        "clamscan",
        "-r",
        # The default is 15, and deeper files are skipped without a word (unscanned_files()
        # still catches those, so past this limit a download is held, not passed).
        "--max-dir-recursion=1000",
        "--no-summary",
        "--stdout",
        "--scan-archive=yes",
        "--allmatch",
        "--max-filesize=500M",
        "--max-scansize=2000M",
        # Signatures with a regex silently skip anything over this (100M unless set).
        "--pcre-max-filesize=500M",
        # Those take a while on a big video, and a scan cut off by time isn't a scan.
        "--max-scantime=1800000",
        "--alert-exceeds-max=yes",
        # 7z only checks files with an archive extension, 3 levels deep. ClamAV also catches a
        # locked zip renamed to .dat or nested deeper. Encrypted PDFs and Office files are common
        # and harmless, so those aren't flagged.
        "--alert-encrypted-archive=yes",
        "--alert-encrypted-doc=no",
        *map(str, roots),
    ]


class ClamavOutput:
    """What clamscan's per-file output says.

    A plain class, not a dataclass: host/ loads this file without registering it in
    sys.modules, and dataclasses need that to resolve postponed annotations.
    """

    def __init__(self) -> None:
        """Start with nothing reported."""
        self.findings: list[dict[str, Any]] = []
        self.skipped: list[str] = []  # over any of ClamAV's limits
        self.too_large: set[str] = set()  # of those, the ones where size (or the time it takes) was the only reason
        self.detected = False
        self.reported: collections.Counter[str] = collections.Counter()
        self.unexpected: list[str] = []

    def skip(self, rel: str, alert: str) -> None:
        """Record a file ClamAV didn't fully scan, and whether only its size was the reason."""
        by_size = alert.endswith(("MaxFileSize", "MaxScanSize", "MaxScanTime"))
        if rel not in self.skipped:
            self.skipped.append(rel)
            if by_size:
                self.too_large.add(rel)
        elif not by_size:
            self.too_large.discard(rel)


def parse_clamav_output(stdout: str, d: Path, flagged: frozenset[str]) -> ClamavOutput:
    """Turn clamscan's per-file lines into findings, counting every file it reported."""
    o = ClamavOutput()
    for line in stdout.splitlines():
        # The path comes first and can itself contain ": ", so match the status at the end.
        m = re.match(r"^(.*): (OK|Empty file|Symbolic link|(.+) FOUND)$", line)
        if not m:
            # A size-limit alert is followed by "<path>: Virus(es) detected ERROR".
            alert = re.match(r"^(.*): Virus\(es\) detected ERROR$", line)
            if line.strip() and not (alert and o.reported[alert.group(1)]):
                o.unexpected.append(line)  # e.g. "<path>: Access denied"
            continue
        if m.group(2) == "Symbolic link":
            continue  # never scanned and not counted as a file; see walk_files
        o.reported[m.group(1)] += 1
        if not m.group(3):
            continue
        rel = os.path.relpath(m.group(1), d)
        rel = rel.split("/", 1)[1] if "/" in rel else rel  # drop files/ or extracted/
        if m.group(3).startswith("Heuristics.Limits.Exceeded"):
            o.skip(rel, m.group(3))
            continue
        o.detected = True  # an encrypted-archive alert too: exit code 1 still means the scan finished
        found = clamav_finding(rel, m.group(3), flagged)
        if found:
            o.findings.append(found)
    # Where ClamAV's own signatures identified a file, the extra lists' hits on it add nothing.
    identified = {f["path"] for f in o.findings if f["level"] == settings.INFECTED}
    o.findings = [
        f
        for f in o.findings
        if not (f["level"] == settings.DANGER and f["path"] in identified and "Sanesecurity" in f["msg"])
    ]
    return o


def clamav_finding(rel: str, signature: str, flagged: frozenset[str]) -> dict[str, Any] | None:
    """Return the finding for one ClamAV detection (None for a locked archive already reported)."""
    if signature.startswith("Heuristics.Encrypted"):
        if rel in flagged:
            return None
        return filekinds.finding(
            settings.DANGER,
            rel,
            "password-protected archive (or one inside it): can't be scanned (a common way to smuggle malware)",
            encrypted=True,
        )
    if signature.startswith(EXTRA_SIGNATURE_PREFIXES):  # good, but less vetted than ClamAV's own
        return filekinds.finding(
            settings.DANGER, rel, f"flagged by Sanesecurity's extra ClamAV signatures ({signature})"
        )
    return filekinds.finding(settings.INFECTED, rel, f"ClamAV detected {signature}")


def unscanned_files(roots: list[Path], reported: collections.Counter[str]) -> list[dict[str, Any]]:
    """Return a finding for every regular file ClamAV didn't report exactly once (so wasn't scanned)."""
    out: list[dict[str, Any]] = []
    # Every regular file must show up exactly once. One that doesn't wasn't scanned
    # (unreadable, swapped out mid-scan, or a name the output can't represent).
    for root in roots:
        for rel, _size in store.walk_files(root):
            # Match the lossy decoding of ClamAV's output for names that aren't UTF-8.
            as_reported = str(root / rel).encode("utf-8", "surrogateescape").decode("utf-8", "replace")
            if reported[as_reported] > 0:
                reported[as_reported] -= 1
            else:
                out.append(filekinds.finding(settings.DANGER, rel, "wasn't virus-scanned (ClamAV couldn't read it)"))
    return out


def clamav_unfinished(res: subprocess.CompletedProcess[Any], parsed: ClamavOutput) -> dict[str, Any] | None:
    """Return a finding if clamscan didn't finish its scan, else None."""
    # 0 = clean, 1 = detections. ClamAV counts a size-limit alert as an error (2), so
    # 2 is fine only when every error was one of those. Anything else (a crash, an
    # out-of-memory kill, a missing binary) means the scan didn't happen: fail closed.
    errors = [ln for ln in res.stderr.splitlines() if ln.strip() and "LibClamAV Warning" not in ln]
    errors += [ln for ln in parsed.unexpected if "LibClamAV Warning" not in ln]
    finished = (
        res.returncode == 0
        or (res.returncode == 1 and (parsed.detected or parsed.skipped))
        or (res.returncode == 2 and parsed.skipped and not errors)
    )
    if finished:
        return None
    why = (errors or ["no details; often a file it couldn't read"])[-1]
    return filekinds.finding(
        settings.DANGER, "", f"ClamAV didn't finish (exit code {res.returncode}: {why}); the virus scan is incomplete"
    )
