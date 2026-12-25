"""Listing and unpacking archives inside a download, within disk limits."""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from . import containers, display, filekinds, isolated, settings, store, system

DISK_RESERVE = 1024**3  # unpacking stops if the VM's free space falls below this
DISK_POLL_SECONDS = 2


@contextlib.contextmanager
def disk_guard(unit: str) -> Iterator[threading.Event]:
    """Stop `unit` if the VM's disk is about to fill. An archive's listing states its
    unpacked size, but a hostile one can lie; this catches it while it unpacks.
    Yields an Event that's set if the unit was stopped.
    """
    tripped, done = threading.Event(), threading.Event()

    def watch() -> None:
        while not done.wait(DISK_POLL_SECONDS):
            if shutil.disk_usage(settings.QUARANTINE).free < DISK_RESERVE:
                tripped.set()
                system.stop_unit(unit)
                return

    watcher = threading.Thread(target=watch, daemon=True)
    watcher.start()
    try:
        yield tripped
    finally:
        done.set()
        watcher.join()


def unpackable(ext: str) -> bool:
    """Return True for an extension 7-Zip unpacks for checking: archives and OS images."""
    return filekinds.kind_of(ext) == "archive" or ext in filekinds.UNPACKABLE_IMAGES


def should_unpack(rel: str, path: Path) -> bool:
    """Return True for anything that holds other files, going by its contents as well as its name."""
    if unpackable(filekinds.ext_of(rel)):
        return True
    try:
        return containers.hides_a_container(rel, path) is not None
    except OSError:
        return False  # unreadable: inspect() and ClamAV both report it


def stands_alone(rel: str, path: Path) -> bool:
    """A "later volume" that is a whole archive by itself, hiding behind a harmless first part."""
    try:
        if re.search(r"\.z\d\d$", rel.lower()):
            return containers.complete_zip(path)
        if not re.search(r"\.(?!001)\d{3}$", rel) or containers.container_kind(path) is None:
            return False
        # Every part of a RAR set starts like a RAR: then it's the first part that counts.
        first = path.with_suffix(".001")
        return not (store.read_head(path, 4) == b"Rar!" and first.is_file() and store.read_head(first, 4) == b"Rar!")
    except OSError:
        return False


def first_volumes(name: str) -> set[str]:
    """If `name` is a later volume of a multi-part archive, the names its first volume can
    have (lower-case); otherwise empty.
    """
    name = name.lower()
    m = re.search(r"\.part(\d+)\.rar$", name)
    if m:
        # WinRAR pads part numbers to the width of the last one: part1, part01, part001.
        return set() if int(m.group(1)) == 1 else {name[: m.start()] + f".part{1:0{w}d}.rar" for w in (1, 2, 3, 4)}
    if re.search(r"\.r\d\d$", name):
        return {name[:-4] + ".rar"}
    if re.search(r"\.z\d\d$", name):
        return {name[:-4] + ".zip"}
    if re.search(r"\.\d{3}$", name) and not name.endswith(".001"):
        return {name[:-4] + ".001"}
    return set()


def volume_findings(rel: str, names: set[str]) -> tuple[bool, list[dict[str, Any]]]:
    """For a later volume of a multi-part archive: (skip it, findings). Not one: (False, [])."""
    first = first_volumes(rel)
    if not first:
        return False, []
    if first & names:
        return True, []  # 7z reads it along with the first
    # Without its first part 7z can't open it, but a single archive can be named this
    # way to dodge unpacking, and with it the checks on the programs inside.
    msg = "part of a multi-part archive whose first part isn't here, so what's inside couldn't be checked"
    return True, [filekinds.finding(settings.WARN, rel, msg, unscanned=True, unvouched=True)]


def archive_listing(
    d: Path, sevenz: str, src: Path, rel: str, *, size: int, max_bytes: int
) -> tuple[int, dict[str, Any] | None]:
    """List an archive (as the torrent user): its unpacked size, and a finding if it mustn't be unpacked."""
    listing = system.run_step(
        [sevenz, "l", "-slt", settings.NOPASS, "--", str(src)],
        system.step_unit("7z", d.name),
        *system.offline_sandbox("1G"),
        capture_output=True,
        text=True,
        errors="replace",
    )
    text = listing.stdout + listing.stderr
    if re.search(r"Wrong password|Encrypted = \+|Can not open encrypted", text):
        return 0, filekinds.finding(
            settings.DANGER,
            rel,
            "password-protected archive: can't be scanned (a common way to smuggle malware)",
            encrypted=True,
        )
    unpacked = sum(int(n) for n in re.findall(r"^Size = (\d+)", listing.stdout, re.M))
    free = shutil.disk_usage(settings.QUARANTINE).free
    if unpacked > min(max_bytes, free * 0.9) or (unpacked > 1024**3 and size and unpacked / size > 1000):
        return unpacked, filekinds.finding(
            settings.DANGER,
            rel,
            f"archive would unpack to {display.human(unpacked)}: too big to scan safely (possible zip bomb)",
        )
    return unpacked, None


def unpack_archive(
    d: Path, sevenz: str, src: Path, dest: Path, rel: str, *, unpacked: int
) -> tuple[dict[str, Any] | None, bool]:
    """Unpack an archive into dest as the torrent user, offline; returns (finding, whether to inspect dest)."""
    extracted_root = d / "extracted"
    # dest is inside extracted/, which the torrent user can write to. Root must never
    # create it: `install -d -o torrent` follows a planted symlink and hands the
    # target to the torrent user. Created as that user, a planted link gets it nothing.
    if dest.is_symlink() or dest.exists():
        return filekinds.finding(
            settings.DANGER, rel, "something was already where this archive unpacks (possible tampering)"
        ), False
    system.run(system.as_torrent_user(["mkdir", "-p", "--", str(dest)]))
    if not os.path.realpath(dest).startswith(os.path.realpath(extracted_root) + os.sep):
        msg = "the folder this archive unpacks into points outside quarantine (possible tampering)"
        return filekinds.finding(settings.DANGER, rel, msg), False
    unit = system.step_unit("7z", d.name)
    with disk_guard(unit) as filled_disk:
        res = system.run_step(
            [sevenz, "x", "-y", settings.NOPASS, f"-o{dest}", "--", str(src)],
            unit,
            "RuntimeMaxSec=3600",
            *system.offline_sandbox("1G", extracted_root),
            capture_output=True,
            text=True,
            errors="replace",
        )
    if filled_disk.is_set():
        shutil.rmtree(dest, ignore_errors=True)  # the unit is stopped: nothing is writing here any more
        return filekinds.finding(
            settings.DANGER,
            rel,
            f"unpacking was stopped because it was filling the VM's disk, far past "
            f"the {display.human(unpacked)} the archive claimed (possible zip bomb)",
        ), False
    if res.returncode != 0:
        if re.search(r"Wrong password|encrypted", res.stdout + res.stderr, re.I):
            return filekinds.finding(
                settings.DANGER, rel, "password-protected archive: can't be scanned", encrypted=True
            ), True
        return filekinds.finding(
            settings.WARN,
            rel,
            "archive couldn't be fully extracted (damaged or unsupported); only partly scanned",
            unscanned=True,
        ), True
    return None, True


SHARED_FOLDER_MSG = (
    "the torrent has its own folder named where this archive unpacks, "
    "so the scan couldn't tell the two apart (possible tampering)"
)


def extract_archives(  # noqa: PLR0913 - depth and unpacked are keyword-only bookkeeping
    d: Path,
    files: list[tuple[str, int]],
    root: Path,
    cfg: filekinds.Config,
    category: str,
    *,
    depth: int = 0,
    unpacked: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Extract archives (as the torrent user) so their contents get checked too.

    Adds the folders it unpacked into (relative to extracted/) to `unpacked`: the archive's
    own files can include a folder with the same name, so only this list says which are real.
    """
    if unpacked is None:
        unpacked = set()
    out: list[dict[str, Any]] = []
    sevenz = shutil.which("7z") or shutil.which("7zz")
    extracted_root = d / "extracted"
    max_bytes = int(cfg["MAX_EXTRACT_GB"]) * 1024**3
    names = {rel.lower() for rel, _ in files}
    for rel, size in files:
        ext = filekinds.ext_of(rel)
        if not should_unpack(rel, root / rel):
            continue
        skip, problems = (False, []) if stands_alone(rel, root / rel) else volume_findings(rel, names)
        out += problems
        if skip:
            continue
        # Programs are expected inside an OS image, as in a software torrent.
        inner_category = "software" if category == "iso" and filekinds.kind_of(ext) != "archive" else category
        if not sevenz:
            display.die("7-Zip isn't installed in the VM, so archives can't be checked; run `safetorrent setup`")
        src = root / rel
        dest = extracted_root / (rel + ".d") if depth == 0 else src.parent / (src.name + ".d")
        claimed, problem = archive_listing(d, sevenz, src, rel, size=size, max_bytes=max_bytes)
        if problem:
            out.append(problem)
            continue
        # Findings name files relative to files/ or extracted/, so the two must never share a
        # path: a planted files/<archive>.d/x.exe would answer for the extracted one.
        if depth == 0 and os.path.lexists(root / (rel + ".d")):
            out.append(filekinds.finding(settings.DANGER, rel, SHARED_FOLDER_MSG))
            continue
        problem, unpacked_ok = unpack_archive(d, sevenz, src, dest, rel, unpacked=claimed)
        if problem:
            out.append(problem)
        if not unpacked_ok:
            continue
        unpacked.add(str(dest.relative_to(extracted_root)))
        out += unpacked_findings(d, dest, rel, cfg, inner_category, depth=depth, unpacked=unpacked)
    return out


def unpacked_findings(  # noqa: PLR0913 - depth and unpacked are keyword-only bookkeeping
    d: Path, dest: Path, rel: str, cfg: filekinds.Config, category: str, *, depth: int, unpacked: set[str]
) -> list[dict[str, Any]]:
    """Check what an archive unpacked to, and unpack the archives inside it (up to 3 deep)."""
    out: list[dict[str, Any]] = []
    inner = store.walk_files(dest)
    if inner:
        out += isolated.inspect_unprivileged(dest, category, "", d.name, inner=True, prefix=rel + ".d")
    if depth < 2:
        nested = extract_archives(d, inner, dest, cfg, category, depth=depth + 1, unpacked=unpacked)
        for f in nested:
            f["path"] = str(Path(rel + ".d") / f["path"])
        out += nested
    elif any(should_unpack(p, dest / p) for p, _ in inner):
        # ClamAV still looks inside these, but nothing checks their names or contents' types.
        out.append(
            filekinds.finding(
                settings.WARN,
                rel,
                "contains archives nested more than 3 deep; those weren't "
                "unpacked, so their file names weren't checked",
                unscanned=True,
            )
        )
    return out
