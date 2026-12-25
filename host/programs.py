r"""Hold programs back from a release, and strip execute bits.

    sandbox-exec -f receive.sb -D STAGE=<stage> \
        /usr/bin/python3 -I programs.py <stage> hold|program

Programs never leave the VM through a normal release; `release <id> --program` is the
only way out. A program is recognised by what it is, not only by its name, so a
renamed one is still caught:

  - content: Mach-O (thin or universal), Windows PE (MZ), ELF, a script (#!), a macOS
    installer (xar), a disk image of any kind (.dmg, .iso, .cdr, ... whatever its name);
  - name: any program/script/installer extension, or anything inside an app or other
    macOS bundle (Something.app/...);
  - inside: a zip, tar, gzip, bzip2 or xz file holding any of those, archives within it
    included. Python can't open .rar or .7z, so for those the VM's scan is all there is;
    any other archive it can't open is held.

hold:    deletes every program from the stage, prints one JSON line {"held": [...]},
         and clears the execute bit on everything left.
program: keeps everything, and keeps +x only on a Mach-O file or a bundle that passes
         both `codesign --verify --strict` and `spctl --assess`; everything else loses it.
         On Windows (SAFETORRENT_HOST_OS=wsl) execute bits mean nothing; there the Mark of
         the Web, set after this, makes SmartScreen check a program before it runs.
         Prints {"kept_executable": [...]}.

Nothing here opens or runs the files' code. Runs on macOS's own Python 3.9.
"""

from __future__ import annotations

import bz2
import gzip
import io
import json
import lzma
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import zipfile
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import IO, Any, TypeVar, cast

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "vm"))
import stguest as st  # the VM agent's rules, from this repo (never the VM's copy)

PROGRAM_MAGIC = (*tuple(m for m, _desc in st.EXEC_MAGIC), b"#!", b"xar!")
HEAD = st.HEAD_BYTES
ZIP_FILE = b"PK\x03\x04"
MAX_DEPTH = 3  # archives inside archives, as deep as the VM unpacks
MAX_NESTED = 256 * 1024**2  # a nested archive is read into memory
MAX_MEMBERS = 200_000
MAX_READ = 64 * 1024**2
VM_ONLY = (b"Rar!", b"7z\xbc\xaf\x27\x1c")
SQUEEZED: tuple[tuple[bytes, Any], ...] = ((b"\x1f\x8b", gzip.open), (b"BZh", bz2.open), (b"\xfd7zXZ", lzma.open))
T = TypeVar("T")
MACHO = tuple(m for m, desc in st.EXEC_MAGIC if "macOS" in desc)
TIMEOUT = 120


def bundle_root(rel: str) -> str | None:
    """The outermost macOS bundle folder rel sits inside, if any."""
    parts = rel.split("/")
    for i in range(len(parts) - 1):
        if st.bundle_ext(parts, i):
            return "/".join(parts[: i + 1])
    return None


# On Windows (WSL) the files land where Windows opens them, so Windows' own list of
# things that run code counts too.
WINDOWS = os.environ.get("SAFETORRENT_HOST_OS") == "wsl"


def is_program_name(rel: str) -> bool:
    """Return True if a name says program, disk image, or something inside a macOS bundle."""
    ext = st.ext_of(rel)
    if WINDOWS and ext in st.WINDOWS_RUNNABLE:
        return True
    return bundle_root(rel) is not None or st.kind_of(ext) == "exec" or ext in ("iso", "img")


class Capped:
    """A file that refuses to read an absurd amount at once: a tar's header can claim a
    name gigabytes long, and tarfile would fetch it in one go.
    """

    def __init__(self, fh: IO[bytes]) -> None:
        """Wrap an open file."""
        self.fh = fh
        self.seek, self.tell = fh.seek, fh.tell

    def read(self, n: int = -1) -> bytes:
        """Read n bytes, unless that's too many."""
        if not 0 <= n <= MAX_READ:
            raise ValueError("a header in it is too big")
        return self.fh.read(n)


def holds_program(fh: IO[bytes], name: str = "", depth: int = 0) -> bool:
    """Return True if a file is an archive with a program in it, or one that can't be
    checked: any archive Python can't open, .rar and .7z apart (the VM opened those).
    """
    head = fh.read(HEAD)
    if zipfile.is_zipfile(fh):
        return zip_holds_program(fh, depth, starts_with_file=head.startswith(ZIP_FILE))
    ext = st.ext_of(name)
    fh.seek(0)
    if head.startswith(VM_ONLY):
        return False
    is_archive = st.head_kind(head) == "archive" or ext in st.ARCHIVES
    opener = next((o for magic, o in SQUEEZED if head.startswith(magic)), lzma.open if ext == "lzma" else None)
    if not is_archive and opener is None:
        return False
    stream = opener(fh) if opener else fh
    try:
        with tarfile.open(fileobj=cast("IO[bytes]", Capped(stream)), mode="r:") as tar:
            return any(
                is_program_name(m.name) or member_is_program(m.name, tar.extractfile(m), m.size, depth)
                for m in limited(tar)
                if m.isfile()
            )
    except tarfile.ReadError:  # not a tar: one squeezed file, or a kind Python can't open
        if opener is None:
            return True
        stream.seek(0)
        return member_is_program("", stream, None, depth)


def zip_holds_program(fh: IO[bytes], depth: int, *, starts_with_file: bool) -> bool:
    """holds_program() for a zip. A locked one is judged by its names; the VM flags it anyway."""
    with zipfile.ZipFile(fh) as z:
        # Its index has to cover the file from the start: two zips joined together show Python
        # only the second, and another program may open the first.
        if starts_with_file and min((i.header_offset for i in z.infolist()), default=1) != 0:
            return True
        for info in limited(z.infolist()):
            if is_program_name(info.filename):
                return True
            if info.is_dir() or info.flag_bits & 1:
                continue
            with z.open(info) as member:
                if member_is_program(info.filename, member, info.file_size, depth):
                    return True
    return False


def limited(members: Iterable[T]) -> Iterator[T]:
    """The members, giving up on an archive with an absurd number of them."""
    for n, member in enumerate(members):
        if n >= MAX_MEMBERS:
            raise ValueError("too many files in it")
        yield member


def member_is_program(name: str, fh: IO[bytes] | None, size: int | None, depth: int) -> bool:
    """Judge one file inside an archive by its contents, opening archives in it too."""
    if fh is None:
        return False
    head = fh.read(HEAD)
    if head.startswith(PROGRAM_MAGIC) or st.head_kind(head) == "image":
        return True
    if st.head_kind(head) != "archive" or st.ext_of(name) in st.ZIP_DOCUMENTS:
        return False
    if depth >= MAX_DEPTH or (size is not None and size > MAX_NESTED):
        return True  # can't tell: hold it
    data = head + fh.read(MAX_NESTED + 1 - len(head))
    return len(data) > MAX_NESTED or holds_program(io.BytesIO(data), name, depth + 1)


def is_program(stage: Path, rel: str) -> bool:
    """Return True if the staged path is a program, or an archive with one in it."""
    if is_program_name(rel):
        return True
    path = stage / rel
    try:
        if st.read_head(path, 16).startswith(PROGRAM_MAGIC) or st.container_kind(path) == "image":
            return True
        if st.ext_of(rel) in st.ZIP_DOCUMENTS or st.is_real_media(st.ext_of(rel), st.read_head(path)):
            return False
        with open(path, "rb") as fh:
            return holds_program(fh, rel)
    except Exception:  # noqa: BLE001 - a hostile archive can raise anything: can't tell, so hold it
        return True


class Joined(io.RawIOBase):
    """The parts of a split file (.001, .002...) read as the one file they are."""

    def __init__(self, paths: list[Path]) -> None:
        """Take the parts in order."""
        super().__init__()
        self.paths, self.at = paths, 0
        self.sizes = [p.stat().st_size for p in paths]

    def readable(self) -> bool:
        """It can be read."""
        return True

    def seekable(self) -> bool:
        """It can be read from anywhere."""
        return True

    def seek(self, offset: int, whence: int = 0) -> int:
        """Move to a position in the whole file."""
        at = offset + {0: 0, 1: self.at, 2: sum(self.sizes)}[whence]
        if at < 0:
            raise OSError("before the start of the file")
        self.at = at
        return at

    def readinto(self, buffer: Any) -> int:
        """Fill the buffer from whichever part the position is in."""
        start = 0
        for path, size in zip(self.paths, self.sizes):
            if start <= self.at < start + size:
                with open(path, "rb") as fh:
                    fh.seek(self.at - start)
                    data = fh.read(min(len(buffer), size))
                buffer[: len(data)] = data
                self.at += len(data)
                return len(data)
            start += size
        return 0


def split_sets(rels: list[str]) -> list[list[str]]:
    """The files that are parts of one split archive, first part first: x.001, x.002... and
    x.zip with x.z01, x.z02... They leave together or stay together.
    """
    sets: dict[str, list[str]] = {}
    for rel in rels:
        m = re.fullmatch(r"(?i)(.+)\.(?:(\d{3})|(z\d\d|zip))", rel)
        if m:
            sets.setdefault(f"{m.group(1).lower()}.{'n' if m.group(2) else 'z'}", []).append(rel)
    return [parts for parts in map(sorted, sets.values()) if len(parts) > 1]


def set_holds_program(stage: Path, parts: list[str]) -> bool:
    """Judge a split archive as a whole. Python can't read into a .z01 set, so that one goes
    by the names in its index, and by the VM's scan like a .rar.
    """
    paths = [stage / p for p in parts]
    if any(is_program(stage, p) for p in parts if st.stands_alone(p, stage / p)):
        return True
    try:
        if parts[-1].lower().endswith(".zip"):
            with zipfile.ZipFile(paths[-1]) as z:
                return any(is_program_name(i.filename) for i in limited(z.infolist()))
        whole = io.BufferedReader(Joined(paths))
        head = whole.read(HEAD)
        whole.seek(0)
        return head.startswith(PROGRAM_MAGIC) or st.head_kind(head) == "image" or holds_program(whole)
    except Exception:  # noqa: BLE001 - as in is_program: can't tell, so hold it
        return True


def programs(stage: Path) -> list[str]:
    """Each program file, or each bundle as a whole (its folder), relative to the stage."""
    found: set[str] = set()
    files = st.walk_files(stage)
    judged: set[str] = set()
    for parts in split_sets([rel for rel, _size in files if not bundle_root(rel)]):
        judged.update(parts)
        if set_holds_program(stage, parts):
            found.update(parts)
    for rel, _size in files:
        if rel in judged:
            continue
        root = bundle_root(rel)
        if root:
            found.add(root)
        elif is_program(stage, rel):
            found.add(rel)
    return sorted(found)


def strip_exec(path: Path) -> None:
    """Remove every execute bit from a file, or from everything under a folder."""
    if path.is_symlink():
        return
    if path.is_dir():
        for dirpath, _dirs, names in os.walk(path):
            for n in names:
                strip_exec(Path(dirpath) / n)
        return
    mode = path.lstat().st_mode
    os.chmod(path, stat.S_IMODE(mode) & ~0o111)


def tool(*cmd: str) -> int:
    """Run a macOS tool quietly and return its exit status (127 if it couldn't run)."""
    try:
        return subprocess.run(
            cmd, capture_output=True, timeout=TIMEOUT, stdin=subprocess.DEVNULL, check=False
        ).returncode
    except (OSError, subprocess.TimeoutExpired):
        return 99


def trusted_code(path: Path) -> bool:
    """Both Apple checks pass: a valid, strict signature, and Gatekeeper accepts it."""
    return (
        tool("/usr/bin/codesign", "--verify", "--strict", str(path)) == 0
        and tool("/usr/sbin/spctl", "--assess", "--type", "execute", str(path)) == 0
    )


def hold(stage: Path) -> dict[str, Any]:
    """Move programs out of a normal release and strip execute bits from what is left."""
    held = programs(stage)
    for rel in held:
        p = stage / rel
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p)
        else:
            p.unlink()
    strip_exec(stage)
    return {"held": held}


def program(stage: Path) -> dict[str, Any]:
    """Keep only the programs of a `release --program`, after the Mac's own checks."""
    keep: list[str] = []
    for rel in programs(stage):
        p = stage / rel
        macho = p.is_dir() or st.read_head(p, 8).startswith(MACHO)
        if macho and not WINDOWS and trusted_code(p):
            keep.append(rel)
    kept = {stage / rel for rel in keep}
    for rel, _size in st.walk_files(stage):
        p = stage / rel
        if p in kept or any(k in p.parents for k in kept):
            continue
        strip_exec(p)
    return {"kept_executable": keep}


def main() -> int:
    """Exit 0, or 3 when holding programs left nothing to release."""
    if len(sys.argv) != 3 or sys.argv[2] not in ("hold", "program"):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    stage = Path(sys.argv[1])
    if sys.argv[2] == "hold":
        out = hold(stage)
        for rel in out["held"]:
            print(f"  ⏸ kept in the VM (a program): {st.shown(rel)}", file=sys.stderr)
        print(json.dumps(out))
        return 3 if not st.walk_files(stage) else 0
    out = program(stage)
    for rel in out["kept_executable"]:
        print(f"  ✓ stays executable (signed and accepted by Gatekeeper): {st.shown(rel)}", file=sys.stderr)
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
