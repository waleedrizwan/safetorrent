r"""Unpack the tar stream the VM sends into an empty staging folder on the Mac.

    guest send <id> | sandbox-exec -f receive.sb -D STAGE=<stage> \
        /usr/bin/python3 -I receive.py <stage> <manifest.json>

The VM is untrusted, so the stream is too. Only regular files and folders are
accepted; absolute paths, "..", links, devices, FIFOs and names with control
characters are refused, as is anything bigger in total than what was scanned (the
manifest's sizes). Every file and folder is created relative to the stage's own file
descriptor, never following a symlink, and never overwriting. receive.sb also denies
writes anywhere outside the stage, so even a bug here can't write elsewhere.

Exits 0 when everything was received; otherwise prints why and exits 1, leaving the
caller to delete the stage. Runs on macOS's own Python 3.9: tarfile's extraction
filters don't exist there, so each member is checked by hand.
"""

import contextlib
import json
import os
import sys
import tarfile
from typing import IO, Any

CONTROL = {chr(c) for c in range(32)} | {chr(c) for c in range(0x7F, 0xA0)}  # C0, DEL and C1
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
# The size limit comes from the VM's own manifest, so it's checked against the Mac too:
# a compromised VM must not be able to fill the disk (often the startup disk) or its
# file table, even for the moment before the partial copy is deleted.
MAX_ENTRIES = 200_000
SPARE_BYTES = 2 * 1024**3


class Refused(Exception):
    """The stream broke a rule, so nothing from it is kept."""


def scanned_total(path: str) -> int:
    """Return the total size the VM scanned, from its sizes file; the copy can't exceed it."""
    try:
        with open(path, "rb") as fh:
            data = json.loads(fh.read().decode())
        return sum(int(v[0]) for v in data.values())
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError) as e:
        raise Refused(f"the record of what was scanned can't be read ({e})") from None


def parts_of(name: str) -> list[str]:
    """Split a tar member name into safe path parts, refusing anything that could escape."""
    if not isinstance(name, str) or name.startswith("/"):
        raise Refused(f"absolute path: {name!r}")
    if any(c in CONTROL for c in name):
        raise Refused(f"name with control characters: {name!r}")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if ".." in parts:
        raise Refused(f"path leading out of the folder: {name!r}")
    return parts


def open_dir(stage_fd: int, parts: list[Any]) -> int:
    """The folder at parts under the stage, created if needed; never through a symlink."""
    fd = os.dup(stage_fd)
    try:
        for p in parts:
            with contextlib.suppress(FileExistsError):
                os.mkdir(p, 0o755, dir_fd=fd)
            nxt = os.open(p, DIR_FLAGS, dir_fd=fd)  # fails on a symlink or a file
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise


def write_file(stage_fd: int, parts: list[str], src: IO[bytes], member: tarfile.TarInfo) -> None:
    """Write one regular file from the stream, never following a link or overwriting."""
    size, mode, mtime = member.size, member.mode, member.mtime
    parent = open_dir(stage_fd, parts[:-1])
    try:
        fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(fd, "wb") as out:
        written = 0
        for chunk in iter(lambda: src.read(1 << 20), b""):
            written += len(chunk)
            if written > size:
                raise Refused("a file was longer than its header said")
            out.write(chunk)
        if written != size:
            raise Refused("the stream ended in the middle of a file")
        # Plain permissions only: no setuid/setgid/sticky, nothing others can change.
        os.fchmod(out.fileno(), 0o755 if mode & 0o100 else 0o644)
        if os.utime in os.supports_fd:
            os.utime(out.fileno(), (mtime, mtime))


def check_space(stage_fd: int, limit: int) -> None:
    """Refuse the copy unless the Mac's disk has room for it plus SPARE_BYTES to spare."""
    fs = os.fstatvfs(stage_fd)
    free = fs.f_bavail * fs.f_frsize
    if limit + SPARE_BYTES > free:
        raise Refused(
            f"not enough free space: it needs {limit // 1024**2:,} MB plus "
            f"{SPARE_BYTES // 1024**3} GB spare, and {free // 1024**2:,} MB is free"
        )


def receive(stage: str, limit: int, stream: IO[bytes]) -> None:
    """Unpack the tar stream into the empty staging folder, enforcing the size limit."""
    stage_fd = os.open(stage, DIR_FLAGS)
    try:
        if os.listdir(stage_fd):
            raise Refused("the staging folder isn't empty")
        check_space(stage_fd, limit)
        total = entries = 0
        with tarfile.open(fileobj=stream, mode="r|") as tar:
            for m in tar:
                entries += 1
                if entries > MAX_ENTRIES:
                    raise Refused(f"more than {MAX_ENTRIES:,} files and folders")
                parts = parts_of(m.name)
                if m.isdir():
                    if parts:
                        os.close(open_dir(stage_fd, parts))
                    continue
                if not m.isreg() or not parts:
                    raise Refused(f"symlinks or special files aren't allowed: {m.name!r}")
                total += m.size
                if total > limit:
                    raise Refused("the VM sent more than was scanned")
                src = tar.extractfile(m)
                if src is None:
                    raise Refused(f"unreadable member: {m.name!r}")
                write_file(stage_fd, parts, src, m)
    except (tarfile.TarError, OSError, UnicodeError) as e:
        raise Refused(f"the copy from the VM is damaged or unsafe ({e})") from None
    finally:
        os.close(stage_fd)


def main() -> int:
    """Command-line entry point; exit status 1 means the copy was refused."""
    if len(sys.argv) != 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    try:
        receive(sys.argv[1], scanned_total(sys.argv[2]), sys.stdin.buffer)
    except Refused as e:
        print("refused the copy from the VM: " + "".join("?" if c in CONTROL else c for c in str(e)), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
