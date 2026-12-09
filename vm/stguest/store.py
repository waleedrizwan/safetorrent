"""The config file, each download's folder and meta.json, and safe file access."""

from __future__ import annotations

import hashlib
import json
import os
import pwd
import re
import stat
import tempfile
from pathlib import Path
from typing import IO, Any

from . import display, settings


def config_value(raw: str) -> str:
    """The value in KEY=value. Same rule in the CLI, the app and the VM: a quoted
    value runs to its closing quote; otherwise a comment starts at " #".
    """
    v = raw.strip()
    if v[:1] in ("'", '"'):
        return v[1:].split(v[0], 1)[0]
    return v.split(" #", 1)[0].strip()


def load_config() -> dict[str, Any]:
    """Return the config merged over DEFAULTS; secrets in the file are ignored."""
    cfg = dict(settings.DEFAULTS)
    path = settings.CONFIG_DIR / "config"
    if path.exists():
        for raw in path.read_text().splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            if key.strip() not in settings.SECRET_KEYS:
                cfg[key.strip()] = config_value(value)
    return cfg


def inbox() -> Path:
    """Return the folder the Mac copies .torrent files into."""
    user = os.environ.get("SUDO_USER")
    return Path(pwd.getpwnam(user).pw_dir if user else "/root") / "st-in"


def item_dir(item_id: str) -> Path:
    """Return the quarantine folder for a download id (or unique id prefix); exits if unknown."""
    if not re.fullmatch(r"[0-9a-f]{6,40}", item_id):
        display.die(f"not a valid download id: {item_id}")
    matches = sorted(settings.QUARANTINE.glob(item_id + "*"))
    if not matches:
        display.die(f"no download with id {item_id} (see `safetorrent list`)")
    if len(matches) > 1:
        display.die(f"id {item_id} is ambiguous")
    return matches[0]


def load_meta(d: Path) -> dict[str, Any]:
    """Read a download's meta.json."""
    meta: dict[str, Any] = json.loads((d / "meta.json").read_text())
    return meta


def save_meta(d: Path, meta: dict[str, Any]) -> None:
    """Write a download's meta.json atomically."""
    # A unique temp name: a background job and a status refresh may save at the same moment.
    fd, tmp = tempfile.mkstemp(prefix=".meta-", suffix=".tmp", dir=d)
    with os.fdopen(fd, "w") as fh:
        json.dump(meta, fh, indent=2)
    os.chmod(tmp, 0o644)
    os.replace(tmp, d / "meta.json")


def walk_files(root: Path) -> list[tuple[str, int]]:
    """Return (relative path, size) for every regular file under root, without following links."""
    out = []
    for dirpath, _dirs, names in os.walk(root):
        for n in names:
            p = Path(dirpath) / n
            if p.is_symlink() or not p.is_file():
                continue
            out.append((str(p.relative_to(root)), p.stat().st_size))
    return sorted(out)


def special_entries(root: Path) -> list[str]:
    """Symlinks, FIFOs, sockets and devices: walk_files skips them, so nothing scans
    them, and they must never reach the Mac.
    """
    out = []
    for dirpath, dirs, names in os.walk(root):  # doesn't follow links to folders
        for n in dirs + names:
            p = Path(dirpath) / n
            mode = p.lstat().st_mode
            if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                out.append(str(p.relative_to(root)))
    return sorted(out)


def open_nofollow(path: Path) -> IO[bytes]:
    """Open a file the torrent user can write to, refusing symlinks, FIFOs and devices."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError(f"not a regular file: {path}")
    return os.fdopen(fd, "rb")


def read_head(path: Path, n: int = 1024) -> bytes:
    """Return the first n bytes of a file, refusing links and special files."""
    with open_nofollow(path) as fh:
        return fh.read(n)


_HASHES: dict[tuple[Any, ...], str] = {}  # VirusTotal, the checksum and the manifest each hash the same files


def sha256_file(path: Path) -> str:
    """Return a file's SHA-256, cached by its inode and change times."""
    with open_nofollow(path) as fh:
        st_ = os.fstat(fh.fileno())
        key = (st_.st_dev, st_.st_ino, st_.st_size, st_.st_mtime_ns, st_.st_ctime_ns)
        if key not in _HASHES:
            h = hashlib.sha256()
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
            _HASHES[key] = h.hexdigest()
        return _HASHES[key]
