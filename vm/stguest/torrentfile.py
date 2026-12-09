"""Reading .torrent files (bencode) without trusting them."""

from __future__ import annotations

import hashlib
from typing import Any

# ---------------------------------------------------------------- torrents


class _Bdecoder:
    def __init__(self, data: bytes) -> None:
        self.d = data
        self.i = 0
        self.info_span: tuple[int, int] | None = None

    def parse(self, depth: int = 0) -> Any:
        """Decode the next bencoded value."""
        if depth > 64:
            raise ValueError("nested too deeply")
        c = self.d[self.i : self.i + 1]
        if c == b"i":
            end = self.d.index(b"e", self.i)
            value = int(self.d[self.i + 1 : end])
            self.i = end + 1
            return value
        if c == b"l":
            self.i += 1
            items = []
            while self.d[self.i : self.i + 1] != b"e":
                items.append(self.parse(depth + 1))
            self.i += 1
            return items
        if c == b"d":
            self.i += 1
            obj = {}
            while self.d[self.i : self.i + 1] != b"e":
                key = self.parse(depth + 1)
                start = self.i
                obj[key] = self.parse(depth + 1)
                if depth == 0 and key == b"info":
                    self.info_span = (start, self.i)
            self.i += 1
            return obj
        if c.isdigit():
            colon = self.d.index(b":", self.i)
            start = colon + 1
            self.i = start + int(self.d[self.i : colon])
            if self.i > len(self.d):
                raise ValueError("truncated torrent file")
            return self.d[start : self.i]
        raise ValueError(f"invalid torrent data at byte {self.i}")


def _text(b: object) -> str:
    """Return a bencoded byte string as text, replacing undecodable bytes."""
    return b.decode("utf-8", "replace") if isinstance(b, bytes) else str(b)


def parse_torrent(data: bytes) -> dict[str, Any]:
    """Parse a .torrent's metadata: name, infohash, files and total size."""
    dec = _Bdecoder(data)
    try:
        meta = dec.parse()
    except (ValueError, IndexError, TypeError) as e:  # TypeError: a list used as a dict key
        raise ValueError(f"not a valid .torrent file ({e})") from None
    if not isinstance(meta, dict) or not isinstance(meta.get(b"info"), dict) or dec.info_span is None:
        raise ValueError("not a valid .torrent file (no info section)")
    info = meta[b"info"]
    if b"pieces" not in info:
        raise ValueError("BitTorrent v2-only torrents aren't supported by the downloader")
    try:
        name = _text(info.get(b"name.utf-8", info.get(b"name", b"unnamed")))
        files: list[tuple[str, int]] = []
        if b"files" in info:
            for f in info[b"files"]:
                if b"p" in f.get(b"attr", b"") or b"l" in f.get(b"attr", b""):
                    continue  # BEP 47 padding file or symlink: no data of its own
                parts = f.get(b"path.utf-8", f.get(b"path", []))
                files.append(("/".join([name] + [_text(p) for p in parts]), int(f[b"length"])))
        else:
            files.append((name, int(info[b"length"])))
    except (AttributeError, KeyError, TypeError, ValueError):
        raise ValueError("not a valid .torrent file (its file list is malformed)") from None
    if any(size < 0 for _, size in files):
        raise ValueError("not a valid .torrent file (negative file size)")
    start, end = dec.info_span
    return {
        "name": name,
        "infohash": hashlib.sha1(data[start:end], usedforsecurity=False).hexdigest(),
        "files": files,
        "total": sum(s for _, s in files),
        "private": bool(info.get(b"private")),
    }
