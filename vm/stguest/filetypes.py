"""Real file types from a file's first bytes (magic numbers)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from . import filekinds, settings, store

# ---------------------------------------------------------------- content sniffing

EXEC_MAGIC = [
    (b"MZ", "Windows program"),
    (b"\x7fELF", "Linux program"),
    (b"\xcf\xfa\xed\xfe", "macOS program"),
    (b"\xce\xfa\xed\xfe", "macOS program"),
    (b"\xfe\xed\xfa\xce", "macOS program"),
    (b"\xfe\xed\xfa\xcf", "macOS program"),
    (b"\xca\xfe\xba\xbe", "macOS/Java program"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "Windows shortcut"),
]


def _ftyp(h: bytes) -> bool:
    return h[4:8] in (b"ftyp", b"moov", b"mdat", b"free", b"wide", b"skip", b"pnot")


def _mp3(h: bytes) -> bool:
    return h[:3] == b"ID3" or (len(h) > 1 and h[0] == 0xFF and h[1] & 0xE0 == 0xE0)


def _zip(h: bytes) -> bool:
    return h[:2] == b"PK"


EXPECTED_MAGIC: dict[str, Callable[[bytes], bool]] = {
    "mkv": lambda h: h[:4] == b"\x1a\x45\xdf\xa3",
    "webm": lambda h: h[:4] == b"\x1a\x45\xdf\xa3",
    "mp4": _ftyp,
    "m4v": _ftyp,
    "mov": _ftyp,
    "m4a": _ftyp,
    "3gp": _ftyp,
    "avi": lambda h: h[:4] == b"RIFF" and h[8:12] == b"AVI ",
    "wav": lambda h: h[:4] == b"RIFF" and h[8:12] == b"WAVE",
    "mp3": _mp3,
    "flac": lambda h: h[:4] == b"fLaC" or h[:3] == b"ID3",
    "ogg": lambda h: h[:4] == b"OggS",
    "oga": lambda h: h[:4] == b"OggS",
    "opus": lambda h: h[:4] == b"OggS",
    "wmv": lambda h: h[:4] == b"\x30\x26\xb2\x75",
    "wma": lambda h: h[:4] == b"\x30\x26\xb2\x75",
    "flv": lambda h: h[:3] == b"FLV",
    "ts": lambda h: h[:1] == b"\x47",
    "m2ts": lambda h: h[4:5] == b"\x47",
    "mpg": lambda h: h[:3] == b"\x00\x00\x01",
    "mpeg": lambda h: h[:3] == b"\x00\x00\x01",
    "pdf": lambda h: b"%PDF" in h[:1024],
    "epub": _zip,
    "cbz": _zip,
    "docx": _zip,
    "xlsx": _zip,
    "pptx": _zip,
    "zip": _zip,
    "rar": lambda h: h[:4] == b"Rar!",
    "cbr": lambda h: h[:4] == b"Rar!",
    "7z": lambda h: h[:6] == b"7z\xbc\xaf\x27\x1c",
    "jpg": lambda h: h[:3] == b"\xff\xd8\xff",
    "jpeg": lambda h: h[:3] == b"\xff\xd8\xff",
    "png": lambda h: h[:8] == b"\x89PNG\r\n\x1a\n",
    "gif": lambda h: h[:4] == b"GIF8",
}


def sniff(path: str, head: bytes, category: str = "software") -> list[dict[str, Any]]:
    """Compare a file's real contents with what its extension claims."""
    if not head:
        return []
    ext = filekinds.ext_of(path)
    kind = filekinds.kind_of(ext)
    program = next((desc for magic, desc in EXEC_MAGIC if head.startswith(magic)), None)
    if program and kind in ("other", "junk") and category in ("media", "docs"):
        # No extension, or one we don't know: in software, extensionless programs are
        # normal; in a movie or a book they're not.
        named = f"disguised as .{ext}" if ext else "with no file extension"
        return [filekinds.finding(settings.DANGER, path, f"is really a {program} {named}")]
    if kind in ("video", "audio", "image", "doc", "sidecar", "macro", "web"):
        if program:
            return [filekinds.finding(settings.DANGER, path, f"is really a {program} disguised as .{ext}")]
        if kind in filekinds.MEDIA_KINDS and head.startswith(b"#!"):
            return [filekinds.finding(settings.DANGER, path, f"is really a script disguised as .{ext}")]
    check = EXPECTED_MAGIC.get(ext)
    if check and not check(head):
        return [filekinds.finding(settings.WARN, path, f"doesn't look like a real .{ext} file")]
    return []


def packed_programs(d: Path) -> list[dict[str, Any]]:
    """Programs squeezed with UPX: it hides their code from virus scanners until they run,
    which is why malware uses it. Its marker sits near the start of the file.
    """
    out = []
    for sub in ("files", "extracted"):
        root = d / sub
        for rel, _size in store.walk_files(root) if root.exists() else []:
            head = store.read_head(root / rel, 4096)
            if head.startswith(tuple(m for m, _ in EXEC_MAGIC)) and (b"UPX!" in head or b"UPX0\x00" in head):
                out.append(
                    filekinds.finding(
                        settings.WARN,
                        rel,
                        "program packed with UPX, which hides its code from virus scanners "
                        "(common in malware, rare in legitimate software)",
                    )
                )
    return out
