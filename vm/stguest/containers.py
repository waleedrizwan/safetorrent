"""Archives and disk images recognised by what they contain, whatever they're called.

macOS opens a disk image by its contents: a raw ISO named .cdr or .toast mounts like a
.dmg. Going by the extension alone left those unopened and unmentioned, programs and all.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from . import filekinds, filetypes, settings, store

HEAD_BYTES = 38 * 1024  # far enough in for an ISO volume descriptor, raw (2352-byte) sectors included

ARCHIVE_MAGIC = (
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"PK\x07\x08",
    b"7z\xbc\xaf\x27\x1c",
    b"Rar!\x1a\x07",
    b"\x1f\x8b\x08",  # gzip
    b"\xfd7zXZ\x00",
    b"\x28\xb5\x2f\xfd",  # zstd
    b"LZIP",
    b"MSCF",  # cab
    b"xar!",
    b"AA01",  # Apple Archive, plain and compressed
    b"YAA1",
    b"pbz",
    b"070701",  # cpio
    b"070702",
    b"070707",
)
BZIP2 = re.compile(rb"BZh[1-9](?:1AY&SY|\x17rE8P\x90)")
# (offset, bytes): what sits at a fixed place in a disk image.
IMAGE_MAGIC = (
    (0, b"encrcdsa"),  # encrypted .dmg
    (0, b"cdsaencr"),
    (0, b"sprs"),  # sparse image
    (0, b"ER\x02\x00"),  # Apple partition map
    (32, b"NXSB"),  # APFS
    (512, b"EFI PART"),
    (4096, b"EFI PART"),
    (1024, b"H+\x00\x04"),  # HFS+
    (1024, b"HX\x00\x05"),
    (32769, b"CD001"),  # ISO 9660
    (32769, b"BEA01"),  # UDF
    (37649, b"CD001"),  # ISO 9660 in raw 2352-byte sectors
)

# Documents that are zip files inside. They open in their own app, not as an archive.
ZIP_DOCUMENTS = {"epub", "docx", "xlsx", "pptx", "odt", "ods", "odp", "docm", "dotm", "xlsm", "xltm", "xlam"} | {
    "pptm",
    "potm",
    "ppsm",
    "ppsx",
    "potx",
    "dotx",
    "xltx",
    "vsdx",
    "odg",
    "ibooks",
    "pages",
    "numbers",
    "key",
}
MISMATCH_KINDS = ("video", "audio", "image", "sidecar", "web", "junk")


def _is_mbr(head: bytes) -> bool:
    """Return True for a partitioned disk: the boot signature and four sane partition entries."""
    if len(head) < 512 or head[510:512] != b"\x55\xaa":
        return False
    entries = [head[446 + 16 * i : 462 + 16 * i] for i in range(4)]
    return all(e[0] in (0, 0x80) for e in entries) and any(e[4] for e in entries)


def head_kind(head: bytes) -> str | None:
    """Return "archive", "image" or None for a file starting with these bytes."""
    if any(head[at : at + len(magic)] == magic for at, magic in IMAGE_MAGIC) or _is_mbr(head):
        return "image"
    if head.startswith(ARCHIVE_MAGIC) or BZIP2.match(head) or head[257:262] == b"ustar":
        return "archive"
    return None


def container_kind(path: Path) -> str | None:
    """Return "archive", "image" or None for a file, from its contents."""
    with store.open_nofollow(path) as fh:
        found = head_kind(fh.read(HEAD_BYTES))
        size = fh.seek(0, os.SEEK_END)
        if size >= 512:
            fh.seek(size - 512)
            if fh.read(4) == b"koly":  # a .dmg keeps its marker at the end
                return "image"
    return found


def hides_a_container(rel: str, path: Path) -> str | None:
    """The kind of container a file is, if its name doesn't already say it holds other files."""
    ext = filekinds.ext_of(rel)
    if filekinds.kind_of(ext) in ("archive", "exec"):
        return None
    found = container_kind(path)
    if found == "archive" and ext in ZIP_DOCUMENTS and store.read_head(path, 2) == b"PK":
        return None
    return None if found == "image" and ext in filekinds.UNPACKABLE_IMAGES else found


def complete_zip(path: Path) -> bool:
    """Return True if a file ends the way a whole zip does (only a split zip's last part does)."""
    with store.open_nofollow(path) as fh:
        size = fh.seek(0, os.SEEK_END)
        fh.seek(max(0, size - 66000))
        return b"PK\x05\x06" in fh.read()


def content_findings(rel: str, path: Path, category: str) -> list[dict[str, Any]]:
    """What only shows on reading more than a file's first bytes."""
    return disguise_findings(rel, path, category) + filetypes.link_findings(rel, path)


def disguise_findings(rel: str, path: Path, category: str) -> list[dict[str, Any]]:
    """Flag a container posing as something else, or simply out of place in a film or a book."""
    found = hides_a_container(rel, path)
    if not found:
        return []
    what = "a disk image" if found == "image" else "an archive"
    ext = filekinds.ext_of(rel)
    if filekinds.kind_of(ext) in MISMATCH_KINDS:
        return [filekinds.finding(settings.WARN, rel, f"is really {what} named .{ext}")]
    if category in ("media", "docs") and ext not in ("cbz", "cbr"):
        named = f"named .{ext}" if ext else "with no file extension"
        return [filekinds.finding(settings.WARN, rel, f"is {what} {named}, unusual in a {category} torrent")]
    return []
