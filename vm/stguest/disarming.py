"""Rewriting media, subtitles and PDFs so nothing active survives."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any, Callable

from . import archives, filekinds, filetypes, settings, store, system

# ---------------------------------------------------------------- disarming

# Rebuilding a file keeps what you'd watch, hear or read and drops the places an exploit
# hides: fonts and other attachments in a video, metadata in a picture, scripts, launch
# actions and embedded files in a PDF, odd sections and control characters in subtitles.
# Detection only catches what someone has already seen; this works on attacks nobody has.
DISARM_VIDEO = {"mkv", "webm", "mp4", "m4v", "mov"}
DISARM_IMAGES = {"jpg", "jpeg", "png"}
DISARM_SUBS = {"srt", "vtt", "ass", "ssa"}
DISARM_PDF = {"pdf"}
DISARM_ALL = DISARM_VIDEO | DISARM_IMAGES | DISARM_SUBS | DISARM_PDF
DISARM_MKV = {"mkv", "webm"}
NOT_REBUILT_KINDS = ("video", "audio", "image", "doc", "macro")
DISARM_CATEGORIES = ("media", "docs")
SUB_MAX_LINE = 64 * 1024
ASS_SECTIONS = (b"[script info]", b"[v4+ styles]", b"[v4 styles]", b"[events]")  # no [fonts] or [graphics]
SUB_CONTROL = bytes(c for c in range(32) if c not in (9, 10, 13)) + b"\x7f"
PDF_BAD_ACTIONS = {
    "/JavaScript",
    "/Launch",
    "/SubmitForm",
    "/ImportData",
    "/GoToE",
    "/RichMediaExecute",
    "/Rendition",
    "/Sound",
    "/Movie",
}
PDF_EMBEDDED = {"/F", "/UF", "/DOS", "/Mac", "/Unix"}  # where a file specification keeps its files
PDF_BAD_KEYS = (
    "/AA",
    "/JS",
    "/OpenAction",
    "/XFA",
    "/EmbeddedFiles",
    "/JavaScript",
    "/RichMediaContent",
    "/OnInstantiate",  # a 3D model's script
)


def disarm_enabled(cfg: filekinds.Config, meta: dict[str, Any]) -> bool:
    """Return True if media and PDFs should be rebuilt; never for a checksum-verified download."""
    # A file the publisher's checksum vouches for must stay byte-for-byte what they published.
    return (
        cfg.get("DISARM_MEDIA", "yes").lower() in ("yes", "true", "1")
        and meta.get("category") in DISARM_CATEGORIES
        and not meta.get("sha256")
    )


def sanitize_subtitle(data: bytes, ext: str) -> bytes:
    """Subtitles rebuilt line by line: no control characters, no absurdly long lines, and
    for ASS/SSA only the script info, styles and events (embedded fonts and pictures go).
    Works on bytes so any 8-bit or UTF-8 text keeps its encoding; UTF-16 is converted and back.
    """
    utf16 = data.startswith((b"\xff\xfe", b"\xfe\xff"))
    if utf16:
        data = data.decode("utf-16", "replace").encode("utf-8")
    # Players break lines at a lone \r too, and tell ASS by its contents, whatever the extension.
    lines = [
        raw.translate(None, SUB_CONTROL)[:SUB_MAX_LINE]
        for raw in data.replace(b"\r\n", b"\n").replace(b"\r", b"\n").split(b"\n")
    ]
    heads = [line.replace(b"\xef\xbb\xbf", b"").strip().lower() for line in lines]
    is_ass = ext in ("ass", "ssa") or any(h.startswith(ASS_SECTIONS) for h in heads)
    out, keep = [], True
    for line, head in zip(lines, heads):
        # libass reads "[Fonts] anything" as [Fonts], so match how the line starts.
        if is_ass and head.startswith(b"["):
            keep = head.startswith(ASS_SECTIONS)
        if keep:
            out.append(line)
    result = b"\n".join(out)
    return result.decode("utf-8", "replace").encode("utf-16") if utf16 else result


MKV_SEGMENT, MKV_CLUSTER = 0x18538067, 0x1F43B675  # the whole film, and where its pictures and sound start
MKV_HEADER_MAX = 64 * 1024**2


def ebml_number(data: bytes, at: int, *, keep_marker: bool) -> tuple[int, int]:
    """(value, bytes used) of a Matroska element's id (marker kept) or size (marker dropped)."""
    first = data[at]  # IndexError past the end, ValueError on a zero byte: not Matroska
    length = 9 - first.bit_length() if first else 0
    raw = data[at : at + length]
    if not length or len(raw) != length:
        raise ValueError("not a Matroska number")
    value = int.from_bytes(raw, "big")
    return (value if keep_marker else value & ((1 << 7 * length) - 1)), length


def mkv_header_end(head: bytes) -> int:
    """Where the first cluster starts, found by walking the elements: its four bytes could
    also be planted in a subtitle's text. The end of head if it can't be followed.
    """
    at = 0
    try:
        while at < len(head):
            element, used = ebml_number(head, at, keep_marker=True)
            if element == MKV_CLUSTER:
                return at
            size, size_used = ebml_number(head, at + used, keep_marker=False)
            at += used + size_used + (0 if element == MKV_SEGMENT else size)
    except (IndexError, ValueError):
        pass
    return len(head)


def blank_track_fonts(target: Path) -> bool:
    """An ASS subtitle track inside an .mkv can carry its own [Fonts] section, which copying
    the track keeps. Rename the section in place, same length, so no player reads fonts from
    it. Only in the file's header: that's where players look, and the video isn't touched.
    """
    with open(target, "r+b") as fh:
        head = fh.read(MKV_HEADER_MAX)
        found = [m.start() for m in re.finditer(rb"(?i)\[(?:fonts|graphics)", head[: mkv_header_end(head)])]
        for at in found:
            fh.seek(at + 1)
            fh.write(b"x")
    return bool(found)


def ffmpeg_cmd(ext: str, src: Path, dest: Path) -> list[str]:
    """Return the ffmpeg command that rebuilds one media file without its attachments or metadata."""
    base = ["ffmpeg", "-nostdin", "-hide_banner", "-loglevel", "error", "-i", str(src)]
    if ext in DISARM_VIDEO:
        # Copy the picture, sound and subtitle streams as they are; leave out attachments
        # (fonts, which a player's font engine would parse) and data streams.
        return [
            *base,
            "-map",
            "0:v?",
            "-map",
            "0:a?",
            "-map",
            "0:s?",
            "-c",
            "copy",
            "-map_metadata",
            "0",
            "-max_muxing_queue_size",
            "9999",
            *(["-write_crc32", "0"] if ext in DISARM_MKV else []),  # blank_track_fonts edits the header
            "-y",
            str(dest),
        ]
    quality = ["-q:v", "2"] if ext in ("jpg", "jpeg") else []
    return [*base, "-map_metadata", "-1", "-frames:v", "1", "-update", "1", *quality, "-y", str(dest)]


class PdfScrubber:
    """Removes active content from a PDF's objects, counting what it took out."""

    def __init__(self, pikepdf: Any) -> None:
        """Use the given pikepdf module (imported lazily: it is only installed in the VM)."""
        self.pikepdf = pikepdf
        self.removed = 0
        self.containers = (pikepdf.Array, pikepdf.Dictionary, pikepdf.Stream)

    def direct_container(self, v: Any) -> bool:  # numbers come back as Python ints; shared objects get their own pass
        """Return True for a PDF dictionary or array stored inline (not a shared object)."""
        return isinstance(v, self.containers) and not v.is_indirect

    def scrub(self, o: Any) -> None:
        """Remove active content (JavaScript, actions, embedded files) from a PDF object and everything in it."""
        waiting = [o]  # a list, not recursion: a chain of any depth is followed to its end
        while waiting:
            o = waiting.pop()
            if isinstance(o, self.pikepdf.Array):
                waiting += [item for item in o if self.direct_container(item)]
            elif isinstance(o, (self.pikepdf.Dictionary, self.pikepdf.Stream)) and not self.strip(o):
                waiting += [o[k] for k in list(o.keys()) if self.direct_container(o[k])]

    def is_embedded_files(self, ef: Any) -> bool:
        """Return True for a file specification's /EF. Its /Type is optional, and a font or
        picture can happen to be named /EF, so go by what's in it.
        """
        return isinstance(ef, self.pikepdf.Dictionary) and set(ef.keys()) <= PDF_EMBEDDED

    def strip(self, o: Any) -> bool:
        """Remove a dictionary's active entries; True if it was a bad action, now emptied."""
        if str(o.get("/S", "")) in PDF_BAD_ACTIONS:
            for k in list(o.keys()):
                del o[k]
            self.removed += 1
            return True
        if "/EF" in o and self.is_embedded_files(o["/EF"]):
            for k in list(o["/EF"].keys()):
                if isinstance(o["/EF"][k], self.pikepdf.Stream):
                    o["/EF"][k].write(b"")
            del o["/EF"]
            self.removed += 1
        for k in PDF_BAD_KEYS:
            if k in o:
                del o[k]
                self.removed += 1
        if isinstance(o, self.pikepdf.Stream) and str(o.get("/Type", "")) == "/EmbeddedFile":
            o.write(b"")
            self.removed += 1
        return False


def cmd_disarm_pdf(args: argparse.Namespace, _cfg: filekinds.Config) -> int:
    """Runs as the torrent user, offline (see disarm): the PDF without scripts, automatic
    actions, launch/submit actions, embedded files or XFA forms.
    """
    import pikepdf  # only installed in the VM

    scrubber = PdfScrubber(pikepdf)
    with pikepdf.open(args.src) as pdf:
        for obj in pdf.objects:
            scrubber.scrub(obj)
        scrubber.scrub(pdf.trailer)
        pdf.save(args.dest)
    print(json.dumps({"removed": scrubber.removed}))
    return 0


def take_output(work_file: Path, target: Path) -> bool:
    """Put what an unprivileged step wrote in place of `target`. Copied through one checked
    descriptor into a file root creates, so nothing can be swapped in along the way.
    """
    tmp = None
    try:
        with store.open_nofollow(work_file) as src:
            info = os.fstat(src.fileno())
            if info.st_nlink != 1 or info.st_size == 0:
                return False
            fd, tmp = tempfile.mkstemp(prefix=".disarm-", dir=target.parent)
            with os.fdopen(fd, "wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
        os.chmod(tmp, 0o644)
        os.replace(tmp, target)
        return True
    except OSError:
        return False
    finally:
        if tmp and os.path.exists(tmp):
            os.unlink(tmp)


def replace_bytes(target: Path, data: bytes) -> None:
    """Replace a file's contents atomically."""
    fd, tmp = tempfile.mkstemp(prefix=".disarm-", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, 0o644)
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def not_rebuilt(d: Path) -> list[dict[str, Any]]:
    """Say which films, sound, pictures and books are still exactly as the torrent had them."""
    exts = sorted(
        ext
        for ext in (filekinds.ext_of(rel) for rel, size in store.walk_files(d / "files") if size > 0)
        if ext not in DISARM_ALL and (filekinds.kind_of(ext) in NOT_REBUILT_KINDS or ext in ("sub", "idx", "sup"))
    )
    if not exts:
        return []
    kinds = ", ".join(f".{e}" for e in dict.fromkeys(exts))
    msg = f"{len(exts)} file(s) of kinds that can't be rebuilt are as the torrent had them, only scanned: {kinds}"
    return [filekinds.finding(settings.INFO, "", msg)]


def removed_count(stdout: str) -> int:
    """How many active entries disarm-pdf says it took out."""
    try:
        return max(0, int(json.loads(stdout.strip().splitlines()[-1])["removed"]))
    except (ValueError, KeyError, TypeError, IndexError):
        return 0


def rebuild_one(d: Path, src: Path, rel: str, dest: Path) -> tuple[dict[str, Any] | None, int]:
    """Rebuild one video, picture or PDF through dest: (what went wrong, active entries removed)."""
    ext = filekinds.ext_of(rel)
    cmd = (
        ["/usr/bin/python3", "-I", str(settings.AGENT), "disarm-pdf", str(src), str(dest)]
        if ext in DISARM_PDF
        else ffmpeg_cmd(ext, src, dest)
    )
    res = system.run_step(
        cmd,
        system.step_unit("disarm", d.name),
        "RuntimeMaxSec=10800",
        *system.offline_sandbox("1G", dest.parent),
        capture_output=True,
        text=True,
        errors="replace",
    )
    done = res.returncode == 0 and take_output(dest, src)
    dest.unlink(missing_ok=True)
    if not done:
        why = (res.stderr.strip().splitlines() or [f"exit code {res.returncode}"])[-1][:200]
        msg = f"couldn't be rebuilt to strip anything hidden in it ({why}); this is the original"
        return filekinds.finding(settings.WARN, rel, msg), 0
    if ext in DISARM_MKV:
        blank_track_fonts(src)
    return None, removed_count(res.stdout) if ext in DISARM_PDF else 0


def disarm(d: Path, on_progress: Callable[[str], object] = lambda _msg: None) -> list[dict[str, Any]]:
    """Rebuild the download's videos, pictures, subtitles and PDFs in place (files/ is
    root's by now). ffmpeg and pikepdf parse hostile files, so they run as the torrent
    user with no network, writing only to a scratch folder.
    """
    targets = [
        (rel, size) for rel, size in store.walk_files(d / "files") if filekinds.ext_of(rel) in DISARM_ALL and size > 0
    ]
    out: list[dict[str, Any]] = not_rebuilt(d)
    if not targets:
        return out
    rebuilt = removed = 0
    work = d / "disarm"
    shutil.rmtree(work, ignore_errors=True)
    # Safe as root: d is root-owned and disarm/ was just removed, so nothing can be planted here.
    system.run(["install", "-d", "-m", "700", "-o", settings.TORRENT_USER, "-g", settings.TORRENT_USER, str(work)])
    try:
        for n, (rel, size) in enumerate(targets, 1):
            on_progress(f"Rebuilding media files ({n} of {len(targets)})")
            src, ext = d / "files" / rel, filekinds.ext_of(rel)
            try:
                if ext in DISARM_SUBS:
                    with store.open_nofollow(src) as fh:
                        replace_bytes(src, sanitize_subtitle(fh.read(), ext))
                    rebuilt += 1
                    continue
                check = filetypes.EXPECTED_MAGIC.get(ext)
                if check and not check(store.read_head(src)):
                    continue  # not really that kind of file: sniff() reports it
            except OSError as e:
                out.append(
                    filekinds.finding(settings.WARN, rel, f"couldn't be rebuilt ({e.strerror}); this is the original")
                )
                continue
            if shutil.disk_usage(settings.QUARANTINE).free < size * 1.05 + archives.DISK_RESERVE:
                out.append(
                    filekinds.finding(
                        settings.WARN, rel, "not enough space in the VM to rebuild it; this is the original"
                    )
                )
                continue
            problem, count = rebuild_one(d, src, rel, work / f"{n}.{ext}")
            removed += count
            if problem:
                out.append(problem)
            else:
                rebuilt += 1
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if removed:
        msg = f"took {removed} script(s), automatic action(s) or embedded file(s) out of the PDFs"
        out.append(filekinds.finding(settings.INFO, "", msg))
    if rebuilt:
        out.append(
            filekinds.finding(
                settings.INFO,
                "",
                f"rebuilt {rebuilt} video/picture/subtitle/PDF file(s) to strip anything hidden "
                "in them, so they're no longer byte-identical to the torrent's (DISARM_MEDIA=no "
                "keeps the originals)",
            )
        )
    return out
