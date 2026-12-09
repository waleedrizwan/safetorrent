"""Rewriting media, subtitles and PDFs so nothing active survives."""

from __future__ import annotations

import argparse
import json
import os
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
DISARM_CATEGORIES = ("media", "docs")
SUB_MAX_LINE = 64 * 1024
ASS_SECTIONS = {b"[script info]", b"[v4+ styles]", b"[v4 styles]", b"[events]"}  # no [fonts] or [graphics]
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
    out, section = [], None
    for raw in data.split(b"\n"):
        line = raw.rstrip(b"\r").translate(None, SUB_CONTROL)[:SUB_MAX_LINE]
        if ext in ("ass", "ssa"):
            head = line.strip().lower()
            if head.startswith(b"[") and head.endswith(b"]"):
                section = head
            if section is not None and section not in ASS_SECTIONS:
                continue
        out.append(line)
    result = b"\n".join(out)
    return result.decode("utf-8", "replace").encode("utf-16") if utf16 else result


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

    def scrub(self, o: Any, depth: int = 0) -> None:
        """Remove active content (JavaScript, actions, embedded files) from a PDF object, recursively."""
        if depth > 64:
            return
        if isinstance(o, self.pikepdf.Array):
            for item in o:
                if self.direct_container(item):
                    self.scrub(item, depth + 1)
            return
        if not isinstance(o, (self.pikepdf.Dictionary, self.pikepdf.Stream)):
            return
        if self.strip(o):
            return
        for k in list(o.keys()):
            v = o[k]
            if self.direct_container(v):
                self.scrub(v, depth + 1)

    def strip(self, o: Any) -> bool:
        """Remove a dictionary's active entries; True if it was a bad action, now emptied."""
        if str(o.get("/S", "")) in PDF_BAD_ACTIONS:
            for k in list(o.keys()):
                del o[k]
            self.removed += 1
            return True
        for k in ("/AA", "/JS", "/OpenAction", "/XFA", "/EmbeddedFiles", "/JavaScript", "/RichMediaContent"):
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


def disarm(d: Path, on_progress: Callable[[str], object] = lambda _msg: None) -> list[dict[str, Any]]:
    """Rebuild the download's videos, pictures, subtitles and PDFs in place (files/ is
    root's by now). ffmpeg and pikepdf parse hostile files, so they run as the torrent
    user with no network, writing only to a scratch folder.
    """
    targets = [
        (rel, size) for rel, size in store.walk_files(d / "files") if filekinds.ext_of(rel) in DISARM_ALL and size > 0
    ]
    if not targets:
        return []
    out: list[dict[str, Any]] = []
    rebuilt = 0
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
            dest = work / f"{n}.{ext}"
            cmd = (
                ["/usr/bin/python3", "-I", str(settings.AGENT), "disarm-pdf", str(src), str(dest)]
                if ext in DISARM_PDF
                else ffmpeg_cmd(ext, src, dest)
            )
            res = system.run_step(
                cmd,
                system.step_unit("disarm", d.name),
                "RuntimeMaxSec=10800",
                *system.offline_sandbox("1G", work),
                capture_output=True,
                text=True,
                errors="replace",
            )
            if res.returncode == 0 and take_output(dest, src):
                rebuilt += 1
            else:
                why = (res.stderr.strip().splitlines() or [f"exit code {res.returncode}"])[-1][:200]
                out.append(
                    filekinds.finding(
                        settings.WARN,
                        rel,
                        f"couldn't be rebuilt to strip anything hidden in it ({why}); this is the original",
                    )
                )
            dest.unlink(missing_ok=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)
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
