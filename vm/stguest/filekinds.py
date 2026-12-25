"""What kind of file a name is, and the name-based rules for a download's files."""

from __future__ import annotations

import re
from typing import Any, Callable

from . import display, settings

# ---------------------------------------------------------------- file kinds

VIDEO = {"mkv", "mp4", "m4v", "avi", "mov", "wmv", "mpg", "mpeg", "ts", "m2ts", "webm", "flv", "3gp", "vob", "ogv"}
AUDIO = {"mp3", "flac", "aac", "m4a", "ogg", "oga", "opus", "wav", "alac", "ape", "wma", "aiff", "dsf", "m4b", "mka"}
IMAGE = {"jpg", "jpeg", "png", "gif", "bmp", "webp", "tif", "tiff", "heic"}
SIDECAR = {
    "srt",
    "ass",
    "ssa",
    "sub",
    "idx",
    "vtt",
    "sup",
    "nfo",
    "txt",
    "sfv",
    "md5",
    "sha1",
    "sha256",
    "cue",
    "log",
    "m3u",
    "m3u8",
    "xml",
    "json",
}
DOCS = {
    "pdf",
    "epub",
    "mobi",
    "azw",
    "azw3",
    "djvu",
    "cbz",
    "cbr",
    "fb2",
    "docx",
    "xlsx",
    "pptx",
    "odt",
    "ods",
    "odp",
    "rtf",
    "md",
}
MACRO_DOCS = {"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppsm", "doc", "xls", "ppt"}
# aar/yaa (Apple Archive), xip, cpio/cpgz and pax open with a double-click on a Mac.
ARCHIVES = {
    "zip",
    "rar",
    "7z",
    "tar",
    "gz",
    "tgz",
    "bz2",
    "tbz2",
    "xz",
    "txz",
    "zst",
    "lz",
    "lzma",
    "cab",
    "arj",
    "aar",
    "yaa",
    "xip",
    "cpio",
    "cpgz",
    "pax",
    "tbz",
    "taz",
    "tlz",
    "tzst",
    "zipx",
    "z",
    "lzh",
    "lha",
}
# More images than these mount on a Mac (.cdr, .toast...): containers.py knows them by content.
DISK_IMAGES = {"iso", "img", "bin"}
UNPACKABLE_IMAGES = {"iso", "img", "dmg"}  # 7z opens these, so their contents get scanned
# .mobileconfig installs a configuration profile: a root certificate, a VPN, device management.
ALWAYS_DANGER = {
    "lnk",
    "scr",
    "pif",
    "hta",
    "vbe",
    "jse",
    "wsf",
    "wsh",
    "cpl",
    "terminal",
    "settingcontent-ms",
    "appref-ms",
    "mobileconfig",
}
EXEC = ALWAYS_DANGER | set(
    "exe msi msp msix appx dll sys com bat cmd ps1 psm1 vbs js reg jar msc chm gadget application "  # Windows
    "dmg pkg mpkg app command tool workflow scpt scptd applescript kext dylib bundle plugin prefpane "
    "saver osax xpc action fileloc shortcut framework appex qlgenerator mdimporter sparseimage sparsebundle "  # macOS
    "sh bash zsh csh tcsh ksh fish run appimage deb rpm so py pyw pyc pl rb desktop apk jnlp".split()  # Linux/other
)
JUNK = {"url", "website", "webloc", "inetloc", "afploc", "ftploc", "vncloc", "mailloc", "newsloc", "atloc"}
# What Windows runs, installs, mounts or hands to a handler that can run code, beyond
# EXEC. Only the host side uses this, when it is Windows (the VM's verdicts don't).
WINDOWS_RUNNABLE = {
    "ocx",
    "drv",
    "psd1",
    "ps1xml",
    "wsc",
    "sct",
    "ins",
    "isp",
    "inf",
    "scf",
    "msh",
    "mst",
    "xll",
    "xbap",
    "diagcab",
    "appxbundle",
    "msixbundle",
    "appinstaller",
    "library-ms",
    "searchconnector-ms",
    "vhd",
    "vhdx",
    "url",
    "website",
    "cab",
    "mde",
    "ade",
    "adp",
    "msu",
}
WEB = {"html", "htm", "shtml", "xhtml", "mht", "mhtml", "svg"}  # open in a browser, where they can run scripts
MEDIA_KINDS = {"video", "audio", "image"}

QUALITY_RE = re.compile(r"(?i)(2160p|1080p|720p|\b4k\b|uhd|blu-?ray|bdrip|web-?dl|webrip|remux)")
EPISODE_RE = re.compile(r"(?i)\bS\d{1,2}E\d{1,3}\b")
FULL_VIDEO = 100 * 1024**2  # a real film or episode, not a sample or a trailer
BIDI_RE = re.compile("[\u200e\u200f\u202a-\u202e\u2066-\u2069]")
SPLIT_PART_RE = re.compile(r"^(r\d\d|z\d\d|\d{3})$")


# Folders a Mac treats as one thing: double-clicking runs or mounts them, and Finder hides
# their contents. Everything inside one counts as that kind of file.
BUNDLES = (
    "app",
    "framework",
    "bundle",
    "plugin",
    "kext",
    "prefpane",
    "saver",
    "xpc",
    "appex",
    "qlgenerator",
    "mdimporter",
    "workflow",
    "scptd",
    "pkg",
    "mpkg",
    "sparsebundle",
    "systemextension",
    "osax",
    "vst3",
    "wdgt",
)
# Bundles too, but ordinary words that end folder names ("Missing.in.Action"): only with
# the Contents folder every real one has.
WORD_BUNDLES = ("component", "service", "action", "vst")


Config = dict[str, str]  # ~/.config/safetorrent/config, merged over DEFAULTS


def bundle_ext(parts: list[str], i: int) -> str:
    """The bundle type of the i-th folder in a path split at /, or "" if it isn't a bundle."""
    p = parts[i]
    ext = p.lower().rstrip(". ").rsplit(".", 1)[-1] if "." in p.lstrip(".") else ""
    if ext in BUNDLES or (ext in WORD_BUNDLES and parts[i + 1 : i + 2] and parts[i + 1].lower() == "contents"):
        return ext
    return ""


def ext_of(path: str) -> str:
    """Return a path's lowercased extension, treating bundle folders (Foo.app/...) as their extension."""
    parts = path.replace("\\", "/").split("/")
    for i in range(len(parts) - 1):
        folder_ext = bundle_ext(parts, i)
        if folder_ext:
            return folder_ext  # anything inside a macOS bundle
    name = parts[-1].rstrip(". ")  # Windows drops trailing dots and spaces: "x.exe." runs as x.exe
    # A leading dot means a hidden file with no extension, but only at the start of the real
    # name: a Mac keeps a backslash as an ordinary character, so "x\.terminal" is a .terminal.
    hidden = parts[-1] == path.rsplit("/", 1)[-1]
    if "." not in (name.lstrip(".") if hidden else name):
        return ""
    return name.rsplit(".", 1)[1].lower()


# First match wins, so the order matters (EXEC overlaps some of the others).
KIND_RULES: tuple[tuple[str, Callable[[str], object]], ...] = (
    ("exec", lambda e: e in EXEC),
    ("video", lambda e: e in VIDEO),
    ("audio", lambda e: e in AUDIO),
    ("image", lambda e: e in IMAGE),
    ("sidecar", lambda e: e in SIDECAR),
    ("macro", lambda e: e in MACRO_DOCS),
    ("doc", lambda e: e in DOCS),
    ("archive", lambda e: e in ARCHIVES or SPLIT_PART_RE.match(e)),
    ("disk", lambda e: e in DISK_IMAGES),
    ("junk", lambda e: e in JUNK),
    ("web", lambda e: e in WEB),
)


def kind_of(ext: str) -> str:
    """Return the kind of file an extension stands for: exec, video, audio, image, archive, ..."""
    return next((kind for kind, matches in KIND_RULES if matches(ext)), "other")


def looks_like_a_release(name: str) -> bool:
    """Return True if a name has a quality tag or episode number, like a video release."""
    return bool(QUALITY_RE.search(name) or EPISODE_RE.search(name))


def detect_category(files: list[tuple[str, int]], torrent_name: str = "") -> str:
    """Guess the download's category from what most of its bytes are."""
    total = sum(s for _, s in files) or 1
    by_kind: dict[str, int] = {}
    for path, size in files:
        k = kind_of(ext_of(path))
        by_kind[k] = by_kind.get(k, 0) + size
    media_share = sum(by_kind.get(k, 0) for k in MEDIA_KINDS) / total
    if media_share >= 0.7:
        return "media"
    # Padding (a big .bin or junk file) can push a film under 70% so that its "codec
    # installer" is judged as ordinary software. It's still a film when the torrent is named
    # like a release and holds a full-length video, or when a video is the biggest file and
    # media is a large share.
    videos = [f for f in files if kind_of(ext_of(f[0])) == "video"]
    if videos:
        biggest_video = max(videos, key=lambda f: f[1])
        if biggest_video[1] >= FULL_VIDEO and looks_like_a_release(torrent_name):
            return "media"
        if biggest_video[1] == max(s for _, s in files) and media_share >= 0.4:
            return "media"
    if (by_kind.get("doc", 0) + by_kind.get("macro", 0)) / total >= 0.7:
        return "docs"
    if by_kind.get("disk", 0) / total >= 0.7:
        return "iso"
    return "software"


# ---------------------------------------------------------------- name rules


def finding(level: int, path: str, msg: str, **extra: object) -> dict[str, Any]:
    """Build a finding: a severity level, the path it is about and a message."""
    return {"level": level, "path": path, "msg": msg, **extra}


def name_trick(path: str) -> str | None:
    """Return how a name is built to look like something it isn't, if it is."""
    if BIDI_RE.search(path):
        return "contains hidden right-to-left characters used to fake a file's extension"
    if "\\" in path:
        return "has a backslash in its name, which hides the real name or extension from some checks"
    return None


def name_finding(path: str, category: str) -> tuple[dict[str, Any] | None, bool]:  # noqa: PLR0911 - one rule each
    """Return the finding for one file's name, and whether it is a program to count instead."""
    base = path.replace("\\", "/").rsplit("/", 1)[-1]
    ext = ext_of(path)
    kind = kind_of(ext)
    dots = base.lower().rstrip(". ").split(".")
    trick = name_trick(path)
    if trick:
        return finding(settings.DANGER, path, trick), False
    if len(dots) >= 3 and dots[-1] in EXEC and kind_of(dots[-2]) not in ("exec", "other", "archive"):
        msg = f"double extension: looks like .{dots[-2]} but is really a .{dots[-1]} program"
        return finding(settings.DANGER, path, msg), False
    if ext in ALWAYS_DANGER:
        return finding(settings.DANGER, path, f".{ext} files are almost always malware in torrents"), False
    if kind == "exec":
        if category in ("media", "docs"):
            msg = f"a program/script inside a {category} torrent is a classic malware trick"
            return finding(settings.DANGER, path, msg), False
        if category == "iso":
            return finding(settings.WARN, path, "program file sitting outside the disk image"), False
        return None, True
    if kind == "macro":
        level = settings.DANGER if category == "media" else settings.WARN
        return finding(level, path, "Office format that can carry macros; open with macros disabled"), False
    if category == "media" and kind in MEDIA_ODDITIES:
        return finding(settings.WARN, path, MEDIA_ODDITIES[kind]), False
    if kind == "junk":
        return finding(settings.INFO, path, "web shortcut, usually an ad; ignore it"), False
    return None, False


# Kinds of file that are unusual (WARN) inside a media torrent.
MEDIA_ODDITIES = {
    "archive": "archive inside a media torrent (unusual); it will be extracted and scanned",
    "disk": "disk image inside a media torrent (unusual)",
    "web": "web page inside a media torrent; it can run scripts when opened",
}


def fake_video_findings(files: list[tuple[str, int]], torrent_name: str) -> list[dict[str, Any]]:
    """Flag a media torrent whose largest video is far too small for the quality it claims."""
    videos = [(p, s) for p, s in files if kind_of(ext_of(p)) == "video"]
    if not videos:
        return []
    path, size = max(videos, key=lambda f: f[1])
    if size < 50 * 1024**2 and QUALITY_RE.search(torrent_name + " " + path):
        return [
            finding(
                settings.WARN,
                path,
                f"largest video is only {display.human(size)}, far too small for its claimed quality; likely a fake",
            )
        ]
    return []


def check_names(
    files: list[tuple[str, int]], category: str, torrent_name: str = "", inner: bool = False
) -> list[dict[str, Any]]:
    """Rules that only need file names and sizes (usable before downloading)."""
    out: list[dict[str, Any]] = []
    programs: list[str] = []
    for path, _size in files:
        found, is_program = name_finding(path, category)
        if found:
            out.append(found)
        if is_program:
            programs.append(path)
        # The trick is a PASSWORD.txt (or a password-named archive) beside a locked archive;
        # program files such as GRUB's password.mod are just named after what they do.
        base = path.replace("\\", "/").rsplit("/", 1)[-1]
        if "password" in base.lower() and kind_of(ext_of(path)) in ("archive", "sidecar", "junk"):
            out.append(
                finding(settings.WARN, path, "mentions a password; password-protected archives can't be virus-scanned")
            )
    if programs:
        out.append(
            finding(settings.INFO, "", f"{len(programs)} program file(s), expected for software; each will be scanned")
        )
        films = [p for p, s in files if kind_of(ext_of(p)) == "video" and s >= FULL_VIDEO]
        if films:
            out.append(
                finding(
                    settings.WARN,
                    films[0],
                    "a full-length video alongside programs: a common trick is a "
                    'film that asks you to install a "codec" or "player"',
                )
            )
    if category == "media":
        out.extend(fake_video_findings(files, torrent_name))
    if not inner and (not files or sum(s for _, s in files) == 0):
        out.append(finding(settings.DANGER, "", "torrent has no content"))
    return out
