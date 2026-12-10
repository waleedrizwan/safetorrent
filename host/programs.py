r"""Hold programs back from a release, and strip execute bits.

    sandbox-exec -f receive.sb -D STAGE=<stage> \
        /usr/bin/python3 -I programs.py <stage> hold|program

Programs never leave the VM through a normal release; `release <id> --program` is the
only way out. A program is recognised by what it is, not only by its name, so a
renamed one is still caught:

  - content: Mach-O (thin or universal), Windows PE (MZ), ELF, a script (#!), a macOS
    installer (xar), a disk image (UDIF "koly" trailer);
  - name: any program/script/installer extension, or anything inside an app or other
    macOS bundle (Something.app/...).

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

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "vm"))
import stguest as st  # the VM agent's rules, from this repo (never the VM's copy)

PROGRAM_MAGIC = (*tuple(m for m, _desc in st.EXEC_MAGIC), b"#!", b"xar!")
MACHO = tuple(m for m, desc in st.EXEC_MAGIC if "macOS" in desc)
TIMEOUT = 120


def bundle_root(rel: str) -> str | None:
    """The outermost macOS bundle folder rel sits inside, if any."""
    parts = rel.split("/")
    for i, p in enumerate(parts[:-1]):
        ext = p.lower().rstrip(". ").rsplit(".", 1)[-1] if "." in p.lstrip(".") else ""
        if ext in st.BUNDLES:
            return "/".join(parts[: i + 1])
    return None


def is_disk_image(path: Path) -> bool:
    """Return True if the file ends with a UDIF (.dmg) trailer."""
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            if size < 512:
                return False
            fh.seek(size - 512)
            return fh.read(4) == b"koly"
    except OSError:
        return False


# On Windows (WSL) the files land where Windows opens them, so Windows' own list of
# things that run code counts too.
WINDOWS = os.environ.get("SAFETORRENT_HOST_OS") == "wsl"


def is_program(stage: Path, rel: str) -> bool:
    """Return True if the staged path is a program, by extension or by magic bytes."""
    if st.kind_of(st.ext_of(rel)) == "exec" or (WINDOWS and st.ext_of(rel) in st.WINDOWS_RUNNABLE):
        return True
    try:
        head = st.read_head(stage / rel, 16)
    except OSError:
        return True  # can't tell: hold it
    return head.startswith(PROGRAM_MAGIC) or is_disk_image(stage / rel)


def programs(stage: Path) -> list[str]:
    """Each program file, or each bundle as a whole (its folder), relative to the stage."""
    found: set[str] = set()
    for rel, _size in st.walk_files(stage):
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
