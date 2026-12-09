"""Tests for host/programs.py: programs stay in the VM unless released with --program (D-1, H-7, H-8)."""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("programs", ROOT / "host" / "programs.py")
programs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(programs)

MACHO = b"\xcf\xfa\xed\xfe" + b"\0" * 60
SAMPLES = {
    "Pack/tool": MACHO,  # Mach-O, no extension
    "Pack/setup.exe": b"MZ\x90\x00" + b"\0" * 60,  # PE
    "Pack/daemon": b"\x7fELF" + b"\0" * 60,  # ELF
    "Pack/install.sh": b"#!/bin/sh\necho hi\n",  # shell script
    "Pack/Installer.pkg": b"xar!" + b"\0" * 60,  # macOS installer (flat package)
    "Pack/Disk.dmg": b"\0" * 1024 + b"koly" + b"\0" * 508,  # disk image (UDIF trailer)
    "Pack/App.app/Contents/MacOS/App": MACHO,  # app bundle
    "Pack/App.app/Contents/Info.plist": b"<plist/>",
    "Pack/movie.mp4": b"MZ\x90\x00 renamed program",  # renamed: held by content
    "Pack/trailer.dat": b"\0" * 2048 + b"koly" + b"\0" * 508,  # renamed disk image
}
KEEP = {"Pack/real.mkv": b"\x1a\x45\xdf\xa3video", "Pack/notes.txt": b"hello"}


class Base(unittest.TestCase):
    def setUp(self):
        self.stage = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.stage, ignore_errors=True)
        for rel, data in {**SAMPLES, **KEEP}.items():
            p = self.stage / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            p.chmod(0o644 if rel.endswith(".plist") else 0o755)

    def files(self):
        return sorted(str(p.relative_to(self.stage)) for p in self.stage.rglob("*") if p.is_file())

    def executable(self):
        return [
            str(p.relative_to(self.stage)) for p in self.stage.rglob("*") if p.is_file() and os.stat(p).st_mode & 0o111
        ]


class Hold(Base):
    def test_normal_release_copies_no_program_of_any_kind(self):
        out = programs.hold(self.stage)
        self.assertEqual(self.files(), sorted(KEEP))
        held = set(out["held"])
        self.assertIn("Pack/App.app", held)  # the bundle as a whole
        self.assertTrue(
            {
                "Pack/tool",
                "Pack/setup.exe",
                "Pack/daemon",
                "Pack/install.sh",
                "Pack/Installer.pkg",
                "Pack/Disk.dmg",
                "Pack/movie.mp4",
                "Pack/trailer.dat",
            }
            <= held
        )

    def test_nothing_left_has_an_execute_bit(self):
        programs.hold(self.stage)
        self.assertEqual(self.executable(), [])

    def test_script_lists_what_it_held_and_exits_3_when_nothing_is_left(self):
        res = subprocess.run(
            [sys.executable, "-I", str(ROOT / "host" / "programs.py"), str(self.stage), "hold"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("kept in the VM (a program): Pack/setup.exe", res.stderr)
        self.assertIn("Pack/movie.mp4", json.loads(res.stdout)["held"])
        for rel in KEEP:
            (self.stage / rel).unlink()
        res = subprocess.run(
            [sys.executable, "-I", str(ROOT / "host" / "programs.py"), str(self.stage), "hold"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(res.returncode, 3)


class ProgramPath(Base):
    def test_unverified_programs_lose_their_execute_bit(self):
        with mock.patch.object(programs, "tool", return_value=1):
            out = programs.program(self.stage)
        self.assertEqual(out["kept_executable"], [])
        self.assertEqual(sorted(self.files()), sorted({**SAMPLES, **KEEP}))  # everything is copied
        self.assertEqual(self.executable(), [])

    def test_only_signed_and_accepted_macho_keeps_it(self):
        def tool(*cmd):  # codesign and spctl accept only the app
            return 0 if cmd[-1].endswith("App.app") else 1

        with mock.patch.object(programs, "tool", side_effect=tool):
            out = programs.program(self.stage)
        self.assertEqual(out["kept_executable"], ["Pack/App.app"])
        self.assertEqual(self.executable(), ["Pack/App.app/Contents/MacOS/App"])

    def test_needs_both_codesign_and_spctl(self):
        def tool(*cmd):  # codesign passes, Gatekeeper rejects
            return 0 if "codesign" in cmd[0] else 1

        with mock.patch.object(programs, "tool", side_effect=tool):
            out = programs.program(self.stage)
        self.assertEqual(out["kept_executable"], [])

    def test_signed_pe_or_script_never_keeps_it(self):
        with mock.patch.object(programs, "tool", return_value=0):
            out = programs.program(self.stage)
        self.assertEqual(set(out["kept_executable"]), {"Pack/App.app", "Pack/tool"})
        self.assertNotIn("Pack/setup.exe", self.executable())
        self.assertNotIn("Pack/install.sh", self.executable())


if __name__ == "__main__":
    unittest.main()
