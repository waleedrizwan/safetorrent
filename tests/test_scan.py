"""Scan tests for the VM agent: archive extraction and ClamAV. 7z is replaced by
a fake that "unpacks" archives from a table and clamscan by canned results, so
these run anywhere."""

import argparse
import contextlib
import fcntl
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from collections import namedtuple
from pathlib import Path
from unittest import mock

from test_rules import agent_step, st

GB = 1024**3
Usage = namedtuple("Usage", "total used free")
PE = b"MZ\x90\x00" + b"\x00" * 60


class Fake7z:
    """Each archive (by file name) maps to its contents, or to a canned listing/exit code."""

    @staticmethod
    def assertIn(item, seq):
        assert item in seq, (item, seq)

    def __init__(self, archives: dict):
        self.archives = archives
        self.extracted: list[str] = []
        self.commands: list[list[str]] = []

    def __call__(self, cmd, **kw):
        self.commands.append(cmd)
        step = agent_step(cmd)
        if step is not None:
            return step
        if cmd[0] == "install":
            Path(cmd[-1]).mkdir(parents=True, exist_ok=True)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[:4] == ["runuser", "-u", "torrent", "--"]:
            cmd = cmd[4:]
        if cmd[0] == "systemd-run":
            self.assertIn("User=torrent", cmd)
            cmd = cmd[cmd.index("--") + 1 :]
        if cmd[0] == "mkdir":
            Path(cmd[-1]).mkdir(parents=True, exist_ok=True)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        src = Path(cmd[-1])
        spec = self.archives[src.name]
        files = spec.get("files", {})
        if cmd[1] == "l":
            listing = spec.get("listing") or "".join(f"Path = {p}\nSize = {len(b)}\n\n" for p, b in files.items())
            return subprocess.CompletedProcess(cmd, 0, listing, "")
        self.extracted.append(src.name)
        if spec.get("during"):
            spec["during"]()
        dest = Path(next(a for a in cmd if a.startswith("-o"))[2:])
        for rel, data in files.items():
            (dest / rel).parent.mkdir(parents=True, exist_ok=True)
            (dest / rel).write_bytes(data)
        return subprocess.CompletedProcess(cmd, spec.get("rc", 0), spec.get("out", ""), "")


class ExtractArchives(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = self.tmp / "files"
        self.root.mkdir()
        mock.patch.object(st.shutil, "which", return_value="/usr/bin/7z").start()
        mock.patch.object(st.shutil, "disk_usage", return_value=Usage(0, 0, 500 * GB)).start()
        self.addCleanup(mock.patch.stopall)

    def extract(self, archives, files, category="media", max_gb=20):
        fake = Fake7z(archives)
        for rel, _ in files:
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.root / rel).write_bytes(b"archive")
        with mock.patch.object(st, "run", side_effect=fake):
            out = st.extract_archives(self.tmp, files, self.root, {"MAX_EXTRACT_GB": max_gb}, category)
        return out, fake

    def at(self, findings, path):
        return [f for f in findings if f["path"] == path]

    def test_password_protected_is_danger_and_not_extracted(self):
        out, fake = self.extract({"a.zip": {"listing": "Path = x.exe\nEncrypted = +\n"}}, [("a.zip", 100)])
        self.assertEqual(self.at(out, "a.zip")[0]["level"], st.DANGER)
        self.assertIn("password", out[0]["msg"])
        self.assertEqual(fake.extracted, [])

    def test_zip_bomb_ratio(self):
        out, fake = self.extract({"a.zip": {"listing": f"Size = {2 * GB}\n"}}, [("a.zip", 1024)])
        self.assertEqual(self.at(out, "a.zip")[0]["level"], st.DANGER)
        self.assertIn("zip bomb", out[0]["msg"])
        self.assertEqual(fake.extracted, [])

    def test_over_extract_limit(self):
        out, fake = self.extract({"a.7z": {"listing": f"Size = {3 * GB}\n"}}, [("a.7z", 2 * GB)], max_gb=2)
        self.assertEqual(self.at(out, "a.7z")[0]["level"], st.DANGER)
        self.assertEqual(fake.extracted, [])

    def test_over_free_disk(self):
        st.shutil.disk_usage.return_value = Usage(0, 0, 1 * GB)
        out, fake = self.extract({"a.7z": {"listing": f"Size = {1 * GB}\n"}}, [("a.7z", GB)])
        self.assertEqual(self.at(out, "a.7z")[0]["level"], st.DANGER)
        self.assertEqual(fake.extracted, [])

    def test_archive_that_lies_about_its_size_is_stopped(self):
        """The listing says 7 bytes; unpacking eats the disk anyway."""
        stopped = threading.Event()

        def during():
            st.shutil.disk_usage.return_value = Usage(0, 0, GB // 2)
            self.assertTrue(stopped.wait(5), "the extraction was never stopped")

        with (
            mock.patch.object(st, "stop_unit", side_effect=lambda _unit: stopped.set()),
            mock.patch.object(st, "DISK_POLL_SECONDS", 0.01),
        ):
            out, _ = self.extract({"a.zip": {"files": {"x.bin": b"7 bytes"}, "during": during}}, [("a.zip", 100)])
        self.assertEqual(self.at(out, "a.zip")[0]["level"], st.DANGER)
        self.assertIn("filling the VM's disk", self.at(out, "a.zip")[0]["msg"])
        self.assertFalse((self.tmp / "extracted" / "a.zip.d").exists())

    def test_ordinary_extraction_isnt_stopped(self):
        with mock.patch.object(st, "stop_unit") as stop, mock.patch.object(st, "DISK_POLL_SECONDS", 0.01):
            self.extract({"a.zip": {"files": {"x.txt": b"hi"}, "during": lambda: st.time.sleep(0.1)}}, [("a.zip", 100)])
        stop.assert_not_called()

    def test_only_first_volume_of_multipart(self):
        names = [
            "m.part1.rar",
            "m.part2.rar",
            "m.part10.rar",
            "old.rar",
            "old.r00",
            "old.r01",
            "s.7z.001",
            "s.7z.002",
            "z.zip",
            "z.z01",
        ]
        archives = {n: {"files": {"ok.txt": b"hi"}} for n in names}
        out, fake = self.extract(archives, [(n, 10) for n in names])
        self.assertEqual(sorted(fake.extracted), ["m.part1.rar", "old.rar", "s.7z.001", "z.zip"])
        self.assertEqual(out, [])

    def test_later_volume_without_its_first_part_is_held(self):
        # Audit: a lone archive named tool.part2.rar was never unpacked, so a new program
        # inside skipped the hold that the same program in tool.rar gets.
        names = ["tool.part2.rar", "x.r00", "y.z01", "w.002", "p.part02.rar"]
        out, fake = self.extract(
            {n: {"files": {"evil.exe": PE}} for n in names}, [(n, 10) for n in names], category="software"
        )
        self.assertEqual(fake.extracted, [])
        for n in names:
            with self.subTest(n=n):
                f = self.at(out, n)[0]
                self.assertEqual(f["level"], st.WARN)
                self.assertTrue(f["unscanned"] and f["unvouched"])

    def test_padded_first_part_is_recognised(self):
        names = ["m.part01.rar", "m.part02.rar"]
        out, fake = self.extract({n: {"files": {"ok.txt": b"hi"}} for n in names}, [(n, 10) for n in names])
        self.assertEqual((out, fake.extracted), ([], ["m.part01.rar"]))

    def test_inner_files_get_name_and_content_checks(self):
        archives = {"a.zip": {"files": {"setup.exe": PE, "film.mp4": PE, "notes.txt": b"hello"}}}
        out, _ = self.extract(archives, [("Movie/a.zip", 100)])
        self.assertGreaterEqual(max(f["level"] for f in self.at(out, "Movie/a.zip.d/setup.exe")), st.DANGER)
        disguised = self.at(out, "Movie/a.zip.d/film.mp4")
        self.assertTrue(any("disguised" in f["msg"] and f["level"] == st.DANGER for f in disguised), disguised)
        self.assertEqual(self.at(out, "Movie/a.zip.d/notes.txt"), [])
        self.assertTrue((self.tmp / "extracted" / "Movie" / "a.zip.d" / "setup.exe").exists())

    def test_nested_findings_carry_full_path(self):
        archives = {"outer.zip": {"files": {"inner.zip": b"z"}}, "inner.zip": {"files": {"evil.lnk": b"x"}}}
        out, fake = self.extract(archives, [("outer.zip", 100)])
        self.assertEqual(fake.extracted, ["outer.zip", "inner.zip"])
        self.assertEqual(self.at(out, "outer.zip.d/inner.zip.d/evil.lnk")[0]["level"], st.DANGER)

    def test_records_only_the_folders_it_unpacked_into(self):
        archives = {
            "outer.zip": {"files": {"inner.zip": b"z", "big.pdf": b"%PDF", "big.pdf.d/x": b""}},
            "inner.zip": {"files": {"a.txt": b"x"}},
        }
        fake = Fake7z(archives)
        (self.root / "outer.zip").write_bytes(b"archive")
        unpacked: set = set()
        with mock.patch.object(st, "run", side_effect=fake):
            st.extract_archives(
                self.tmp, [("outer.zip", 100)], self.root, {"MAX_EXTRACT_GB": 20}, "docs", unpacked=unpacked
            )
        self.assertEqual(unpacked, {"outer.zip.d", "outer.zip.d/inner.zip.d"})

    def test_stops_after_three_levels(self):
        archives = {
            "a.zip": {"files": {"b.zip": b"z"}},
            "b.zip": {"files": {"c.zip": b"z"}},
            "c.zip": {"files": {"d.zip": b"z"}},
            "d.zip": {"files": {"x.lnk": b"x"}},
        }
        _out, fake = self.extract(archives, [("a.zip", 100)])
        self.assertEqual(fake.extracted, ["a.zip", "b.zip", "c.zip"])

    def test_archives_past_the_depth_limit_are_a_warning(self):
        archives = {
            "a.zip": {"files": {"b.zip": b"z"}},
            "b.zip": {"files": {"c.zip": b"z"}},
            "c.zip": {"files": {"d.zip": b"z"}},
            "d.zip": {"files": {"x.lnk": b"x"}},
        }
        out, _ = self.extract(archives, [("a.zip", 100)])
        deep = [f for f in out if "nested more than 3 deep" in f["msg"]]
        self.assertEqual([(f["path"], f["level"]) for f in deep], [("a.zip.d/b.zip.d/c.zip", st.WARN)], out)

    def test_three_levels_with_nothing_deeper_is_not_a_warning(self):
        archives = {
            "a.zip": {"files": {"b.zip": b"z"}},
            "b.zip": {"files": {"c.zip": b"z"}},
            "c.zip": {"files": {"x.txt": b"x"}},
        }
        out, _ = self.extract(archives, [("a.zip", 100)])
        self.assertFalse(any("nested" in f["msg"] for f in out), out)

    def test_password_protected_is_tagged_so_clamav_doesnt_repeat_it(self):
        out, _ = self.extract({"a.zip": {"listing": "Encrypted = +\n"}}, [("a.zip", 100)])
        self.assertTrue(out[0]["encrypted"])

    def test_root_never_creates_folders_inside_extracted(self):
        # Root's `install -d -o torrent` follows a planted symlink and gives its target to the torrent user.
        archives = {
            "a.zip": {"files": {"b.zip": b"z"}},
            "b.zip": {"files": {"c.zip": b"z"}},
            "c.zip": {"files": {"x.txt": b"x"}},
        }
        _out, fake = self.extract(archives, [("a.zip", 100)])
        self.assertEqual(fake.extracted, ["a.zip", "b.zip", "c.zip"])
        inside = str(self.tmp / "extracted")
        for cmd in fake.commands:
            if any(a.startswith(inside) for a in cmd if not a.startswith("-o")):
                as_torrent = cmd[:4] == ["runuser", "-u", "torrent", "--"] or (
                    cmd[0] == "systemd-run" and "User=torrent" in cmd
                )
                self.assertTrue(as_torrent, cmd)
        mkdirs = [c for c in fake.commands if "mkdir" in c]
        self.assertEqual(len(mkdirs), 3)

    def test_7z_runs_in_a_unit_that_kills_its_leftovers(self):
        _out, fake = self.extract({"a.zip": {"files": {"x.txt": b"x"}}}, [("a.zip", 100)])
        sevenz = [c for c in fake.commands if "/usr/bin/7z" in c]
        self.assertEqual(len(sevenz), 2)  # list, then extract
        for cmd in sevenz:
            self.assertEqual(cmd[0], "systemd-run")
            self.assertIn("KillMode=control-group", cmd)
            self.assertTrue(any(a.startswith(f"--unit=st-step-7z-{self.tmp.name}-") for a in cmd), cmd)
        self.assertIn("RuntimeMaxSec=3600", sevenz[1])

    def test_planted_symlink_at_unpack_target_is_danger(self):
        victim = self.tmp / "victim"
        victim.mkdir()
        (self.tmp / "extracted").mkdir()
        (self.tmp / "extracted" / "a.zip.d").symlink_to(victim)
        out, fake = self.extract({"a.zip": {"files": {"x.txt": b"x"}}}, [("a.zip", 100)])
        self.assertEqual([f["level"] for f in self.at(out, "a.zip")], [st.DANGER])
        self.assertIn("possible tampering", out[0]["msg"])
        self.assertNotIn("a.zip", fake.extracted)
        self.assertEqual(list(victim.iterdir()), [])
        self.assertFalse(any(c[0] == "install" for c in fake.commands))

    def test_planted_symlink_at_nested_unpack_target_is_danger(self):
        # The step-1 scenario: a compromised 7z plants a link where the inner archive will unpack.
        victim = self.tmp / "victim"
        victim.mkdir()

        class Planting(Fake7z):
            def __call__(self, cmd, **kw):
                res = super().__call__(cmd, **kw)
                if "x" in cmd and any(a.endswith("outer.zip") for a in cmd):
                    out_dir = Path(next(a for a in cmd if a.startswith("-o"))[2:])
                    (out_dir / "inner.zip.d").symlink_to(victim)
                return res

        fake = Planting({"outer.zip": {"files": {"inner.zip": b"z"}}, "inner.zip": {"files": {"x.txt": b"x"}}})
        (self.root / "outer.zip").write_bytes(b"archive")
        with mock.patch.object(st, "run", side_effect=fake):
            out = st.extract_archives(self.tmp, [("outer.zip", 100)], self.root, {"MAX_EXTRACT_GB": 20}, "media")
        self.assertTrue(
            any(
                f["level"] == st.DANGER and "possible tampering" in f["msg"]
                for f in self.at(out, "outer.zip.d/inner.zip")
            ),
            out,
        )
        self.assertEqual(fake.extracted, ["outer.zip"])
        self.assertEqual(list(victim.iterdir()), [])

    def test_torrent_folder_named_like_the_unpack_folder_is_danger(self):
        # Audit: a signed decoy at files/X/setup.zip.d/evil.exe vouched for the unsigned
        # evil.exe unpacked from X/setup.zip, because findings name both the same way.
        files = [("X/setup.zip", 100), ("X/setup.zip.d/evil.exe", 100)]
        out, fake = self.extract({"setup.zip": {"files": {"evil.exe": PE}}}, files, category="software")
        self.assertEqual([f["level"] for f in self.at(out, "X/setup.zip")], [st.DANGER])
        self.assertIn("couldn't tell the two apart", self.at(out, "X/setup.zip")[0]["msg"])
        self.assertEqual(fake.extracted, [])

    def test_unpack_folder_resolving_outside_quarantine_is_danger(self):
        # A link planted in a parent folder (mkdir -p runs as the torrent user, so it only gets that user's rights).
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        (self.tmp / "extracted").mkdir()
        (self.tmp / "extracted" / "Movie").symlink_to(elsewhere)
        out, fake = self.extract({"a.zip": {"files": {"x.txt": b"x"}}}, [("Movie/a.zip", 100)])
        self.assertEqual([f["level"] for f in self.at(out, "Movie/a.zip")], [st.DANGER])
        self.assertIn("outside quarantine", out[0]["msg"])
        self.assertEqual(fake.extracted, [])

    def test_failed_extraction(self):
        out, _ = self.extract({"a.rar": {"files": {"part.mkv": b"x"}, "rc": 2, "out": "Data error"}}, [("a.rar", 100)])
        self.assertEqual(self.at(out, "a.rar")[0]["level"], st.WARN)
        self.assertIs(self.at(out, "a.rar")[0]["unscanned"], True)  # only partly scanned: needs --force
        out, _ = self.extract({"b.rar": {"rc": 2, "out": "ERROR: Wrong password : x.exe"}}, [("b.rar", 100)])
        self.assertEqual(self.at(out, "b.rar")[0]["level"], st.DANGER)

    def test_non_archives_ignored(self):
        out, fake = self.extract({}, [("movie.mkv", 100), ("readme.txt", 1)])
        self.assertEqual((out, fake.extracted), ([], []))

    def test_disk_images_are_unpacked(self):
        # ClamAV skips anything over 500 MB, so an ISO's contents are only scanned if unpacked.
        archives = {n: {"files": {"ok.txt": b"hi"}} for n in ("os.iso", "disk.img", "App.dmg", "game.bin")}
        _out, fake = self.extract(archives, [(n, GB) for n in archives], category="software")
        self.assertEqual(sorted(fake.extracted), ["App.dmg", "disk.img", "os.iso"])

    def test_programs_inside_an_os_image_are_expected(self):
        archives = {"os.iso": {"files": {"setup.exe": PE, "install.sh": b"#!/bin/sh\n", "boot/grub.cfg": b""}}}
        out, _ = self.extract(archives, [("os.iso", GB)], category="iso")
        self.assertEqual(max(f["level"] for f in out), st.INFO, out)

    def test_os_image_still_gets_the_always_danger_rules(self):
        out, _ = self.extract({"os.iso": {"files": {"photo.jpg.exe": PE}}}, [("os.iso", GB)], category="iso")
        self.assertEqual(self.at(out, "os.iso.d/photo.jpg.exe")[0]["level"], st.DANGER)


def clam(rc, stdout="", stderr=""):
    return subprocess.CompletedProcess([], rc, stdout, stderr)


class ClamAV(unittest.TestCase):
    """clamscan's exit code and output, mapped to findings. A scan that didn't run must never be CLEAN."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.d = self.tmp / "abcdef0123"
        (self.d / "files").mkdir(parents=True)
        db = self.tmp / "clamav"
        db.mkdir()
        (db / "daily.cld").write_text("x")
        mock.patch.object(st, "CLAMAV_DB", db).start()
        mock.patch.object(st, "SCAN_LOCK", self.tmp / "scan.lock").start()
        self.addCleanup(mock.patch.stopall)

    def scan(self, res, on_wait=None, unpacked=frozenset()):
        with mock.patch.object(st, "run", return_value=res) as run:
            out = st.clamav_scan(self.d, on_wait, unpacked=unpacked)
        self.cmd = run.call_args.args[0]
        return out

    def line(self, rel, sig):
        return f"{self.d}/{rel}: {sig} FOUND\n"

    def verdict(self, findings):
        return st.SCAN_VERDICT[st.max_level(findings)]

    def test_clean(self):
        self.assertEqual(self.scan(clam(0)), [])

    def test_extra_signatures_are_suspicious_not_infected(self):
        """Sanesecurity's lists are good but less vetted than ClamAV's own, so a hit holds the
        download (SUSPICIOUS) rather than calling it INFECTED."""
        out = self.scan(
            clam(
                1,
                self.line("files/a.docm", "Sanesecurity.Badmacro.Doc.ramf")
                + self.line("files/b.js", "winnow.compromised.ts.jsexploit.2"),
            )
        )
        self.assertEqual([f["level"] for f in out], [st.DANGER, st.DANGER])
        self.assertIn("Sanesecurity", out[0]["msg"])
        self.assertIn("--allmatch", self.cmd)

    def test_clamavs_own_detection_wins_over_an_extra_list(self):
        """With --allmatch both are reported; the file is INFECTED, said once."""
        out = self.scan(
            clam(
                1,
                self.line("files/eicar.com", "winnow.malware.test.eicar.com.UNOFFICIAL")
                + self.line("files/eicar.com", "Eicar-Signature"),
            )
        )
        self.assertEqual([(f["level"], f["msg"]) for f in out], [(st.INFECTED, "ClamAV detected Eicar-Signature")])
        self.assertIn("--alert-exceeds-max=yes", self.cmd)

    def test_detection(self):
        out = self.scan(clam(1, self.line("files/Show/a.exe", "Win.Trojan.Agent")))
        self.assertEqual(out, [st.finding(st.INFECTED, "Show/a.exe", "ClamAV detected Win.Trojan.Agent")])

    def test_crash_kill_or_missing_binary_is_never_clean(self):
        for rc, err in (
            (137, ""),
            (-9, ""),
            (127, "runuser: failed to execute clamscan"),
            (2, "ERROR: Can't open file"),
        ):
            with self.subTest(rc=rc):
                out = self.scan(clam(rc, "", err))
                self.assertEqual(self.verdict(out), "SUSPICIOUS", out)
                self.assertIn("didn't finish", out[-1]["msg"])

    def test_detection_count_with_no_readable_line_is_not_clean(self):
        self.assertEqual(self.verdict(self.scan(clam(1, "garbled\n"))), "SUSPICIOUS")

    def test_oversized_program_is_a_warning(self):
        out = self.scan(clam(2, self.line("files/Tool/setup.exe", "Heuristics.Limits.Exceeded.MaxFileSize")))
        self.assertEqual(self.verdict(out), "WARNING", out)
        self.assertEqual(out[0]["path"], "Tool/setup.exe")
        self.assertTrue(out[0]["unscanned"])

    def test_oversized_videos_dont_hold_a_movie_back(self):
        out = self.scan(
            clam(
                2,
                self.line("files/Film/film.mkv", "Heuristics.Limits.Exceeded.MaxFileSize")
                + self.line("files/Film/extras.mp4", "Heuristics.Limits.Exceeded.MaxScanSize"),
            )
        )
        self.assertEqual(self.verdict(out), "CLEAN", out)
        self.assertIn("2 media file(s)", out[0]["msg"])

    def test_oversized_image_that_was_unpacked_is_fine(self):
        (self.d / "extracted" / "os.iso.d").mkdir(parents=True)
        out = self.scan(
            clam(2, self.line("files/os.iso", "Heuristics.Limits.Exceeded.MaxFileSize")),
            unpacked=frozenset({"os.iso.d"}),
        )
        self.assertEqual(out, [])

    def test_planted_folder_doesnt_pass_for_an_unpacked_one(self):
        # Audit: an archive held a 600 MB big.pdf plus an empty big.pdf.d/, hiding "too large".
        (self.d / "extracted" / "a.zip.d" / "big.pdf.d").mkdir(parents=True)
        out = self.scan(
            clam(2, self.line("extracted/a.zip.d/big.pdf", "Heuristics.Limits.Exceeded.MaxFileSize")),
            unpacked=frozenset({"a.zip.d"}),
        )
        self.assertEqual(self.verdict(out), "WARNING", out)
        self.assertTrue(out[0]["unscanned"])

    def test_size_limit_plus_a_real_error_is_incomplete(self):
        out = self.scan(
            clam(
                2,
                self.line("files/film.mkv", "Heuristics.Limits.Exceeded.MaxFileSize"),
                "LibClamAV Warning: old database\nLibClamAV Error: cli_scanfile: out of memory",
            )
        )
        self.assertEqual(self.verdict(out), "SUSPICIOUS", out)
        self.assertIn("out of memory", out[-1]["msg"])

    def test_detection_alongside_size_limit(self):
        out = self.scan(
            clam(
                2,
                self.line("files/a.exe", "Win.Trojan.X")
                + self.line("files/film.mkv", "Heuristics.Limits.Exceeded.MaxFileSize"),
            )
        )
        self.assertEqual(self.verdict(out), "INFECTED")
        self.assertFalse(any("didn't finish" in f["msg"] for f in out))

    def test_flags_password_protected_archives(self):
        self.scan(clam(0))
        self.assertIn("--alert-encrypted-archive=yes", self.cmd)
        self.assertIn("--alert-encrypted-doc=no", self.cmd)  # locked PDFs are common and harmless
        self.assertNotIn("--alert-encrypted=no", self.cmd)

    def test_renamed_or_deeply_nested_locked_archive_is_not_clean(self):
        # The three bypasses from the audit: ClamAV catches each one, and 7z's check doesn't.
        for rel, sig in (
            ("files/data.dat", "Heuristics.Encrypted.Zip"),
            ("files/setup.bin", "Heuristics.Encrypted.7Zip"),
            ("extracted/a.zip.d/b.zip.d/c.zip.d/d.zip", "Heuristics.Encrypted.Zip"),
        ):
            with self.subTest(rel=rel):
                out = self.scan(clam(1, self.line(rel, sig)))
                self.assertEqual(self.verdict(out), "SUSPICIOUS", out)
                self.assertIn("password-protected", out[0]["msg"])
                self.assertFalse(any("didn't finish" in f["msg"] for f in out), out)

    def test_locked_archive_next_to_a_big_video_still_finishes(self):
        out = self.scan(
            clam(
                1,
                self.line("files/extras.dat", "Heuristics.Encrypted.Zip")
                + self.line("files/film.mkv", "Heuristics.Limits.Exceeded.MaxFileSize"),
            )
        )
        self.assertEqual(self.verdict(out), "SUSPICIOUS", out)
        self.assertFalse(any("didn't finish" in f["msg"] for f in out), out)

    def test_archive_7z_already_flagged_isnt_reported_twice(self):
        with mock.patch.object(st, "run", return_value=clam(1, self.line("files/a.zip", "Heuristics.Encrypted.Zip"))):
            out = st.clamav_scan(self.d, flagged=frozenset({"a.zip"}))
        self.assertEqual(out, [])

    def put(self, rel, data=b"x"):
        p = self.d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return f"{self.d}/{rel}"

    def test_is_not_run_with_only_infected_output(self):
        self.scan(clam(0))
        self.assertNotIn("-i", self.cmd)  # per-file lines are needed to account for every file

    def test_unreadable_file_next_to_a_big_video_is_not_clean(self):
        # Reproduced in the VM: a mode-000 file in an archive, next to a movie ClamAV skips for size.
        film = self.put("files/Film/big.mkv")
        codec = self.put("extracted/extras.tar.d/codec.exe")
        out = self.scan(
            clam(
                2,
                self.line("files/Film/big.mkv", "Heuristics.Limits.Exceeded.MaxFileSize")
                + f"{film}: Virus(es) detected ERROR\n"
                + f"{codec}: Access denied\n",
            )
        )
        self.assertEqual(self.verdict(out), "SUSPICIOUS", out)
        self.assertIn(
            st.finding(st.DANGER, "extras.tar.d/codec.exe", "wasn't virus-scanned (ClamAV couldn't read it)"), out
        )

    def test_unreadable_file_with_no_output_at_all_is_not_clean(self):
        film = self.put("files/Film/big.mkv")
        self.put("extracted/extras.tar.d/codec.exe")
        out = self.scan(
            clam(
                2,
                self.line("files/Film/big.mkv", "Heuristics.Limits.Exceeded.MaxFileSize")
                + f"{film}: Virus(es) detected ERROR\n",
            )
        )
        self.assertEqual(self.verdict(out), "SUSPICIOUS", out)
        self.assertEqual([f["path"] for f in out if f["level"] == st.DANGER], ["extras.tar.d/codec.exe"])

    def test_unreadable_file_next_to_a_detection_is_still_reported(self):
        # Exit code 1 (a detection) used to hide the "Access denied" line.
        self.put("files/a.exe")
        locked = self.put("files/b.exe")
        out = self.scan(clam(1, self.line("files/a.exe", "Win.Trojan.X") + f"{locked}: Access denied\n"))
        self.assertIn("b.exe", [f["path"] for f in out if f["level"] == st.DANGER])

    def test_file_missing_from_clamav_output_is_not_clean(self):
        self.put("files/Show/a.exe")
        b = self.put("files/Show/b.mkv")
        out = self.scan(clam(0, f"{b}: OK\n"))
        self.assertEqual(self.verdict(out), "SUSPICIOUS", out)
        self.assertEqual(out, [st.finding(st.DANGER, "Show/a.exe", "wasn't virus-scanned (ClamAV couldn't read it)")])

    def test_every_file_accounted_for_is_clean(self):
        a, b, e = self.put("files/Show/a.exe"), self.put("files/Show/x: OK"), self.put("files/empty", b"")
        film = self.put("files/Show/film.mkv")
        (self.d / "files" / "Show" / "link").symlink_to("a.exe")
        out = self.scan(
            clam(
                2,
                f"{a}: OK\n{b}: OK\n{e}: Empty file\n{self.d}/files/Show/link: Symbolic link\n"
                + self.line("files/Show/film.mkv", "Heuristics.Limits.Exceeded.MaxFileSize")
                + f"{film}: Virus(es) detected ERROR\n",
            )
        )
        self.assertEqual(self.verdict(out), "CLEAN", out)

    def scan_names(self, names, stdout):
        # macOS won't create names that aren't UTF-8, so give the scan the walk the VM would see.
        (self.d / "files").mkdir(exist_ok=True)

        def walk(root):
            return [(n, 1) for n in names] if root.name == "files" else []

        with mock.patch.object(st, "walk_files", side_effect=walk):
            return self.scan(clam(0, stdout))

    def test_name_that_isnt_utf8_still_matches(self):
        # Seen in the VM: ClamAV prints the raw bytes, which decode to U+FFFD.
        out = self.scan_names([os.fsdecode(b"bad\xffname")], f"{self.d}/files/bad\ufffdname: OK\n")
        self.assertEqual(out, [])

    def test_one_line_cant_vouch_for_two_files(self):
        # Two names that ClamAV's lossy output can't tell apart need two lines.
        out = self.scan_names([os.fsdecode(b"a\xfe"), os.fsdecode(b"a\xff")], f"{self.d}/files/a\ufffd: OK\n")
        self.assertEqual(self.verdict(out), "SUSPICIOUS", out)

    def test_unknown_output_line_is_an_error(self):
        film = self.put("files/film.mkv")
        out = self.scan(
            clam(
                2,
                self.line("files/film.mkv", "Heuristics.Limits.Exceeded.MaxFileSize")
                + f"{film}: Virus(es) detected ERROR\nsomething unexpected\n",
            )
        )
        self.assertIn("didn't finish", out[-1]["msg"])

    def test_scans_take_turns(self):
        waited = threading.Event()
        with open(st.SCAN_LOCK, "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)  # another download is being scanned
            t = threading.Thread(target=self.scan, args=(clam(0), waited.set))
            t.start()
            self.assertTrue(waited.wait(5))
            self.assertTrue(t.is_alive())
        t.join(5)
        self.assertFalse(t.is_alive())


class TrustChecksum(unittest.TestCase):
    def test_only_the_verified_file_and_its_contents(self):
        def unscanned(p):
            return st.finding(st.WARN, p, "too large", unscanned=True)

        findings = [
            st.finding(st.INFO, "os.iso", "matches ✓", verified=True),
            unscanned("os.iso"),
            unscanned("os.iso.d/casper/filesystem.squashfs"),
            unscanned("os.iso.dx/other.bin"),
            unscanned("extra.exe"),
            st.finding(st.WARN, "os.iso.d/x.lnk", "not a size problem"),
        ]
        st.trust_checksum(findings, {"os.iso.d"})
        self.assertEqual([f["level"] for f in findings], [st.INFO, st.INFO, st.INFO, st.WARN, st.WARN, st.WARN])

    def test_programs_virustotal_never_saw_inside_the_verified_file(self):
        def unvouched(p):
            return st.finding(st.WARN, p, "program never seen by VirusTotal", unvouched=True)

        findings = [
            st.finding(st.INFO, "os.iso", "matches ✓", verified=True),
            unvouched("os.iso.d/EFI/boot/bootaa64.efi"),
            unvouched("extra/setup.exe"),
            st.finding(st.DANGER, "os.iso.d/EFI/boot/grubaa64.efi", "flagged by 1/70 engines"),
            st.finding(st.INFECTED, "os.iso.d/tool.exe", "ClamAV detected Win.Trojan.Agent"),
        ]
        st.trust_checksum(findings, {"os.iso.d"})
        self.assertEqual([f["level"] for f in findings], [st.INFO, st.INFO, st.WARN, st.DANGER, st.INFECTED])
        self.assertEqual(st.SCAN_VERDICT[st.max_level(findings[:2])], "CLEAN")

    def test_a_torrent_folder_named_like_the_verified_file_isnt_trusted(self):
        # Audit: the checksum for X/app.exe also cleared X/app.exe.d/evil.exe from the torrent.
        findings = [
            st.finding(st.INFO, "X/app.exe", "matches ✓", verified=True),
            st.finding(st.WARN, "X/app.exe.d/evil.exe", "never seen by VirusTotal", unvouched=True),
        ]
        st.trust_checksum(findings, set())
        self.assertEqual(findings[1]["level"], st.WARN)

    def test_no_match_trusts_nothing(self):
        findings = [st.finding(st.WARN, "os.iso", "too large", unscanned=True)]
        st.trust_checksum(findings)
        self.assertEqual(findings[0]["level"], st.WARN)


class Yara(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        rules = self.d / "rules.yarc"
        rules.write_bytes(b"compiled")
        mock.patch.object(st, "YARA_RULES", rules).start()
        self.addCleanup(mock.patch.stopall)

    def scan(self, stdout, rc=0, stderr=""):
        (self.d / "files").mkdir(exist_ok=True)
        calls = []

        def run(cmd, **kw):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, rc, stdout, stderr)

        with mock.patch.object(st, "run", side_effect=run):
            out = st.yara_scan(self.d)
        return out, calls

    def test_match_is_danger_with_the_rule_name(self):
        line = json.dumps(
            {
                "path": str(self.d / "extracted" / "a.zip.d" / "x.exe"),
                "rules": [{"rule": "MAL_Stealer", "description": "an info stealer"}],
            }
        )
        out, calls = self.scan(line + "\n")
        self.assertEqual([(f["level"], f["path"]) for f in out], [(st.DANGER, "a.zip.d/x.exe")])
        self.assertIn("MAL_Stealer (an info stealer)", out[0]["msg"])
        # Run as the torrent user, offline, in its own throwaway unit.
        self.assertIn("User=torrent", calls[0])
        self.assertIn("IPAddressDeny=any", calls[0])
        self.assertEqual(calls[0][calls[0].index("--") + 1 :][3], "yara-scan")

    def test_many_rules_are_summarised(self):
        line = json.dumps({"path": str(self.d / "files" / "x"), "rules": [{"rule": f"R{i}"} for i in range(5)]})
        out, _ = self.scan(line)
        self.assertIn("and 2 more", out[0]["msg"])

    def test_a_crash_is_a_warning_not_silence(self):
        out, _ = self.scan("", rc=1, stderr="Traceback...\nyara.Error: could not load rules")
        self.assertEqual(st.max_level(out), st.WARN)
        self.assertIn("could not load rules", out[0]["msg"])

    def test_garbage_lines_from_the_scanner_are_ignored(self):
        out, _ = self.scan('not json\n{"path": 5}\n')
        self.assertEqual(out, [])

    def test_no_rules_yet(self):
        st.YARA_RULES.unlink()
        out, calls = self.scan("")
        self.assertEqual((st.max_level(out), calls), (st.INFO, []))

    def test_scanner_skips_media_and_reports_matches(self):
        """cmd_yara_scan with a stand-in for the yara module (only installed in the VM)."""
        root = self.d / "files"
        for rel, data in {"Show/ep1.mkv": b"video", "Show/x.exe": b"MZbad", "Show/ok.txt": b"fine"}.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_bytes(data)
        seen = []

        class Rules:
            def match(self, filepath, timeout):
                seen.append(Path(filepath).name)
                hit = type("M", (), {"rule": "Bad", "meta": {"description": "bad"}})
                return [hit] if filepath.endswith(".exe") else []

        fake = type(sys)("yara")
        fake.load = lambda _path: Rules()
        fake.Error = Exception
        out = io.StringIO()
        with mock.patch.dict(sys.modules, {"yara": fake}), contextlib.redirect_stdout(out):
            st.cmd_yara_scan(argparse.Namespace(rules="r", roots=[str(root)]), {})
        self.assertEqual(sorted(seen), ["ok.txt", "x.exe"])
        self.assertEqual([json.loads(x)["path"] for x in out.getvalue().splitlines()], [str(root / "Show" / "x.exe")])


class Subtitles(unittest.TestCase):
    def test_srt_keeps_text_and_loses_control_characters(self):
        srt = b"1\r\n00:00:01,000 --> 00:00:02,000\r\nHello \x1b[31mthere\x07\r\n"
        self.assertEqual(st.sanitize_subtitle(srt, "srt"), b"1\n00:00:01,000 --> 00:00:02,000\nHello [31mthere\n")

    def test_ass_drops_embedded_fonts_and_pictures(self):
        ass = (
            b"[Script Info]\nTitle: x\n\n[V4+ Styles]\nStyle: Default,Arial\n\n[Fonts]\nfontname: evil.ttf\n"
            b"M8@#$%^\n\n[Graphics]\nfilename: x.png\nABCD\n\n[Events]\nDialogue: 0,0:00:01.00,0:00:02.00,Default,,0,0,0,,Hi\n"
        )
        out = st.sanitize_subtitle(ass, "ass")
        self.assertNotIn(b"evil.ttf", out)
        self.assertNotIn(b"x.png", out)
        self.assertIn(b"Style: Default,Arial", out)
        self.assertIn(b"Dialogue: 0,0:00:01.00", out)

    def test_other_encodings_are_kept(self):
        cp1251 = "1\n00:00:01,000 --> 00:00:02,000\nПривет\n".encode("cp1251")
        self.assertEqual(st.sanitize_subtitle(cp1251, "srt"), cp1251)
        utf16 = "1\n00:00:01,000 --> 00:00:02,000\nこんにちは\x07\n".encode("utf-16")
        self.assertEqual(
            st.sanitize_subtitle(utf16, "srt").decode("utf-16"), "1\n00:00:01,000 --> 00:00:02,000\nこんにちは\n"
        )

    def test_huge_lines_are_cut(self):
        self.assertEqual(len(st.sanitize_subtitle(b"A" * 10**6, "srt")), st.SUB_MAX_LINE)


class Disarm(unittest.TestCase):
    """ffmpeg and the PDF scrubber are stand-ins that write a "rebuilt" file, so this runs anywhere."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        mock.patch.object(st.shutil, "disk_usage", return_value=Usage(0, 0, 500 * GB)).start()
        self.addCleanup(mock.patch.stopall)
        self.commands = []

    def put(self, rel, data):
        p = self.d / "files" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p

    def fake_run(self, cmd, **kw):
        self.commands.append(cmd)
        if cmd[0] == "install":
            Path(cmd[-1]).mkdir(parents=True, exist_ok=True)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        inner = cmd[cmd.index("--") + 1 :]
        if self.fail_on and self.fail_on in " ".join(inner):
            return subprocess.CompletedProcess(cmd, 1, "", "Invalid data found when processing input")
        src = inner[-2] if inner[0].endswith("python3") else inner[inner.index("-i") + 1]
        Path(inner[-1]).write_bytes(b"rebuilt:" + Path(src).read_bytes()[:4])
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def disarm(self, fail_on=None):
        self.fail_on = fail_on
        with mock.patch.object(st, "run", side_effect=self.fake_run):
            return st.disarm(self.d)

    def test_media_is_rebuilt_in_place(self):
        video = self.put("Show/ep1.mkv", b"\x1a\x45\xdf\xa3" + b"\0" * 60)
        cover = self.put("Show/cover.jpg", b"\xff\xd8\xff\xe0" + b"\0" * 60)
        pdf = self.put("Show/notes.pdf", b"%PDF-1.7\n")
        sub = self.put("Show/ep1.srt", b"1\n00:00:01,000 --> 00:00:02,000\nhi\x07\n")
        text = self.put("Show/readme.txt", b"leave me")
        out = self.disarm()
        self.assertEqual(video.read_bytes(), b"rebuilt:\x1a\x45\xdf\xa3")
        self.assertTrue(cover.read_bytes().startswith(b"rebuilt:"))
        self.assertTrue(pdf.read_bytes().startswith(b"rebuilt:"))
        self.assertEqual(sub.read_bytes(), b"1\n00:00:01,000 --> 00:00:02,000\nhi\n")
        self.assertEqual(text.read_bytes(), b"leave me")
        self.assertIn("rebuilt 4", out[-1]["msg"])
        self.assertEqual(oct(video.stat().st_mode & 0o777), "0o644")
        self.assertFalse((self.d / "disarm").exists())
        self.assertEqual(
            sorted(p.name for p in (self.d / "files" / "Show").iterdir()),
            ["cover.jpg", "ep1.mkv", "ep1.srt", "notes.pdf", "readme.txt"],
        )  # no temp files left
        steps = [c for c in self.commands if c[0] == "systemd-run"]
        self.assertTrue(all("User=torrent" in c and "IPAddressDeny=any" in c for c in steps))
        ffmpeg = next(c[c.index("--") + 1 :] for c in steps if "ffmpeg" in c and "ep1.mkv" in " ".join(c))
        self.assertNotIn("0:t", " ".join(ffmpeg))  # attachments (fonts) aren't copied
        self.assertEqual(ffmpeg[ffmpeg.index("-c") + 1], "copy")

    def test_failure_keeps_the_original_and_warns(self):
        video = self.put("Show/ep1.mkv", b"\x1a\x45\xdf\xa3" + b"\0" * 60)
        out = self.disarm(fail_on="ep1.mkv")
        self.assertEqual(video.read_bytes()[:4], b"\x1a\x45\xdf\xa3")
        self.assertEqual([(f["level"], f["path"]) for f in out], [(st.WARN, "Show/ep1.mkv")])
        self.assertIn("Invalid data found", out[0]["msg"])

    def test_files_that_arent_what_they_claim_are_left_for_sniff(self):
        fake = self.put("Show/ep1.mkv", PE)
        self.assertEqual(self.disarm(), [])
        self.assertEqual(fake.read_bytes(), PE)

    def test_output_swapped_for_a_symlink_is_refused(self):
        target = self.put("Show/ep1.mkv", b"\x1a\x45\xdf\xa3")
        work = self.d / "work"
        work.mkdir()
        (work / "out.mkv").symlink_to("/etc/passwd")
        self.assertFalse(st.take_output(work / "out.mkv", target))
        self.assertEqual(target.read_bytes(), b"\x1a\x45\xdf\xa3")

    def test_only_media_and_book_torrents_without_a_checksum(self):
        self.assertTrue(st.disarm_enabled({}, {"category": "media"}))
        self.assertTrue(st.disarm_enabled({"DISARM_MEDIA": "yes"}, {"category": "docs"}))
        self.assertFalse(st.disarm_enabled({}, {"category": "software"}))
        self.assertFalse(st.disarm_enabled({}, {"category": "iso"}))
        self.assertFalse(st.disarm_enabled({}, {"category": "media", "sha256": "ab" * 32}))
        self.assertFalse(st.disarm_enabled({"DISARM_MEDIA": "no"}, {"category": "media"}))


if __name__ == "__main__":
    unittest.main()
