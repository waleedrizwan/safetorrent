"""Scan tests for the VM agent: archive extraction and ClamAV. 7z is replaced by
a fake that "unpacks" archives from a table and clamscan by canned results, so
these run anywhere."""

import shutil
import subprocess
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
        with mock.patch.object(st.system, "run", side_effect=fake):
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
            mock.patch.object(st.system, "stop_unit", side_effect=lambda _unit: stopped.set()),
            mock.patch.object(st.archives, "DISK_POLL_SECONDS", 0.01),
        ):
            out, _ = self.extract({"a.zip": {"files": {"x.bin": b"7 bytes"}, "during": during}}, [("a.zip", 100)])
        self.assertEqual(self.at(out, "a.zip")[0]["level"], st.DANGER)
        self.assertIn("filling the VM's disk", self.at(out, "a.zip")[0]["msg"])
        self.assertFalse((self.tmp / "extracted" / "a.zip.d").exists())

    def test_ordinary_extraction_isnt_stopped(self):
        with (
            mock.patch.object(st.system, "stop_unit") as stop,
            mock.patch.object(st.archives, "DISK_POLL_SECONDS", 0.01),
        ):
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
        with mock.patch.object(st.system, "run", side_effect=fake):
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
        with mock.patch.object(st.system, "run", side_effect=fake):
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


if __name__ == "__main__":
    unittest.main()
