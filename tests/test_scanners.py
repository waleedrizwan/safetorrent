"""Tests for the VM agent's ClamAV and YARA scans."""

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
from pathlib import Path
from unittest import mock

from test_rules import st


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
        mock.patch.object(st.settings, "CLAMAV_DB", db).start()
        mock.patch.object(st.settings, "SCAN_LOCK", self.tmp / "scan.lock").start()
        self.addCleanup(mock.patch.stopall)

    def scan(self, res, on_wait=None, unpacked=frozenset()):
        with mock.patch.object(st.system, "run", return_value=res) as run:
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
        self.put("files/Film/film.mkv", b"\x1a\x45\xdf\xa3")
        self.put("files/Film/extras.mp4", b"\0\0\0\x18ftypmp42")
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
        with mock.patch.object(
            st.system, "run", return_value=clam(1, self.line("files/a.zip", "Heuristics.Encrypted.Zip"))
        ):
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

    def test_looks_deeper_than_clamavs_15_folders(self):
        # ClamAV silently skips deeper files. Debian's installer has drivers 15 folders down
        # once unpacked, so the real thing came out SUSPICIOUS.
        self.scan(clam(0))
        depth = [int(a.split("=")[1]) for a in self.cmd if a.startswith("--max-dir-recursion=")]
        self.assertEqual(depth, [1000])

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
        film = self.put("files/Show/film.mkv", b"\x1a\x45\xdf\xa3")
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

        with mock.patch.object(st.store, "walk_files", side_effect=walk):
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


class Yara(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        rules = self.d / "rules.yarc"
        rules.write_bytes(b"compiled")
        mock.patch.object(st.yara_rules, "YARA_RULES", rules).start()
        self.addCleanup(mock.patch.stopall)

    def scan(self, stdout, rc=0, stderr=""):
        (self.d / "files").mkdir(exist_ok=True)
        calls = []

        def run(cmd, **kw):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, rc, stdout, stderr)

        with mock.patch.object(st.system, "run", side_effect=run):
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
        self.assertEqual((st.max_level(out), out[0]["unscanned"], calls), (st.WARN, True, []))

    def test_scanner_skips_media_and_reports_matches(self):
        """cmd_yara_scan with a stand-in for the yara module (only installed in the VM)."""
        root = self.d / "files"
        for rel, data in {
            "Show/ep1.mkv": b"\x1a\x45\xdf\xa3video",
            "Show/fake.mkv": b"text",
            "Show/x.exe": b"MZbad",
            "Show/ok.txt": b"fine",
        }.items():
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
        self.assertEqual(sorted(seen), ["fake.mkv", "ok.txt", "x.exe"])
        self.assertEqual([json.loads(x)["path"] for x in out.getvalue().splitlines()], [str(root / "Show" / "x.exe")])


if __name__ == "__main__":
    unittest.main()
