"""Tests for the copy step of `safetorrent release`: special files, the manifest, the
terminal, and the checks the Mac makes on what arrives."""

import io
import os
import stat
import subprocess
import sys
import tarfile
import unittest

from test_cli import RID, ReleaseBase


class ReleaseCopy(ReleaseBase):
    def test_symlink_in_the_copy_is_refused(self):
        (self.home / ".ssh").mkdir()
        os.symlink(self.home / ".ssh", self.vm_files / "Show" / "Subs")
        self.assert_special_refused()

    def test_fifo_in_the_copy_is_refused(self):
        os.mkfifo(self.vm_files / "Show" / "pipe")
        self.assert_special_refused()

    def test_setuid_and_group_write_are_stripped(self):
        os.chmod(self.vm_files / "Show" / "ep1.mkv", 0o6777)
        self.assertEqual(self.release("scanned", "CLEAN").returncode, 0)
        mode = os.stat(self.downloads / "Show" / "ep1.mkv").st_mode
        self.assertEqual(mode & (stat.S_ISUID | stat.S_ISGID | stat.S_IWGRP | stat.S_IWOTH), 0)

    def test_file_changed_after_the_scan_is_refused(self):
        self.env["FAKE_MANIFEST"] = str(self.manifest_of({"Show/ep1.mkv": b"\x1a\x45\xdf\xa3original"}))
        self.assert_mismatch_refused(self.release("scanned", "CLEAN"), "changed after the scan")

    def test_extra_or_missing_file_is_refused(self):
        video = (self.vm_files / "Show" / "ep1.mkv").read_bytes()
        self.env["FAKE_MANIFEST"] = str(self.manifest_of({"Show/ep1.mkv": video}))
        # Empty, so the stream isn't bigger than what was scanned and the manifest check is what refuses it.
        (self.vm_files / "Show" / "extra.exe").write_bytes(b"")
        self.assert_mismatch_refused(self.release("scanned", "CLEAN"), "never scanned: Show/extra.exe")
        self.log.unlink()
        (self.vm_files / "Show" / "extra.exe").write_bytes(b"MZ")
        self.assert_mismatch_refused(self.release("scanned", "CLEAN"), "more than was scanned")
        (self.vm_files / "Show" / "extra.exe").unlink()
        self.log.unlink()
        self.env["FAKE_MANIFEST"] = str(self.manifest_of({"Show/ep1.mkv": video, "Show/ep2.mkv": video}))
        self.assert_mismatch_refused(self.release("scanned", "CLEAN"), "missing: Show/ep2.mkv")

    def test_escape_sequences_in_the_manifest_dont_reach_the_terminal(self):
        # Audit: the manifest comes from the VM, and missing paths were printed as they were.
        video = (self.vm_files / "Show" / "ep1.mkv").read_bytes()
        self.env["FAKE_MANIFEST"] = str(self.manifest_of({"Show/ep1.mkv": video, "Show/\x1b]52;c;aGk=\x07x": b""}))
        res = self.release("scanned", "CLEAN")
        self.assert_mismatch_refused(res, "missing: Show/?]52;c;aGk=?x")
        self.assertNotIn("\x1b]", res.stderr)  # only the CLI's own colours

    def test_status_from_the_vm_is_printed_safely(self):
        res = self.release("scan\x1b]0;pwned\x07", "CLEAN")
        self.assertIn("(status: scan????pwned?)", res.stderr)
        self.assertNotIn("\x1b]", res.stderr)

    def test_hostile_stream_from_the_vm_writes_nothing_outside(self):
        """A compromised VM sends whatever it likes: a path out of the staging folder."""
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            ti = tarfile.TarInfo("../../Library/LaunchAgents/evil.plist")
            ti.size = 2
            tar.addfile(ti, io.BytesIO(b"<x"))
        (self.tmp / "evil.tar").write_bytes(buf.getvalue())
        self.env["FAKE_TAR"] = str(self.tmp / "evil.tar")
        self.assert_mismatch_refused(self.release("scanned", "CLEAN"), "path leading out of the folder")
        self.assertFalse((self.home / "Library").exists())
        self.assertFalse((self.home / "Downloads" / "Library").exists())

    def test_missing_manifest_is_refused(self):
        self.env["FAKE_MANIFEST"] = "/nonexistent"
        self.assert_mismatch_refused(self.release("scanned", "CLEAN"), "record of what was scanned")

    def test_verdict_changed_during_copy_is_refused(self):
        self.env["FAKE_RELEASE_INFO2"] = "\t".join([RID, "scanned", "INFECTED", "auto", "Show", "later"])
        res = self.release("scanned", "CLEAN")
        self.assertTrue(any("st-guest send" in c for c in self.calls()))  # copied, then thrown away
        self.assert_mismatch_refused(res, "scan result changed while copying")

    @unittest.skipUnless(sys.platform == "darwin", "Gatekeeper's quarantine flag is macOS-only")
    def test_every_file_gets_gatekeeper_quarantine_flag(self):
        (self.vm_files / "Show" / "App.app" / "Contents").mkdir(parents=True)
        (self.vm_files / "Show" / "App.app" / "Contents" / "run").write_bytes(b"#!/bin/sh\n")
        # An unsigned app in a show: the Mac's own check holds it, so force it through, programs included.
        self.assertEqual(self.release("scanned", "CLEAN", "Show", "--force", "--program").returncode, 0)
        dest = self.downloads / "Show"
        paths = [dest, *dest.rglob("*")]
        self.assertGreater(len(paths), 4)
        for p in paths:
            flag = subprocess.run(
                ["xattr", "-p", "com.apple.quarantine", str(p)], capture_output=True, text=True, check=False
            )
            self.assertEqual(flag.returncode, 0, f"no quarantine flag on {p}")
            self.assertIn(";safetorrent;", flag.stdout)

    def test_mac_rechecks_what_the_vm_called_clean(self):
        """A taken-over VM can report CLEAN for anything; the Mac's own rules still catch it."""
        (self.vm_files / "Show" / "Codec_Installer.exe").write_bytes(b"MZ")  # smaller than the episode
        res = self.release("scanned", "CLEAN")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Codec_Installer.exe", res.stderr)
        self.assertIn("your Mac's own check held it back: Show/Codec_Installer.exe:", res.stderr)
        self.assertFalse(any("mark-released" in c for c in self.calls()))
        self.assertEqual(list(self.downloads.iterdir()), [])
        # --force overrides the check, but the program itself still stays in the VM...
        res = self.release("scanned", "CLEAN", "Show", "--force")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse((self.downloads / "Show" / "Codec_Installer.exe").exists())
        # ...unless --program is given too.
        res = self.release("scanned", "CLEAN", "Show", "--force", "--program", "--again")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(
            any(p.name.startswith("Show") and (p / "Codec_Installer.exe").exists() for p in self.downloads.iterdir())
        )

    def test_no_release_when_the_quarantine_flag_cant_be_set(self):
        """Some drives drop extended attributes: an app copied there would open with no Gatekeeper check."""
        fake = self.tmp / "bin" / "xattr"
        fake.write_text("#!/bin/sh\nexit 1\n")
        fake.chmod(0o755)
        res = self.release("scanned", "CLEAN")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("quarantine flag", res.stderr)
        self.assertFalse(any("mark-released" in c for c in self.calls()))
        self.assertEqual(list(self.downloads.iterdir()), [])  # nothing in place, staging cleaned up


if __name__ == "__main__":
    unittest.main()
