"""Tests for what `safetorrent release` does before and after its final scan: a clean VM, the
name a file ends up with, --force, and not taking the VM's word for ids and settings."""

import re
import subprocess
import unittest
from pathlib import Path

from test_cli import RID, ROOT, ReleaseBase


class CleanVm(ReleaseBase):
    def test_the_final_scan_runs_in_a_restored_vm_with_a_fresh_agent(self):
        """Audit: a file that took over the VM in the first scan also got to do the second."""
        self.assertEqual(self.release("scanned", "CLEAN").returncode, 0)
        calls = self.calls()

        def at(what):
            return next(i for i, c in enumerate(calls) if what in c)

        self.assertLess(at("stop safetorrent"), at("start safetorrent"))
        self.assertLess(at("start safetorrent"), at("copy -r"))
        self.assertLess(at("copy -r"), at("st-guest refresh-defs"))
        self.assertLess(at("st-guest refresh-defs"), at("st-guest rescan"))
        self.assertEqual(Path(str(self.log) + ".dir/disk").read_text(), "sealed\n")

    def test_a_running_download_isnt_killed(self):
        self.env["FAKE_ITEMS"] = '{"items": [{"status": "downloading"}]}'
        res = self.release("scanned", "CLEAN")
        self.assertIn("another download is still running", res.stderr)
        self.assertIn("reset --force", res.stderr)
        self.assert_nothing_copied(res)
        self.assertFalse(any(c.startswith("stop") for c in self.calls()))

    def test_reset_force_doesnt_ask_the_vm(self):
        self.env["FAKE_ITEMS"] = '{"items": [{"status": "scanning"}]}'
        for args, rc in ((["reset"], 1), (["reset", "--force"], 0)):
            res = self.cli(*args)
            self.assertEqual(res.returncode, rc, res.stderr)

    def test_nothing_restores_the_vm_during_a_release(self):
        lock = self.home / ".config" / "safetorrent" / "vm.lock"
        lock.mkdir(parents=True)
        other = subprocess.Popen(["/bin/bash", "-c", "exec -a safetorrent sleep 60"])
        self.addCleanup(other.wait)
        self.addCleanup(other.kill)
        (lock / "pid").write_text(str(other.pid))
        self.env["FAKE_RELEASE_INFO"] = "\t".join([RID, "released", "CLEAN", "auto", "Show"])
        for args in (["reset"], ["reset", "--force"], ["gate"], ["update"], ["release", RID, "--again"]):
            with self.subTest(args):
                res = self.cli(*args)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("being copied to your Mac", res.stderr)
        self.assertFalse(any(c.startswith("stop") for c in self.calls()))

    def test_a_lock_whose_pid_now_belongs_to_something_else_is_taken_over(self):
        lock = self.home / ".config" / "safetorrent" / "vm.lock"
        lock.mkdir(parents=True)
        other = subprocess.Popen(["sleep", "60"])
        self.addCleanup(other.wait)
        self.addCleanup(other.kill)
        (lock / "pid").write_text(str(other.pid))
        self.assertEqual(self.release("scanned", "CLEAN").returncode, 0)
        self.assertFalse(lock.exists())

    def test_the_lock_goes_when_a_release_fails(self):
        self.env["FAKE_ITEMS"] = '{"items": [{"status": "downloading"}]}'
        self.assertNotEqual(self.release("scanned", "CLEAN").returncode, 0)
        self.assertFalse((self.home / ".config" / "safetorrent" / "vm.lock").exists())

    def test_failed_definitions_or_rescan_stop_the_release(self):
        fake = self.tmp / "bin" / "limactl"
        original = fake.read_text()
        for step in ("refresh-defs", "rescan"):
            with self.subTest(step):
                self.log.unlink(missing_ok=True)
                fake.write_text(
                    original.replace("refresh-defs|rescan|vpn)", f"{step}) exit 1 ;;\n      refresh-defs|rescan|vpn)")
                )
                self.assert_nothing_copied(self.release("scanned", "CLEAN"))

    def cli(self, *args):
        return subprocess.run(
            [str(ROOT / "safetorrent"), *args], env=self.env, capture_output=True, text=True, timeout=30, check=False
        )


class FinalName(ReleaseBase):
    def one_file(self, name, data=b"harmless text\n"):
        for p in self.vm_files.rglob("*"):
            if p.is_file():
                p.unlink()
        (self.vm_files / "Show").rmdir()
        (self.vm_files / name).write_bytes(data)

    def test_a_checked_text_file_cant_land_as_a_program(self):
        """Audit: the copy got its name after every check had looked at another one."""
        self.one_file("notes.txt")
        for name in ("notes.terminal", "notes.mobileconfig", "run.command", "app.jar"):
            with self.subTest(name):
                res = self.release("scanned", "CLEAN", name)
                self.assertNotEqual(res.returncode, 0)
                self.assertEqual([p.name for p in self.downloads.iterdir()], [])

    def test_a_folder_cant_land_as_an_app(self):
        res = self.release("scanned", "CLEAN", "Show.app")
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(list(self.downloads.iterdir()), [])

    def test_several_top_level_entries_go_in_one_folder(self):
        (self.vm_files / "Show2").mkdir()
        (self.vm_files / "Show2" / "ep2.mkv").write_bytes(b"\x1a\x45\xdf\xa3")
        res = self.release("scanned", "CLEAN", "Show")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(sorted(p.name for p in (self.downloads / "Show").iterdir()), ["Show", "Show2"])


class Force(ReleaseBase):
    def later(self, verdict, *args, first="WARNING"):
        self.log.unlink(missing_ok=True)
        Path(str(self.log) + ".asked").unlink(missing_ok=True)
        self.env["FAKE_INFO2_AFTER"] = "1"
        self.env["FAKE_RELEASE_INFO2"] = "\t".join([RID, "scanned", verdict, "auto", "Show"])
        return self.release("scanned", first, "Show", *args)

    def test_a_better_rescan_is_copied(self):
        """Audit: WARNING turning CLEAN was refused every time, --force or not."""
        res = self.later("CLEAN", "--force")
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_a_worse_rescan_is_refused_once_then_force_works(self):
        res = self.later("INFECTED", "--force")
        self.assertIn("changed", res.stderr)
        self.assert_nothing_copied(res)
        self.assertEqual(self.later("INFECTED", "--force", first="INFECTED").returncode, 0)

    def test_an_old_hold_record_cant_stand_in_for_force(self):
        self.expired_hold("WARNING")
        self.env["FAKE_RELEASE_INFO"] = "\t".join([RID, "scanned", "CLEAN", "auto", "Show"])
        self.env["FAKE_INFO2_AFTER"] = "1"
        self.env["FAKE_RELEASE_INFO2"] = "\t".join([RID, "scanned", "WARNING", "auto", "Show"])
        res = subprocess.run(
            [str(ROOT / "safetorrent"), "release", RID],
            env=self.env, capture_output=True, text=True, timeout=30, check=False,
        )  # fmt: skip
        self.assert_nothing_copied(res)

    def test_escape_codes_in_a_verdict_dont_reach_the_terminal(self):
        res = self.later("CLEAN\x1b]52;c;x\x07", first="CLEAN")
        self.assert_nothing_copied(res)
        self.assertNotIn("\x1b]", res.stderr)


class VmAnswers(ReleaseBase):
    def test_an_id_cant_write_outside_the_hold_folder(self):
        script = (ROOT / "safetorrent").read_text()
        body = script[: script.rindex('main "$@"')]
        res = subprocess.run(
            ["/bin/bash", "-c", body + '\nrecord_hold "../../../.zprofile" CLEAN'],
            env=self.env, capture_output=True, text=True, timeout=30, check=False,
        )  # fmt: skip
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("invalid id", res.stderr)
        self.assertFalse((self.home / ".zprofile").exists())

    def test_ai_review_off_on_the_mac_means_no_call(self):
        fake = self.tmp / "bin" / "limactl"
        fake.write_text(
            fake.read_text().replace(
                """apply-lookups) cat > "$FAKE_LOG.answer"; echo '{}' ;;""",
                """apply-lookups) cat >> "$FAKE_LOG.answer"; echo '{"model": "x"}' ;;""",
            )
        )
        conf = self.home / ".config" / "safetorrent" / "config"
        conf.parent.mkdir(parents=True)
        conf.write_text("AI_REVIEW=no\nANTHROPIC_API_KEY=sk-test\n")
        self.assertEqual(self.release("scanned", "CLEAN").returncode, 0)
        self.assertIn('{"st_off": true}', Path(str(self.log) + ".answer").read_text())

    def test_commented_out_keys_stay_on_the_mac(self):
        conf = self.home / ".config" / "safetorrent" / "config"
        conf.parent.mkdir(parents=True)
        conf.write_text("#VT_API_KEY=old1\n # export ANTHROPIC_API_KEY=old2\nSEED_MINUTES=5\n")
        subprocess.run(
            [str(ROOT / "safetorrent"), "vpn"], env=self.env, capture_output=True, text=True, timeout=30, check=False
        )
        self.assertEqual((Path(str(self.log) + ".pushed") / "config").read_text(), "SEED_MINUTES=5\n")


class Script(unittest.TestCase):
    def test_everything_that_reads_the_copy_runs_in_the_sandbox(self):
        text = (ROOT / "safetorrent").read_text().replace("\\\n", " ")
        for tool in ("receive.py", "recheck.py", "programs.py"):
            uses = [ln for ln in text.splitlines() if f"host/{tool}" in ln and not ln.strip().startswith("#")]
            self.assertEqual(len(uses), 1, tool)
            self.assertRegex(uses[0], r'sandboxed "\$stage"\s+/usr/bin/python3 -I "\$ROOT/host/' + re.escape(tool))
        self.assertIn('sandbox-exec -f "$ROOT/host/receive.sb"', text)


if __name__ == "__main__":
    unittest.main()
