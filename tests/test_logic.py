"""Pure-logic tests for the VM agent: progress parsing, firewall checks,
VirusTotal verdicts, stale-state recovery, folder names. Run anywhere."""

import contextlib
import datetime
import importlib.util
import io
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from test_rules import st

_spec = importlib.util.spec_from_file_location(
    "lookups", Path(__file__).resolve().parent.parent / "host" / "lookups.py"
)
lookups = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lookups)  # type: ignore[union-attr]

# Real aria2c output shapes (summary-interval mode).
ARIA2_DOWNLOADING = """
 *** Download Progress Summary as of Tue Sep 22 16:41:03 2026 ***
===============================================================================
[#e1a2b3 488MiB/3.7GiB(12%) CN:45 SD:12 DL:60MiB ETA:55s]
FILE: /srv/quarantine/847b30cc51/files/debian-13.7.0-arm64-DVD-1.iso
-------------------------------------------------------------------------------
"""
# Captured from aria2c 1.37 while seeding (it prints no sizes in this state).
ARIA2_SEEDING = """
[#c6a44a SEED(0.0) CN:3 SD:0]
"""
ARIA2_NO_PEERS_YET = """
[#e1a2b3 0B/0B CN:0 DL:0B]
"""


class QuarantineDisk(unittest.TestCase):
    def test_must_be_its_own_noexec_mount(self):
        good = "/dev/vdb /srv/quarantine ext4 rw,nosuid,nodev,noexec,relatime 0 0\n"
        self.assertTrue(st.quarantine_disk_ok("/dev/vda1 / ext4 rw 0 0\n" + good))
        self.assertFalse(st.quarantine_disk_ok("/dev/vda1 / ext4 rw 0 0\n"))
        self.assertFalse(st.quarantine_disk_ok(good.replace("noexec,", "")))
        self.assertFalse(st.quarantine_disk_ok(good.replace("nosuid,", "")))


class Progress(unittest.TestCase):
    def parse(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "aria2.log").write_text(text)
            return st.download_progress(Path(tmp))

    def test_downloading(self):
        p = self.parse(ARIA2_DOWNLOADING)
        self.assertEqual(
            p, {"done": "488MiB", "total": "3.7GiB", "percent": 12, "peers": "45", "speed": "60MiB", "eta": "55s"}
        )

    def test_seeding_line(self):
        p = self.parse(ARIA2_SEEDING)
        self.assertEqual(p, {"seeding": True, "ratio": "0.0", "percent": 100, "peers": "3"})

    def test_seeding_after_downloading(self):
        self.assertTrue(self.parse(ARIA2_DOWNLOADING + ARIA2_SEEDING)["seeding"])

    def test_uses_latest_line(self):
        p = self.parse(ARIA2_DOWNLOADING + ARIA2_DOWNLOADING.replace("12%", "40%"))
        self.assertEqual(p["percent"], 40)

    def test_before_metadata_is_none(self):
        self.assertIsNone(self.parse(ARIA2_NO_PEERS_YET))

    def test_no_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(st.download_progress(Path(tmp)))


class ExtraSignatures(unittest.TestCase):
    def test_only_the_malware_lists_are_switched_on(self):
        conf = st.fangfrisch_conf()
        self.assertIn("enabled = yes", conf)
        off = {line.split()[0][4:] for line in conf.splitlines() if line.startswith("url_")}
        for spam in ("junk", "phish", "scam", "spamattach", "foxhole_generic", "foxhole_js_ndb", "shelter"):
            self.assertIn(spam, off)
        for kept in ("badmacro", "malwarehash", "rogue", "winnow_malware"):
            self.assertNotIn(kept, off)

    def test_no_list_that_can_whitelist_files_or_switch_signatures_off(self):
        # Audit: .fp and .ign2 lists from a third-party mirror could blind ClamAV.
        off = {line.split()[0][4:] for line in st.fangfrisch_conf().splitlines() if line.startswith("url_")}
        self.assertIn("malwareexpert_fp", off)
        self.assertIn("sigwhitelist", off)
        self.assertFalse([n for n in st.EXTRA_SIGNATURES if n.endswith((".fp", ".ign", ".ign2", ".sfp"))])

    def test_whitelists_left_by_earlier_versions_are_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp)
            for name in ("sigwhitelist.ign2", "malware.expert.fp", "badmacro.ndb"):
                (db / name).write_text("x")
            with (
                mock.patch.object(st.settings, "CLAMAV_DB", db),
                mock.patch.object(st.clamav, "FANGFRISCH_CONF", db / "conf"),
                mock.patch.object(st.clamav, "FANGFRISCH_DB", db / "f" / "db.sqlite"),
                mock.patch.object(st.system, "run", return_value=subprocess.CompletedProcess([], 0, "", "")),
            ):
                st.update_extra_signatures()
            self.assertEqual(sorted(p.name for p in db.iterdir() if p.is_file()), ["badmacro.ndb", "conf"])

    @contextlib.contextmanager
    def lists(self, file_days=0.0, checked_hours=0.0, **by_name):
        """The lists on disk and fangfrisch's own log: when each was last checked (None: never)."""
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp)
            sigs = db / "badmacro.ndb"
            sigs.write_text("x")
            changed = time.time() - file_days * 86400
            os.utime(sigs, (changed, changed))
            with contextlib.closing(sqlite3.connect(db / "db.sqlite")) as log, log:
                log.execute("CREATE TABLE refreshlog (url VARCHAR PRIMARY KEY, updated DATETIME)")
                for name in st.EXTRA_SIGNATURES:
                    hours = by_name.get(name.split(".")[0], checked_hours)
                    if hours is None:
                        continue
                    when = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours)
                    row = (st.clamav.SANESECURITY_MIRROR + name, when.strftime("%Y-%m-%d %H:%M:%S.%f"))
                    log.execute("INSERT INTO refreshlog VALUES (?, ?)", row)
            with (
                mock.patch.object(st.settings, "CLAMAV_DB", db),
                mock.patch.object(st.clamav, "FANGFRISCH_CONF", db / "conf"),
                mock.patch.object(st.clamav, "FANGFRISCH_DB", db / "db.sqlite"),
                mock.patch.object(st.system, "run", return_value=subprocess.CompletedProcess([], 0, "", "")),
            ):
                yield db

    def test_a_list_the_publisher_hasnt_changed_is_still_current(self):
        with self.lists(file_days=16, checked_hours=0.5):
            self.assertEqual(st.clamav.extra_signatures_check()[0], "ok")
            self.assertIsNone(st.update_extra_signatures())

    def test_a_refresh_that_failed_is_reported_though_fangfrisch_exits_0(self):
        # Seen on the real VM: DNS was down, the unit still finished "successfully".
        with self.lists(checked_hours=16 * 24):
            self.assertIn("couldn't download", st.update_extra_signatures() or "")

    def test_one_list_left_behind_is_enough_to_warn(self):
        for hours in (16 * 24, None):
            with self.subTest(hours=hours), self.lists(winnow_malware_links=hours):
                self.assertEqual(st.clamav.extra_signatures_check()[0], "warn")
                self.assertIsNotNone(st.update_extra_signatures())

    def test_an_unreadable_log_warns(self):
        with self.lists() as db:
            (db / "db.sqlite").write_text("not a database")
            self.assertEqual(st.clamav.extra_signatures_check()[0], "warn")
            self.assertIsNotNone(st.update_extra_signatures())


class Verdicts(unittest.TestCase):
    def test_worst_finding_wins(self):
        f = [st.finding(st.INFO, "", "a"), st.finding(st.WARN, "", "b"), st.finding(st.INFECTED, "", "c")]
        self.assertEqual(st.SCAN_VERDICT[st.max_level(f)], "INFECTED")
        self.assertEqual(st.SCAN_VERDICT[st.max_level([])], "CLEAN")
        self.assertEqual(st.PRE_VERDICT[st.max_level([st.finding(st.DANGER, "", "x")])], "REJECTED")


class StaleState(unittest.TestCase):
    def make(self, tmp, item_id="abcdef0123", **meta):
        d = Path(tmp) / item_id
        d.mkdir()
        base = {"id": item_id, "status": "downloading", "precheck": {"verdict": "OK", "findings": []}}
        (d / "meta.json").write_text(json.dumps({**base, **meta}))
        return d

    def test_dead_download_becomes_resumable(self):
        with tempfile.TemporaryDirectory() as tmp:
            m = st.item_view(self.make(tmp, status="downloading"), running=set())
            self.assertEqual(m["status"], "incomplete")
            self.assertIn("Interrupted", m["error"])

    def test_dead_scan_goes_back_to_downloaded(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(st.item_view(self.make(tmp, status="scanning"), running=set())["status"], "downloaded")

    def test_running_download_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            m = st.item_view(self.make(tmp, status="downloading"), running={"abcdef0123"})
            self.assertEqual((m["status"], m["running"]), ("downloading", True))

    def test_just_queued_is_given_time_to_start(self):
        with tempfile.TemporaryDirectory() as tmp:
            m = st.item_view(self.make(tmp, status="queued", queued_at=time.time()), running=set())
            self.assertEqual(m["status"], "queued")
            m = st.item_view(self.make(tmp, item_id="abcdef0124", status="queued", queued_at=0), running=set())
            self.assertEqual(m["status"], "incomplete")


class FolderNames(unittest.TestCase):
    def test_cannot_escape_download_folder(self):
        for evil in ("../../Library/LaunchAgents", "/etc/passwd", "..", "a/../../b", "..\\..\\x"):
            name = st.safe_folder_name(evil, "fallback")
            self.assertNotIn("/", name)
            self.assertNotIn("\\", name)
            self.assertNotIn(name, ("", ".", ".."))

    def test_strips_control_and_bidi(self):
        name = st.safe_folder_name("Movie‮gpj.exe\x07\n", "id")
        self.assertEqual(name, "Moviegpj.exe__")

    def test_length_and_fallback(self):
        self.assertEqual(len(st.safe_folder_name("x" * 500, "id")), 120)
        self.assertEqual(st.safe_folder_name("...", "abc123"), "abc123")


class HealthChecks(unittest.TestCase):
    def db(self, age_days):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        if age_days is not None:
            p = Path(tmp) / "daily.cld"
            p.write_text("x")
            t = time.time() - age_days * 86400
            os.utime(p, (t, t))
        return mock.patch.object(st.settings, "CLAMAV_DB", Path(tmp))

    def test_virus_db_ages(self):
        for age, state in ((None, "block"), (0.2, "ok"), (4, "warn"), (8, "block")):
            with self.db(age):
                self.assertEqual(st.virusdb_check()[0], state, age)

    def test_disk_thresholds(self):
        gb = 1024**3
        self.assertEqual(st.disk_check(2 * gb)[0], "block")
        self.assertEqual(st.disk_check(10 * gb)[0], "warn")
        self.assertEqual(st.disk_check(50 * gb)[0], "ok")


class TerminalOutput(unittest.TestCase):
    """Torrent names and paths are printed in the Mac's terminal before you decide to
    download. StringIO isn't a TTY, so paint() adds no escapes: any in the output came
    from the torrent."""

    BAD = ("\x1b", "\x07", "\x9b", "\x90")

    def printed(self, fn, *args) -> str:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            fn(*args)
        return out.getvalue()

    def assertClean(self, out):
        for c in self.BAD:
            self.assertNotIn(c, out)

    def test_findings_cant_inject_escape_sequences(self):
        out = self.printed(st.print_findings, [st.finding(st.DANGER, "\x1b]52;c;ZWNobyBo\x07a.mkv", "x\x1b[2J\x9b")])
        self.assertClean(out)
        self.assertIn("a.mkv", out)

    def test_names_cant_fake_extra_lines(self):
        out = self.printed(st.print_findings, [st.finding(st.WARN, "a\nPre-download check: OK", "m")])
        self.assertEqual(out.count("\n"), 1)

    def test_report_and_list_names_are_neutralised(self):
        meta = {
            "id": "abcdef0123",
            "name": "\x1b[1;32mCLEAN\x1b[0m",
            "total": 10,
            "file_count": 1,
            "category": "media",
            "status": "scanned",
            "added": "2026",
            "released_to": "/x\x1b]0;t\x07",
            "error": "e\x1b[2K",
            "precheck": {"verdict": "OK", "findings": []},
            "scan": {"verdict": "CLEAN", "findings": [st.finding(st.INFO, "\x1bP", "\x1b[8m")]},
        }
        self.assertClean(self.printed(st.print_report, meta))
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / meta["id"]).mkdir()
        st.save_meta(tmp / meta["id"], meta)
        with (
            mock.patch.object(st.settings, "QUARANTINE", tmp),
            mock.patch.object(st.pipeline, "active_units", return_value=set()),
        ):
            out = self.printed(st.cmd_list, None, {})
        self.assertIn("CLEAN", out)
        self.assertClean(out)

    def test_bidi_is_made_visible(self):
        self.assertIn("<U+202E>", st.shown("photo‮gpj.exe"))

    def test_ordinary_unicode_names_unchanged(self):
        name = "Amélie (2001) 日本語 🎬"
        self.assertEqual(st.shown(name), name)
        self.assertIn(name, self.printed(st.print_findings, [st.finding(st.INFO, name, "ok")]))


if __name__ == "__main__":
    unittest.main()


class KeysStayOnTheMac(unittest.TestCase):
    """The VM never holds an API key; it asks, and the Mac answers."""

    def test_keys_in_the_vm_config_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(st.settings, "CONFIG_DIR", Path(tmp)):
            (Path(tmp) / "config").write_text("VT_API_KEY=abc\nANTHROPIC_API_KEY=sk\nAI_REVIEW=yes\n")
            cfg = st.load_config()
        self.assertFalse({"VT_API_KEY", "ANTHROPIC_API_KEY"} & set(cfg))
        self.assertEqual(cfg["AI_REVIEW"], "yes")

    def test_answers_from_the_mac_replace_the_stand_ins(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "abcdef0123"
            (d / "files" / "app").mkdir(parents=True)
            (d / "files" / "app" / "setup.exe").write_bytes(b"MZ-k1")
            pending = st.vt_pending(d)
            self.assertEqual([(f["level"], bool(f.get("unvouched"))) for f in pending], [(st.WARN, True)])
            meta = {
                "id": "abcdef0123",
                "status": "scanned",
                "category": "software",
                "name": "App",
                "scan": {"verdict": "WARNING", "findings": pending, "at": "t", "base": [], "lookups": "pending"},
            }
            (d / "meta.json").write_text(json.dumps(meta))
            cfg = dict(st.DEFAULTS, HASHLOOKUP="no")
            sha = st.sha256_file(d / "files" / "app" / "setup.exe")
            args = mock.Mock(id="abcdef0123", stage="vt")
            answer = {"results": {sha: ["found", {"malicious": 0, "undetected": 70}, {}]}}
            out = io.StringIO()
            with (
                mock.patch.object(st.settings, "QUARANTINE", Path(tmp)),
                mock.patch.object(st.pipeline, "active_units", return_value=set()),
                mock.patch.object(st.codesign, "authenticode_vouch", return_value=[]),
                mock.patch.object(st.sys, "stdin", io.StringIO(json.dumps(answer))),
                contextlib.redirect_stdout(out),
            ):
                self.assertEqual(st.cmd_lookups(args, cfg), 0)
                self.assertEqual(json.loads(out.getvalue()), {"vt": [sha]})
                st.cmd_apply_lookups(args, cfg)
            scan = json.loads((d / "meta.json").read_text())["scan"]
        self.assertEqual((scan["verdict"], scan["lookups"], scan["at"]), ("CLEAN", "done", "t"))
        self.assertFalse(any(f.get("vt_pending") for f in scan["findings"]))


class LookupProgress(unittest.TestCase):
    def test_no_progress_line_when_not_a_terminal(self):
        err = io.StringIO()
        with (
            mock.patch.object(lookups, "vt_lookup", return_value=["unknown", None, {}]),
            mock.patch.object(lookups.sys, "stderr", err),
        ):
            out = lookups.vt({"vt": ["a" * 64, "b" * 64]}, "k", sleep=lambda _s: None)
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(sorted(out["results"]), ["a" * 64, "b" * 64])
