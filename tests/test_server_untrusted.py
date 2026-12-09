"""Tests that the GUI server treats what the VM says as untrusted (names, states, old VMs)."""

import os
import pwd
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_server import CHROME, ServerBase

XSS = "<img src=x onerror=\"document.title='PWNED'\">"


XSS2 = '<script>document.title="PWNED"</script>'


def hostile_state():
    finding = {"level": 2, "path": XSS + "/codec.exe", "msg": XSS2}
    item = {
        "id": "abcdef0123",
        "name": "Movie " + XSS,
        "total": XSS,
        "file_count": XSS,
        "category": "media",
        "status": "scanned",
        "phase": XSS,
        "error": XSS2,
        "auto_release": False,
        "released_to": XSS,
        "files": [{"path": XSS, "size": XSS}],
        "precheck": {"verdict": "OK", "findings": [finding]},
        "scan": {"verdict": "WARNING", "findings": [finding]},
    }
    stopped = dict(item, id='abcdef0124"><img src="x', status="vpn-failed", scan=None, name=XSS2)
    return {
        "vm": "Running",
        "free": 10**10,
        "items_error": None,
        "busy": {},
        "errors": {"abcdef0123": XSS},
        "health": {
            "blocked": True,
            "checks": [
                {"id": "vpn", "state": "block", "title": XSS, "detail": XSS2, "fix": "import_vpn"},
                {"id": "disk", "state": 'warn"><img src="x', "title": "t", "detail": "d", "fix": None},
            ],
        },
        "health_error": None,
        "items": [
            item,
            stopped,
            dict(
                item,
                id="abcdef0125",
                status="downloading",
                scan=None,
                progress={"percent": '5%"><img src="x', "done": "1"},
            ),
        ],
        "settings": {
            "vt_key_set": True,
            "vt_key_hint": XSS,
            "use_vpn": True,
            "vpn_config_present": True,
            "download_dir": XSS,
            "seed_minutes": "0",
        },
    }


class VmAge(ServerBase):
    def age_check(self, days_old):
        lima = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, lima, ignore_errors=True)
        (lima / "lima.yaml").write_text("x")
        born = os.stat(lima / "lima.yaml").st_birthtime
        listing = subprocess.CompletedProcess([], 0, str(lima) + "\n", "")
        with (
            mock.patch.object(self.srv.subprocess, "run", return_value=listing),
            mock.patch.object(self.srv.time, "time", return_value=born + days_old * 86400 + 60),
        ):
            return self.srv.vm_age_check()

    def test_fresh_vm(self):
        self.assertEqual(self.age_check(3)["state"], "ok")

    def test_old_vm_suggests_a_rebuild(self):
        check = self.age_check(45)
        self.assertEqual(check["state"], "warn")
        self.assertIn("45 days", check["detail"])
        self.assertIn("safetorrent rebuild", check["detail"])

    def test_missing_vm_adds_nothing(self):
        with mock.patch.object(self.srv.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "")):
            self.assertIsNone(self.srv.vm_age_check())


class UntrustedItems(ServerBase):
    """Everything in an item comes from the VM, which a compromised download could control."""

    ID = "abcdef0123"

    def downloads(self) -> Path:
        d = Path(self.home) / "Downloads" / "SafeTorrents"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def reveal(self, released_to):
        self.srv.State.items = [{"id": self.ID, "status": "released", "released_to": released_to}]
        # Patched rather than read from HOME: setUp's stopall also undoes the class's HOME patch.
        with (
            mock.patch.object(self.srv.subprocess, "run") as run,
            mock.patch.object(self.srv.configfile, "download_dir", return_value=self.downloads()),
        ):
            status = self.request("POST", f"/api/items/{self.ID}/reveal", {})[0]
        return status, [c.args[0] for c in run.call_args_list]

    def test_reveal_refuses_paths_outside_downloads(self):
        self.downloads()
        for target in (
            "/etc",
            "-a/Applications/Calculator.app",
            "/System/Applications/Utilities/Terminal.app",
            str(self.downloads() / ".." / ".."),
            str(self.downloads()),
            5,
            None,
        ):
            with self.subTest(target=target):
                status, calls = self.reveal(target)
                self.assertEqual(status, 400)
                self.assertEqual(calls, [])

    def test_reveal_refuses_a_symlink_out_of_downloads(self):
        (self.downloads() / "Linked").symlink_to("/etc")
        status, calls = self.reveal(str(self.downloads() / "Linked"))
        self.assertEqual((status, calls), (400, []))

    def test_reveal_inside_downloads_works(self):
        show = self.downloads() / "Show"
        show.mkdir(exist_ok=True)
        status, calls = self.reveal(str(show))
        self.assertEqual(status, 200)
        self.assertEqual(calls, [["open", "-R", str(show.resolve())]])

    def test_bad_items_from_the_vm_are_dropped_or_coerced(self):
        self.refresh.stop()
        self.guest.return_value = {
            "free": "lots",
            "items": [
                {"id": "../x", "status": "scanned"},
                "not a dict",
                {
                    "id": self.ID,
                    "status": "pwned",
                    "total": "<b>x</b>",
                    "file_count": -3,
                    "files": [{"path": "a", "size": "<i>"}],
                    "precheck": {"verdict": "<b>"},
                    "scan": {"verdict": "CLEAN<b>", "findings": [{"level": "9", "path": 1, "msg": None}]},
                },
            ],
        }
        self.srv.refresh_items()
        items = self.srv.State.items
        self.assertEqual([m["id"] for m in items], [self.ID])
        m = items[0]
        self.assertEqual((m["status"], m["total"], m["file_count"], m["files"][0]["size"]), ("broken", 0, 0, 0))
        self.assertEqual(m["precheck"]["verdict"], "WARNING")
        self.assertEqual(m["scan"]["verdict"], "SUSPICIOUS")  # never CLEAN, so never auto-released
        self.assertEqual(m["scan"]["findings"], [{"level": 3, "path": "1", "msg": ""}])
        self.assertEqual(self.srv.State.free, 0)

    def test_release_verdict_is_checked_too(self):
        base = {"id": self.ID, "status": "scanned"}
        self.assertEqual(
            self.srv.sanitize_item(dict(base, release_verdict="UNSCANNED"))["release_verdict"], "UNSCANNED"
        )
        self.assertEqual(
            self.srv.sanitize_item(dict(base, release_verdict="UNVOUCHED"))["release_verdict"], "UNVOUCHED"
        )
        self.assertEqual(self.srv.sanitize_item(dict(base, release_verdict="<b>"))["release_verdict"], "SUSPICIOUS")
        self.assertNotIn("release_verdict", self.srv.sanitize_item(base))

    def test_health_and_progress_are_checked_too(self):
        # Audit: a check's state and a download's percent went into the page unescaped.
        h = self.srv.sanitize_health(
            {
                "blocked": False,
                "checks": [
                    {
                        "id": "vpn",
                        "state": 'x"><button data-fix=update>',
                        "title": 5,
                        "detail": None,
                        "fix": 'a" onclick="x',
                    },
                    "junk",
                    {"id": "virusdb", "state": "ok", "title": "Fine", "detail": "", "fix": "update"},
                ],
            }
        )
        self.assertEqual([(c["state"], c["fix"]) for c in h["checks"]], [("block", None), ("ok", "update")])
        self.assertEqual(h["checks"][0]["title"], "5")
        self.assertTrue(h["blocked"])  # an unreadable check blocks downloads
        self.assertTrue(self.srv.sanitize_health("nonsense")["blocked"])
        m = self.srv.sanitize_item(
            {
                "id": self.ID,
                "status": "downloading",
                "progress": {"percent": '50%"><img src=x>', "peers": "<b>", "done": "1 GB"},
            }
        )
        self.assertEqual((m["progress"]["percent"], m["progress"]["peers"], m["progress"]["done"]), (0, 0, "1 GB"))
        self.assertEqual(
            self.srv.sanitize_item({"id": self.ID, "progress": {"percent": 900}})["progress"]["percent"], 100
        )

    def test_ordinary_items_pass_through(self):
        item = {
            "id": self.ID,
            "name": "Show",
            "status": "scanned",
            "total": 1000,
            "file_count": 2,
            "files": [{"path": "Show/a.mkv", "size": 900}],
            "auto_release": True,
            "precheck": {"verdict": "OK", "findings": []},
            "scan": {"verdict": "CLEAN", "findings": [{"level": 0, "path": "", "msg": "fine"}], "at": "now"},
        }
        self.assertEqual(self.srv.sanitize_item(item), item)


@unittest.skipUnless(os.path.exists(CHROME), "needs Google Chrome for the browser check")
class HostileNamesInBrowser(ServerBase):
    def test_unscanned_item_offers_only_copy_anyway(self):
        state = hostile_state()
        item = dict(state["items"][0], name="Tool", release_verdict="UNSCANNED")
        state["items"] = [item]
        self.srv.ROUTES[("GET", "/api/state")] = lambda _body: state
        out = self.dump_dom()
        self.assertIn('data-act="force-release"', out)
        self.assertNotIn('data-act="release"', out)

    def test_item_the_macs_own_check_held_offers_only_copy_anyway(self):
        state = hostile_state()
        item = dict(
            state["items"][0],
            name="Show",
            status="scanned",
            release_verdict="CLEAN",
            scan={"verdict": "CLEAN", "findings": []},
            auto_release=True,
        )
        state["items"] = [item]
        state["errors"] = {
            item["id"]: "your Mac's own check held it back: Show/x.exe: a program; not copying anything."
        }
        self.srv.ROUTES[("GET", "/api/state")] = lambda _body: state
        out = self.dump_dom()
        self.assertIn('data-act="force-release"', out)
        self.assertNotIn('data-act="release"', out)
        self.assertIn("Held by your Mac", out)

    def test_unvouched_item_offers_only_copy_anyway(self):
        state = hostile_state()
        state["items"] = [dict(state["items"][0], name="Tool", release_verdict="UNVOUCHED")]
        self.srv.ROUTES[("GET", "/api/state")] = lambda _body: state
        out = self.dump_dom()
        self.assertIn('data-act="force-release"', out)
        self.assertNotIn('data-act="release"', out)

    def test_failed_auto_copy_offers_a_retry(self):
        state = hostile_state()
        item = dict(
            state["items"][0],
            name="Film",
            status="scanned",
            scan={"verdict": "CLEAN", "findings": []},
            release_verdict="CLEAN",
            auto_release=True,
        )
        state["items"] = [item]
        state["errors"] = {item["id"]: "the drive SSD isn't connected"}
        self.srv.ROUTES[("GET", "/api/state")] = lambda _body: state
        out = self.dump_dom()
        self.assertIn('data-act="release"', out)
        self.assertIn("Copy failed", out)
        self.assertNotIn("Copying soon", out)

    def dump_dom(self) -> str:
        code = self.request("POST", "/api/launch-code", {})[1]["code"]  # as the launcher does
        profile = tempfile.mkdtemp()
        # Chrome hangs on startup when HOME is the empty test home; only the server needs that one.
        env = dict(os.environ, HOME=pwd.getpwuid(os.getuid()).pw_dir)
        try:
            out = subprocess.run(
                [
                    CHROME,
                    "--headless=new",
                    "--disable-gpu",
                    "--no-first-run",
                    "--no-default-browser-check",
                    f"--user-data-dir={profile}",
                    "--virtual-time-budget=6000",
                    "--dump-dom",
                    f"http://127.0.0.1:{self.port}/#c={code}",
                ],
                capture_output=True,
                text=True,
                timeout=90,
                env=env,
                check=False,
            ).stdout
        finally:
            shutil.rmtree(profile, ignore_errors=True)
        self.assertIn('class="item-name"', out, "page didn't render the downloads list")
        self.assertNotIn(code, self.srv.LAUNCH_CODES)  # the page used it up
        return out

    def test_torrent_names_render_as_text(self):
        self.srv.ROUTES[("GET", "/api/state")] = lambda _body: hostile_state()
        code = self.request("POST", "/api/launch-code", {})[1]["code"]  # as the launcher does
        profile = tempfile.mkdtemp()
        # Chrome hangs on startup when HOME is the empty test home; only the server needs that one.
        env = dict(os.environ, HOME=pwd.getpwuid(os.getuid()).pw_dir)
        try:
            out = subprocess.run(
                [
                    CHROME,
                    "--headless=new",
                    "--disable-gpu",
                    "--no-first-run",
                    "--no-default-browser-check",
                    f"--user-data-dir={profile}",
                    "--virtual-time-budget=6000",
                    "--dump-dom",
                    f"http://127.0.0.1:{self.port}/#c={code}",
                ],
                capture_output=True,
                text=True,
                timeout=90,
                env=env,
                check=False,
            ).stdout
        finally:
            shutil.rmtree(profile, ignore_errors=True)
        self.assertIn('class="item-name"', out, "page didn't render the downloads list")
        self.assertIn("Movie &lt;img src=x onerror=", out)  # shown as text
        self.assertNotIn("<title>PWNED</title>", out)  # never ran
        self.assertNotIn('<img src="x"', out)
        self.assertNotIn("<script>document.title", out)
        self.assertNotIn(code, self.srv.LAUNCH_CODES)  # the page used it up


if __name__ == "__main__":
    unittest.main()
