"""Tests for the GUI server: access control, input validation, secret handling,
and (with Google Chrome installed) that hostile torrent names can't run code
in the page. Uses a throwaway HOME; the VM and CLI are mocked out."""

import http.client
import importlib
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
GOOD_KEY = "0123456789abcdef" * 4


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def load_server(home: str, port: int):
    os.environ["HOME"] = home
    os.environ["SAFETORRENT_PORT"] = str(port)
    # A fresh import each time: the app's paths come from HOME when it loads.
    for name in [n for n in sys.modules if n == "appserver" or n.startswith("appserver.")]:
        del sys.modules[name]
    if str(ROOT / "gui") not in sys.path:
        sys.path.insert(0, str(ROOT / "gui"))
    return importlib.import_module("appserver")


class ServerBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Restores HOME, SAFETORRENT_PORT and the PATH the server prepends to, even if HOME was unset.
        cls.env = mock.patch.dict(os.environ)
        cls.env.start()
        cls.home = tempfile.mkdtemp()
        cls.port = free_port()
        cls.srv = load_server(cls.home, cls.port)
        cls.token = cls.srv.TOKEN
        cls.httpd = cls.srv.ThreadingHTTPServer(("127.0.0.1", cls.port), cls.srv.Handler)
        cls.httpd.daemon_threads = True
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.env.stop()
        shutil.rmtree(cls.home, ignore_errors=True)

    def setUp(self):
        # Nothing here may touch the real VM or CLI.
        self.cli = mock.patch.object(self.srv.vmlink, "cli", return_value="").start()
        self.guest = mock.patch.object(self.srv.vmlink, "guest").start()
        self.push = mock.patch.object(self.srv.vmlink, "push_inbox").start()
        mock.patch.object(self.srv.appstate, "refresh_health").start()
        self.refresh = mock.patch.object(self.srv.workers, "refresh_items")
        self.refresh.start()
        self.srv.State.health = {"blocked": False, "checks": []}
        self.addCleanup(mock.patch.stopall)

    def request(self, method, path, body=None, token=True, host=None, ctype="application/json", raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Host": host or f"127.0.0.1:{self.port}"}
        if token:
            headers["X-Safetorrent-Token"] = self.token if token is True else token
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        if data is not None:
            headers["Content-Type"] = ctype
        conn.request(method, path, body=data, headers=headers)
        res = conn.getresponse()
        text = res.read().decode()
        conn.close()
        try:
            return res.status, json.loads(text), res
        except ValueError:
            return res.status, text, res


class AccessControl(ServerBase):
    def test_ping_is_public(self):
        self.assertEqual(self.request("GET", "/ping", token=False)[0], 200)

    def test_api_needs_token(self):
        self.assertEqual(self.request("GET", "/api/state", token=False)[0], 403)
        self.assertEqual(self.request("GET", "/api/state", token="wrong")[0], 403)
        self.assertEqual(self.request("GET", "/api/state")[0], 200)

    def test_other_host_names_refused(self):
        """Blocks DNS-rebinding: a hostile site pointing its own name at 127.0.0.1."""
        for host in (f"evil.example:{self.port}", "127.0.0.1", f"localhost.evil.com:{self.port}"):
            self.assertEqual(self.request("GET", "/api/state", host=host)[0], 403, host)
            self.assertEqual(self.request("GET", "/", host=host, token=False)[0], 403, host)
        self.assertEqual(self.request("GET", "/api/state", host=f"localhost:{self.port}")[0], 200)

    def test_page_security_headers(self):
        status, _, res = self.request("GET", "/", token=False)
        self.assertEqual(status, 200)
        self.assertEqual(res.getheader("X-Frame-Options"), "DENY")
        self.assertIn("frame-ancestors 'none'", res.getheader("Content-Security-Policy"))

    def test_rejects_non_json_and_oversized_bodies(self):
        self.assertEqual(
            self.request("POST", "/api/settings", raw=b"a=b", ctype="application/x-www-form-urlencoded")[0], 415
        )
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.putrequest("POST", "/api/add", skip_host=True)
        conn.putheader("Host", f"127.0.0.1:{self.port}")
        conn.putheader("X-Safetorrent-Token", self.token)
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(50 * 1024 * 1024))
        conn.endheaders()
        self.assertEqual(conn.getresponse().status, 413)
        conn.close()

    def test_bad_item_ids(self):
        self.assertEqual(self.request("POST", "/api/items/../../etc/delete", {})[0], 404)
        self.assertEqual(self.request("POST", "/api/items/abc123/format-disk", {})[0], 400)

    def test_malformed_requests_are_400_not_500(self):
        cases = [
            ("POST", "/api/add", b"[1, 2]"),  # JSON, but not an object
            ("POST", "/api/add", b'{"magnet": 5}'),  # wrong type
            ("POST", "/api/add", b'{"torrent_b64": ["x"]}'),
            ("POST", "/api/settings", b'{"download_dir": 7}'),
            ("POST", "/api/vpn/import", b'{"conf_text": {"a": 1}}'),
        ]
        for method, path, raw in cases:
            with self.subTest(raw=raw):
                self.assertEqual(self.request(method, path, raw=raw)[0], 400)

    def raw_post(self, length):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.putrequest("POST", "/api/add", skip_host=True)
        conn.putheader("Host", f"127.0.0.1:{self.port}")
        conn.putheader("X-Safetorrent-Token", self.token)
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", length)
        conn.endheaders()
        status = conn.getresponse().status
        conn.close()
        return status

    def test_bad_content_length(self):
        # A negative length used to mean "read until the client hangs up", tying up a thread.
        self.assertEqual(self.raw_post("-1"), 400)
        self.assertEqual(self.raw_post("lots"), 400)

    def test_non_ascii_token_is_refused_not_a_crash(self):
        self.assertEqual(self.request("GET", "/api/state", token="tökén")[0], 403)


class LaunchCodes(ServerBase):
    """The launcher gets a one-time code for the page's URL instead of putting the
    token on a command line, where any local user could read it with ps."""

    def session(self, code):
        return self.request("POST", "/api/session", {"code": code}, token=False)

    def test_code_needs_the_token(self):
        self.assertEqual(self.request("POST", "/api/launch-code", {}, token=False)[0], 403)

    def test_code_is_traded_for_the_token_once(self):
        code = self.request("POST", "/api/launch-code", {})[1]["code"]
        status, data, _ = self.session(code)
        self.assertEqual((status, data["token"]), (200, self.token))
        status, data, _ = self.session(code)
        self.assertEqual(status, 400)
        self.assertNotIn("token", data)

    def test_expired_and_made_up_codes(self):
        code = self.request("POST", "/api/launch-code", {})[1]["code"]
        with mock.patch.object(self.srv.time, "time", return_value=self.srv.time.time() + 3600):
            self.assertEqual(self.session(code)[0], 400)
        for bad in ("nope", "", 5, None):
            self.assertEqual(self.session(bad)[0], 400, bad)

    def test_session_still_checks_the_host(self):
        code = self.request("POST", "/api/launch-code", {})[1]["code"]
        self.assertEqual(
            self.request("POST", "/api/session", {"code": code}, token=False, host=f"evil.example:{self.port}")[0], 403
        )

    def test_launcher_never_passes_the_token_as_an_argument(self):
        script = (ROOT / "gui" / "launch.sh").read_text()
        self.assertNotIn("#t=", script)
        self.assertIn("-H @-", script)  # the token header goes to curl on stdin


class LauncherProof(ServerBase):
    """Audit: any local user could listen on the port while the server was down, and the
    launcher sent the token to whatever answered /ping."""

    def test_ping_proves_the_server_knows_the_token(self):
        import hashlib
        import hmac

        nonce = "ab" * 16
        status, _, _res = self.request("GET", f"/ping?nonce={nonce}", token=False)
        self.assertEqual(status, 200)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", f"/ping?nonce={nonce}")
        body = conn.getresponse().read().decode()
        conn.close()
        self.assertEqual(
            body, "safetorrent " + hmac.new(self.token.encode(), nonce.encode(), hashlib.sha256).hexdigest()
        )
        self.assertNotIn(self.token, body)

    def launch(self, port: int, home: str) -> subprocess.CompletedProcess:
        # A copy of the launcher, so its pkill only looks for a server.py under this temp folder.
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        (root / "gui").mkdir()
        shutil.copy(ROOT / "gui" / "launch.sh", root / "gui" / "launch.sh")
        stub = root / "bin"
        stub.mkdir()
        (stub / "open").write_text("#!/bin/sh\necho opened >&2\n")
        (stub / "open").chmod(0o755)
        env = dict(os.environ, HOME=home, SAFETORRENT_PORT=str(port), PATH=f"{stub}:/usr/bin:/bin")
        return subprocess.run(
            ["/bin/bash", str(root / "gui" / "launch.sh")],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def test_launcher_never_sends_the_token_to_an_impostor(self):
        import http.server

        got = []

        class Impostor(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def handle_one(self):
                got.append((self.path, dict(self.headers)))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"safetorrent")

            do_GET = do_POST = handle_one  # noqa: N815 - BaseHTTPRequestHandler's names

        port = free_port()
        fake = http.server.ThreadingHTTPServer(("127.0.0.1", port), Impostor)
        threading.Thread(target=fake.serve_forever, daemon=True).start()
        self.addCleanup(fake.server_close)
        self.addCleanup(fake.shutdown)
        res = self.launch(port, self.home)  # self.home has this server's real token file
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("won't hand it its key", res.stderr)
        self.assertNotIn("opened", res.stderr)
        self.assertTrue(got)  # it did ask
        for path, headers in got:
            self.assertEqual(path.split("?")[0], "/ping")
            self.assertFalse(any(self.token in v for v in headers.values()), headers)

    def test_launcher_uses_a_server_that_proves_itself(self):
        res = self.launch(self.port, self.home)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("opened", res.stderr)


class PageScript(ServerBase):
    def test_script_is_a_file_and_inline_scripts_are_blocked(self):
        status, body, res = self.request("GET", "/app.js", token=False)
        self.assertEqual(status, 200)
        self.assertIn("javascript", res.getheader("Content-Type"))
        self.assertIn("async function api(", body)
        csp = self.request("GET", "/", token=False)[2].getheader("Content-Security-Policy")
        script_src = csp.split("script-src", 1)[1].split(";")[0]
        self.assertEqual(script_src.strip(), "'self'")
        page = (ROOT / "gui" / "index.html").read_text()
        self.assertEqual(page.count("<script"), page.count('<script src="/app.js">'))


class Settings(ServerBase):
    def conf(self) -> Path:
        return Path(self.home) / ".config" / "safetorrent" / "config"

    def test_validation(self):
        bad = [
            ({"vt_key": "not-a-key"}, "64 letters"),
            ({"seed_minutes": -1}, "between 0"),
            ({"seed_minutes": "abc"}, "whole number"),
            ({"download_dir": "~/x\nUSE_VPN=no"}, "folder"),
            ({"download_dir": "~/x\rUSE_VPN=no"}, "folder"),  # splitlines() breaks on these too
            ({"download_dir": "~/x USE_VPN=no"}, "folder"),
            ({"download_dir": "~/x\x1cUSE_VPN=no"}, "folder"),
            ({"download_dir": "~/x\tY"}, "folder"),
            ({"download_dir": "Downloads/Here"}, "full path"),
            ({"use_vpn": True}, "Import a WireGuard"),
        ]
        for body, msg in bad:
            status, data, _ = self.request("POST", "/api/settings", body)
            self.assertEqual(status, 400, body)
            self.assertIn(msg, data["error"])
        self.cli.assert_not_called()

    def test_saves_keeps_comments_and_is_private(self):
        self.conf().parent.mkdir(parents=True, exist_ok=True)
        self.conf().write_text("# my note\nVT_API_KEY=\nSEED_MINUTES=0\n")
        status, _data, _ = self.request("POST", "/api/settings", {"vt_key": GOOD_KEY, "seed_minutes": 5})
        self.assertEqual(status, 200)
        text = self.conf().read_text()
        self.assertIn("# my note", text)
        self.assertIn(f"VT_API_KEY={GOOD_KEY}", text)
        self.assertIn("SEED_MINUTES=5", text)
        self.assertEqual(stat.S_IMODE(self.conf().stat().st_mode), 0o600)
        self.cli.assert_called_with("sync", timeout=120)

    def test_api_key_never_sent_back(self):
        self.request("POST", "/api/settings", {"vt_key": GOOD_KEY})
        _status, data, _ = self.request("GET", "/api/state")
        self.assertNotIn(GOOD_KEY, json.dumps(data))
        self.assertEqual(data["settings"]["vt_key_hint"], "…" + GOOD_KEY[-4:])


class DownloadFolder(ServerBase):
    def set_dir(self, value):
        conf = Path(self.home) / ".config" / "safetorrent"
        conf.mkdir(parents=True, exist_ok=True)
        (conf / "config").write_text(f"DOWNLOAD_DIR={value}\n")
        self.addCleanup((conf / "config").unlink)

    def folder_check(self):
        status, data, _ = self.request("GET", "/api/state")
        self.assertEqual(status, 200)
        return next(c for c in data["health"]["checks"] if c["id"] == "download_dir")

    def test_ready_folder_passes(self):
        self.set_dir(Path(self.home) / "Downloads" / "SafeTorrents")  # doesn't exist yet: fine
        self.assertEqual(self.folder_check()["state"], "ok")

    def test_unplugged_drive_warns_without_blocking(self):
        self.set_dir("/Volumes/No Such Drive st-test/SafeTorrents")
        check = self.folder_check()
        self.assertEqual(check["state"], "warn")
        self.assertIn("No Such Drive st-test isn't connected", check["detail"])
        self.assertFalse(self.request("GET", "/api/state")[1]["health"]["blocked"])

    def test_unwritable_folder_warns(self):
        locked = Path(self.home) / "locked"
        locked.mkdir()
        locked.chmod(0o500)
        self.addCleanup(locked.chmod, 0o700)
        self.set_dir(locked / "SafeTorrents")
        self.assertIn("can't be written to", self.folder_check()["detail"])

    def test_check_is_not_stored_in_the_vm_health(self):
        self.request("GET", "/api/state")
        self.assertEqual(self.srv.State.health["checks"], [])

    def test_open_folder_on_unplugged_drive_explains(self):
        self.set_dir("/Volumes/No Such Drive st-test/SafeTorrents")
        with mock.patch.object(self.srv.subprocess, "run") as run:
            status, data, _ = self.request("POST", "/api/open-downloads", {})
        self.assertEqual(status, 400)
        self.assertIn("isn't connected", json.dumps(data))
        run.assert_not_called()


class VpnImport(ServerBase):
    def test_rejects_non_wireguard(self):
        oversized = "[Interface]\nPrivateKey = a\n[Peer]\nEndpoint = 1.2.3.4:1\n# " + "x" * 30000
        for text in ("hello", "[Interface]\nPrivateKey = x\n", oversized):
            status, _data, _ = self.request("POST", "/api/vpn/import", {"conf_text": text})
            self.assertEqual(status, 400)
        self.cli.assert_not_called()

    def test_temp_file_is_private_and_removed(self):
        seen = {}

        def fake_cli(*args, **kw):
            path = Path(args[1])
            seen["mode"] = stat.S_IMODE(path.stat().st_mode)
            seen["path"] = path
            seen["args"] = args
            return ""

        self.cli.side_effect = fake_cli
        conf = (
            "[Interface]\nPrivateKey = abc\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = def\nEndpoint = 1.2.3.4:51820\n"
        )
        status, _, _ = self.request("POST", "/api/vpn/import", {"conf_text": conf})
        self.assertEqual(status, 200)
        self.assertEqual(seen["args"][0], "vpn-import")
        self.assertEqual(seen["mode"], 0o600)
        self.assertFalse(seen["path"].exists())

    def test_failed_import_reports_reason(self):
        self.cli.side_effect = self.srv.ApiError("Proton didn't accept that config, so the previous one was kept.")
        conf = "[Interface]\nPrivateKey = a\n[Peer]\nEndpoint = 1.2.3.4:1\n"
        status, data, _ = self.request("POST", "/api/vpn/import", {"conf_text": conf})
        self.assertEqual(status, 400)
        self.assertIn("previous one was kept", data["error"])


class AddTorrent(ServerBase):
    META_OK = {"id": "abcdef0123", "existed": False, "precheck": {"verdict": "OK", "findings": []}}

    def test_blocked_health_refuses(self):
        self.srv.State.health = {"blocked": True, "checks": []}
        status, data, _ = self.request("POST", "/api/add", {"magnet": "magnet:?xt=urn:btih:" + "a" * 40})
        self.assertEqual(status, 400)
        self.assertIn("blocked", data["error"])
        self.push.assert_not_called()

    def test_mac_gate_failure_refuses_even_when_vm_says_healthy(self):
        # The VM agent's health says all is well; the Mac's own gate disagrees and wins.
        self.srv.State.health = {"blocked": False, "checks": []}
        self.cli.side_effect = self.srv.ApiError("downloads are blocked until the problems above are fixed")
        self.guest.return_value = dict(self.META_OK)
        status, data, _ = self.request("POST", "/api/add", {"magnet": "magnet:?xt=urn:btih:" + "a" * 40})
        self.assertEqual(status, 400)
        self.assertIn("blocked", data["error"])
        self.push.assert_not_called()
        self.guest.assert_not_called()
        self.assertEqual(self.cli.call_args[0][0], "gate")

    def test_mac_gate_failure_refuses_start(self):
        self.cli.side_effect = self.srv.ApiError("leak test failed")
        status, _, _ = self.request("POST", "/api/items/abcdef0123/start", {})
        self.assertEqual(status, 400)
        self.guest.assert_not_called()

    def test_rejects_non_magnet(self):
        for text in ("http://evil/x.torrent", "javascript:alert(1)", ""):
            status, _, _ = self.request("POST", "/api/add", {"magnet": text})
            self.assertEqual(status, 400, text)
        self.push.assert_not_called()

    def test_rejected_add_leaves_no_temp_folder(self):
        with mock.patch.object(self.srv.tempfile, "mkdtemp", wraps=tempfile.mkdtemp) as mkdtemp:
            for body in ({"magnet": "javascript:alert(1)"}, {}, {"torrent_b64": "not base64!"}):
                self.assertEqual(self.request("POST", "/api/add", body)[0], 400, body)
        mkdtemp.assert_not_called()

    def test_auto_start_only_when_check_passes(self):
        magnet = "magnet:?xt=urn:btih:" + "a" * 40
        self.guest.return_value = dict(self.META_OK)
        self.request("POST", "/api/add", {"magnet": magnet})
        self.assertIn(mock.call("start", "abcdef0123"), self.guest.call_args_list)

        self.guest.reset_mock()
        self.guest.return_value = dict(self.META_OK, precheck={"verdict": "WARNING", "findings": []})
        self.request("POST", "/api/add", {"magnet": magnet})
        self.assertNotIn(mock.call("start", "abcdef0123"), self.guest.call_args_list)

        self.guest.reset_mock()
        self.guest.return_value = dict(self.META_OK)
        self.request("POST", "/api/add", {"magnet": magnet, "auto_start": False})
        self.assertNotIn(mock.call("start", "abcdef0123"), self.guest.call_args_list)

    def test_options_passed_through(self):
        self.guest.return_value = dict(self.META_OK, precheck={"verdict": "WARNING", "findings": []})
        self.request(
            "POST",
            "/api/add",
            {
                "magnet": "magnet:?xt=urn:btih:" + "b" * 40,
                "category": "media",
                "sha256": "c" * 64,
                "auto_release": False,
            },
        )
        args = self.guest.call_args_list[0][0]
        self.assertEqual(args[0], "add")
        self.assertIn("--no-auto-release", args)
        self.assertEqual(args[args.index("--category") + 1], "media")
        self.assertEqual(args[args.index("--sha256") + 1], "c" * 64)


if __name__ == "__main__":
    unittest.main()
