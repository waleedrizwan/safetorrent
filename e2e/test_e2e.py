"""End-to-end tests against the real VM: real Lima, aria2c, firewall, VPN, 7-Zip,
ClamAV and VirusTotal. Nothing is faked.

    python3 -m unittest discover -s e2e -v
    SAFETORRENT_E2E_INTERNET=1 python3 -m unittest discover -s e2e -v   # + real public torrents

Needs the VM from `safetorrent setup` and a passing `safetorrent health`. Runs the
real `safetorrent` command with a throwaway HOME whose config is a copy of yours
with DOWNLOAD_DIR pointed at a temp folder, so nothing lands in your Downloads.
Test torrents are purged from the VM afterwards. The local ones are built inside the
VM (see vm_fixtures.py) and seeded from its loopback, so the files with the EICAR
test string or a fake program header never exist on the Mac.
"""

import contextlib
import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAFETORRENT = ROOT / "safetorrent"
VM = "safetorrent"
# On the quarantine disk: every job restores the system disk, which would wipe it.
WORK = "/srv/quarantine/.st-e2e"
PORT = 8731
INTERNET = os.environ.get("SAFETORRENT_E2E_INTERNET") == "1"
REAL_CONF_DIR = Path.home() / ".config" / "safetorrent"
DEBIAN_BT = "https://cdimage.debian.org/debian-cd/current/arm64/bt-cd/"
SINTEL_MAGNET = (
    "magnet:?xt=urn:btih:08ada5a7a6183aae1e09d831df6748d566095a10&dn=Sintel"
    "&tr=udp%3A%2F%2Ftracker.opentrackr.org%3A1337%2Fannounce"
    "&tr=udp%3A%2F%2Fexplodie.org%3A6969&tr=udp%3A%2F%2Ftracker.leechers-paradise.org%3A6969"
)

INFO, WARN, DANGER, INFECTED = range(4)

tmp: Path
env: dict
released: Path
torrents: Path
manifest: dict
used_ids: set = set()


def sh(cmd, timeout=600, check=True, **kw) -> subprocess.CompletedProcess:
    res = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=timeout,
        stdin=subprocess.DEVNULL,
        **kw,
        check=False,
    )
    if check and res.returncode != 0:
        raise AssertionError(f"{cmd} exited {res.returncode}\n{res.stdout}\n{res.stderr}")
    return res


def st(*args, timeout=900, check=True) -> subprocess.CompletedProcess:
    """The real host command, as the user would run it."""
    return sh([str(SAFETORRENT), *args], timeout=timeout, check=check, env=env)


def vm(script: str, root: bool = True, check=True, timeout=600) -> subprocess.CompletedProcess:
    """A shell script inside the VM, as root or as the VM's default (non-torrent) user."""
    cmd = ["limactl", "shell", "--workdir", "/", VM, "--"] + (["sudo"] if root else []) + ["sh", "-c", script]
    return sh(cmd, timeout=timeout, check=check, env=env)


def as_torrent(script: str, timeout=60) -> subprocess.CompletedProcess:
    return vm(f"runuser -u torrent -- sh -c {sh_quote(script)}", check=False, timeout=timeout)


def sh_quote(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


def item(item_id: str) -> dict:
    return json.loads(vm(f"python3 /opt/safetorrent/st-guest.py item {item_id}").stdout)


def purge(item_id: str) -> None:
    st("purge", item_id, check=False)


def setUpModule():
    global tmp, env, released, torrents, manifest
    if not shutil.which("limactl"):
        raise unittest.SkipTest("Lima isn't installed (run `safetorrent setup`)")
    if sh(["limactl", "list", "-q", VM], check=False).stdout.strip() != VM:
        raise unittest.SkipTest("the safetorrent VM doesn't exist (run `safetorrent setup`)")

    tmp = Path(tempfile.mkdtemp(prefix="st-e2e-"))
    unittest.addModuleCleanup(cleanup)  # runs even if the rest of the setup fails
    released = tmp / "released"
    conf_dir = tmp / "home" / ".config" / "safetorrent"
    conf_dir.mkdir(parents=True)
    conf = (REAL_CONF_DIR / "config").read_text() if (REAL_CONF_DIR / "config").exists() else ""
    # Media rebuilding is off except in its own test, so the others can compare released
    # files byte for byte with the torrents'.
    conf = (
        re.sub(r"(?m)^\s*(DOWNLOAD_DIR|DISARM_MEDIA)=.*\n?", "", conf) + f"\nDOWNLOAD_DIR={released}\nDISARM_MEDIA=no\n"
    )
    (conf_dir / "config").write_text(conf)
    (conf_dir / "config").chmod(0o600)
    if (REAL_CONF_DIR / "wg0.conf").exists():
        # A link, not a copy: the VPN key stays where it is. (Without it, the push
        # would tell the VM to drop its VPN config.)
        (conf_dir / "wg0.conf").symlink_to(REAL_CONF_DIR / "wg0.conf")
    env = dict(os.environ, HOME=str(tmp / "home"), LIMA_HOME=os.environ.get("LIMA_HOME", str(Path.home() / ".lima")))

    st("start", timeout=300)
    health = st("health", timeout=300, check=False)
    if health.returncode != 0:
        raise AssertionError("`safetorrent health` says downloads are blocked; fix that first:\n" + health.stdout)

    sh(["limactl", "copy", str(Path(__file__).with_name("vm_fixtures.py")), f"{VM}:/tmp/vm_fixtures.py"], env=env)
    vm(f"python3 /tmp/vm_fixtures.py build {WORK} {PORT} && rm /tmp/vm_fixtures.py", timeout=300)
    serve_fixtures()
    torrents = tmp / "torrents"
    sh(["limactl", "copy", "-r", f"{VM}:{WORK}/torrents", str(torrents)], env=env)
    manifest = json.loads((torrents / "manifest.json").read_text())
    # Leftovers from an interrupted run. By name: the archives embed timestamps, so ids change per build.
    for leftover in json.loads(vm("python3 /opt/safetorrent/st-guest.py items").stdout)["items"]:
        if leftover["name"].startswith("ST-E2E "):
            purge(leftover["id"])


def serve_fixtures(check=True) -> subprocess.CompletedProcess:
    """Start the web server the local torrents download from, inside the VM."""
    return vm(
        "systemctl stop st-e2e-web 2>/dev/null; systemctl reset-failed st-e2e-web 2>/dev/null; "
        f"systemd-run --quiet --unit st-e2e-web -p User=nobody -p WorkingDirectory={WORK}/www "
        f"python3 -m http.server --bind 127.0.0.1 {PORT}",
        check=check,
        timeout=30,
    )


@contextlib.contextmanager
def fixtures_served_after_restart():
    """`get` restarts the VM from its sealed disk before it downloads, which stops the web
    server. Start it again as soon as the VM is back, while `get` is still checking its gates."""

    def boot_id() -> str:
        try:
            return vm("cat /proc/sys/kernel/random/boot_id", check=False, timeout=15).stdout.strip()
        except subprocess.TimeoutExpired:
            return ""

    before, done, served = boot_id(), threading.Event(), []

    def watch():
        while not done.is_set() and not served:
            if boot_id() not in ("", before):
                with contextlib.suppress(subprocess.TimeoutExpired):
                    if serve_fixtures(check=False).returncode == 0:
                        served.append(True)
            time.sleep(0.5)

    watcher = threading.Thread(target=watch, daemon=True)
    watcher.start()
    try:
        yield
    finally:
        done.set()
        watcher.join(timeout=60)
    if not served:
        raise AssertionError("the VM wasn't restarted for this download, or the test's web server didn't start")


def tearDownModule():
    pass  # Python 3.9 runs module cleanups (cleanup() below) only if this exists


def cleanup():
    if "env" in globals():
        for item_id in used_ids:
            purge(item_id)
        vm(f"systemctl stop st-e2e-web; rm -rf {WORK}", check=False)
    shutil.rmtree(tmp, ignore_errors=True)


def get(source: str, *options: str, timeout=900, check=True) -> tuple[subprocess.CompletedProcess, str]:
    """`safetorrent get` with --no-release, so the app (if open) never copies a test
    download into your real Downloads folder. Returns the output and the item id."""
    before = item_ids()
    try:
        out = st("get", source, "--no-release", *options, timeout=timeout, check=check)
    finally:  # a failed download is purged too, but never one that was already there
        used_ids.update(item_ids() - before)
    return out, vm("python3 /opt/safetorrent/st-guest.py last").stdout.strip()


def item_ids() -> set:
    return {i["id"] for i in json.loads(vm("python3 /opt/safetorrent/st-guest.py items").stdout)["items"]}


def findings(meta: dict, level: int) -> list[dict]:
    return [f for f in meta["scan"]["findings"] if f["level"] == level]


class Isolation(unittest.TestCase):
    """The VM really is cut off, checked from inside the running VM."""

    def setUp(self):
        st("vpn")  # a release restarts the VM, which drops the firewall until the next job loads it

    def test_no_mac_folders_are_mounted(self):
        mounts = vm("cat /proc/mounts").stdout
        self.assertNotRegex(mounts, r" (virtiofs|9p|fuse\.sshfs) ")
        self.assertNotEqual(vm("test -e /Users", check=False).returncode, 0, "/Users exists in the VM")

    def mac_server(self) -> int:
        class Quiet(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *_args):
                pass

        server = http.server.ThreadingHTTPServer(("0.0.0.0", 0), Quiet)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def assertMacUnreachable(self, address: str, users=("torrent", "normal")) -> None:
        port = self.mac_server()
        # The control: the server is up and answers on this Mac.
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as res:
            self.assertEqual(res.status, 200)
        cmd = f"curl -s -o /dev/null -m 5 http://{address}:{port}/"
        for user in users:
            with self.subTest(address=address, user=user):
                res = as_torrent(cmd) if user == "torrent" else vm(cmd, root=False, check=False)
                self.assertNotEqual(res.returncode, 0, f"the VM's {user} user reached the Mac at {address}")

    def test_nothing_in_the_vm_can_reach_the_mac(self):
        """Not only the torrent user: Lima's hostLoopback is off for the whole VM."""
        gateway = vm("ip route show default | awk '{print $3; exit}'").stdout.strip()
        self.assertRegex(gateway, r"^\d+\.\d+\.\d+\.\d+$")
        for address in ("host.lima.internal", gateway):
            self.assertMacUnreachable(address)

    def test_torrent_user_cannot_reach_the_macs_home_network_address(self):
        lan = sh(["ipconfig", "getifaddr", "en0"], check=False).stdout.strip()
        if not lan:
            self.skipTest("the Mac has no address on en0")
        # Whether anyone else in the VM can depends on Lima's network. That the firewall
        # is what stops the torrent user is proved by the next test.
        self.assertMacUnreachable(lan, users=("torrent",))

    def test_firewall_keeps_the_torrent_user_off_private_networks(self):
        """A private address the VM's normal user can reach, so the torrent user failing proves
        the firewall. The Mac can't be that address (nothing in the VM can reach it), so it's
        a server in a network namespace of its own, as if on a LAN."""
        self.addCleanup(vm, "systemctl stop st-e2e-lan; ip link del st-e2e0; ip netns del st-e2e", check=False)
        vm(
            "set -e; ip netns add st-e2e; ip link add st-e2e0 type veth peer name st-e2e1 netns st-e2e; "
            "ip addr add 10.213.7.1/30 dev st-e2e0; ip link set st-e2e0 up; "
            "ip -n st-e2e addr add 10.213.7.2/30 dev st-e2e1; ip -n st-e2e link set st-e2e1 up; "
            f"systemd-run --quiet --unit st-e2e-lan -p WorkingDirectory={WORK}/www "
            "ip netns exec st-e2e python3 -m http.server --bind 10.213.7.2 8732"
        )
        url = "http://10.213.7.2:8732/"
        control = vm(f"curl -s -o /dev/null -m 5 --retry 5 --retry-connrefused {url}", root=False, check=False)
        self.assertEqual(control.returncode, 0, "the VM's normal user can't reach it either; this would prove nothing")
        blocked = as_torrent(f"curl -s -o /dev/null -m 5 {url}")
        self.assertNotEqual(blocked.returncode, 0, "the torrent user reached a private network")

    def test_loopback_is_the_only_private_address_allowed(self):
        gateway = vm("ip route show default | awk '{print $3; exit}'").stdout.strip()
        self.assertNotEqual(as_torrent(f"curl -s -o /dev/null -m 5 http://{gateway}/").returncode, 0)
        self.assertEqual(as_torrent(f"curl -s -o /dev/null -m 5 http://127.0.0.1:{PORT}/").returncode, 0)

    def test_unpacker_cannot_touch_other_downloads_or_the_network(self):
        """A 7z exploited by one archive, inside the agent's own sandbox for 7z."""
        base = "/srv/quarantine/st-e2e-sandbox"
        self.addCleanup(lambda: vm(f"rm -rf {base}", check=False))
        probe = (
            "import subprocess, sys\n"
            "sys.path.insert(0, '/opt/safetorrent')\n"
            "import stguest as st\n"
            f"own = st.Path('{base}/a/extracted')\n"
            f"script = ('touch {base}/a/extracted/ok && echo own-ok; '\n"
            f"          'touch {base}/b/files/x && echo OTHER-WRITE; '\n"
            "          'curl -s -m 5 -o /dev/null https://example.com && echo NETWORK')\n"
            "argv = st.torrent_unit(['sh', '-c', script], st.step_unit('e2e'), *st.offline_sandbox('1G', own))\n"
            "sys.exit(subprocess.run(argv, stdin=subprocess.DEVNULL).returncode)\n"
        )
        vm(f"mkdir -p {base}/a/extracted {base}/b/files && chown torrent:torrent {base}/a/extracted {base}/b/files")
        vm(f"cat > {base}/probe.py <<'EOF'\n{probe}EOF")
        out = vm(f"python3 {base}/probe.py", check=False).stdout
        self.assertIn("own-ok", out)
        self.assertNotIn("OTHER-WRITE", out)
        self.assertNotIn("NETWORK", out)
        self.assertNotEqual(vm(f"test -e {base}/b/files/x", check=False).returncode, 0)

    def vpn_on(self) -> bool:
        return "USE_VPN=yes" in (REAL_CONF_DIR / "config").read_text().replace(" ", "")

    def test_peers_see_the_vpn_not_your_ip(self):
        if not self.vpn_on():
            self.skipTest("USE_VPN is off")
        home_ip = urllib.request.urlopen("https://api.ipify.org", timeout=15).read().decode().strip()
        res = as_torrent("curl -4 -s -m 15 https://api.ipify.org")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertRegex(res.stdout.strip(), r"^\d+\.\d+\.\d+\.\d+$")
        self.assertNotEqual(res.stdout.strip(), home_ip)

    def test_kill_switch_blocks_traffic_when_the_tunnel_drops(self):
        if not self.vpn_on():
            self.skipTest("USE_VPN is off")
        self.addCleanup(lambda: st("vpn", timeout=120, check=False))  # bring the tunnel back
        # Looked up here: with the tunnel down nobody in the VM has DNS, and a name that doesn't
        # resolve would hide whether the traffic itself is blocked.
        pin = f"-4 --resolve api.ipify.org:443:{socket.gethostbyname('api.ipify.org')}"
        vm("wg-quick down wg0")
        control = vm(f"curl {pin} -s -o /dev/null -m 10 https://api.ipify.org", root=False, check=False)
        self.assertEqual(control.returncode, 0, "the VM itself has no internet; the check would prove nothing")
        for flags in (pin, "-4", "-6"):
            with self.subTest(flags=flags):
                leak = as_torrent(f"curl {flags} -s -m 10 https://api.ipify.org")
                self.assertNotEqual(leak.returncode, 0, f"traffic left without the VPN: {leak.stdout}")


class LocalTorrents(unittest.TestCase):
    """The full pipeline on torrents seeded from inside the VM."""

    def run_fixture(self, slug: str, *options: str, exit_code=0) -> dict:
        fixture = manifest[slug]
        used_ids.add(fixture["id"])  # before the download, so it's purged even if that fails
        with fixtures_served_after_restart():
            out, item_id = get(str(torrents / f"{slug}.torrent"), *options, check=False)
        self.assertEqual(out.returncode, exit_code, out.stdout + out.stderr)
        self.assertEqual(item_id, fixture["id"], out.stdout)
        self.output = out.stdout
        return item(item_id)

    def assertNotReleased(self, meta: dict):
        res = st("release", meta["id"], "--no-wait", check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("stays in quarantine", res.stderr)
        self.assertFalse((released / meta["name"]).exists())

    def test_clean_download_is_released_intact(self):
        meta = self.run_fixture("st-e2e-clean-clip")
        self.assertEqual(meta["precheck"]["verdict"], "OK")
        self.assertEqual(meta["category"], "media")
        self.assertEqual(meta["scan"]["verdict"], "CLEAN", self.output)

        files = f"/srv/quarantine/{meta['id']}/files"
        tamper = as_torrent(f"echo x >> '{files}/ST-E2E Clean Clip/clip.mkv' || touch '{files}/new'")
        self.assertNotEqual(tamper.returncode, 0, "the torrent user could change a scanned download")

        res = st("release", meta["id"], "--no-wait")
        dest = released / meta["name"]
        self.assertTrue(dest.is_dir(), res.stdout)
        expected = manifest["st-e2e-clean-clip"]["files"]
        got = {
            p.relative_to(dest).as_posix(): sh(["shasum", "-a", "256", str(p)]).stdout.split()[0]
            for p in dest.rglob("*")
            if p.is_file()
        }
        self.assertEqual(got, expected)
        for rel in expected:
            attr = sh(["xattr", "-p", "com.apple.quarantine", str(dest / rel)], check=False)
            self.assertIn("safetorrent", attr.stdout, f"{rel} has no Gatekeeper quarantine flag")
        self.assertEqual(item(meta["id"])["status"], "released")

    def test_media_is_rebuilt_without_hidden_extras(self):
        conf = tmp / "home" / ".config" / "safetorrent" / "config"
        original = conf.read_text()
        conf.write_text(original.replace("DISARM_MEDIA=no", "DISARM_MEDIA=yes"))
        self.addCleanup(conf.write_text, original)
        meta = self.run_fixture("st-e2e-real-media")
        self.assertEqual(meta["category"], "media")
        self.assertEqual(meta["scan"]["verdict"], "CLEAN", self.output)
        self.assertTrue(any("rebuilt 3" in f["msg"] for f in meta["scan"]["findings"]), meta["scan"]["findings"])
        files = f"/srv/quarantine/{meta['id']}/files/ST-E2E Real Media"
        streams = vm(
            f"ffprobe -v error -show_entries stream=codec_type -of csv=p=0 '{files}/episode.mkv'"
        ).stdout.split()
        self.assertEqual(sorted(streams), ["audio", "video"])  # the attached font is gone
        pdf = vm(
            "python3 -c 'import pikepdf, sys; p = pikepdf.open(sys.argv[1]); "
            'print(len(p.pages), "/OpenAction" in p.Root, "/EmbeddedFiles" in p.Root.get("/Names", {}))\' '
            f"'{files}/notes.pdf'"
        ).stdout.split()
        self.assertEqual(pdf, ["1", "False", "False"])
        self.assertNotIn("[Fonts]", vm(f"cat '{files}/episode.ass'").stdout)

        st("release", meta["id"], "--no-wait")
        dest = released / meta["name"]
        self.assertEqual(sorted(p.name for p in dest.iterdir()), ["episode.ass", "episode.mkv", "notes.pdf"])
        original_hash = manifest["st-e2e-real-media"]["files"]["episode.mkv"]
        self.assertNotEqual(sh(["shasum", "-a", "256", str(dest / "episode.mkv")]).stdout.split()[0], original_hash)

    def test_nothing_runs_as_torrent_after_a_download(self):
        """Every step runs in a unit that systemd tears down, so nothing can keep writing after the scan."""
        self.run_fixture("st-e2e-clean-clip")
        left = vm("pgrep -a -u torrent", check=False)
        self.assertEqual(left.returncode, 1, f"still running as torrent:\n{left.stdout}")
        units = vm("systemctl list-units --plain --no-legend 'st-step-*'").stdout.strip()
        self.assertEqual(units, "", units)

    def test_eicar_is_infected_and_kept(self):
        meta = self.run_fixture("st-e2e-eicar-notes")
        self.assertEqual(meta["precheck"]["verdict"], "OK")
        self.assertEqual(meta["scan"]["verdict"], "INFECTED", self.output)
        hits = findings(meta, INFECTED)
        self.assertTrue(any(f["path"] == "ST-E2E Eicar Notes/notes.txt" and "Eicar" in f["msg"] for f in hits), hits)
        self.assertNotReleased(meta)

    def test_eicar_two_archives_deep_is_found(self):
        meta = self.run_fixture("st-e2e-eicar-nested-zip")
        self.assertEqual(meta["scan"]["verdict"], "INFECTED", self.output)
        paths = [f["path"] for f in findings(meta, INFECTED)]
        self.assertTrue(any("bundle.zip.d/inner.zip.d/readme.txt" in p for p in paths), paths)
        self.assertNotReleased(meta)

    def test_program_disguised_as_video_is_suspicious(self):
        meta = self.run_fixture("st-e2e-disguised-program")
        self.assertEqual(meta["precheck"]["verdict"], "OK")  # the names look innocent
        self.assertEqual(meta["scan"]["verdict"], "SUSPICIOUS", self.output)
        msgs = [f["msg"] for f in findings(meta, DANGER) if f["path"].endswith("Holiday Video.mkv")]
        self.assertTrue(any("Windows program" in m for m in msgs), meta["scan"]["findings"])
        self.assertNotReleased(meta)

    def test_password_protected_archive_is_suspicious(self):
        meta = self.run_fixture("st-e2e-password-archive")
        self.assertEqual(meta["scan"]["verdict"], "SUSPICIOUS", self.output)
        msgs = [f["msg"] for f in findings(meta, DANGER) if f["path"].endswith("locked.zip")]
        self.assertTrue(any("password-protected" in m for m in msgs), meta["scan"]["findings"])
        self.assertNotReleased(meta)

    def test_zip_bomb_is_not_unpacked(self):
        meta = self.run_fixture("st-e2e-zip-bomb")
        self.assertEqual(meta["scan"]["verdict"], "SUSPICIOUS", self.output)
        msgs = [f["msg"] for f in findings(meta, DANGER) if f["path"].endswith("bomb.7z")]
        self.assertTrue(any("zip bomb" in m for m in msgs), meta["scan"]["findings"])
        unpacked = vm(f"find /srv/quarantine/{meta['id']}/extracted -type f | wc -l").stdout.strip()
        self.assertEqual(unpacked, "0")
        self.assertNotReleased(meta)

    def test_rejected_torrent_downloads_nothing(self):
        meta = self.run_fixture("st-e2e-rejected-double-extension", exit_code=1)
        self.assertEqual(meta["precheck"]["verdict"], "REJECTED")
        self.assertEqual(meta["status"], "rejected")
        self.assertIn("Nothing was downloaded", self.output)
        self.assertEqual(vm(f"find /srv/quarantine/{meta['id']}/files -type f | wc -l").stdout.strip(), "0")


@unittest.skipUnless(INTERNET, "set SAFETORRENT_E2E_INTERNET=1 to download real public torrents (~850 MB)")
class PublicTorrents(unittest.TestCase):
    """Real, legal torrents from real swarms, verified against the publisher's files."""

    def test_debian_netinst_iso_with_checksum(self):
        page = urllib.request.urlopen(DEBIAN_BT, timeout=30).read().decode()
        name = re.search(r'href="(debian-[\d.]+-arm64-netinst\.iso)\.torrent"', page).group(1)
        sums = urllib.request.urlopen(DEBIAN_BT + "SHA256SUMS", timeout=30).read().decode()
        sha = re.search(rf"^([0-9a-f]{{64}})\s+{re.escape(name)}$", sums, re.M).group(1)
        path = tmp / f"{name}.torrent"
        path.write_bytes(urllib.request.urlopen(f"{DEBIAN_BT}{name}.torrent", timeout=30).read())

        out, item_id = get(str(path), "--sha256", sha, timeout=3600)
        meta = item(item_id)
        self.assertEqual(meta["category"], "iso")
        self.assertEqual(meta["scan"]["verdict"], "CLEAN", out.stdout)
        self.assertTrue(any(f.get("verified") for f in meta["scan"]["findings"]), out.stdout)

        st("release", item_id, "--no-wait", timeout=900)
        iso = released / name
        self.assertEqual(sh(["shasum", "-a", "256", str(iso)], timeout=600).stdout.split()[0], sha)

    def test_sintel_by_magnet_link(self):
        out, item_id = get(SINTEL_MAGNET, timeout=3600)
        meta = item(item_id)
        self.assertEqual(meta["category"], "media")
        self.assertEqual(meta["scan"]["verdict"], "CLEAN", out.stdout)
        st("release", item_id, "--no-wait", timeout=900)
        movie = released / "Sintel" / "Sintel.mp4"
        self.assertTrue(movie.is_file())
        with open(movie, "rb") as fh:
            self.assertEqual(fh.read(12)[4:8], b"ftyp")  # a real MP4


if __name__ == "__main__":
    socket.setdefaulttimeout(30)
    unittest.main()
