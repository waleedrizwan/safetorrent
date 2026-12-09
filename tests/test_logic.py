"""Pure-logic tests for the VM agent: progress parsing, firewall checks,
VirusTotal verdicts, stale-state recovery, folder names. Run anywhere."""

import contextlib
import importlib.util
import io
import json
import os
import shutil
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

ENDPOINT = ("185.159.157.1", "51820")
RESOLVER = "1.1.1.1"


def shown(rules):
    """What `iptables -S <chain>` prints for these rules."""
    return "\n".join(["-N ST_OUT", *rules])


WANT_VPN = st.firewall_rules(True, ENDPOINT, RESOLVER)
WANT_NO_VPN = st.firewall_rules(False, ENDPOINT, RESOLVER)
IPT_OK_VPN, IP6_OK_VPN, DNS_OK = shown(WANT_VPN["iptables"]), shown(WANT_VPN["ip6tables"]), shown(WANT_VPN["dns"])
IPT_OK_NO_VPN, IP6_OK_NO_VPN = shown(WANT_NO_VPN["iptables"]), shown(WANT_NO_VPN["ip6tables"])


def fake_iptables(v4: str, v6: str, jump=True, dns=DNS_OK):
    def run(cmd, **kw):
        out = ""
        if "-S" in cmd:
            out = dns if "ST_DNS" in cmd else v4 if cmd[0] == "iptables" else v6
        rc = 0 if ("-C" not in cmd or jump) else 1
        return subprocess.CompletedProcess(cmd, rc, out, "")

    return run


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


class FirewallCheck(unittest.TestCase):
    def check(self, v4, v6, use_vpn, jump=True, dns=DNS_OK, ipv6_off=True):
        with (
            mock.patch.object(st, "run", fake_iptables(v4, v6, jump, dns)),
            mock.patch.object(st, "wg_endpoint", return_value=ENDPOINT),
            mock.patch.object(st, "dns_resolver", return_value=RESOLVER),
            mock.patch.object(st, "ipv6_disabled", return_value=ipv6_off),
        ):
            return st.firewall_ok(use_vpn)

    def test_correct_rules(self):
        self.assertTrue(self.check(IPT_OK_NO_VPN, IP6_OK_NO_VPN, use_vpn=False))
        self.assertTrue(self.check(IPT_OK_VPN, IP6_OK_VPN, use_vpn=True))

    def test_iptables_decorations_are_what_iptables_prints(self):
        # -S prints the REJECT type, /32 on single addresses and the -m for the protocol.
        self.assertIn("-A ST_OUT -d 10.0.0.0/8 -j REJECT --reject-with icmp-port-unreachable", WANT_VPN["iptables"])
        self.assertIn(
            "-A ST_OUT ! -d 1.1.1.1/32 -p udp -m udp --dport 53 -j REJECT --reject-with icmp-port-unreachable",
            WANT_VPN["iptables"],
        )
        self.assertIn(
            "-A ST_OUT -d 185.159.157.1/32 -p udp -m udp --dport 51820 -m mark --mark 0xca6c -j RETURN",
            WANT_VPN["iptables"],
        )

    def test_kill_switch_missing_when_vpn_on(self):
        self.assertFalse(self.check(IPT_OK_NO_VPN, IP6_OK_NO_VPN, use_vpn=True))

    def test_leftover_kill_switch_when_vpn_off(self):
        # Would block all downloads with the VPN switched off: must be rebuilt.
        self.assertFalse(self.check(IPT_OK_VPN, IP6_OK_VPN, use_vpn=False))

    def test_missing_lan_block(self):
        v4 = IPT_OK_VPN.replace("-A ST_OUT -d 192.168.0.0/16 -j REJECT --reject-with icmp-port-unreachable\n", "")
        self.assertFalse(self.check(v4, IP6_OK_VPN, use_vpn=True))

    def test_missing_ipv6_rules(self):
        self.assertFalse(self.check(IPT_OK_VPN, "", use_vpn=True))

    def test_ipv6_must_be_fully_blocked_and_disabled(self):
        self.assertTrue(all("RETURN" not in r or "-o lo" in r for r in WANT_VPN["ip6tables"]))
        self.assertTrue(WANT_VPN["ip6tables"][-1].startswith("-A ST_OUT -j REJECT"))
        self.assertFalse(self.check(IPT_OK_VPN, IP6_OK_VPN, use_vpn=True, ipv6_off=False))

    def test_only_the_tunnel_and_its_own_udp_get_out(self):
        returns = [r for r in WANT_VPN["iptables"] if r.endswith("-j RETURN")]
        self.assertEqual(
            returns,
            [
                "-A ST_OUT -o lo -j RETURN",
                "-A ST_OUT -o wg0 -j RETURN",
                "-A ST_OUT -d 185.159.157.1/32 -p udp -m udp --dport 51820 -m mark --mark 0xca6c -j RETURN",
            ],
        )
        # Without a pinnable endpoint there is no exception for the uplink at all.
        no_ep = st.firewall_rules(True, None, RESOLVER)["iptables"]
        self.assertFalse(any("mark" in r for r in no_ep))

    def test_dns_only_to_the_resolver_through_the_tunnel(self):
        self.assertEqual(
            WANT_VPN["dns"],
            [
                "-A ST_DNS -o lo -j RETURN",
                "-A ST_DNS -d 1.1.1.1/32 -o wg0 -j RETURN",
                "-A ST_DNS -j REJECT --reject-with icmp-port-unreachable",
            ],
        )
        self.assertFalse(self.check(IPT_OK_VPN, IP6_OK_VPN, use_vpn=True, dns=""))

    def test_chain_not_hooked_up(self):
        self.assertFalse(self.check(IPT_OK_VPN, IP6_OK_VPN, use_vpn=True, jump=False))

    def test_health_does_not_rebuild_good_firewall(self):
        """A correct firewall is left alone."""
        mock.patch.object(st, "disable_ipv6").start()
        self.addCleanup(mock.patch.stopall)
        with (
            mock.patch.object(st, "firewall_ok", return_value=True),
            mock.patch.object(st, "apply_firewall") as rebuild,
        ):
            st.ensure_firewall(True)
        rebuild.assert_not_called()
        with (
            mock.patch.object(st, "firewall_ok", return_value=False),
            mock.patch.object(st, "apply_firewall") as rebuild,
        ):
            st.ensure_firewall(True)
        rebuild.assert_called_once_with(True)

    def apply(self, restore_rc=0):
        calls = []

        def run(cmd, **kw):
            calls.append((cmd, kw.get("input")))
            rc = restore_rc if cmd[0].endswith("-restore") else 0
            return subprocess.CompletedProcess(cmd, rc, "", "boom" if rc else "")

        with (
            mock.patch.object(st, "run", run),
            mock.patch.object(st, "wg_endpoint", return_value=ENDPOINT),
            mock.patch.object(st, "dns_resolver", return_value=RESOLVER),
        ):
            try:
                st.apply_firewall(True)
            except st.StError as e:
                return calls, e
        return calls, None

    def test_reload_is_one_transaction_with_the_flush_inside(self):
        calls, err = self.apply()
        self.assertIsNone(err)
        restores = [(c, text) for c, text in calls if c[0].endswith("-restore")]
        self.assertEqual([c[0] for c, _ in restores], ["iptables-restore", "ip6tables-restore"])
        for cmd, text in restores:
            self.assertIn("--noflush", cmd)
            lines = text.splitlines()
            self.assertEqual(lines[0], "*filter")
            self.assertIn(":ST_OUT - [0:0]", lines)  # redefining the chain empties it, inside the commit
            self.assertEqual(lines[-1], "COMMIT")
        self.assertIn(":ST_DNS - [0:0]", restores[0][1])
        # Never emptied rule by rule.
        self.assertFalse(any("-F" in c for c, _ in calls))

    def test_failed_load_keeps_old_rules(self):
        calls, err = self.apply(restore_rc=1)
        self.assertIsNotNone(err)
        self.assertIn("previous rules", str(err))
        self.assertEqual(len(calls), 1)  # nothing else touched after the failed load


class Aria2Network(unittest.TestCase):
    def test_pinned_to_the_tunnel_without_ipv6_or_lpd(self):
        self.assertEqual(
            st.ARIA2_NET, ("--interface=wg0", "--disable-ipv6=true", "--enable-dht6=false", "--bt-enable-lpd=false")
        )

    def test_wg_dns_lines_are_dropped(self):
        conf = "[Interface]\nPrivateKey = x\nDNS = 10.2.0.1\n dns=1.2.3.4\n[Peer]\nEndpoint = 1.2.3.4:51820\n"
        out = st.strip_wg_dns(conf)
        self.assertNotIn("10.2.0.1", out)
        self.assertNotIn("1.2.3.4\n[", out)
        self.assertIn("Endpoint = 1.2.3.4:51820", out)

    def test_wg_ipv6_addresses_are_dropped(self):
        # IPv6 is off in the guest, so wg-quick fails on `ip -6 address add` (Proton's
        # files list an IPv6 Address and ::/0 in AllowedIPs).
        conf = (
            "[Interface]\nPrivateKey = x\nAddress = 10.2.0.2/32, 2a07:b944::2:2/128\n"
            "[Peer]\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 1.2.3.4:51820\n"
        )
        out = st.strip_wg_ipv6(conf)
        self.assertIn("Address = 10.2.0.2/32\n", out)
        self.assertIn("AllowedIPs = 0.0.0.0/0\n", out)
        self.assertNotIn("::", out)
        self.assertIn("Endpoint = 1.2.3.4:51820", out)

    def test_wg_ipv6_only_lines_go_entirely(self):
        out = st.strip_wg_ipv6("[Interface]\nAddress = 10.2.0.2/32\naddress=fd00::2/128\n")
        self.assertEqual(out, "[Interface]\nAddress = 10.2.0.2/32\n")

    def test_endpoint_must_be_an_ip(self):
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "wg0.conf"
            with mock.patch.object(st, "WG_CONF", conf):
                conf.write_text("[Peer]\nEndpoint = 185.159.157.1:51820\n")
                self.assertEqual(st.wg_endpoint(), ("185.159.157.1", "51820"))
                conf.write_text("[Peer]\nEndpoint = nl.vpn.example:51820\n")
                self.assertIsNone(st.wg_endpoint())

    def test_resolver_must_be_an_ip(self):
        self.assertEqual(st.dns_resolver({"DNS_RESOLVER": "9.9.9.9"}), "9.9.9.9")
        self.assertEqual(st.dns_resolver({"DNS_RESOLVER": "evil; rm -rf /"}), "1.1.1.1")


class VirusTotalVerdicts(unittest.TestCase):
    def scan(self, files: dict, answers: dict, category="software", key="k" * 64, limit="20"):
        """files: relpath -> bytes; answers: filename -> (status, stats)."""
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            for rel, data in files.items():
                p = d / "files" / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
            by_hash = {st.sha256_file(d / "files" / r): answers[Path(r).name] for r in files if Path(r).name in answers}
            cfg = dict(st.DEFAULTS, VT_MAX_LOOKUPS=limit)
            # What the VM asks the Mac to look up, and the Mac's answers (K-1).
            lookups = st.vt_wanted(d, cfg) if key else []
            results = {sha: list((*by_hash.get(sha, ("unknown", None)), {})[:3]) for sha in lookups}
            return st.virustotal(d, cfg, category, results, nokey=not key), lookups

    def test_many_engines_is_infected(self):
        f, _ = self.scan({"app/setup.exe": b"MZ1"}, {"setup.exe": ("found", {"malicious": 40, "undetected": 30})})
        self.assertEqual(st.max_level(f), st.INFECTED)

    def test_one_engine_is_danger_not_infected(self):
        f, _ = self.scan({"app/setup.exe": b"MZ2"}, {"setup.exe": ("found", {"malicious": 1, "undetected": 69})})
        self.assertEqual(st.max_level(f), st.DANGER)

    def test_clean_program(self):
        f, _ = self.scan({"app/setup.exe": b"MZ3"}, {"setup.exe": ("found", {"malicious": 0, "undetected": 70})})
        self.assertEqual(st.max_level(f), st.INFO)

    def test_unknown_program_warns_but_unknown_archive_does_not(self):
        f, _ = self.scan({"app/setup.exe": b"MZ4"}, {})
        self.assertEqual(st.max_level(f), st.WARN)
        f, _ = self.scan({"app/data.zip": b"PK5"}, {})
        self.assertEqual(st.max_level(f), st.INFO)

    def test_only_never_seen_is_marked_unvouched(self):
        # trust_checksum may waive "nobody has seen it", never "an engine flagged it".
        f, _ = self.scan(
            {"app/new.exe": b"MZ6", "app/bad.exe": b"MZ7"}, {"bad.exe": ("found", {"malicious": 1, "undetected": 69})}
        )
        self.assertEqual(
            {x["path"]: bool(x.get("unvouched")) for x in f if x["level"] >= st.WARN},
            {"app/new.exe": True, "app/bad.exe": False},
        )

    def test_only_the_biggest_media_file_is_looked_up(self):
        files = {"m/movie.mkv": b"\x1a\x45\xdf\xa3" * 4, "m/sample.mkv": b"\x1a\x45\xdf\xa3", "m/movie.srt": b"1"}
        _, lookups = self.scan(files, {})
        self.assertEqual(lookups, [st.hashlib.sha256(files["m/movie.mkv"]).hexdigest()])

    def test_known_bad_media_file_is_flagged(self):
        f, _ = self.scan(
            {"m/movie.mkv": b"\x1a\x45\xdf\xa3bad"},
            {"movie.mkv": ("found", {"malicious": 12, "undetected": 50})},
            category="media",
        )
        self.assertEqual(st.max_level(f), st.INFECTED)
        # Never seen is normal for a video: no warning.
        f, _ = self.scan({"m/movie.mkv": b"\x1a\x45\xdf\xa3new"}, {}, category="media")
        self.assertEqual(st.max_level(f), st.INFO)

    def test_disguised_program_is_looked_up(self):
        _, lookups = self.scan({"m/movie.mp4": b"MZ-disguised"}, {}, category="media")
        self.assertEqual(len(lookups), 1)

    def test_brand_new_or_long_unchecked_program_is_unvouched(self):
        now = st.time.time()
        clean = {"malicious": 0, "undetected": 70}
        for dates, unvouched in (
            ({"first_seen": now - 2 * 86400, "last_analysis": now}, True),
            ({"first_seen": now - 900 * 86400, "last_analysis": now - 800 * 86400}, True),
            ({"first_seen": now - 900 * 86400, "last_analysis": now - 3 * 86400}, False),
            ({}, False),
        ):
            with self.subTest(dates):
                f, _ = self.scan({"app/setup.exe": b"MZ8"}, {"setup.exe": ("found", clean, dates)})
                self.assertEqual(any(x.get("unvouched") and x["level"] == st.WARN for x in f), unvouched, f)
        # Only programs: an old archive with no detections is fine.
        f, _ = self.scan({"app/data.zip": b"PK9"}, {"data.zip": ("found", clean, {"first_seen": now})})
        self.assertEqual(st.max_level(f), st.INFO)

    def test_zero_detections_from_engines_that_didnt_look_is_unvouched(self):
        # Audit: results that were all "type-unsupported" or "timeout" counted as clean.
        for stats, unvouched in (
            ({"malicious": 0, "type-unsupported": 60, "timeout": 10}, True),
            ({"malicious": 0, "undetected": 5, "harmless": 5, "timeout": 60}, True),
            ({"malicious": 0, "undetected": 15, "harmless": 5}, False),
        ):
            with self.subTest(stats):
                f, _ = self.scan({"app/setup.exe": b"MZ10"}, {"setup.exe": ("found", stats)})
                self.assertEqual(any(x.get("unvouched") and x["level"] == st.WARN for x in f), unvouched, f)
        f, _ = self.scan({"app/data.zip": b"PK11"}, {"data.zip": ("found", {"type-unsupported": 70})})
        self.assertEqual(st.max_level(f), st.INFO)  # only programs need a real second opinion

    def test_rejected_key(self):
        f, _ = self.scan({"a/x.exe": b"MZ6"}, {"x.exe": ("badkey", None)})
        self.assertIn("rejected the API key", f[-1]["msg"])

    def test_duplicate_files_looked_up_once(self):
        _, lookups = self.scan({"a/x.exe": b"same", "a/y.exe": b"same"}, {})
        self.assertEqual(len(lookups), 1)

    def test_lookup_cap(self):
        files = {f"a/{i}.exe": f"MZ{i}".encode() for i in range(5)}
        f, lookups = self.scan(files, {}, limit="2")
        self.assertEqual(len(lookups), 2)
        self.assertTrue(any("only the 2 riskiest of 5" in x["msg"] for x in f))

    def test_no_key_skips_and_leaves_programs_unvouched(self):
        f, lookups = self.scan({"a/x.exe": b"MZ", "a/notes.pdf": b"%PDF"}, {}, key="")
        self.assertEqual(lookups, [])
        self.assertIn("skipped", f[0]["msg"])
        self.assertEqual([(x["path"], x["level"]) for x in f if x.get("unvouched")], [("a/x.exe", st.WARN)])

    def test_missing_or_malformed_answers_never_vouch(self):
        for answer in (None, ["found", {"malicious": "0"}, {}], ["weird", None, {}], "found"):
            with self.subTest(answer):
                self.assertEqual(st.vt_answer({"s": answer} if answer else {}, "s")[0], "error")

    def test_programs_past_the_lookup_cap_are_unvouched(self):
        files = {f"a/{i}.exe": f"MZ{i}".encode() for i in range(3)}
        clean = ("found", {"malicious": 0, "undetected": 70})
        f, _ = self.scan(files, {f"{i}.exe": clean for i in range(3)}, limit="1")
        self.assertEqual(len([x for x in f if x.get("unvouched")]), 2)


class HashLookup(unittest.TestCase):
    def vouch(self, files: dict, records, cfg=None):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            for rel, data in files.items():
                (d / "files" / rel).parent.mkdir(parents=True, exist_ok=True)
                (d / "files" / rel).write_bytes(data)
            findings = [st.finding(st.WARN, rel, "never seen", unvouched=True) for rel in files]
            sent = []

            def lookup(sha1s):
                sent.extend(sha1s)
                if records is None:
                    return None
                return {st.hashlib.sha1(files[r]).hexdigest().upper(): rec for r, rec in records.items()}

            with mock.patch.object(st, "hashlookup", side_effect=lookup):
                new = st.hashlookup_vouch(d, findings, cfg or {})
            return findings, new, sent

    def test_nsrl_file_is_vouched(self):
        rec = {"RDS:package_id": "1", "ProductCode": {"ProductName": "7-Zip 23"}}
        findings, new, _ = self.vouch({"a/7z.exe": b"MZ7z"}, {"a/7z.exe": rec})
        self.assertEqual((findings[0]["level"], new), (st.INFO, []))
        self.assertIn("7-Zip 23", findings[0]["msg"])

    def test_known_malware_is_flagged_even_if_also_in_nsrl(self):
        rec = {"RDS:package_id": "1", "KnownMalicious": "malshare.com"}
        findings, new, _ = self.vouch({"a/eicar.com": b"X5O"}, {"a/eicar.com": rec})
        self.assertEqual(findings[0]["level"], st.WARN)
        self.assertEqual([(x["level"], x["path"]) for x in new], [(st.DANGER, "a/eicar.com")])

    def test_user_uploaded_packages_dont_vouch(self):
        findings, _, _ = self.vouch({"a/tool": b"\x7fELF"}, {"a/tool": {"source": "snap:abc"}})
        self.assertEqual(findings[0]["level"], st.WARN)

    def test_unreachable_leaves_everything_unvouched(self):
        findings, new, _ = self.vouch({"a/x.exe": b"MZx"}, None)
        self.assertEqual(findings[0]["level"], st.WARN)
        self.assertIn("couldn't be reached", new[0]["msg"])

    def test_can_be_turned_off(self):
        _, _, sent = self.vouch({"a/x.exe": b"MZx"}, {}, cfg={"HASHLOOKUP": "no"})
        self.assertEqual(sent, [])

    def test_only_sends_hashes_of_unvouched_programs(self):
        _, _, sent = self.vouch({"a/x.exe": b"MZx"}, {})
        self.assertEqual(sent, [st.hashlib.sha1(b"MZx").hexdigest().upper()])


class Authenticode(unittest.TestCase):
    def test_embedded_microsoft_root_is_the_real_one(self):
        body = "".join(st.MICROSOFT_ROOT_2011.strip().splitlines()[1:-1])
        der = st.base64.b64decode(body)
        self.assertEqual(
            st.hashlib.sha256(der).hexdigest().upper(),
            "847DF6A78497943F27FC72EB93F9A637320A02B561D0A91B09E87A7807ED7C61",
        )

    def test_crl_armour_round_trips(self):
        der = bytes(range(256)) * 3
        pem = st.der_to_pem_crl(der).decode()
        self.assertTrue(pem.startswith("-----BEGIN X509 CRL-----\n"))
        self.assertTrue(all(len(line) <= 64 for line in pem.splitlines()))
        self.assertEqual(st.base64.b64decode("".join(pem.splitlines()[1:-1])), der)

    def outcome(self, first, second="", fetched=True, certs=None):
        """authenticode() with canned osslsigncode output and a stand-in for curl."""
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            calls = []

            def run(cmd, **kw):
                calls.append(cmd)
                inner = cmd[cmd.index("--") + 1 :]
                if inner[0] == "curl":
                    if fetched:
                        Path(inner[inner.index("-o") + 1]).write_bytes(b"\x30\x82crl")
                    return subprocess.CompletedProcess(cmd, 0 if fetched else 22, b"", b"")
                if inner[:2] == ["osslsigncode", "extract-signature"]:
                    return subprocess.CompletedProcess(cmd, 0, b"", b"")
                if inner[0] == "openssl":
                    return subprocess.CompletedProcess(cmd, 0, self.CODE_CERTS if certs is None else certs, "")
                verified = "-CRLfile" in inner
                text = second if verified else first
                return subprocess.CompletedProcess(cmd, 0 if verified and "Succeeded" in text else 1, text, "")

            with mock.patch.object(st, "run", side_effect=run):
                result = st.authenticode(work, work / "x.exe", work, work / "roots.pem")
            return result, calls

    SIGNED = (
        "Signer's certificate:\nIgnored CRL distribution point: http://crl.example.com/ca.crl\n"
        "Signature verification: failed\nFailed\n"
    )

    def test_valid_signature_names_the_signer(self):
        ok = "Signer #0:\n\t\tSubject: /C=GB/O=Simon Tatham/CN=Simon Tatham\nSignature verification: ok\nSucceeded\n"
        (state, signer), calls = self.outcome(self.SIGNED, ok)
        self.assertEqual((state, signer), ("valid", "Simon Tatham"))
        curl = next(c for c in calls if "curl" in c)
        self.assertIn("User=torrent", curl)
        self.assertTrue(any(p.startswith("IPAddressDeny=10.0.0.0/8") for p in curl))  # internet, never the LAN or Mac
        verify = [c for c in calls if "osslsigncode" in c]
        self.assertTrue(all("IPAddressDeny=any" in c for c in verify))  # the parser itself is offline

    def test_unsigned_tampered_and_revoked(self):
        self.assertEqual(self.outcome("No signature found\nFailed\n")[0], ("unsigned", ""))
        self.assertEqual(self.outcome("Calculated message digest : AB  MISMATCH!!!\nFailed\n")[0], ("tampered", ""))
        self.assertEqual(self.outcome(self.SIGNED, "certificate revoked\nFailed\n")[0][0], "invalid")
        self.assertEqual(self.outcome(self.SIGNED, fetched=False)[0][0], "invalid")

    def test_root_doesnt_follow_a_link_planted_at_the_crl_file(self):
        # Audit: work/ is the torrent user's; a link at crls.pem had root write CRL lines anywhere.
        with tempfile.TemporaryDirectory() as tmp:
            work, victim = Path(tmp) / "work", Path(tmp) / "victim"
            work.mkdir()
            victim.write_bytes(b"untouched")

            def run(cmd, **kw):
                inner = cmd[cmd.index("--") + 1 :]
                if inner[0] == "curl":
                    Path(inner[inner.index("-o") + 1]).write_bytes(b"\x30\x82crl")
                    (work / "crls.pem").symlink_to(victim)  # the compromised curl plants the link
                    return subprocess.CompletedProcess(cmd, 0, b"", b"")
                return subprocess.CompletedProcess(cmd, 1, self.SIGNED, "")

            real_unlink = Path.unlink

            def racing_unlink(path, *a, **kw):  # and re-plants it right after root removes it
                real_unlink(path, *a, **kw)
                if path.name == "crls.pem":
                    path.symlink_to(victim)

            with mock.patch.object(st, "run", side_effect=run), mock.patch.object(Path, "unlink", racing_unlink):
                state, _why = st.authenticode(work, work / "x.exe", work, work / "roots.pem")
            self.assertEqual(state, "invalid")
            self.assertEqual(victim.read_bytes(), b"untouched")

    # Trimmed `openssl pkcs7 -print_certs -text -noout` (OpenSSL 3) of test certificates.
    CODE_CERTS = "Certificate:\n        Subject: C=GB, O=Simon, Tatham Ltd, CN=Simon Tatham\n            X509v3 Extended Key Usage: \n                Code Signing\n            X509v3 Basic Constraints: \n                CA:FALSE\nCertificate:\n        Subject: CN=Test Root\n            X509v3 Basic Constraints: critical\n                CA:TRUE\n"
    TLS_CERTS = "Certificate:\n        Subject: C=GB, O=Simon, Tatham Ltd, CN=Simon Tatham\n            X509v3 Extended Key Usage: \n                TLS Web Server Authentication\n            X509v3 Basic Constraints: \n                CA:FALSE\nCertificate:\n        Subject: CN=Test Root\n            X509v3 Basic Constraints: critical\n                CA:TRUE\n"
    TSA_CERT = "Certificate:\n            X509v3 Extended Key Usage: critical\n                Time Stamping\n"

    def test_only_certificates_for_signing_programs_count(self):
        self.assertTrue(st.signed_for_code(self.CODE_CERTS))
        self.assertTrue(st.signed_for_code(self.CODE_CERTS + self.TSA_CERT))
        # Audit: a free website certificate chains to the same roots.
        self.assertFalse(st.signed_for_code(self.TLS_CERTS))
        self.assertFalse(st.signed_for_code(self.TLS_CERTS + self.CODE_CERTS))  # a decoy alongside doesn't help
        self.assertFalse(st.signed_for_code(""))

    def test_valid_chain_with_a_website_certificate_is_invalid(self):
        ok = "Signer #0:\n\t\tSubject: /CN=example.com\nSignature verification: ok\nSucceeded\n"
        (state, why), _ = self.outcome(self.SIGNED, ok, certs=self.TLS_CERTS)
        self.assertEqual(state, "invalid")
        self.assertIn("isn't one for signing programs", why)

    def test_vouching_only_touches_unvouched_windows_programs(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            for rel, data in {"T/good.exe": b"MZgood", "T/bad.exe": b"MZbad", "T/tool": b"\x7fELF"}.items():
                (d / "files" / rel).parent.mkdir(parents=True, exist_ok=True)
                (d / "files" / rel).write_bytes(data)
            findings = [
                st.finding(st.WARN, p, "never seen", unvouched=True) for p in ("T/good.exe", "T/bad.exe", "T/tool")
            ]
            answers = {"good.exe": ("valid", "Simon Tatham"), "bad.exe": ("tampered", "")}
            checked = []

            def authenticode(_d, path, _work, _roots):
                checked.append(path.name)
                return answers[path.name]

            with (
                mock.patch.object(st, "authenticode", side_effect=authenticode),
                mock.patch.object(st, "codesign_roots", return_value=d / "roots.pem"),
                mock.patch.object(st.shutil, "which", return_value="/usr/bin/osslsigncode"),
                mock.patch.object(st, "run"),
            ):
                st.authenticode_vouch(d, findings)
        self.assertEqual(sorted(checked), ["bad.exe", "good.exe"])  # not the Linux program
        self.assertEqual([f["level"] for f in findings], [st.INFO, st.WARN, st.WARN])
        self.assertIn("Simon Tatham", findings[0]["msg"])
        self.assertIn("changed after it was signed", findings[1]["msg"])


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
                mock.patch.object(st, "CLAMAV_DB", db),
                mock.patch.object(st, "FANGFRISCH_CONF", db / "conf"),
                mock.patch.object(st, "FANGFRISCH_DB", db / "f" / "db.sqlite"),
                mock.patch.object(st, "run", return_value=subprocess.CompletedProcess([], 0, "", "")),
            ):
                st.update_extra_signatures()
            self.assertEqual(sorted(p.name for p in db.iterdir() if p.is_file()), ["badmacro.ndb", "conf"])


class AiReview(unittest.TestCase):
    """The opt-in Claude review, against a stand-in for the API."""

    CFG = {"AI_REVIEW": "yes"}

    def review(self, answer=None, cfg=None, error=None, files=None, key="sk-test"):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            files = files or {
                "Film/film.mkv": b"\x1a\x45\xdf\xa3",
                "Film/Codec.exe": b"MZ\x90\x00 steal wallet.dat now",
            }
            for rel, data in files.items():
                (d / "files" / rel).parent.mkdir(parents=True, exist_ok=True)
                (d / "files" / rel).write_bytes(data)
            meta = {
                "name": "Film 2024 1080p",
                "category": "media",
                "total": 99,
                "file_count": len(files),
                "files": [{"path": r, "size": len(b)} for r, b in files.items()],
            }
            findings = [st.finding(st.DANGER, "Film/Codec.exe", "a program inside a media torrent")]
            sent = []

            class Reply(io.BytesIO):
                def __enter__(self):
                    return self

                def __exit__(self, *exc):
                    return False

            def urlopen(req, timeout):
                sent.append(req)
                if error:
                    raise error
                return Reply(json.dumps(answer).encode())

            if not st.ai_enabled(self.CFG if cfg is None else cfg):
                return [], sent, findings
            request = json.loads(json.dumps(st.ai_request(meta, findings, st.program_facts(d))))
            with mock.patch.object(lookups.urllib.request, "urlopen", side_effect=urlopen):
                reply = lookups.ai(request, key)
            return st.ai_review(meta, findings, d, json.loads(json.dumps(reply))), sent, findings

    @staticmethod
    def answer(concerns, stop="end_turn"):
        return {
            "stop_reason": stop,
            "content": [
                {"type": "thinking", "thinking": ""},
                {"type": "text", "text": json.dumps({"concerns": concerns})},
            ],
        }

    def test_off_unless_turned_on(self):
        for cfg in ({}, {"AI_REVIEW": "no", "ANTHROPIC_API_KEY": "sk"}, dict(st.DEFAULTS)):
            out, sent, _ = self.review(self.answer([]), cfg=cfg)
            self.assertEqual((out, sent), ([], []), cfg)

    def test_no_key_on_the_mac_is_reported_not_sent(self):
        out, sent, _ = self.review(self.answer([]), key="")
        self.assertEqual(sent, [])
        self.assertIn("no ANTHROPIC_API_KEY", out[0]["msg"])

    def test_mac_refuses_a_request_the_vm_agent_wouldnt_build(self):
        good = st.ai_request({"name": "x"}, [], [])
        for bad in (
            {**good, "model": "claude-other"},
            {**good, "max_tokens": 10**6},
            {**good, "tools": []},
            {**good, "messages": good["messages"] * 2},
            [good],
        ):
            with self.subTest(bad), mock.patch.object(lookups.urllib.request, "urlopen") as urlopen:
                self.assertIn("st_error", lookups.ai(bad, "sk-test"))
                urlopen.assert_not_called()

    def test_request(self):
        _, sent, _ = self.review(self.answer([]))
        req = sent[0]
        body = json.loads(req.data)
        self.assertEqual(req.full_url, "https://api.anthropic.com/v1/messages")
        self.assertEqual(req.get_header("X-api-key"), "sk-test")
        self.assertEqual(req.get_header("Anthropic-version"), "2026-10-21")
        self.assertEqual(req.get_header("Anthropic-beta"), "server-side-fallback-2026-07-01")
        self.assertEqual(body["model"], "claude-opus-5-5")
        self.assertEqual(body["fallbacks"], "default")
        self.assertEqual(body["output_config"]["effort"], "high")
        self.assertEqual(body["output_config"]["format"]["schema"]["additionalProperties"], False)
        for absent in ("thinking", "temperature", "top_p"):
            self.assertNotIn(absent, body)
        data = body["messages"][0]["content"]
        self.assertTrue(data.startswith("<scan_data>") and data.endswith("</scan_data>"))
        sent_data = json.loads(data[len("<scan_data>") : -len("</scan_data>")])
        self.assertEqual(sent_data["programs"][0]["path"], "Film/Codec.exe")
        self.assertIn(" steal wallet.dat now", sent_data["programs"][0]["strings_sample"])
        self.assertEqual(sent_data["findings"][0]["level"], "danger")

    def test_concerns_become_warnings_or_dangers(self):
        out, _, findings = self.review(
            self.answer(
                [
                    {"path": "Film/Codec.exe", "severity": "danger", "reason": "reads crypto wallet files"},
                    {"path": "/etc/passwd", "severity": "warning", "reason": "made-up path"},
                ]
            )
        )
        self.assertEqual([(f["level"], f["path"]) for f in out], [(st.DANGER, "Film/Codec.exe"), (st.WARN, "")])
        self.assertTrue(out[0]["msg"].startswith("AI review: "))
        self.assertEqual(findings[0]["level"], st.DANGER)  # what the scan found is never touched

    def test_it_can_never_clear_anything(self):
        out, _, findings = self.review(self.answer([]))
        self.assertEqual([f["level"] for f in out], [st.INFO])
        self.assertEqual(st.max_level(findings + out), st.DANGER)

    def test_capped_and_trimmed(self):
        many = [{"path": "", "severity": "warning", "reason": "x" * 5000}] * 30
        out, _, _ = self.review(self.answer(many))
        self.assertEqual(len(out), st.AI_MAX_CONCERNS)
        self.assertLessEqual(len(out[0]["msg"]), 420)

    def test_failures_are_informational_never_blocking(self):
        cases = [
            (self.answer([], stop="refusal"), None, "didn't finish (refusal)"),
            ({"stop_reason": "end_turn", "content": [{"type": "text", "text": "not json"}]}, None, "couldn't be read"),
            (None, st.urllib.error.HTTPError("u", 529, "overloaded", {}, None), "answered 529"),
            (None, st.urllib.error.URLError("no network"), "didn't run"),
        ]
        for answer, error, words in cases:
            with self.subTest(words):
                out, _, _ = self.review(answer, error=error)
                self.assertEqual([f["level"] for f in out], [st.INFO])
                self.assertIn(words, out[0]["msg"])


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
        return mock.patch.object(st, "CLAMAV_DB", Path(tmp))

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
        with mock.patch.object(st, "QUARANTINE", tmp), mock.patch.object(st, "active_units", return_value=set()):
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
    """K-1: the VM never holds an API key; it asks, and the Mac answers."""

    def test_keys_in_the_vm_config_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(st, "CONFIG_DIR", Path(tmp)):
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
                mock.patch.object(st, "QUARANTINE", Path(tmp)),
                mock.patch.object(st, "active_units", return_value=set()),
                mock.patch.object(st, "authenticode_vouch", return_value=[]),
                mock.patch.object(st.sys, "stdin", io.StringIO(json.dumps(answer))),
                contextlib.redirect_stdout(out),
            ):
                self.assertEqual(st.cmd_lookups(args, cfg), 0)
                self.assertEqual(json.loads(out.getvalue()), {"vt": [sha]})
                st.cmd_apply_lookups(args, cfg)
            scan = json.loads((d / "meta.json").read_text())["scan"]
        self.assertEqual((scan["verdict"], scan["lookups"], scan["at"]), ("CLEAN", "done", "t"))
        self.assertFalse(any(f.get("vt_pending") for f in scan["findings"]))


class VpnHelp(unittest.TestCase):
    def test_recent_handshake_means_the_config_is_fine(self):
        self.assertIn("not an expired config", st.vpn_help(30))
        for age in (None, 600):
            self.assertIn("expired", st.vpn_help(age))
            self.assertNotIn("not an expired config", st.vpn_help(age))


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
