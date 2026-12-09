"""Tests for the VM agent's firewall, DNS and VPN rules."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_rules import st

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


class FirewallCheck(unittest.TestCase):
    def check(self, v4, v6, use_vpn, jump=True, dns=DNS_OK, ipv6_off=True):
        with (
            mock.patch.object(st.system, "run", fake_iptables(v4, v6, jump, dns)),
            mock.patch.object(st.network, "wg_endpoint", return_value=ENDPOINT),
            mock.patch.object(st.network, "dns_resolver", return_value=RESOLVER),
            mock.patch.object(st.network, "ipv6_disabled", return_value=ipv6_off),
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
        mock.patch.object(st.network, "disable_ipv6").start()
        self.addCleanup(mock.patch.stopall)
        with (
            mock.patch.object(st.readiness, "firewall_ok", return_value=True),
            mock.patch.object(st.network, "apply_firewall") as rebuild,
        ):
            st.ensure_firewall(True)
        rebuild.assert_not_called()
        with (
            mock.patch.object(st.readiness, "firewall_ok", return_value=False),
            mock.patch.object(st.network, "apply_firewall") as rebuild,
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
            mock.patch.object(st.system, "run", run),
            mock.patch.object(st.network, "wg_endpoint", return_value=ENDPOINT),
            mock.patch.object(st.network, "dns_resolver", return_value=RESOLVER),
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
            with mock.patch.object(st.network, "WG_CONF", conf):
                conf.write_text("[Peer]\nEndpoint = 185.159.157.1:51820\n")
                self.assertEqual(st.wg_endpoint(), ("185.159.157.1", "51820"))
                conf.write_text("[Peer]\nEndpoint = nl.vpn.example:51820\n")
                self.assertIsNone(st.wg_endpoint())

    def test_resolver_must_be_an_ip(self):
        self.assertEqual(st.dns_resolver({"DNS_RESOLVER": "9.9.9.9"}), "9.9.9.9")
        self.assertEqual(st.dns_resolver({"DNS_RESOLVER": "evil; rm -rf /"}), "1.1.1.1")


class VpnHelp(unittest.TestCase):
    def test_recent_handshake_means_the_config_is_fine(self):
        self.assertIn("not an expired config", st.vpn_help(30))
        for age in (None, 600):
            self.assertIn("expired", st.vpn_help(age))
            self.assertNotIn("not an expired config", st.vpn_help(age))


if __name__ == "__main__":
    unittest.main()
