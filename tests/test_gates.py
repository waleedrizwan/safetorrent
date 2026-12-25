"""Tests for host/gates.py: the download gates decided on the Mac, whatever the VM agent says."""

import importlib.util
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("gates", ROOT / "host" / "gates.py")
gates = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gates)

NOW = 1_800_000_000
SEALED_YAML = """vmType: vz
plain: true
networkOpts:
  hostLoopback: false
mounts: []
additionalDisks:
- name: stq
  format: true
"""
WG_CONF = "[Interface]\nPrivateKey = x\n[Peer]\nEndpoint = 185.159.157.1:51820\n"
WANT = gates.stguest.firewall_rules(True, ("185.159.157.1", "51820"), "1.1.1.1")
OWNER = "-A OUTPUT -m owner --uid-owner 998 -j ST_OUT"
DNS = [f"-A OUTPUT -p {p} -m {p} --dport 53 -j ST_DNS" for p in ("tcp", "udp")]
FW = {
    "ipt4": ["-N ST_OUT", *WANT["iptables"]],
    "ipt6": ["-N ST_OUT", *WANT["ip6tables"]],
    "dns4": ["-N ST_DNS", *WANT["dns"]],
    "out4": ["-P OUTPUT ACCEPT", *DNS, OWNER],
    "out6": ["-P OUTPUT ACCEPT", OWNER],
}


def facts(**over):
    f = {
        "wg": "up",
        "handshake": str(NOW - 30),
        "now": str(NOW),
        "defs": str(NOW - 86400),
        "exit_ip": "185.159.157.1",
        "uid": "998",
        **over,
    }
    lines = [f"{k}={v}" for k, v in f.items() if v is not None]
    lines += [f"{k}={r}" for k in FW for r in over.get("_" + k, FW[k])]
    return "\n".join(ln for ln in lines if not ln.startswith("_"))


def evaluate(**over):
    args = {
        "lima_version": "limactl version 2.3.0",
        "vm_yaml": SEALED_YAML,
        "cfg": {"USE_VPN": "yes"},
        "wg_conf_exists": True,
        "facts_text": facts(),
        "mac_ip": "81.2.69.160",
        "mac_now": NOW,
        "sealed_at": str(NOW - 86400),
        "sealed_exists": True,
        "wg_conf": WG_CONF,
    }
    args.update(over)
    return gates.evaluate(**args)


class Gates(unittest.TestCase):
    def test_all_good_passes(self):
        self.assertEqual(evaluate(), [])

    def test_old_lima_blocks(self):
        self.assertTrue(any("too old" in p for p in evaluate(lima_version="limactl version 2.2.9")))
        self.assertTrue(evaluate(lima_version=""))
        self.assertEqual(evaluate(lima_version="limactl version 3.0.1"), [])

    def test_unsealed_vm_blocks(self):
        for yaml in (
            "",
            SEALED_YAML.replace("plain: true", "plain: false"),
            SEALED_YAML.replace("hostLoopback: false", "hostLoopback: true"),
            SEALED_YAML.replace("mounts: []", "mounts:\n- location: ~"),
        ):
            self.assertTrue(any("isolation" in p or "config" in p for p in evaluate(vm_yaml=yaml)), yaml)

    def test_quarantine_disk_is_required(self):
        yaml = SEALED_YAML.replace("additionalDisks:\n- name: stq\n  format: true\n", "")
        self.assertTrue(any("quarantine disk" in p for p in evaluate(vm_yaml=yaml)))

    def test_sealed_disk_gates(self):
        self.assertTrue(any("restore" in p for p in evaluate(revert_failed=True)))
        self.assertTrue(any("no sealed" in p for p in evaluate(sealed_exists=False)))
        self.assertTrue(any("days old" in p for p in evaluate(sealed_at=str(NOW - 31 * 86400))))
        self.assertTrue(any("sealed" in p for p in evaluate(sealed_at="")))

    def test_vpn_is_mandatory(self):
        self.assertTrue(any("VPN is required" in p for p in evaluate(cfg={"USE_VPN": "no"})))
        self.assertTrue(any("VPN is required" in p for p in evaluate(cfg={})))
        self.assertTrue(any("no WireGuard" in p for p in evaluate(wg_conf_exists=False)))

    def test_tunnel_down_blocks(self):
        self.assertTrue(any("wg0" in p for p in evaluate(facts_text=facts(wg="down"))))
        self.assertTrue(any("handshake" in p for p in evaluate(facts_text=facts(handshake=str(NOW - 600)))))
        self.assertTrue(any("handshake" in p for p in evaluate(facts_text=facts(handshake=""))))

    def test_firewall_without_kill_switch_blocks(self):
        no_kill = [r for r in FW["ipt4"] if not r.startswith("-A ST_OUT -j REJECT")]
        self.assertTrue(any("kill switch" in p for p in evaluate(facts_text=facts(_ipt4=no_kill))))
        no_lan = [r for r in FW["ipt4"] if "192.168" not in r]
        self.assertTrue(any("home network" in p for p in evaluate(facts_text=facts(_ipt4=no_lan))))
        ipv6_open = [*FW["ipt6"][:2], "-A ST_OUT -o wg0 -j RETURN", *FW["ipt6"][2:]]
        self.assertTrue(any("IPv6" in p for p in evaluate(facts_text=facts(_ipt6=ipv6_open))))
        self.assertTrue(any("IPv6" in p for p in evaluate(facts_text=facts(_ipt6=[]))))
        self.assertTrue(evaluate(facts_text=facts(_ipt4=[])))

    def test_rules_in_the_wrong_order_or_not_switched_on_block(self):
        """Audit: a rule letting everything out first, or a chain nothing jumps to, passed."""
        body = FW["ipt4"][1:]
        for name, over in {
            "everything allowed first": {"_ipt4": ["-A ST_OUT -j RETURN", *body]},
            "LAN allowed before its reject": {"_ipt4": ["-A ST_OUT -d 192.168.0.0/16 -j RETURN", *body]},
            "extra hole before the kill switch": {"_ipt4": [*body[:-1], "-A ST_OUT -p udp -j RETURN", body[-1]]},
            "another VPN server": {"_ipt4": [r.replace("185.159.157.1", "6.6.6.6") for r in body]},
            "DNS open": {"_dns4": ["-A ST_DNS -j RETURN"]},
            "never reached": {"_out4": ["-P OUTPUT ACCEPT", *DNS]},
            "never reached over IPv6": {"_out6": []},
            "for another user": {"_out4": [*DNS, OWNER.replace("998", "1000")]},
            "accepted before it": {"_out4": ["-A OUTPUT -j ACCEPT", *DNS, OWNER]},
            "unknown user": {"uid": ""},
        }.items():
            with self.subTest(name):
                self.assertTrue(any("firewall" in p for p in evaluate(facts_text=facts(**over))))

    def test_stale_or_missing_definitions_block(self):
        self.assertTrue(any("days old" in p for p in evaluate(facts_text=facts(defs=str(NOW - 8 * 86400)))))
        self.assertTrue(any("missing" in p for p in evaluate(facts_text=facts(defs=""))))

    def test_leak_test(self):
        self.assertTrue(any("leak test failed" in p for p in evaluate(mac_ip="185.159.157.1")))
        self.assertTrue(any("didn't finish" in p for p in evaluate(facts_text=facts(exit_ip=""))))
        self.assertTrue(any("own public IP" in p for p in evaluate(mac_ip="")))
        # A private or junk answer is not a usable exit IP.
        self.assertTrue(evaluate(facts_text=facts(exit_ip="192.168.1.10")))
        self.assertTrue(evaluate(facts_text=facts(exit_ip="<html>")))

    def test_unreadable_facts_fail_closed(self):
        problems = evaluate(facts_text="")
        self.assertGreaterEqual(len(problems), 4)

    def test_shipped_vm_config_is_sealed(self):
        self.assertIsNone(gates.vm_config_gate((ROOT / "vm" / "safetorrent.yaml").read_text()))
        self.assertIn("minimumLimaVersion: 2.3.0", (ROOT / "vm" / "safetorrent.yaml").read_text())


# A VM agent that always says healthy and no job running; the raw facts are FAKE_FACTS.
FAKE_LIMACTL = r"""#!/bin/bash
echo "$*" >> "$FAKE_LOG"
state="$FAKE_VM_DIR/.state"
case "$1" in
  --version) echo "limactl version 2.3.0" ;;
  list) if [[ "$*" == *Dir* ]]; then echo "$FAKE_VM_DIR"; else cat "$state" 2>/dev/null || echo Running; fi ;;
  stop) echo Stopped > "$state" ;;
  start) echo Running > "$state" ;;
  copy) ;;
  shell)
    if [[ "$*" == *"st-guest --json items"* ]]; then echo "${FAKE_ITEMS:-{\"items\": [], \"free\": 1}}"; exit 0; fi
    if [[ "$*" == *st-guest* ]]; then echo '{"checks": [], "blocked": false}'; exit 0; fi
    printf '%s\n' "$FAKE_FACTS" ;;
  *) exit 9 ;;
esac
"""


class CliBase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        (bin_dir / "limactl").write_text(FAKE_LIMACTL)
        (bin_dir / "limactl").chmod(0o755)
        self.vm_dir = self.tmp / "vm"
        self.vm_dir.mkdir()
        (self.vm_dir / "lima.yaml").write_text(SEALED_YAML)
        (self.vm_dir / "diffdisk").write_bytes(b"system disk after job N: /root/marker")
        (self.vm_dir / "diffdisk.sealed").write_bytes(b"sealed system disk")
        (self.vm_dir / "sealed-at").write_text(str(int(time.time())))
        self.conf = self.tmp / "home" / ".config" / "safetorrent"
        self.conf.mkdir(parents=True)
        (self.conf / "config").write_text("USE_VPN=yes\n")
        (self.conf / "wg0.conf").write_text("[Interface]\n")
        self.log = self.tmp / "log"
        now = str(int(time.time()))
        self.env = {
            **os.environ,
            "HOME": str(self.tmp / "home"),
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "FAKE_LOG": str(self.log),
            "FAKE_VM_DIR": str(self.vm_dir),
            "LC_ALL": "en_US.UTF-8",
            "FAKE_FACTS": facts(wg="down", now=now, defs=now),
        }

    def st(self, *args):
        return subprocess.run(
            [str(ROOT / "safetorrent"), *args],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []


class GetIsGatedOnTheMac(CliBase):
    def test_failing_gate_blocks_download_even_though_agent_says_healthy(self):
        res = self.st("get", "magnet:?xt=urn:btih:" + "a" * 40)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("wg0", res.stderr)
        self.assertFalse(any("st-guest get" in ln for ln in self.calls()))


class SealedSystemDisk(CliBase):
    """Every job starts from the sealed system disk; a failed restore blocks downloads."""

    def test_get_starts_from_the_sealed_disk(self):
        self.st("get", "magnet:?xt=urn:btih:" + "a" * 40)  # the gate still fails afterwards (wg0 down)
        self.assertEqual((self.vm_dir / "diffdisk").read_bytes(), b"sealed system disk")
        calls = self.calls()
        self.assertLess(calls.index("stop safetorrent"), calls.index("start safetorrent"))
        self.assertFalse((self.conf / "revert-failed").exists())

    def test_marker_from_job_n_is_gone_at_job_n_plus_1(self):
        self.assertEqual(self.st("reset").returncode, 0, self.st("reset").stderr)
        self.assertNotIn(b"marker", (self.vm_dir / "diffdisk").read_bytes())

    def test_failed_restore_blocks_the_next_get(self):
        (self.vm_dir / "diffdisk.sealed").unlink()
        (self.vm_dir / "diffdisk.sealed").mkdir()  # can't be copied
        res = self.st("reset")
        self.assertNotEqual(res.returncode, 0)
        self.assertTrue((self.conf / "revert-failed").exists())
        self.log.unlink()
        res = self.st("get", "magnet:?xt=urn:btih:" + "a" * 40)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("restore", res.stderr)
        self.assertFalse(any(c.startswith("start") or "st-guest get" in c for c in self.calls()))

    def test_reset_retries_a_failed_restore(self):
        # The error tells you to run `safetorrent reset`; it must not be refused by the same lock.
        (self.conf / "revert-failed").touch()
        res = self.st("reset")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse((self.conf / "revert-failed").exists())
        self.assertEqual((self.vm_dir / "diffdisk").read_bytes(), b"sealed system disk")

    def test_reset_never_kills_a_running_job(self):
        (self.conf / "revert-failed").touch()
        self.env["FAKE_ITEMS"] = '{"items": [{"id": "abc", "status": "downloading"}], "free": 1}'
        res = self.st("reset")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("another download is still running", res.stderr)
        self.assertNotIn("stop safetorrent", self.calls())
        self.assertTrue((self.conf / "revert-failed").exists())

    def test_running_job_is_never_killed_by_a_restore(self):
        self.env["FAKE_ITEMS"] = '{"items": [{"id": "abc", "status": "downloading"}], "free": 1}'
        res = self.st("get", "magnet:?xt=urn:btih:" + "a" * 40)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("another download is still running", res.stderr)
        self.assertNotIn("stop safetorrent", self.calls())
        self.assertIn(b"marker", (self.vm_dir / "diffdisk").read_bytes())

    def test_no_sealed_disk_blocks(self):
        (self.vm_dir / "diffdisk.sealed").unlink()
        res = self.st("get", "magnet:?xt=urn:btih:" + "a" * 40)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("no sealed system disk", res.stderr)


if __name__ == "__main__":
    unittest.main()


class ExitIpRetries(unittest.TestCase):
    def test_exit_ip_is_tried_three_times_within_the_timeout(self):
        # Right after a restore the tunnel can be slow to pass traffic (1 in 9 runs failed).
        self.assertIn("for try in 1 2 3", gates.FACTS_SH)
        self.assertGreaterEqual(gates.TIMEOUT, 3 * 15 + 2 * 5 + 20)
