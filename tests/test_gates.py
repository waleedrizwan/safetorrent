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
"""
FW = {
    "ipt4": ["-N ST_OUT", "-A ST_OUT -o lo -j RETURN",
             "-A ST_OUT -d 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,100.64.0.0/10 -j REJECT",
             "-A ST_OUT -o wg0 -j RETURN", "-A ST_OUT -m mark --mark 0xca6c -j RETURN",
             "-A ST_OUT -j REJECT --reject-with icmp-port-unreachable"],
    "ipt6": ["-N ST_OUT", "-A ST_OUT -o lo -j RETURN", "-A ST_OUT -j REJECT --reject-with icmp6-port-unreachable"],
}


def facts(**over):
    f = {"wg": "up", "handshake": str(NOW - 30), "now": str(NOW), "defs": str(NOW - 86400),
         "exit_ip": "185.159.157.1", **over}
    lines = [f"{k}={v}" for k, v in f.items() if v is not None]
    lines += [f"{k}={r}" for k in ("ipt4", "ipt6") for r in over.get("_" + k, FW[k])]
    return "\n".join(ln for ln in lines if not ln.startswith("_"))


def evaluate(**over):
    args = dict(lima_version="limactl version 2.3.0", vm_yaml=SEALED_YAML, cfg={"USE_VPN": "yes"},
                wg_conf_exists=True, facts_text=facts(), mac_ip="81.2.69.160", mac_now=NOW)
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
        for yaml in ("", SEALED_YAML.replace("plain: true", "plain: false"),
                     SEALED_YAML.replace("hostLoopback: false", "hostLoopback: true"),
                     SEALED_YAML.replace("mounts: []", "mounts:\n- location: ~")):
            self.assertTrue(any("isolation" in p or "config" in p for p in evaluate(vm_yaml=yaml)), yaml)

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
        ipv6_open = FW["ipt6"][:2] + ["-A ST_OUT -o wg0 -j RETURN"] + FW["ipt6"][2:]
        self.assertTrue(any("IPv6" in p for p in evaluate(facts_text=facts(_ipt6=ipv6_open))))
        self.assertTrue(any("IPv6" in p for p in evaluate(facts_text=facts(_ipt6=[]))))
        self.assertTrue(evaluate(facts_text=facts(_ipt4=[])))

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


# A VM agent that always says healthy; the raw facts say the tunnel is down.
FAKE_LIMACTL = r"""#!/bin/bash
echo "$*" >> "$FAKE_LOG"
case "$1" in
  --version) echo "limactl version 2.3.0" ;;
  list) if [[ "$*" == *Dir* ]]; then echo "$FAKE_VM_DIR"; else echo Running; fi ;;
  copy) ;;
  shell)
    if [[ "$*" == *st-guest* ]]; then echo '{"checks": [], "blocked": false}'; exit 0; fi
    printf '%s\n' "$FAKE_FACTS" ;;
  *) exit 9 ;;
esac
"""


class GetIsGatedOnTheMac(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        (bin_dir / "limactl").write_text(FAKE_LIMACTL)
        (bin_dir / "limactl").chmod(0o755)
        vm_dir = self.tmp / "vm"
        vm_dir.mkdir()
        (vm_dir / "lima.yaml").write_text(SEALED_YAML)
        home = self.tmp / "home"
        (home / ".config" / "safetorrent").mkdir(parents=True)
        (home / ".config" / "safetorrent" / "config").write_text("USE_VPN=yes\n")
        (home / ".config" / "safetorrent" / "wg0.conf").write_text("[Interface]\n")
        self.log = self.tmp / "log"
        self.env = {**os.environ, "HOME": str(home), "PATH": f"{bin_dir}:{os.environ['PATH']}",
                    "FAKE_LOG": str(self.log), "FAKE_VM_DIR": str(vm_dir), "LC_ALL": "en_US.UTF-8",
                    "FAKE_FACTS": facts(wg="down", now=str(int(time.time())), defs=str(int(time.time())))}

    def test_failing_gate_blocks_download_even_though_agent_says_healthy(self):
        res = subprocess.run([str(ROOT / "safetorrent"), "get", "magnet:?xt=urn:btih:" + "a" * 40],
                             env=self.env, capture_output=True, text=True, timeout=120)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("wg0", res.stderr)
        self.assertFalse(any("st-guest get" in ln for ln in self.log.read_text().splitlines()))


if __name__ == "__main__":
    unittest.main()
