"""Tests for the Windows (WSL) host: the host-firewall gate, the Lima config gate, and
the Windows-only program rules in host/programs.py and host/recheck.py.
"""

import importlib.util
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "host" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gates = load("gates")
programs = load("programs")
recheck = load("recheck")

# `nft list table inet safetorrent` after loading host/wsl/safetorrent.nft (uid 996).
NFT = """table inet safetorrent {
\tset local4 {
\t\ttype ipv4_addr
\t\tflags interval
\t\telements = { 0.0.0.0/8, 10.0.0.0/8,
\t\t\t     100.64.0.0/10, 127.0.0.0/8,
\t\t\t     169.254.0.0/16, 172.16.0.0/12,
\t\t\t     192.168.0.0/16, 224.0.0.0/3 }
\t}

\tchain output {
\t\ttype filter hook output priority filter; policy accept;
\t\tmeta skuid 996 ct state established,related accept
\t\tmeta skuid 996 reject with icmpv6 port-unreachable
\t\tmeta skuid 996 ip daddr 127.0.0.1 tcp dport 60922 accept
\t\tmeta skuid 996 ip daddr @local4 udp dport 53 accept
\t\tmeta skuid 996 ip daddr @local4 tcp dport 53 accept
\t\tmeta skuid 996 ip daddr @local4 reject with icmp port-unreachable
\t}
}
"""
PS = "root             systemd\nsafetorrent-vm   qemu-system-x86\nwaleed           bash\n"
WSL_YAML = """vmType: "qemu"
plain: true
mounts: []
additionalDisks:
- name: stq
  format: true
ssh:
  forwardAgent: false
  localPort: 60922
"""


class FirewallGate(unittest.TestCase):
    def test_installed_rules_pass(self):
        self.assertIsNone(gates.host_firewall_gate(NFT, "996", PS))

    def test_missing_or_unreadable_fails(self):
        self.assertIn("isn't loaded", gates.host_firewall_gate("", "996", PS))
        self.assertIn("isn't loaded", gates.host_firewall_gate(NFT, "", PS))

    def test_other_uid_fails(self):
        self.assertIn("isn't the one", gates.host_firewall_gate(NFT, "1000", PS))

    def test_weakened_rules_fail(self):
        for weaker in (
            NFT.replace("\t\tmeta skuid 996 ip daddr @local4 reject with icmp port-unreachable\n", ""),
            NFT.replace("tcp dport 60922", "tcp dport 8765"),
            NFT.replace("127.0.0.0/8,", ""),
            NFT.replace("policy accept;", "policy accept;\n\t\tmeta skuid 996 accept"),
        ):
            self.assertIn("isn't the one", gates.host_firewall_gate(weaker, "996", PS), weaker)

    def test_qemu_must_run_as_vm_user(self):
        self.assertIn("someone other", gates.host_firewall_gate(NFT, "996", "waleed qemu-system-x86\n"))
        self.assertIn("QEMU process", gates.host_firewall_gate(NFT, "996", "root systemd\n"))

    def test_only_checked_on_windows(self):
        args = {
            "lima_version": "limactl version 2.3.1",
            "cfg": {"USE_VPN": "no"},
            "wg_conf_exists": False,
            "facts_text": "",
            "mac_ip": "",
            "mac_now": 0,
        }
        mac = gates.evaluate(vm_yaml=WSL_YAML, **args)
        wsl = gates.evaluate(vm_yaml=WSL_YAML, host_os="wsl", **args)
        self.assertTrue(any("isolation" in p for p in mac))  # no hostLoopback on a Mac
        self.assertFalse(any("isolation" in p for p in wsl))
        self.assertTrue(any("host firewall" in p for p in wsl))
        self.assertFalse(any("host firewall" in p for p in mac))


class LimaConfigGate(unittest.TestCase):
    def test_wsl_needs_qemu_and_the_fixed_ssh_port(self):
        self.assertIsNone(gates.vm_config_gate(WSL_YAML, "wsl"))
        self.assertIsNotNone(gates.vm_config_gate(WSL_YAML.replace('"qemu"', "wsl2"), "wsl"))
        self.assertIsNotNone(gates.vm_config_gate(WSL_YAML.replace("60922", "60023"), "wsl"))
        self.assertIsNotNone(gates.vm_config_gate(WSL_YAML.replace("plain: true", "plain: false"), "wsl"))

    def test_repo_yaml_with_the_wsl_settings_passes(self):
        """What `safetorrent setup` creates on Windows, if yq is here to apply the edit."""
        yq = shutil.which("yq")  # Lima applies --set with mikefarah's yq library
        if (
            not yq
            or "mikefarah" not in subprocess.run([yq, "--version"], capture_output=True, text=True, check=False).stdout
        ):
            self.skipTest("mikefarah's yq isn't installed")
        setup = (ROOT / "safetorrent").read_text()
        expr = setup.split("LIMA_WSL_SET='", 1)[1].split("'", 1)[0]
        out = subprocess.run(
            [yq, expr, str(ROOT / "vm" / "safetorrent.yaml")], capture_output=True, text=True, check=True
        ).stdout
        self.assertIsNone(gates.vm_config_gate(out, "wsl"))


class WindowsPrograms(unittest.TestCase):
    def setUp(self):
        self.stage = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.stage)
        for rel, data in {
            "Pack/link.url": b"[InternetShortcut]\nURL=file:///C:/x.exe\n",
            "Pack/disk.vhdx": b"vhdxfile",
            "Pack/setup.exe": b"MZ\x90\x00",
            "Pack/renamed.txt": b"MZ\x90\x00 a program",
            "Pack/readme.txt": b"hello",
        }.items():
            (self.stage / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.stage / rel).write_bytes(data)

    def test_hold_drops_windows_runnables_only_on_windows(self):
        with mock.patch.object(programs, "WINDOWS", True):
            held = programs.programs(self.stage)
        self.assertEqual(held, ["Pack/disk.vhdx", "Pack/link.url", "Pack/renamed.txt", "Pack/setup.exe"])
        with mock.patch.object(programs, "WINDOWS", False):
            self.assertNotIn("Pack/link.url", programs.programs(self.stage))

    def test_hold_drops_an_archive_with_a_windows_runnable_in_it(self):
        with zipfile.ZipFile(self.stage / "Pack" / "extras.zip", "w") as z:
            z.writestr("setup.inf", b"[Version]\n")
        with mock.patch.object(programs, "WINDOWS", True):
            self.assertIn("Pack/extras.zip", programs.programs(self.stage))
        with mock.patch.object(programs, "WINDOWS", False):
            self.assertNotIn("Pack/extras.zip", programs.programs(self.stage))

    def test_recheck_holds_every_windows_program(self):
        with mock.patch.object(recheck, "WINDOWS", True):
            found = recheck.recheck(self.stage, "Pack")
        unvouched = sorted(f["path"] for f in found if f.get("unvouched"))
        self.assertEqual(unvouched, ["Pack/disk.vhdx", "Pack/link.url", "Pack/renamed.txt", "Pack/setup.exe"])
        self.assertTrue(recheck.blocking(found))

    def test_recheck_passes_once_programs_are_held(self):
        with mock.patch.object(programs, "WINDOWS", True):
            programs.hold(self.stage)
        with mock.patch.object(recheck, "WINDOWS", True):
            found = recheck.recheck(self.stage, "Pack")
        self.assertFalse(recheck.blocking(found), found)


if __name__ == "__main__":
    unittest.main()
