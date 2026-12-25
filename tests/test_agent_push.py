"""Tests for installing the agent in the VM when two commands do it at once (the app
polls the VM every few seconds, so a command in Terminal can easily overlap)."""

import importlib.util
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Stand-ins for the VM's tools: no root needed, slow enough for two installs to overlap,
# and a flock like util-linux's (macOS has none) that locks the caller's open file.
SUDO = r"""#!/bin/sh
sleep 0.02
if [ "$1 $2" = "install -D" ]; then shift 2; set -- install "$@"; fi
exec "$@"
"""
FLOCK = "#!/usr/bin/python3\nimport fcntl, sys\nfcntl.flock(int(sys.argv[-1]), fcntl.LOCK_EX)\n"
MODULES = 5


def guest_scripts() -> dict[str, str]:
    """The script each side runs in the VM: the command's and the app's."""
    spec = importlib.util.spec_from_file_location("basics", ROOT / "gui" / "appserver" / "basics.py")
    basics = importlib.util.module_from_spec(spec)
    path = os.environ["PATH"]
    try:
        spec.loader.exec_module(basics)
    finally:
        os.environ["PATH"] = path
    cli = (ROOT / "safetorrent").read_text().split("\nGUEST_SCRIPT='", 1)[1].split("'\n", 1)[0]
    return {"command": cli, "app": basics.GUEST_SH}


class AgentInstall(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        (self.tmp / "bin").mkdir()
        for name, text in (("sudo", SUDO), ("flock", FLOCK)):
            (self.tmp / "bin" / name).write_text(text)
            (self.tmp / "bin" / name).chmod(0o755)
        self.opt = self.tmp / "opt"
        self.opt.mkdir()
        self.env = dict(os.environ, HOME=str(self.tmp), PATH=f"{self.tmp / 'bin'}:/usr/bin:/bin")

    def start(self, script: str) -> subprocess.Popen:
        script = script.replace("/opt/safetorrent", str(self.opt))
        return subprocess.Popen(
            ["sh", "-c", script, "st-guest"], env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )

    def test_two_at_once_leave_a_whole_agent(self):
        scripts = guest_scripts()
        for n in range(12):  # the second starts a little later each time, to meet every step of the first
            package = self.tmp / "st-in" / "stguest"
            package.mkdir(parents=True)
            for i in range(MODULES):
                (package / f"m{i}.py").write_text(f"n = {n}\n")
            (self.tmp / "st-in" / "st-guest.py").write_text("print('ran')\n")
            both = [self.start(scripts["command"])]
            time.sleep(n * 0.015)
            both.append(self.start(scripts["app"]))
            for proc in both:
                out, err = proc.communicate(timeout=60)
                self.assertEqual((proc.returncode, out.strip()), (0, "ran"), err)
            installed = [p.read_text() for p in (self.opt / "stguest").glob("*.py")]
            self.assertEqual(installed, [f"n = {n}\n"] * MODULES)


class AgentPush(unittest.TestCase):
    def test_the_file_that_triggers_the_install_arrives_last(self):
        # The app may look at any moment: st-guest.py must mean the rest is already there.
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        script = (ROOT / "safetorrent").read_text()
        push = "push() {" + script.split("\npush() {", 1)[1].split("\n}\n", 1)[0] + "\n}\n"
        setup = f'set -euo pipefail; ROOT="{ROOT}" CONF="{tmp}/none" CONF_DIR="{tmp}" VM=vm\n'
        fake = 'limactl() { for a in "$@"; do printf "%s " "${a##*/}"; done; echo; }\n'
        fake = fake.replace("echo; }", "echo; } >&2")
        res = subprocess.run(
            ["bash", "-c", setup + fake + push + "push"], capture_output=True, text=True, check=True, timeout=30
        )
        copies = [line.split() for line in res.stderr.splitlines()]
        self.assertEqual([c for c in copies if "st-guest.py" in c], [copies[-1]])
        self.assertIn("stguest", copies[0])
        self.assertNotIn("stguest", copies[-1])


if __name__ == "__main__":
    unittest.main()
