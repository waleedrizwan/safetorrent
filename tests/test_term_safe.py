"""host/term_safe.py: the VM's output on its way to the terminal."""

import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILTER = ROOT / "host" / "term_safe.py"
sys.path.insert(0, str(ROOT / "host"))
import term_safe  # noqa: E402


def through(data: bytes) -> bytes:
    return subprocess.run(
        [sys.executable, "-I", str(FILTER)], input=data, capture_output=True, timeout=30, check=False
    ).stdout


class TermSafe(unittest.TestCase):
    def test_colours_and_progress_pass(self):
        text = b"\x1b[1;32mCLEAN\x1b[0m\n\r[#a 1.2MiB/5GiB]\x1b[K\tok\n"
        self.assertEqual(through(text), text)
        self.assertEqual(through("café ✓\n".encode()), "café ✓\n".encode())

    def test_everything_else_is_defused(self):
        for bad in (
            b"\x1b]52;c;aGk=\x07",  # write the clipboard
            b"\x1b]0;title\x07",  # window title
            b"\x1b[2A",  # move up: repaint the report
            b"\x1bP+q\x1b\\",  # DCS
            "\x9b2J".encode(),
            b"\x07\x08",
        ):  # C1 CSI; bell, backspace
            with self.subTest(bad):
                out = through(b"x" + bad + b"y")
                self.assertNotIn(b"\x1b", out)
                self.assertNotIn("\x9b".encode(), out)
                self.assertTrue(out.startswith(b"x") and out.endswith(b"y"))

    def test_sequences_split_across_reads_are_judged_whole(self):
        r, w = os.pipe()
        proc = subprocess.Popen([sys.executable, "-I", str(FILTER)], stdin=r, stdout=subprocess.PIPE)
        os.close(r)
        for part in (b"a\x1b", b"[31mred\x1b[", b"0m \x1b]5", b"2;c;x\x07 \xc2", b"\x9b."):
            os.write(w, part)
        os.close(w)
        out = proc.communicate(timeout=30)[0]
        self.assertEqual(out, b"a\x1b[31mred\x1b[0m ?]52;c;x? ?.")

    def test_clean_keeps_allowed_sequences_in_place(self):
        self.assertEqual(term_safe.clean(b"\x1b[31m\x1b]0;x\x07\x1b[0m"), b"\x1b[31m?]0;x?\x1b[0m")


if __name__ == "__main__":
    unittest.main()
