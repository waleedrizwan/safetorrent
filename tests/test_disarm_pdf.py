"""PDF disarming (cmd_disarm_pdf): active content is removed, the rest is kept.

Needs pikepdf, which the VM installs; skipped where it isn't available.
"""

import argparse
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from test_rules import st

try:
    import pikepdf
except ImportError:  # pragma: no cover - depends on the machine
    pikepdf = None


@unittest.skipUnless(pikepdf, "pikepdf isn't installed")
class DisarmPdf(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def make_pdf(self):
        pdf = pikepdf.new()
        pdf.add_blank_page()
        js = pikepdf.Dictionary(S=pikepdf.Name.JavaScript, JS=pikepdf.String("app.alert(1)"))
        pdf.Root.OpenAction = js
        launch = pdf.make_indirect(pikepdf.Dictionary(S=pikepdf.Name.Launch, F=pikepdf.String("calc.exe")))
        link = pikepdf.Dictionary(
            Type=pikepdf.Name.Annot,
            Subtype=pikepdf.Name.Link,
            Rect=[0, 0, 10, 10],
            A=launch,
            AA=pikepdf.Dictionary(O=js),
        )
        pdf.pages[0].Annots = pdf.make_indirect(pikepdf.Array([link]))
        embedded = pikepdf.Stream(pdf, b"MZ evil")
        embedded.Type = pikepdf.Name.EmbeddedFile
        pdf.Root.Names = pikepdf.Dictionary(
            EmbeddedFiles=pikepdf.Dictionary(Names=[pikepdf.String("x.exe"), pdf.make_indirect(embedded)])
        )
        pdf.Root.Info = pikepdf.Dictionary(Title=pikepdf.String("kept"))
        src = self.tmp / "in.pdf"
        pdf.save(src)
        return src

    def disarm(self, src):
        dest = self.tmp / "out.pdf"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = st.cmd_disarm_pdf(argparse.Namespace(src=str(src), dest=str(dest)), {})
        self.assertEqual(rc, 0)
        return dest, json.loads(out.getvalue())["removed"]

    def test_active_content_is_removed(self):
        dest, removed = self.disarm(self.make_pdf())
        self.assertGreater(removed, 0)
        with pikepdf.open(dest) as pdf:
            self.assertNotIn("/OpenAction", pdf.Root)
            self.assertNotIn("/EmbeddedFiles", pdf.Root.Names)
            annot = pdf.pages[0].Annots[0]
            self.assertNotIn("/AA", annot)
            self.assertEqual(list(annot.A.keys()), [])  # the launch action is emptied
            self.assertEqual(len(pdf.pages), 1)
            self.assertEqual(str(pdf.Root.Info.Title), "kept")
            for obj in pdf.objects:
                if isinstance(obj, pikepdf.Stream) and obj.get("/Type") == "/EmbeddedFile":
                    self.assertEqual(obj.read_bytes(), b"")

    def test_clean_pdf_has_nothing_removed(self):
        pdf = pikepdf.new()
        pdf.add_blank_page()
        src = self.tmp / "clean.pdf"
        pdf.save(src)
        _dest, removed = self.disarm(src)
        self.assertEqual(removed, 0)

    def test_attachments_without_a_type_and_long_action_chains(self):
        """Audit: an attachment is still one without its optional /Type, and a script can sit
        at the end of a long chain of harmless actions."""
        pdf = pikepdf.new()
        pdf.add_blank_page()
        action = pikepdf.Dictionary(S=pikepdf.Name.JavaScript, JS="app.alert(1)")
        for _ in range(200):
            action = pikepdf.Dictionary(S=pikepdf.Name.URI, URI="http://x", Next=action)
        spec = pikepdf.Dictionary(
            Type=pikepdf.Name.Filespec, F="evil.exe", EF=pikepdf.Dictionary(F=pdf.make_stream(b"MZ PAYLOAD"))
        )
        model = pikepdf.Dictionary(OnInstantiate=pdf.make_stream(b"model script"))
        pdf.pages[0].Annots = pdf.make_indirect(
            pikepdf.Array(
                [
                    pikepdf.Dictionary(Subtype=pikepdf.Name.FileAttachment, FS=spec),
                    pikepdf.Dictionary(Subtype=pikepdf.Name.Link, A=action),
                    pikepdf.Dictionary(Subtype=pikepdf.Name("/3D"), X=model),
                ]
            )
        )
        # A picture that happens to be named /EF, and one named /AF, aren't attachments.
        pdf.pages[0].Resources = pikepdf.Dictionary(
            XObject=pikepdf.Dictionary(EF=pdf.make_stream(b"picture one"), AF=pdf.make_stream(b"picture two"))
        )
        src = self.tmp / "in2.pdf"
        pdf.save(src)
        dest, removed = self.disarm(src)
        self.assertGreaterEqual(removed, 3)
        with pikepdf.open(dest) as out:
            whole = b"".join(
                o.read_bytes() if isinstance(o, pikepdf.Stream) else o.unparse(resolved=True) for o in out.objects
            )
        for gone in (b"PAYLOAD", b"app.alert", b"model script"):
            self.assertNotIn(gone, whole)
        for kept in (b"http://x", b"picture one", b"picture two"):
            self.assertIn(kept, whole)


if __name__ == "__main__":
    unittest.main()
