"""Tests for the VM agent's VirusTotal, hashlookup, Authenticode and Claude review steps."""

import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_logic import lookups
from test_rules import st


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
            # What the VM asks the Mac to look up, and the Mac's answers.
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

            with mock.patch.object(st.reputation, "hashlookup", side_effect=lookup):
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

            with mock.patch.object(st.system, "run", side_effect=run):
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

            with mock.patch.object(st.system, "run", side_effect=run), mock.patch.object(Path, "unlink", racing_unlink):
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
                mock.patch.object(st.codesign, "authenticode", side_effect=authenticode),
                mock.patch.object(st.codesign, "codesign_roots", return_value=d / "roots.pem"),
                mock.patch.object(st.shutil, "which", return_value="/usr/bin/osslsigncode"),
                mock.patch.object(st.system, "run"),
            ):
                st.authenticode_vouch(d, findings)
        self.assertEqual(sorted(checked), ["bad.exe", "good.exe"])  # not the Linux program
        self.assertEqual([f["level"] for f in findings], [st.INFO, st.WARN, st.WARN])
        self.assertIn("Simon Tatham", findings[0]["msg"])
        self.assertIn("changed after it was signed", findings[1]["msg"])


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

    def test_a_review_that_didnt_happen_is_unscanned_never_clean(self):
        cases = [
            (self.answer([], stop="refusal"), None, "didn't finish (refusal)"),
            ({"stop_reason": "end_turn", "content": [{"type": "text", "text": "not json"}]}, None, "couldn't be read"),
            (None, st.urllib.error.HTTPError("u", 529, "overloaded", {}, None), "answered 529"),
            (None, st.urllib.error.URLError("no network"), "didn't run"),
        ]
        for answer, error, words in cases:
            with self.subTest(words):
                out, _, _ = self.review(answer, error=error)
                self.assertEqual([(f["level"], f.get("unscanned")) for f in out], [(st.WARN, True)])
                self.assertIn(words, out[0]["msg"])


if __name__ == "__main__":
    unittest.main()
