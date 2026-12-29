"""Signed records: the right key passes, and every way to fake a writer is caught and named."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ledger.log import START, append, contents, receipt, seal
from ledger.sign import sign
from ledger.verify import verify

ROOT = Path(__file__).resolve().parent.parent


@unittest.skipIf(os.name == "nt", "signatures are checked on Mac and Linux")
class Signing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = tempfile.TemporaryDirectory()
        for name in ("maria", "jo", "stranger"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", cls.key(name)], check=True)
        cls.signers = Path(cls.keys.name, "signers")
        cls.signers.write_text("".join(cls.listed(name) for name in ("maria", "jo")))

    @classmethod
    def tearDownClass(cls):
        cls.keys.cleanup()

    @classmethod
    def key(cls, name):
        return str(Path(cls.keys.name, name))

    @classmethod
    def listed(cls, name, options=""):
        return f"{name} {options}{Path(cls.key(name) + '.pub').read_text()}"

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.log = Path(self.folder.name, "audit.jsonl")
        for n, name in enumerate(("maria", "jo", "maria", "jo"), 1):
            append(self.log, name, f"approved refund {1000 + n}", self.key(name))

    def tearDown(self):
        self.folder.cleanup()

    def records(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def rebuild(self, records, resign=None):
        """Write the records back as a chain that checks out, the way someone with full access to the file would."""
        previous = START
        for record in records:
            record["prev"] = previous
            record["hash"] = previous = seal(contents(record))
            if resign:
                record["signature"] = sign(record["hash"], self.key(resign))
        self.log.write_text("".join(json.dumps(r) + "\n" for r in records))

    def found(self, kind, record, signers=None):
        finding = verify(self.log, signers=signers or self.signers)
        self.assertEqual((finding.ok, finding.kind, finding.record), (False, kind, record), finding.message)

    def test_signed_log_passes(self):
        finding = verify(self.log, receipt(self.log), self.signers)
        self.assertTrue(finding.ok, finding.message)
        self.assertEqual(finding.message, "All 4 records are intact and signed by their writers and match the receipt.")

    def test_rebuilt_chain_keeps_old_signatures(self):
        records = self.records()
        records[1]["action"] = "approved refund 9999"
        self.rebuild(records)
        self.assertTrue(verify(self.log).ok)  # the chain alone cannot see this
        self.found("forged", 2)

    def test_rebuilt_chain_signed_by_a_stranger(self):
        self.rebuild(self.records(), resign="stranger")
        self.assertTrue(verify(self.log).ok)
        self.found("forged", 1)

    def test_writer_signing_as_someone_else(self):
        append(self.log, "maria", "approved her own refund", self.key("jo"))
        self.found("forged", 5)

    def test_record_moved_from_another_log(self):
        records = self.records()
        records[2]["signature"] = records[0]["signature"]
        self.log.write_text("".join(json.dumps(r) + "\n" for r in records))
        self.found("forged", 3)

    def test_unsigned_record(self):
        append(self.log, "jo", "forgot the key")
        self.found("unsigned", 5)

    def test_signature_made_for_another_purpose(self):
        records = self.records()
        note = Path(self.folder.name, "hash")
        note.write_bytes(records[3]["hash"].encode())
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", self.key("jo"), "-n", "git", str(note)],
                       capture_output=True, check=True)
        records[3]["signature"] = note.with_suffix(".sig").read_text()
        self.log.write_text("".join(json.dumps(r) + "\n" for r in records))
        self.found("forged", 4)

    def test_damaged_fields_are_findings_not_crashes(self):
        for field, value in (("signature", None), ("signature", ""), ("signature", 7), ("actor", None),
                             ("actor", "jo\0"), ("actor", "*"), ("actor", "-n"), ("time", "yesterday"), ("time", 5)):
            with self.subTest(field=field, value=value):
                records = self.records()
                original = self.log.read_text()
                records[3][field] = value
                records[3]["hash"] = seal(contents(records[3]))
                if field != "signature":
                    records[3]["signature"] = sign(records[3]["hash"], self.key("jo"))
                self.log.write_text("".join(json.dumps(r) + "\n" for r in records))
                self.found("forged", 4)
                self.log.write_text(original)

    def test_key_that_retired(self):
        """Work signed before the key retired stays good. A record dated after that does not."""
        retired = Path(self.folder.name, "retired")
        for last_day, ok in (("29990101", True), ("20200101", False)):
            retired.write_text(self.listed("maria") + self.listed("jo", f'valid-before="{last_day}" '))
            self.assertEqual(verify(self.log, signers=retired).ok, ok)
        self.found("forged", 2, retired)

    def test_missing_list_stops_the_check(self):
        with self.assertRaises(FileNotFoundError):
            verify(self.log, signers=Path(self.folder.name, "nobody"))

    def test_bad_key_writes_nothing(self):
        before = self.log.read_text()
        not_a_key = Path(self.folder.name, "not-a-key")
        not_a_key.write_text("hello\n")
        not_a_key.chmod(0o600)
        for key, error in ((Path(self.folder.name, "missing"), FileNotFoundError), (not_a_key, ValueError)):
            with self.assertRaises(error):
                append(self.log, "jo", "x", key)
        self.assertEqual(self.log.read_text(), before)

    def test_command_line(self):
        run = lambda *a: subprocess.run([sys.executable, "-m", "ledger", "--log", str(self.log), *a],
                                        cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run("add", "--actor", "jo", "--key", self.key("jo"), "signed").returncode, 0)
        self.assertEqual(run("verify", "--signers", str(self.signers)).returncode, 0)
        self.assertEqual(run("add", "--actor", "jo", "not signed").returncode, 0)
        self.assertEqual(run("verify", "--signers", str(self.signers)).returncode, 1)
        self.assertEqual(run("verify", "--signers", "no-such-list").returncode, 2)


if __name__ == "__main__":
    unittest.main()
