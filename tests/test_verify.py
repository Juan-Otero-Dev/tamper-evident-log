"""One test per kind of tampering in the demo, each checking that verify names the right record and the right kind."""
import json
import tempfile
import unittest
from pathlib import Path

from ledger.log import append, receipt, seal
from ledger.verify import verify


class Tampering(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.log = Path(self.folder.name, "audit.jsonl")
        for n in range(1, 11):
            append(self.log, "jo", f"approved refund {1000 + n}")
        self.receipt = receipt(self.log)

    def tearDown(self):
        self.folder.cleanup()

    def lines(self):
        return self.log.read_text().splitlines()

    def write(self, lines):
        self.log.write_text("".join(line + "\n" for line in lines))

    def found(self, kind, record, receipt=None):
        finding = verify(self.log, receipt)
        self.assertEqual((finding.ok, finding.kind, finding.record), (False, kind, record), finding.message)

    def test_untouched_log_passes(self):
        finding = verify(self.log, self.receipt)
        self.assertTrue(finding.ok, finding.message)
        self.assertEqual(finding.message, "All 10 records are intact and match the receipt.")

    def test_edit(self):
        lines = self.lines()
        lines[6] = lines[6].replace("refund 1007", "refund 1070")
        self.write(lines)
        self.found("edited", 7)

    def test_edit_with_hash_rebuilt(self):
        lines = self.lines()
        record = json.loads(lines[6])
        record["action"] = "approved refund 9999"
        record["hash"] = seal({k: v for k, v in record.items() if k != "hash"})
        lines[6] = json.dumps(record)
        self.write(lines)
        self.found("resealed", 7)

    def test_delete(self):
        lines = self.lines()
        del lines[4]
        self.write(lines)
        self.found("deleted", 5)

    def test_reorder(self):
        lines = self.lines()
        lines[3], lines[4] = lines[4], lines[3]
        self.write(lines)
        self.found("reordered", 5)

    def test_garbled_line(self):
        lines = self.lines()
        lines[2] = lines[2][:20]
        self.write(lines)
        self.found("unreadable", 3)

    def test_tail_removed_is_caught_only_by_the_receipt(self):
        self.write(self.lines()[:8])
        self.assertTrue(verify(self.log).ok)
        self.found("truncated", 9, self.receipt)

    def test_whole_log_rebuilt_is_caught_only_by_the_receipt(self):
        self.log.unlink()
        for n in range(1, 11):
            append(self.log, "jo", f"approved refund {2000 + n}")
        self.assertTrue(verify(self.log).ok)
        self.found("rewritten", 10, self.receipt)

    def test_bad_receipt_is_refused(self):
        for bad in ("10", "0:" + "a" * 64, "ten:" + "a" * 64, "10:abc"):
            with self.assertRaises(ValueError):
                verify(self.log, bad)


if __name__ == "__main__":
    unittest.main()
