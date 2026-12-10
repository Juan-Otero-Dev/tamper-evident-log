"""The log itself: each record points at the one before it, and the receipt names the last one."""
import json
import tempfile
import unittest
from pathlib import Path

from ledger.log import START, append, receipt, seal


class Log(unittest.TestCase):
    def test_each_record_points_at_the_one_before(self):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder, "audit.jsonl")
            for n in range(3):
                append(log, "jo", f"step {n}")
            records = [json.loads(line) for line in log.read_text().splitlines()]
        self.assertEqual([r["seq"] for r in records], [1, 2, 3])
        self.assertEqual([r["prev"] for r in records], [START, records[0]["hash"], records[1]["hash"]])
        for r in records:
            self.assertEqual(seal({k: v for k, v in r.items() if k != "hash"}), r["hash"])

    def test_receipt_names_the_last_record(self):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder, "audit.jsonl")
            with self.assertRaises(ValueError):
                receipt(log)
            last = [append(log, "jo", "a"), append(log, "jo", "b")][-1]
            self.assertEqual(receipt(log), f"2:{last['hash']}")

    def test_same_record_always_seals_the_same(self):
        body = {"seq": 1, "actor": "jo", "action": "x", "prev": START, "time": "2026-01-01T00:00:00+00:00"}
        self.assertEqual(seal(body), seal(dict(reversed(body.items()))))


if __name__ == "__main__":
    unittest.main()
