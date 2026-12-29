"""Several programs write to one log at the same moment, and the chain still comes out whole."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ledger.verify import verify

ROOT = Path(__file__).resolve().parent.parent
WRITER = "import sys; from ledger.log import append; [append(sys.argv[1], sys.argv[2], str(n)) for n in range(25)]"


class ManyWriters(unittest.TestCase):
    def test_four_writers_at_once(self):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder, "audit.jsonl")
            writers = [subprocess.Popen([sys.executable, "-c", WRITER, str(log), f"writer {n}"], cwd=ROOT)
                       for n in range(4)]
            self.assertEqual([w.wait(60) for w in writers], [0] * 4)
            finding = verify(log)
            self.assertTrue(finding.ok, finding.message)
            self.assertEqual(len(log.read_text().splitlines()), 100)


if __name__ == "__main__":
    unittest.main()
