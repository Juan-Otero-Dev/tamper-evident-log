"""Ten refunds go into a log, then the log is tampered with six different ways and verify catches every one.

    python3 examples/demo.py
"""
import json
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ledger.log import append, receipt, seal  # noqa: E402
from ledger.verify import verify  # noqa: E402


def edit(lines):
    lines[6] = lines[6].replace("$40", "$400")


def edit_and_rebuild_hash(lines):
    record = json.loads(lines[6])
    record["action"] = record["action"].replace("$40", "$400")
    record["hash"] = seal({k: v for k, v in record.items() if k != "hash"})
    lines[6] = json.dumps(record)


def delete(lines):
    del lines[4]


def swap(lines):
    lines[3], lines[4] = lines[4], lines[3]


def cut_the_end(lines):
    del lines[8:]


def rebuild(lines):
    """Write a whole new chain with the $40 changed, so every hash and every link checks out."""
    fresh = Path(tempfile.mkdtemp(), "fresh.jsonl")
    for line in lines:
        record = json.loads(line)
        append(fresh, record["actor"], record["action"].replace("$40", "$400"))
    lines[:] = fresh.read_text().splitlines()
    shutil.rmtree(fresh.parent)


with tempfile.TemporaryDirectory() as folder:
    original = Path(folder, "audit.jsonl")
    for n in range(1, 11):
        append(original, "jo", f"approved refund {1040 + n} for ${40 if n == 7 else 25}")
    kept = receipt(original)
    print(f"Ten records written. Receipt kept elsewhere: {kept[:12]}...\n")
    print(f"{'Untouched':<30}{verify(original, kept).message}")
    for name, tamper in (("Change $40 to $400", edit), ("Change it and rebuild hash", edit_and_rebuild_hash),
                         ("Delete record 5", delete), ("Swap records 4 and 5", swap),
                         ("Cut the last two", cut_the_end), ("Rebuild the whole log", rebuild)):
        copy = Path(folder, "copy.jsonl")
        shutil.copy(original, copy)
        lines = copy.read_text().splitlines()
        tamper(lines)
        copy.write_text("".join(line + "\n" for line in lines))
        print(f"{name:<30}{verify(copy, kept).message}")
