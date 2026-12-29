"""Walk the chain from the first record and name the first place it breaks, and how."""
import json
from dataclasses import dataclass

from .log import START, contents, records, seal
from .sign import ready, signed_by


@dataclass(frozen=True)
class Finding:
    ok: bool
    kind: str     # intact, unreadable, deleted, reordered, edited, resealed, unsigned, forged, truncated or rewritten
    record: int   # the record number the finding points at, or 0 when the whole log is intact
    message: str


def parse(receipt):
    """Split a receipt into its record number and hash, and refuse anything else."""
    number, _, digest = receipt.partition(":")
    if not number.isdigit() or int(number) < 1 or len(digest) != 64:
        raise ValueError(f"not a receipt: {receipt!r}")
    return int(number), digest


def verify(path, receipt=None, signers=None):
    # shortcut: reads the whole log into memory, which is fine up to a few hundred thousand records
    if signers:
        ready(signers)
    lines = records(path)
    parsed = []
    for line in lines:
        try:
            parsed.append(json.loads(line))
        except json.JSONDecodeError:
            parsed.append(None)
    numbers = [r.get("seq") if isinstance(r, dict) else None for r in parsed]

    previous, expected, seen = START, 1, {}
    for position, record in enumerate(parsed):
        if (not isinstance(record, dict) or not {"seq", "prev", "hash"} <= record.keys()
                or type(record["seq"]) is not int):
            return Finding(False, "unreadable", expected, f"Record {expected} is no longer a readable record.")
        seq = record["seq"]
        if seq != expected:
            if expected in numbers[position + 1:] or seq < expected:
                return Finding(False, "reordered", seq,
                               f"Record {seq} sits where record {expected} belongs, so the order was changed.")
            return Finding(False, "deleted", expected,
                           f"Record {expected} is missing. It was deleted from between record {expected - 1} "
                           f"and record {seq}.")
        if seal(contents(record)) != record["hash"]:
            return Finding(False, "edited", seq,
                           f"Record {seq} was edited. Its contents no longer match its own hash.")
        if record["prev"] != previous:
            return Finding(False, "resealed", seq - 1,
                           f"Record {seq - 1} was changed and its hash rebuilt to hide it. Record {seq} still "
                           f"points at the original.")
        if signers and "signature" not in record:
            return Finding(False, "unsigned", seq, f"Record {seq} is not signed, so nothing shows who wrote it.")
        if signers and not signed_by(record, signers):
            return Finding(False, "forged", seq,
                           f"Record {seq} says {record.get('actor')} wrote it, but no key listed for that name "
                           f"signed it.")
        seen[seq] = record["hash"]
        previous, expected = record["hash"], expected + 1

    last = expected - 1
    if receipt:
        number, digest = parse(receipt)
        if number > last:
            gone = f"Record {number} was" if number == last + 1 else f"Records {last + 1} to {number} were"
            return Finding(False, "truncated", last + 1,
                           f"The receipt names record {number}, but the log ends at record {last}. {gone} removed.")
        if seen[number] != digest:
            return Finding(False, "rewritten", number,
                           f"Record {number} does not match the receipt. The chain holds together, so the log was "
                           f"rebuilt after the receipt was taken.")
    good = f"All {last} records are intact and signed by their writers" if signers else f"All {last} records are intact"
    if receipt:
        return Finding(True, "intact", 0, f"{good} and match the receipt.")
    return Finding(True, "intact", 0, f"{good}. Without a receipt, removed records at the end would not show.")
