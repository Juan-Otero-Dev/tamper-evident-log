"""Write the log. There is no update and no delete, on purpose: an audit log only ever grows."""
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from .lock import only_writer
from .sign import sign

START = "0" * 64  # what the first record points back to, since nothing came before it


def contents(record):
    """The part of a record that its hash covers: everything but the hash and the signature made from it."""
    return {k: v for k, v in record.items() if k not in ("hash", "signature")}


def seal(body):
    """Hash a record's contents in one fixed byte form, so the same record always gives the same hash."""
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def records(path):
    """Read every line of the log as text, in file order."""
    path = Path(path)
    return path.read_text().splitlines() if path.exists() else []


def append(path, actor, action, key=None):
    """Add one record that points at the hash of the last record, and flush it to disk before returning."""
    with only_writer(path):
        # shortcut: reads the whole file to find the last record; seek from the end once logs get large
        lines = records(path)
        last = json.loads(lines[-1]) if lines else {"seq": 0, "hash": START}
        body = {"seq": last["seq"] + 1, "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "actor": actor, "action": action, "prev": last["hash"]}
        record = body | {"hash": seal(body)}
        if key:
            record["signature"] = sign(record["hash"], key)
        with open(path, "a") as log:
            log.write(json.dumps(record) + "\n")
            log.flush()
            os.fsync(log.fileno())
    return record


def receipt(path):
    """The last record's number and hash. Kept somewhere the log's owner cannot edit, it catches a rewritten tail."""
    lines = records(path)
    if not lines:
        raise ValueError(f"{path} has no records yet")
    last = json.loads(lines[-1])
    return f"{last['seq']}:{last['hash']}"
