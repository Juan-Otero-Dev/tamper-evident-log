"""Sign a record with its writer's own SSH key, and check a signature against a list of whose key is whose."""
import os
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

PURPOSE = "tamper-evident-log"  # ties a signature to this use, so one made for git or email never passes here
UTC = os.environ | {"TZ": "UTC0"}  # dates in the signers list and in the log are both read as UTC


def sign(digest, key):
    """Sign a record's hash. A key with a passphrase asks for it in the terminal."""
    # Look before calling: given a missing file or one that is no key, ssh-keygen on Windows waits for a passphrase.
    if not Path(key).read_text(errors="replace").startswith(("-----BEGIN ", "ssh-", "sk-", "ecdsa-")):
        raise ValueError(f"{key} is not an SSH key")
    with tempfile.TemporaryDirectory() as folder:
        note = Path(folder, "hash")
        note.write_bytes(digest.encode())
        done = subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key), "-n", PURPOSE, str(note)],
                              capture_output=True)
        if done.returncode:
            raise ValueError(f"could not sign with {key}: {done.stderr.decode(errors='replace').strip()}")
        return note.with_suffix(".sig").read_text()


def ready(signers):
    """Stop before checking when the check cannot be trusted, so a problem here never looks like a log full of fakes."""
    if os.name == "nt":
        raise ValueError("signatures can be made on Windows but not checked there; run this check on Mac or Linux")
    open(signers).close()


def signed_by(record, signers):
    """True when a key listed for this record's actor signed this record's hash, and was valid at the record's time."""
    actor, signature = record.get("actor"), record.get("signature")
    if not isinstance(actor, str) or not isinstance(signature, str) or "\0" in actor:
        return False
    try:
        when = datetime.fromisoformat(record["time"]).astimezone(timezone.utc).strftime("%Y%m%d%H%M%S")
    except (KeyError, TypeError, ValueError):
        return False
    with tempfile.TemporaryDirectory() as folder:
        proof = Path(folder, "signature")
        proof.write_text(signature)
        # shortcut: starts one ssh-keygen per record; check records in parallel once logs get large
        done = subprocess.run(["ssh-keygen", "-q", "-Y", "verify", "-f", str(signers), "-I", actor, "-n", PURPOSE,
                               "-s", str(proof), "-O", f"verify-time={when}"],
                              input=record["hash"].encode(), capture_output=True, env=UTC)
    return done.returncode == 0
