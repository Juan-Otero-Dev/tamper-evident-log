# Interview notes: tamper-evident log

These are the choices I made and why, so I can defend every one of them in a conversation.

## Why a hash chain and not encryption

The goal is to show that something changed, not to hide what the log says. Encryption keeps a log secret while
someone with the key could still rewrite it, and a chain lets anyone who can read the log check it. Most audit
logs need honesty far more than secrecy.

## Why the receipt matters

A chain checks that each record agrees with the one before it. Someone who cuts the last two records leaves a chain
that still agrees with itself, and someone who rebuilds the whole file from scratch does too. The receipt is one line
holding the last record's number and hash, and it catches both, up to the record it names, as long as it lives where
the log's owner cannot reach.
If they ask what stops someone from rewriting the receipt, the answer is where you keep it: separate storage, a
ticket, an email to the auditor or a public log.

## Why it names the kind of break

"The log is invalid" sends an investigator to read every line. "Record 7 was edited" or "record 5 is missing" sends
them to one place. The resealed case matters most, because someone who knows about hashes will rebuild the hash of
the record they changed, and the next record still points at the original.

## Why there is no update or delete

An audit log only ever grows. Leaving those functions out means nobody can call them by accident, and a change
to history has to come from outside the library, which is exactly what verify looks for.

## Why it waits for the disk on every record

Each record is flushed and synced to disk before `append` returns. A record the app thinks it saved but the disk never
got would be a gap that looks like tampering.

## Which rule it speaks to

NIST SP 800-53 has a control for this, AU-9, which asks for audit information to be protected from unauthorized access,
modification, and deletion. This log helps with one part of that: it shows a modification or a deletion after the
fact. It does not block either one, and it does not control who can read the file. `verify` returns a failing exit
code, so a scheduled check can raise an alert.

## The honest limits

- One writer at a time. Two writers at once would both claim the same record number, and verify would flag it.
- It reads the whole file to append and to verify, which is fine up to a few hundred thousand records.
- A receipt covers the records up to the one it names. Without one, an empty or missing log passes the check.
- It shows a change happened. It does not prove who made the record or when; signed timestamps and a keyed hash
  would.
