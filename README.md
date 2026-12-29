# Tamper-evident log

An audit log where an edit, a deletion, or a reshuffle shows when you keep a receipt somewhere else, and the verifier
names the exact record.

Picture a refund log where a $40 refund quietly becomes $400 a month later, and the file looks exactly as clean as
the day it was written. An audit log that can be edited without a trace is only a diary.

This project is a small log that makes changes show, as long as you keep a receipt somewhere else. Each record carries
the hash of the record before it, so an edit, a deletion, or a reshuffle breaks the chain at a spot the verifier can
name. The receipt catches the two tricks a chain alone cannot: records cut from the end and a whole log rebuilt from
scratch.

![The demo run: an untouched log passes, and six kinds of tampering are each caught and named](docs/demo.png)

NIST's catalog of security controls asks for this: protect audit information from unauthorized access,
modification, and deletion ([SP 800-53, control AU-9](https://csf.tools/reference/nist-sp-800-53/r5/au/au-9/)). This
project shows one way to catch the last two, small enough to read in one sitting.

## See it in one minute

You need Python 3.10 or newer and nothing else.

```sh
python3 examples/demo.py
```

```text
Untouched                     All 10 records are intact and match the receipt.
Change $40 to $400            Record 7 was edited. Its contents no longer match its own hash.
Change it and rebuild hash    Record 7 was changed and its hash rebuilt to hide it. Record 8 still points at the original.
Delete record 5               Record 5 is missing. It was deleted from between record 4 and record 6.
Swap records 4 and 5          Record 5 sits where record 4 belongs, so the order was changed.
Cut the last two              The receipt names record 10, but the log ends at record 8. Records 9 to 10 were removed.
Rebuild the whole log         Record 10 does not match the receipt. The chain holds together, so the log was rebuilt after the receipt was taken.
```

## Use it

```sh
python3 -m ledger add --actor jo "approved refund 1047 for \$40"
python3 -m ledger receipt          # keep this line somewhere the log's owner cannot edit
python3 -m ledger verify --receipt 10:46d4...
```

`verify` exits with 0 when the log is intact and 1 when it is not, so a scheduled job can run it and raise an alert.

## How it works

| Piece | What it does |
|---|---|
| The chain | Every record stores the SHA-256 hash of its own contents and the hash of the record before it |
| Verify | Walks the chain from record 1 and names the first record that breaks it, and how: edited, resealed, deleted, reordered or unreadable |
| The receipt | The last record's number and hash. A chain cannot see records cut from the end, or a whole log rebuilt from scratch, while a receipt kept elsewhere sees both |
| Append-only | The library has no update and no delete, so the only way to change history is to tamper with the file |

## Tests

```sh
python3 -m unittest discover tests
```

There is one test for each kind of tampering in the demo, and each one checks the kind of break and the record it names.

## What it is not

A hash chain can show that a log changed. It does not prove who wrote it or when, because anyone who can write the
file can also build a fresh chain, which is why the receipt exists. A receipt covers the records up to the one it
names, so newer records need a newer receipt. Without a receipt, an empty or missing log passes the check.

A production audit log would add signed
timestamps from an outside authority (RFC 3161), a keyed hash so only the logging service can seal records, and
receipts published to a place many people can see, the way Certificate Transparency logs work.

## What I would add next

I bet the most useful next step is a nightly job that saves the receipt to separate storage the app cannot reach and
runs verify against yesterday's receipt. That turns a clever file format into a control an auditor can test, and the
$400 refund stops being a secret the day after somebody tries it.
