"""python3 -m ledger add|verify|receipt"""
import argparse
import sys

from .log import append, receipt
from .verify import verify


def main():
    parser = argparse.ArgumentParser(prog="ledger", description="An append-only, tamper-evident audit log.")
    parser.add_argument("--log", default="audit.jsonl", help="the log file (default: audit.jsonl)")
    commands = parser.add_subparsers(dest="command", required=True)
    add = commands.add_parser("add", help="append one record")
    add.add_argument("--actor", required=True, help="who did it")
    add.add_argument("action", help="what they did")
    check = commands.add_parser("verify", help="check the whole chain")
    check.add_argument("--receipt", help="a receipt saved earlier, to catch a removed or rebuilt tail")
    commands.add_parser("receipt", help="print the receipt for the last record")
    args = parser.parse_args()

    if args.command == "add":
        print(f"Record {append(args.log, args.actor, args.action)['seq']} added.")
    elif args.command == "receipt":
        print(receipt(args.log))
    else:
        finding = verify(args.log, args.receipt)
        print(finding.message)
        sys.exit(0 if finding.ok else 1)


main()
