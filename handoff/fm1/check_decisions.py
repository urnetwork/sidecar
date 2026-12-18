#!/usr/bin/env python3
"""Check each takeover decision against the two tracked design documents."""
import argparse
import json
import re
import sys
from pathlib import Path


def check(ledger, directory, after):
    """Find missing and duplicate implementation decisions, allowing cross-references."""
    decisions = [row["id"] for row in ledger if int(row["id"].removeprefix("QD-")) > after]
    if len(decisions) != len(set(decisions)):
        raise ValueError("duplicate ledger id")
    entries = {}
    for path in (directory / "DESIGN-COMPUTE.md", directory / "DESIGN-UI.md"):
        for qd in re.findall(r"^- \*\*(QD-\d+) · .+?\*\* \S", path.read_text(), re.M):
            if int(qd[3:]) > after:
                entries.setdefault(qd, []).append(path.name)
    for qd in sorted(entries.keys() - set(decisions)):
        yield f"{qd} has no ledger entry"
    for qd in decisions:
        paths = entries.get(qd, [])
        if not paths:
            yield f"{qd} needs a design entry"
        elif len(paths) > 1:
            yield f"{qd} has multiple entries in " + ", ".join(paths)


def main():
    """Read the ledger without changing decisions or touching other workspace files."""
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("ledger", type=Path)
    cli.add_argument("--directory", type=Path, default=Path(__file__).resolve().parents[2])
    cli.add_argument("--after", type=int, default=1933, help="last QD before the handoff")
    args = cli.parse_args()
    problems = list(check(json.loads(args.ledger.read_text()), args.directory, args.after))
    if problems:
        sys.exit("\n".join(problems))
    print(f"Design entries match the ledger after QD-{args.after}")


if __name__ == "__main__":
    main()
