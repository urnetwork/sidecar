"""Check a staged or live FM1 installation without modifying the board or its files."""
import argparse
import os
from pathlib import Path
import sys

source = Path(__file__).resolve().parent
fm = Path("scratch/lanes/fm1")


def manifest():
    """Both historical lane names must use the current implementation."""
    files = {Path("BRIEF.md"): source / "BRIEF.md"}
    for name in ("LANES.md", "board-progress", "check-run", "done", "item.py", "wait-any",
                 "land-enqueue", "landq-batch-claim", "claim_chain.py"):
        files[fm / name] = source / name
    for script in sorted((source / "workflows").glob("*.js")):
        files[fm / "workflows" / script.name] = script
    for alias in ("fm1-lane.js", "fm1-lane-v2.js"):
        files[fm / alias] = source / "workflows/fm1-lane-v2.js"
    return files


def discrepancies(stack, files):
    """Report unreviewed launchers, stale bodies and lost command permissions."""
    base = stack / fm
    for directory in (base, base / "workflows"):
        for path in sorted(directory.glob("*.js")):
            if path.relative_to(stack) not in files:
                yield f"unexpected launcher {path}"
    for relative, expected in files.items():
        actual = stack / relative
        if not actual.is_file():
            yield f"missing {relative}"
        elif actual.read_bytes() != expected.read_bytes():
            yield f"outdated {relative}"
        elif os.access(expected, os.X_OK) and not os.access(actual, os.X_OK):
            yield f"not executable {relative}"


def main():
    """Fail with every outstanding difference so repairs can be checked together."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stack", type=Path, help="installation root (.stack)")
    args = parser.parse_args()
    files = manifest()
    errors = list(discrepancies(args.stack, files))
    if errors:
        sys.exit("\n".join(errors))
    print(len(files), "matching FM1 files, including both legacy aliases")


if __name__ == "__main__":
    main()
