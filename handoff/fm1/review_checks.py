"""Compare two frozen Go check inventories offline. Never execute, retire or credit work."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, f"duplicate {name}")
        result[name] = value
    return result


def read(directory, name):
    file = directory / name
    require(file.is_file() and not file.is_symlink(), f"expected a regular file {file}")
    return file.read_bytes()


def inventory(directory, name):
    return json.loads(read(directory, name + ".json"), object_pairs_hook=unique)


def retains(before, after, where):
    if isinstance(before, dict):
        require(isinstance(after, dict) and before.keys() <= after.keys(), f"missing keys in {where}")
        for key, value in before.items():
            retains(value, after[key], f"{where}/{key}")
    elif isinstance(before, list):
        require(isinstance(after, list) and Counter(before) <= Counter(after), f"lost cases in {where}")
    else:
        require(before == after, f"changed value in {where}")


def arguments(old, new, name):
    # Only expand an anchored literal test list. Keep any additional regex branches verbatim.
    args = list(new)
    overlay = "-overlay" in args and "-overlay" not in old
    if overlay:
        i = args.index("-overlay")
        require(i + 1 < len(args) and args[i + 1].startswith("%fixtures/"), f"review overlay in {name}")
        del args[i:i + 2]
    if args != old and old.count("-run") == args.count("-run") == 1:
        i = old.index("-run") + 1
        pattern = r"\^\(([A-Za-z0-9_]+(?:\|[A-Za-z0-9_]+)*)\)\$(.*)"
        a, b = (re.fullmatch(pattern, cmd[i]) for cmd in (old, args))
        require(a and b and a[2] == b[2], f"review selector in {name}")
        retains(a[1].split("|"), b[1].split("|"), name)
        args[i] = old[i]
    require(old == args, f"changed command in {name}")
    return overlay


def compare(before, after):
    old, new = (inventory(d, "go-jobs") for d in (before, after))
    require(isinstance(old, dict) and isinstance(new, dict), "expected job inventories")
    require(old and list(old) == [k for k in new if k in old], "missing or reordered jobs")
    for filename in ("selected", "by-member"):
        retains(inventory(before, filename), inventory(after, filename), filename)
    inputs = []
    for name, job in old.items():
        other = new[name]
        require(isinstance(job, dict) and isinstance(other, dict), f"invalid job {name}")
        require(set(job) == set(other) == {"args", "kind", "folder", "verify", "env", "packages"},
                f"unknown job format in {name}")
        for key in job.keys() - {"args"}:
            retains(job[key], other[key], f"{name}/{key}")
        if arguments(job["args"], other["args"], name) or job["env"] != other["env"]:
            inputs.append(name)
    totals = [sum(len(names) for job in jobs.values() for names in job["packages"].values())
              for jobs in (old, new)]
    return {"jobs": [len(old), len(new)], "package_cases": totals,
            "added": [k for k in new if k not in old], "changed": [k for k in old if new[k] != old[k]],
            "added_inputs": inputs}


def rows(run, file, pattern):
    for line in read(run, file).decode().splitlines():
        match = re.fullmatch(pattern, line)
        require(match, f"malformed {file}")
        yield match.groups()


def observe(run, jobs):
    commands = unique((entry["name"], entry["argv"]) for entry in
                      (json.loads(line, object_pairs_hook=unique) for line in read(run, "commands").splitlines()))
    counts = unique(rows(run, "summary", r"\S+ (\S+) passed=(\d+)"))
    exits, failures, skips, build, setup, incomplete = {}, {}, {}, [], [], []
    pattern = r"\S+ (\S+) exit=(-?\d+) took=\d+s bytes=(\d+) sha256=([a-f0-9]{64})"
    for name, code, size, digest in rows(run, "exits", pattern):
        require(name in commands and name not in exits and re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]*", name),
                f"invalid exit for {name}")
        data = read(run, name + ".log")
        require(len(data) == int(size) and hashlib.sha256(data).hexdigest() == digest, f"changed log {name}")
        exits[name] = int(code)
        text = data.decode(errors="replace")
        if name in counts:
            require(not exits[name] and int(counts[name]) == len(re.findall("^--- PASS: ", text, re.M)),
                    f"inconsistent summary for {name}")
        if any(marker in text for marker in ("[no tests to run]", "[no test files]", "(cached)")):
            incomplete.append(name)
        for label, found in (("FAIL", failures), ("SKIP", skips)):
            tests = re.findall(r"^\s*--- " + label + r": (\S+)", text, re.M)
            if tests:
                found[name] = tests
        for label, found in (("build", build), ("setup", setup)):
            if f"[{label} failed]" in text:
                found.append(name)
    require(counts.keys() <= exits.keys(), "summary without exit")
    return {"exits": exits, "summaries": len(counts), "failures": failures, "skips": skips,
            "build": build, "setup": setup, "outside": sorted(commands.keys() - jobs.keys()),
            "cached_or_empty": incomplete, "missing_exit": sorted(commands.keys() - exits.keys()),
            "unsummarized": sorted(exits.keys() - counts.keys()),
            "unstarted": [name for name in jobs if name not in commands]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--run", type=Path, help="frozen prior run with commands, exits, summary and logs")
    args = parser.parse_args()
    report = {"authorized": False, "manual": ["pins", "companions", "generated inputs", "fixtures",
              "outside commands", "settings", "actual coverage", "ownership and admission"]}
    try:
        report.update(compare(args.before, args.after))
        if args.run:
            report["observed"] = observe(args.run, inventory(args.before, "go-jobs"))
    except (ValueError, TypeError, IndexError, KeyError, OSError) as error:
        report["error"] = str(error)
    print(json.dumps(report, indent=2))
    return int("error" in report)


if __name__ == "__main__":
    sys.exit(main())
