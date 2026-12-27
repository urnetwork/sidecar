# SPDX-License-Identifier: MPL-2.0
"""adapt.py COMMAND FOLDER ARGUMENT...: runs FOLDER/libexec/COMMAND and gives its findings as the release's checks read them.

program_template_read.go takes one form from each tool and an exit of 0 or 1. A few tools say the same in another form or
with another exit, and those go through here. A run that didn't come to its end keeps its own exit and output, so the check
is refused as broken.
"""

import json
import subprocess
import sys


def lines(found):
    """What the paths reader takes: a finding on each line, and exit 0."""
    return "".join(line + "\n" for line in found), 0


def tsc(output, errors, code):
    return lines(output.splitlines()) if code in (1, 2) and output.strip() else None


def cargo_fmt(output, errors, code):
    # the first line of each difference, without the lines of code under it
    found = [line for line in output.splitlines() if line.startswith("Diff in ")]
    return lines(found) if code == 1 and found else None


def lint_imports(output, errors, code):
    # A repository that declares no contracts has none to break.
    if code == 0 or code == 1 and "Could not read any configuration." in output:
        return "", 0
    found = [line for line in output.splitlines() if line.startswith("- ")] or [line for line in output.splitlines() if line.endswith(" BROKEN")]
    return lines(found) if code == 1 and found else None


def vulture(output, errors, code):
    return (output, 0) if code == 3 else None


def cargo_shear(output, errors, code):
    if code not in (0, 1):
        return None
    return lines(f"{finding['file']}: {finding['code']} {finding['message']}" for finding in json.loads(output)["findings"])


def cargo_deny(output, errors, code):
    # its report is on standard error, and 2 is a ban that didn't hold
    found = [json.loads(line) for line in errors.splitlines() if line.startswith("{")]
    found = [event["fields"] for event in found if event["type"] == "diagnostic" and event["fields"]["severity"] == "error"]
    if code not in (0, 2) or (code == 2) != bool(found):
        return None
    places = [[label.get("line") for label in fields.get("labels", [])] for fields in found]
    return "".join(json.dumps({"code": fields.get("code", ""), "message": fields["message"], "lines": place}) + "\n" for fields, place in zip(found, places)), min(code, 1)


def cargo_nextest(output, errors, code):
    # 100: a test failed. The report is a file.
    return (output, 1) if code == 100 else None


def mypy(output, errors, code):
    return "".join(line + "\n" for line in output.splitlines() if line.strip()), code


def deadcode(output, errors, code):
    return ("[]\n", 0) if code == 0 and output.strip() == "null" else None


def knip(output, errors, code):
    if code not in (0, 1):
        return None
    found = []
    for issue in json.loads(output)["issues"]:
        for kind, items in issue.items():
            if isinstance(items, list) and kind != "owners":
                found += [{"file": issue["file"], "kind": kind, **(item if isinstance(item, dict) else {"name": item})} for item in items]
    return json.dumps(found) + "\n", code


# what a command is given beside the release's own arguments
MORE = {"lint-imports": ["--no-logo", "--no-cache"], "cargo-shear": ["--format=json"]}


def main(command, folder, *arguments):
    run = subprocess.run([f"{folder}/libexec/{command}", *arguments, *MORE.get(command, [])], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         encoding="utf-8", errors="surrogateescape")
    try:
        answer = globals()[command.replace("-", "_")](run.stdout, run.stderr, run.returncode)
    except (ValueError, KeyError, TypeError):
        # not its report
        answer = run.stdout, run.returncode or 2
    sys.stdout.reconfigure(errors="surrogateescape")
    sys.stderr.reconfigure(errors="surrogateescape")
    output, code = answer or (run.stdout, run.returncode)
    sys.stderr.write(run.stderr)
    sys.stdout.write(output)
    return code if 0 <= code else 128 - code


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
