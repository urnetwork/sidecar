#!/usr/bin/env python3
"""Adopt each recorded recommendation once and notify the affected brief."""
import json
from pathlib import Path
import re
import subprocess
import sys

stack = Path("/Users/builder/urnetwork-sidecar/.stack")


def record(stem):
    """Match a named option to its recommendation before recording the decision."""
    if not re.fullmatch(r"[A-Za-z0-9][\w.-]*", stem):
        sys.exit("Invalid question name")
    text = (stack / "questions" / (stem + ".md")).read_text()
    heading = re.compile(
        r"^[ \t]*(?:#{1,6}[ \t]+|\*\*)(Options|Recommendation)\.?\*{0,2}:?(?=[ \t\n]|$)", re.M)
    headings = list(heading.finditer(text))
    if [match[1] for match in headings] != ["Options", "Recommendation"]:
        sys.exit(f"{stem}: missing or ambiguous headings")
    start, end = headings
    options = text[start.end():end.start()].strip()
    rationale = text[end.end():]
    recommendation = re.match(r"\s*(?:Option[ \t]+)?(\d+|[A-Z])\b", rationale)
    if not recommendation:
        sys.exit(f"{stem}: missing recommendation")
    number = recommendation[1]
    remainder = rationale[recommendation.end():]
    if re.match(r"[ \t]*(?:or\b|and\b|/|,)[ \t]*(?:[Oo]ption[ \t]+)?(?:\d+|[A-Z])\b", remainder):
        sys.exit(f"{stem}: ambiguous recommendation")
    labels = list(re.finditer(r"^(\d+|[A-Z])[.)][ \t]*", options, re.M))
    if "\n" not in options:
        inline = list(re.finditer(r"(?<!\S)([0-9]+)[.)](?=[ \t]|$)", options))
        if len(inline) > 1:
            # Require consecutive labels at sentence boundaries. A decimal in a
            # product name or section number must remain within its own option.
            for index, label in enumerate(inline):
                prefix = options[:label.start()].rstrip()
                if label[1] != str(index + 1) or (not index and prefix) or (
                        index and not prefix.endswith((".", "?", "!"))):
                    sys.exit(f"{stem}: ambiguous inline options")
            labels = inline
    choices = {}
    for i, match in enumerate(labels):
        stop = labels[i + 1].start() if i + 1 < len(labels) else len(options)
        value = " ".join(options[match.end():stop].split())
        if not value or match[1] in choices:
            sys.exit(f"{stem}: empty or repeated option {match[1]}")
        choices[match[1]] = value
    if number not in choices:
        sys.exit(f"{stem}: missing option {number}")
    choice = choices[number]
    why = " ".join(remainder.lstrip(". ").split())
    source = re.search(r"^Track:?[ \t]+`?([a-zA-Z0-9][\w.-]*)", text, re.M)
    track = source[1] if source else "a lane"
    event = dict(stem=stem, option=number, recommended=True, standing=True,
                 raised_by=f"the {track} track", section="compute",
                 decision=f"Option {number}. {choice} {why}".strip(),
                 changes=[f"{track} implements the decision or identifies its dependency"], reversible="yes")
    path = stack / "scratch/lanes/lq" / (stem + ".json")
    if path.exists() and json.loads(path.read_text()) != event:
        sys.exit(f"{stem}: conflicting saved decision")
    path.write_text(json.dumps(event, indent=1, ensure_ascii=False))
    result = subprocess.run([sys.executable, "-I", stack / "tools/record-answer", path],
                            text=True, capture_output=True)
    if result.returncode != 0:
        sys.exit(result.stderr.strip() or f"{stem}: recording failed")
    qd = result.stdout.split()[0]
    for brief in (stack / "briefs").glob(f"*/{track}.md"):
        with brief.open("a") as output:
            print(f"\n{qd} adopts option {number} for {stem}. {choice}", file=output)
    print(qd, stem, "option", number, choice[:120])


if __name__ == "__main__":
    for question in sys.argv[1:]:
        record(question)
