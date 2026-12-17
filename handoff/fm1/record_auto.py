#!/usr/bin/env python3
"""Adopt each recorded recommendation once and notify the affected brief."""
import json
from pathlib import Path
import re
import subprocess
import sys

stack = Path("/Users/builder/urnetwork-sidecar/.stack")


def record(stem):
    """Match a numbered option to its recommendation before recording the decision."""
    if not re.fullmatch(r"[A-Za-z0-9][\w.-]*", stem):
        sys.exit("Invalid question name")
    text = (stack / "questions" / (stem + ".md")).read_text()
    _, start, body = text.partition("**Options.**")
    options, end, rationale = body.partition("**Recommendation.**")
    recommendation = re.match(r"\s*(?:Option\s+)?(\d+)\b", rationale)
    if not start or not end or not recommendation:
        sys.exit(f"{stem}: missing options or recommendation")
    number = recommendation[1]
    matches = re.findall(r"^" + number + r"\.\s+(.*?)(?=^\d+\.\s|\Z)", options, re.S | re.M)
    if len(matches) != 1:
        sys.exit(f"{stem}: option {number} missing or ambiguous")
    choice = " ".join(matches[0].split())
    why = " ".join(rationale[recommendation.end():].lstrip(". ").split())
    source = re.search(r"^Track:\s*`?([a-zA-Z0-9][\w.-]*)", text, re.M)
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
