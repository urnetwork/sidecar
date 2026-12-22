"""Compare a reviewed QD-2167 report with the ordinary queue. Never submit, claim or authorize work."""
import argparse
from contextlib import ExitStack
import fcntl
from functools import cache
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys

here = Path(__file__).resolve().parent
board = runpy.run_path(str(here / "board-progress"))
name = board["name"]
require = runpy.run_path(str(here / "claim_chain.py"))["require"]


def digest(path):
    """Bind the exact original bytes, including receipt formatting."""
    require(path.is_file() and not path.is_symlink(), f"missing evidence {path}")
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def unique(pairs):
    """Do not accept two values for a reviewed identifier."""
    require(len(dict(pairs)) == len(pairs), "duplicate field")
    return dict(pairs)


def commit(value):
    """Pin the object independently of short refs or currently checked out branches."""
    require(re.fullmatch("[0-9a-f]{40}", value), f"expected full revision {value!r}")
    return value


def source_file(root, review, path, expected):
    """Restrict supplemental observations to regular files from that exact Git checkout."""
    member = review["member"]
    directory = root / ".tracks" / member
    require(path.is_relative_to(directory), "unexpected source path")
    repo, *relative = path.relative_to(directory).parts
    checkout = directory / name(repo)
    require(repo in review["pins"] and relative and not any(map(board["excluded"], relative))
            and not checkout.is_symlink() and not (checkout / ".git").is_symlink(), "unsafe source path")
    pin = commit(review["pins"][repo])
    git = board["git"]
    top, common, head, branch = git(checkout, "rev-parse", "--show-toplevel", "--path-format=absolute",
                                     "--git-common-dir", "HEAD", "--symbolic-full-name", "HEAD")
    require(Path(top) == checkout.resolve(strict=True) and Path(top).parts[-2:] == (member, repo)
            and Path(common) == (root / repo / ".git").resolve(strict=True)
            and head == pin and branch == "refs/heads/sc/" + member, "wrong source checkout")
    # Git's tracked mode excludes committed symlinks. Keep each physical parent open
    # until the next component is opened without following links.
    entry, = git(checkout, "--literal-pathspecs", "ls-tree", pin, "--", "/".join(relative)) or ("",)
    require(entry.startswith(("100644 blob ", "100755 blob ")), "missing regular source blob")
    flags = os.O_RDONLY | os.O_NOFOLLOW
    with ExitStack() as stack:
        def open_directory(part, parent=None):
            fd = os.open(part, flags | os.O_DIRECTORY, dir_fd=parent)
            stack.callback(os.close, fd)
            return fd

        try:
            directory = open_directory(checkout)
            for part in relative[:-1]:
                directory = open_directory(part, directory)
            source = stack.enter_context(os.fdopen(os.open(relative[-1], flags | os.O_NONBLOCK, dir_fd=directory), "rb"))
        except OSError as error:
            raise ValueError("unsafe source file") from error
        require(stat.S_ISREG(os.fstat(source.fileno()).st_mode), "irregular source file")
        require(hashlib.file_digest(source, "sha256").hexdigest() == expected, "changed source file")
    blob = subprocess.check_output(["git", "--no-optional-locks", "-C", checkout, "cat-file", "blob", entry.split()[2]])
    require(hashlib.sha256(blob).hexdigest() == expected, "changed source blob")


def pending_handoff(folder, review, rows, companions, claim):
    """Bind handoff-only parents and ordered peers without adding synthetic board waits."""
    hand = folder / "LAND-HANDOFF.md"
    require(review["observed"].get(str(hand)) == review["handoff_sha256"], "wrong handoff hash")
    body = hand.read_text()

    def matches(text, pins):
        return all(re.search(rf"(?<![\w.-]){re.escape(repo)}\s+{pin}\b", text, re.I) for repo, pin in pins.items())

    require(re.search(r"\bQD-2167\b", body), "missing provisional handoff")
    linked = set()
    for line in body.splitlines():
        # Each queue reference and its pins share the same row in an ordinary handoff.
        match = re.search(r"\|\s*((?:claimed/)?([\w.-]+)\.json)\s*\|", line)
        if not match:
            continue
        if not re.search(r"\b[0-9a-f]{40}\b", line):
            continue
        track = match[2]
        require(track in rows and track not in linked, f"{track}: unknown or repeated handoff obligation")
        row = rows[track]
        receipt = Path(row["receipt"]).relative_to(folder.parents[1] / "state/fm1/landq")
        require(match[1] == str(receipt) and matches(line, row["pins"]),
                f"{track}: wrong handoff receipt or source")
        linked.add(track)

    # Supplemental product handoffs cite the two full hashes under each ordered member.
    for block in re.split(r"(?m)(?=^\*\*\d+\.\d+ )", body):
        heading = re.match(r"\*\*(\d+)\.(\d+) ([\w.-]+)\*\*", block)
        if heading:
            track = heading[3]
            require(track in rows and track not in linked, f"{track}: unknown or repeated handoff member")
            row = rows[track]
            require((int(heading[1]), int(heading[2])) == (row["batch"], row["slot"])
                    and row["receipt_sha256"] in block and row["handoff_sha256"] in block
                    and matches(block, row["pins"]), f"{track}: changed handoff evidence")
            linked.add(track)

    # A lander may additionally check indirect inputs. Only a pinned owner witness can
    # distinguish them from the obligations that must be in the member's own handoff.
    required = set(rows)
    witnesses = [Path(p) for p in review["observed"]
                 if Path(p).name == "witness.json" and Path(p).is_relative_to(folder)]
    if witnesses:
        witness, = witnesses
        require(str(witness.relative_to(folder)) in body and review["observed"][str(witness)] in body,
                "unbound handoff witness")
        required = set()
        for track, dep in board["read"](witness)["dependencies"].items():
            pins = unique([value.split("@") for value in dep["pins"]])
            if dep["state"] == "waiting":
                state = folder.parents[1] / "state/fm1/status" / (name(track) + ".json")
                sibling = folder.parent / track / "LAND-HANDOFF.md"
                require(not claim and track in review["still_needed"] and track in body and pins
                        and review["observed"].get(str(state)) == dep["status"]["sha256"]
                        and review["observed"].get(str(sibling)) == dep["handoff"]["sha256"]
                        and board["read"](state)["status"] == "waiting"
                        and all(companions.get(repo) == pin and pin in body for repo, pin in pins.items()),
                        f"{track}: pending handoff companion")
                continue
            require(track in rows and dep["state"] == "queued" and pins == rows[track]["pins"],
                    f"{track}: missing handoff dependency")
            for key in ("receipt", "handoff", "status"):
                require(dep[key]["sha256"] == rows[track][key + "_sha256"], f"{track}: handoff witness mismatch")
            required.add(track)
    require(linked == required and linked.intersection(review["earlier"])
            and (not review.get("paired") or review["paired"]["track"] in linked),
            "unbound handoff obligations")


def inspect(root, review, args):
    """Check roster, receipts and Git. Human reviewers own coverage, ownership and holds."""
    stack = root / ".stack"
    queue = stack / "state/fm1/landq"
    status = queue.parent / "status"
    scratch = stack / "scratch"
    member = name(review["member"])
    require(review["read_only"] is True and review["mode"] in ("verify", "queued"), "need reviewed evidence")
    require(not member.casefold().startswith("tip-reds-"), "direct fix")
    require(not (args.claim is not None and args.projection), "private projections cannot support a claim")
    queued = review["mode"] == "queued"
    claim = args.claim is not None
    require(queued or not claim, "claim needs the queued report")
    earlier = review["earlier"]
    paired = review.get("paired")
    numbers = sorted(review["boundary"], key=int)
    groups = [review["boundary"][key] for key in numbers]
    positions = {t: (int(key), i) for key, batch in zip(numbers, groups) for i, t in enumerate(batch, 1)}
    group = groups[-1]
    prefix = [name(t) for batch in groups[:-1] for t in batch]
    needed = review["still_needed"]
    roster = prefix + list(map(name, group)) + list(map(name, needed))
    require(all(0 < len(batch) <= 30 for batch in groups[:-1]) and len(group) + len(needed) <= 30,
            "group capacity exceeded")
    require(len(set(t.casefold() for t in roster)) == len(roster), "duplicate member")
    require(member in (group if queued else needed), "unexpected member position")

    def ordering(folder):
        paths = sorted(folder.glob("*.json"), key=lambda p: (p.stat().st_mtime_ns, p.name))
        return [name(p.stem) for p in paths]

    claimed, pending = ordering(queue / "claimed"), ordering(queue)
    if claim:
        require(not claimed and pending[:len(group)] == group, "ordinary FIFO prefix unavailable")
        require(len(group) == args.claim, "split or expanded reviewed group")
    else:
        current = claimed + pending
        require(current == prefix + group and (not claimed or claimed == groups[0]), "FIFO roster changed")
    require(earlier and set(earlier) <= set(prefix), "missing earlier dependencies")
    require(not set(earlier) & set(review["landed"]), "duplicate dependencies")
    if paired:
        require(paired["track"] in group and (not queued or group.index(paired["track"]) < group.index(member)),
                "split or reordered pair")
    for value in args.atomic:
        names = [name(t) for t in value.split(",")]
        require(len(names) > 1 and len(set(names)) == len(names), "invalid atomic group")
        batches = [*groups[:-1], pending[:args.claim] if claim else group + needed]
        require(any([t for t in batch if t in names] == names for batch in batches), "split or reordered atomic group")

    live = board["Board"](root)
    supplemental = member not in live.tracks
    if supplemental:
        require(args.supplemental_product == member and review.get("classification") == "supplemental-product"
                and all(t.casefold() != member.casefold() for t in live.tracks)
                and not review["landed"], "need the exact supplemental product review")
        waits = []
    else:
        require(not args.supplemental_product and not review.get("classification"), "unexpected supplemental review")
        lane, index = live.owners[member]
        waits = live.lanes[lane]["items"][index].get("waitFor", [])
    require(waits == review["waitFor"] and set(waits) <= (set(earlier) | set(review["landed"])),
            "changed dependencies")
    eligible = {"waiting", "committed-not-landed"}
    if not supplemental:
        eligible.add("not-started")
    require(live.status(member) in ({"queued"} if queued else eligible), "member hold or inconsistent status")

    if supplemental and not queued:
        pinned = unique([ref.split("@") for row in live.records[member]["commits"] for ref in row.split()])
        require(pinned == review["pins"], "supplemental status pins changed")

    def git(repo, *argv):
        return board["git"](root / name(repo), *argv)

    def ancestor(repo, source, target):
        require(board["ancestor"](root, repo, commit(source), target), f"{repo}: {source} is not an ancestor of {target}")

    @cache
    def receipt(track):
        filename = name(track) + ".json"
        places = [folder / filename for folder in (queue, queue / "claimed", queue / "done", queue / "failed")
                  if (folder / filename).exists()]
        stage = "done" if claim and track in prefix else ("claimed" if track in claimed else "")
        path = queue / stage / filename
        require(places == [path] and not path.is_symlink(), f"{track}: misplaced receipt")
        row = board["read"](path)
        require(row["track"] == track and row["handoff"] == str(scratch / track / "LAND-HANDOFF.md"),
                f"{track}: invalid receipt")
        return path

    observed = review["observed"]
    original = {}
    for rel, expected in observed.items():
        path = Path(rel)
        if supplemental and path.is_relative_to(root / ".tracks"):
            source_file(root, review, path, expected)
            continue
        parts = path.relative_to(stack).parts
        require(all(not board["excluded"](p) for p in parts), "unsafe evidence path")
        if path.parent in (queue, queue / "claimed"):
            require(path.suffix == ".json" and path.stem in prefix + group and path.stem not in original,
                    f"{path}: unexpected receipt")
            require((path.parent == queue / "claimed") == (path.stem in claimed) or claim, "changed claim")
            original[path.stem] = path
            path = receipt(path.stem)
        elif path.parent == status:
            if claim and path.stem in prefix:
                require(live.verify(path.stem) == "landed", f"{path.stem}: parent not landed")
                continue
        else:
            require(parts[0] == "scratch", "invalid evidence path")
            folder = scratch / name(parts[1])
            require(path.resolve(strict=True).is_relative_to(folder.resolve(strict=True)), "unsafe scratch evidence")
        require(digest(path) == expected, f"changed digest {path}")

    for track in prefix + group:
        path = receipt(track)
        require(track in original, f"{track}: no reviewed receipt")
        if claim and track in prefix:
            require(live.verify(track) == "landed", f"{track}: missing landing")
        else:
            require(board["read"](status / path.name)["status"] == "queued", f"{track}: hold or missing queue status")

    check = Path(review["individual"]["receipt"])
    require(str(check) in observed and check.is_relative_to(scratch / member), "missing individual evidence")
    result = board["read"](check)
    obligations = []
    if review["individual"].get("verification_pending") is True:
        obligations = result.get("pending")
        require(result.get("verified") is False and result.get("track") == member
                and result.get("pins") == review["pins"] and result.get("owner", "").strip()
                and isinstance(obligations, list) and obligations
                and all(isinstance(item, str) and item.strip() for item in obligations),
                "invalid individual pending evidence")
    else:
        require(result["state"] == "finished" and type(result["exit"]) is int and result["exit"] == 0,
                "individual check incomplete")
    require(args.companion, "missing companion proof")
    companions = {}
    for value in args.companion:
        repo, ref, pin = value.split("@")
        require(repo not in companions, "duplicate companion")
        companions[repo] = pin
        require(ref == "sidecar" or ref == "sc/" + name(ref.removeprefix("sc/")), "invalid companion ref")
        require(git(repo, "rev-parse", "--verify", "refs/heads/" + ref) == [commit(pin)], f"{repo}: companion drift")

    @cache
    def revision_rows(track):
        """Earlier landed histories can name several original commits in the same repo."""
        path = status / (name(track) + ".json")
        require(str(path) in observed, f"{track}: missing status proof")
        data = board["read"](path)
        require(data["track"] == track, "wrong track")
        pins = []
        for item in data["commits"]:
            require(item.strip(), "empty revision")
            for ref in item.split():
                repo, _, pin = ref.partition("@")
                require(re.fullmatch("[0-9a-f]{7,40}", pin), "invalid revision")
                pins.append((name(repo), git(repo, "rev-parse", "--verify", pin + "^{commit}")[0]))
        require(pins, "missing revision")
        return pins

    def revisions(track):
        """A reviewed queue head still has exactly one revision per repo."""
        return unique(revision_rows(track))

    for track, pins in review["landed"].items():
        require(live.verify(track) == "landed" and revisions(track) == pins, f"{track}: prior landing changed")
    members = dict(earlier)
    if paired:
        members[paired["track"]] = paired
    if not set(waits).intersection(earlier):
        pending_handoff(scratch / member, review, members, companions, claim)
    members[member] = dict(pins=review["pins"], handoff_sha256=review["handoff_sha256"])
    for track, row in members.items():
        hand = scratch / name(track) / "LAND-HANDOFF.md"
        require(observed[str(hand)] == row["handoff_sha256"] and hand.read_text().strip(), f"{track}: handoff")
        if track != member:
            require((row["batch"], row["slot"]) == positions[track], f"{track}: changed batch or position")
            require(row["track"] == track and observed[row["receipt"]] == row["receipt_sha256"]
                    and Path(row["receipt"]) == original[track] and Path(row["handoff"]) == hand
                    and observed[str(status / (track + ".json"))] == row["status_sha256"], f"{track}: original receipts")
        pins = row["pins"]
        require(pins, f"{track}: missing pins")
        if claim and track in earlier:
            received = revisions(track)
            require(received.keys() == pins.keys(), f"{track}: changed receiving scope")
            for repo, pin in pins.items():
                ancestor(repo, pin, received[repo])
        else:
            if track != member or queued:
                require(revisions(track) == pins, f"{track}: changed pins")
            for repo, pin in pins.items():
                require(git(repo, "rev-parse", "--verify", "refs/heads/sc/" + track) == [commit(pin)],
                        f"{track}: branch drift")
    # The owner may have checked optional history outside waitFor. A negative comparison
    # needs its own reviewed projection and an earlier receipt or actual landing.
    via = unique([value.split("=", 1) for value in args.via])
    projections = unique([value.split("@") for value in args.projection])
    comparisons = dict(review.get("private_comparisons", {}))
    require(bool(projections) == bool(comparisons) and not (projections and (claim or via)),
            "private projections require exact pins and cannot support a claim")
    count = 0
    owner = scratch / member / "provisional-2167/manifest.json"
    require(str(owner) in observed or not owner.exists(), "missing owner evidence")
    if str(owner) in observed:
        sources = {**companions, **review["pins"]}
        history = board["read"](owner)["pins"]
        require(not projections or projections.keys() == {row["repo"] for row in history},
                "incomplete private projections")
        for row in history:
            track, repo = name(row["track"]), name(row["repo"])
            pin = commit(row["revision"])
            require(sources.get(repo) == row["head"], f"{repo}: source or companion drift")
            if track in group or (track in prefix and not claim):
                require(revisions(track)[repo] == pin, f"{track}: source changed")
            else:
                require(live.verify(track) == "landed", f"{track}: missing landing")
                if claim and track in prefix:
                    ancestor(repo, pin, revisions(track)[repo])
                else:
                    require((repo, pin) in revision_rows(track), f"{track}: missing historical source")
            actual = board["ancestor"](root, repo, pin, row["head"])
            require(actual is row["ancestor"], f"{track}: history changed")
            if projections:
                ancestor(repo, pin, commit(projections[repo]))
                if not actual:
                    record = comparisons.pop(track + "@" + repo, {})
                    require(record.get("source") == pin and record.get("projection") == projections[repo]
                            and record.get("qualified") is False, f"{track}: wrong private projection")
                count += 1
            elif not actual:
                require(track not in waits and track in via, f"{track}: missing alternative evidence")
                projection = via.pop(track)
                require(projection in observed, f"{track}: unreviewed projection")
                entries = [line.split() for line in Path(projection).read_text().splitlines()]
                tip, tree = unique([(name(r), (commit(c), commit(t))) for r, c, t in entries])[repo]
                require(git(repo, "rev-parse", tip + "^{tree}") == [tree], f"{repo}: wrong projected tree")
                ancestor(repo, pin, tip)
    require(not via and not comparisons, "unused alternative evidence")
    require((claimed, pending) == (ordering(queue / "claimed"), ordering(queue)), "FIFO changed during review")
    return dict(member=member, phase="before-claim" if claim else review["mode"],
                read_only=True, authorized=False, sha256=args.sha256, verification_pending=obligations,
                projected=count, qualified=False, waits=[t for t in waits if not live.ready(t)],
                earlier_pending=[t for t in prefix if t in earlier and not live.ready(t)],
                paired=paired["track"] if paired else None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("report", type=Path)
    parser.add_argument("sha256")
    parser.add_argument("--companion", action="append", metavar="REPO@REF@SHA")
    parser.add_argument("--atomic", action="append", default=[], metavar="FIRST,SECOND")
    parser.add_argument("--claim", type=int, metavar="N",
                        help="check a reviewed prefix of N against reconciled parents without claiming")
    parser.add_argument("--supplemental-product", metavar="EXACT_MEMBER")
    parser.add_argument("--projection", action="append", default=[], metavar="REPO@SHA")
    parser.add_argument("--via", action="append", default=[], metavar="TRACK=PROJECTED_TSV")
    args = parser.parse_args()
    os.environ["GIT_OPTIONAL_LOCKS"] = "0"
    data = args.report.read_bytes()
    require(hashlib.sha256(data).hexdigest() == args.sha256, "review digest changed")
    state = args.root / ".stack/state/fm1"
    with (state / "landq/.batch.lock").open("rb") as batch, (state / "status/.status.lock").open("rb") as status:
        for lock in (batch, status):
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        print(json.dumps(inspect(args.root, json.loads(data, object_pairs_hook=unique), args), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, TypeError, KeyError, IndexError, AttributeError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"review refused: {error}")
