"""Opt-in ordered claims. The caller holds landq/.batch.lock throughout each transaction."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


def require(condition, message):
    """Refuse incomplete evidence even under optimized Python."""
    if not condition:
        raise ValueError(message)


def name(value):
    """Restrict repository and member paths before reading them."""
    require(isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", value)
            and value.lower() != "vault", f"invalid name {value!r}")
    return value


def digest(data):
    """Hash the exact bytes, including the formatting of external receipts."""
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    """Produce a stable fingerprint across fresh processes."""
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def sync(directory):
    """Make directory updates durable after publishing a file or moving a receipt."""
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(path, data):
    """Publish a fully flushed file on the same filesystem."""
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())
    os.replace(output.name, path)
    sync(path.parent)


def git(repo, *args):
    """Git failures, including failed ancestry checks, close the delivery gate."""
    result = subprocess.run(["git", "-C", repo, *args], text=True, capture_output=True)
    require(result.returncode == 0, f"{repo.name}: git {' '.join(args)} failed")
    return result.stdout.strip()


def pins(stack, batch):
    """Keep each candidate's own immutable receiving, merged and companion maps."""
    result = {}
    for source in ("receiving", "parent", "companions"):
        path = stack / "scratch" / batch / (source + ".tsv")
        require(path.is_file() and not path.is_symlink(), f"missing pin file {path}")
        data = path.read_bytes()
        refs = {}
        for line in data.decode().splitlines():
            repo, ref = line.split()
            require(name(repo) not in refs and re.fullmatch("[0-9a-f]{40}", ref), f"invalid pins in {path}")
            refs[repo] = ref
        result[source] = refs
        result[source + "_hash"] = digest(data)
    generated = stack / "scratch" / batch / "generated.json"
    if generated.exists():
        require(not generated.is_symlink() and generated.is_file(), "invalid generated input manifest")
        result["generated"] = digest(generated.read_bytes())
    heads = result["parent"]
    require(heads and heads.keys() == result["receiving"].keys(), f"{batch}: receiving set mismatch")
    require(not heads.keys() & result["companions"].keys(), f"{batch}: overlapping companion")
    return result


class Chain:
    """Journal an ordered list of batches, never an inferred union of flat claims."""

    def __init__(self, stack):
        """A single atomic pointer selects one immutable historical manifest."""
        self.stack = stack
        self.root = stack.parent
        self.queue = stack / "state/fm1/landq"
        self.journal = self.queue / "batches"
        self.pointer = self.journal / "head"
        self.state = dict(active=[], retired={})
        ref = None
        if self.pointer.exists():
            ref = self.pointer.read_text().strip()
        elif self.journal.exists():
            # Power loss publishing the first pointer leaves exactly one complete intent.
            records = list(self.journal.glob("*.json"))
            require(len(records) <= 1, "missing journal pointer, inspect saved manifests")
            if records:
                ref = records[0].stem
        if ref is not None:
            require(re.fullmatch("[0-9a-f]{64}", ref), "invalid journal pointer")
            data = (self.journal / (ref + ".json")).read_bytes()
            require(ref == digest(data), "damaged journal")
            self.state = json.loads(data)
            if not self.pointer.exists():
                publish(self.pointer, (ref + "\n").encode())
        self.active = self.state["active"]

    def save(self):
        """Persist intent before the first move and completion only after all moves."""
        self.journal.mkdir(exist_ok=True)
        sync(self.queue)
        data = encoded(self.state)
        ref = digest(data)
        publish(self.journal / (ref + ".json"), data)
        publish(self.pointer, (ref + "\n").encode())

    def paths(self, folder):
        """Use the classic queue order including its deterministic tie break."""
        return sorted((self.queue / folder).glob("*.json"), key=lambda p: (p.stat().st_mtime_ns, p.name))

    def member(self, path, previous=None, batch=None):
        """Bind each submission to its receipt, handoff and exact list of source revisions."""
        track = name(path.stem)
        require(not path.is_symlink(), f"{track}: unexpected receipt link")
        entry = path.read_bytes()
        handoff = self.stack / "scratch" / track / "LAND-HANDOFF.md"
        row = json.loads(entry)
        require(row["track"] == track and row["handoff"] == str(handoff),
                f"{track}: invalid receipt")
        text = handoff.read_bytes()
        require(text.strip(), f"{track}: missing handoff")
        raw = (self.queue.parent / "status" / path.name).read_bytes()
        status = json.loads(raw)
        refs = status["commits"]
        require(status["track"] == track and isinstance(refs, list) and refs, f"{track}: missing member revisions")
        revisions = {}
        for ref in refs:
            repo, value = ref.split("@")
            require(name(repo) not in revisions and re.fullmatch("[0-9a-f]{7,40}", value), f"{track}: bad revision")
            if previous and status["status"] != "landed":
                revisions[repo] = previous["sources"][repo]
            else:
                revisions[repo] = git(self.root / repo, "rev-parse", "--verify", value + "^{commit}")
        landed = status["status"] == "landed"
        if landed:
            require(previous and batch and batch.get("pins") and batch == self.active[0]
                    and not self.state.get("release"),
                    f"{track}: out-of-order landing")
            targets = batch["pins"]["parent"]
            require(revisions.keys() == previous["sources"].keys() and
                    all(targets[k] == v for k, v in revisions.items()), f"{track}: wrong landed receipt")
            revisions = previous["sources"]
        else:
            require(status["status"] == "queued" and path.parent.name != "done", f"{track}: expected queued receipt")
        actual = dict(track=track, receipt=digest(entry), handoff=digest(text), sources=revisions,
                      queued=previous["queued"] if landed else digest(raw))
        require(not previous or previous == actual, f"{track}: changed receipt, handoff or member revision")
        return actual

    def inspect(self):
        """Only the current intent may span queued and claimed. Support partial receipt reconciliation."""
        seen = set()
        releasing = False
        for batch in self.active:
            releasing |= batch["name"] == self.state.get("release")
            for member in batch["members"]:
                track = name(member["track"])
                require(track not in seen, f"{track}: duplicate membership")
                seen.add(track)
                paths = [self.queue / folder / (track + ".json") for folder in ("", "claimed", "done", "failed")]
                places = [i for i, path in enumerate(paths) if path.exists()]
                allowed = [1]
                if releasing or batch["stage"] == "reserving":
                    allowed.append(0)
                elif batch == self.active[0] and batch["stage"] == "frozen":
                    allowed.append(2)
                require(len(places) == 1 and places[0] in allowed, f"{track}: missing, duplicate or misplaced receipt")
                self.member(paths[places[0]], member, batch)
        unknown = {p.stem for p in self.paths("claimed")} - seen
        require(not unknown, f"unexpected claims {sorted(unknown)}")

    def move(self, batches, release=False):
        """An interruption leaves only this exact set eligible for the remaining moves."""
        src, dest = ("claimed", "") if release else ("", "claimed")
        for batch in batches:
            for member in batch["members"]:
                path = self.queue / src / (member["track"] + ".json")
                if path.exists():
                    path.rename(self.queue / dest / path.name)
        sync(self.queue)
        sync(self.queue / "claimed")

    def verify(self, batch):
        """Check pins and recorded member ancestry against the actual isolated candidate."""
        track = batch["name"]
        frozen = batch["pins"]
        require(pins(self.stack, track) == frozen, f"{track}: changed pins")
        workspace = self.root / ".tracks" / track
        changed = {p.name for p in workspace.iterdir()
                   if p.name not in {"vault", ".tests.yml"} and not p.is_symlink() and (p / ".git").exists()}
        heads = frozen["parent"]
        require(changed == heads.keys(), f"{track}: unexpected candidate worktrees")
        for repo, target in {**heads, **frozen["companions"]}.items():
            checkout = workspace / repo
            if repo in frozen["companions"]:
                require(checkout.is_symlink() and checkout.resolve(strict=True) == (self.root / repo).resolve(strict=True),
                        f"{track}: redirected companion {repo}")
            require(git(checkout, "rev-parse", "HEAD") == target and not git(checkout, "status", "--porcelain"),
                    f"{track}: changed or dirty {repo}")
            if repo in heads:
                require(git(checkout, "branch", "--show-current") == "sc/" + track, f"{track}: wrong branch")
                git(checkout, "merge-base", "--is-ancestor", frozen["receiving"][repo], target)
        for member in batch["members"]:
            for repo, rev in member["sources"].items():
                git(workspace / repo, "merge-base", "--is-ancestor", rev, heads[repo])

    def receiving(self, batch):
        """Classify exact receivers, including crashes after any subset of fast-forwards."""
        pending = []
        for repo, target in batch["pins"]["parent"].items():
            current = git(self.root / repo, "rev-parse", "refs/heads/sidecar")
            if current != target:
                require(current == batch["pins"]["receiving"][repo], f"{repo}: receiving drift")
                pending.append(repo)
        return sorted(pending)

    def reserve(self, args, found):
        """Allocate only at the tail. Replaying an existing pair cannot expand its membership."""
        track = args.chain
        if found:
            require(found["parent"] == args.parent, "different parent")
            if found["stage"] == "frozen":
                self.verify(found)
            batch = found
        else:
            tail = self.active[-1] if self.active else None
            require((tail is None and not args.parent) or
                    (tail and tail["name"] == args.parent and tail["stage"] == "frozen"),
                    "parent must be the frozen tail")
            rows = self.paths("")[:args.max]
            if not rows:
                return None
            members = [self.member(p) for p in rows]
            batch = dict(name=track, parent=args.parent, stage="reserving", members=members,
                         inherited=tail["pins"]["parent"] if tail else {})
            self.active.append(batch)
            self.inspect()
            self.save()
        if batch["stage"] == "reserving":
            self.move([batch])
            batch["stage"] = "claimed"
            self.save()
        return batch

    def freeze(self, track, found):
        """Adopt a complete ordinary claim or freeze an explicitly reserved batch."""
        if not found:
            require(not self.active, "active batch already owns the claim")
            rows = self.paths("claimed")
            require(1 <= len(rows) <= 30, "expected between 1 and 30 claimed members")
            found = dict(name=track, parent=None, stage="claimed", members=[self.member(p) for p in rows])
            self.active.append(found)
            self.inspect()
        require(found["stage"] != "reserving", "resume the original claim first")
        if found["stage"] == "frozen":
            self.verify(found)
            return found
        frozen = pins(self.stack, track)
        receiving = frozen["receiving"]
        prior = found.get("inherited", {})
        require(prior.items() <= receiving.items(), "missing or changed inherited receiving head")
        for repo, base in receiving.items():
            if repo not in prior or found == self.active[0]:
                require(git(self.root / repo, "rev-parse", "refs/heads/sidecar") == base,
                        f"{repo}: receiving drift")
        found.update(stage="frozen", pins=frozen)
        self.verify(found)
        self.save()
        return found

    def invalidate(self, found):
        """Preserve the old evidence and release only a provably unlanded suffix, oldest first."""
        start = self.active.index(found)
        suffix = self.active[start:]
        for batch in suffix:
            for member in batch["members"]:
                path = self.queue.parent / "status" / (member["track"] + ".json")
                require(digest(path.read_bytes()) == member["queued"], "member already landed")
            for repo, target in batch.get("pins", {}).get("parent", {}).items():
                require(not (self.stack / "locks" / repo).exists(), f"{repo}: active repository lock")
                if target == batch["pins"]["receiving"][repo]:
                    continue
                status = subprocess.run(["git", "-C", self.root / repo, "merge-base", "--is-ancestor",
                                         target, "refs/heads/sidecar"], capture_output=True)
                require(status.returncode == 1, f"{repo}: already landed or unknown")
        self.state["release"] = found["name"]
        self.save()
        self.move(suffix, release=True)
        for batch in suffix:
            self.state["retired"][batch["name"]] = "invalidated"
        if start == 0:
            self.state.pop("delivery", None)
        del self.active[start:]
        del self.state["release"]
        self.save()
        return {"released": [member["track"] for batch in suffix for member in batch["members"]]}

    def guard(self, found, args):
        """Refuse out-of-order landing and keep the repository lock set tied to the exact digest."""
        require(found == self.active[0], "only the oldest batch can land")
        require(found["stage"] == "frozen", "freeze the candidate first")
        refs = found["pins"]
        if args.lock_list or args.targets or args.landed:
            require(os.environ.get("FM1_QUALIFIED") == digest(encoded(found)),
                    "missing or stale FM1_QUALIFIED digest")
            locks = sorted(refs["parent"].keys() | refs["companions"].keys())
            if args.lock_list:
                return " ".join(locks)
            for repo in locks:
                pid = (self.stack / "locks" / repo / "pid").read_text().strip()
                require(pid == str(args.targets or args.landed), f"{repo}: missing repository lock")
        self.verify(found)
        pending = self.receiving(found)
        if args.targets:
            return "\n".join(f"{repo} {target}" for repo, target in refs["parent"].items())
        if args.landed or args.finish:
            require(not pending, f"incomplete fast-forward {pending}")
        if args.landed:
            self.state["delivery"] = digest(encoded(found))
            self.save()
        if args.finish:
            for member in found["members"]:
                require((self.queue / "done" / (member["track"] + ".json")).exists(),
                        "reconcile every landed receipt first")
            require(self.state.get("delivery") == digest(encoded(found)), "missing guarded delivery")
            del self.state["delivery"]
            self.active.pop(0)
            self.state["retired"][found["name"]] = "finished"
            self.save()
        return dict(batch=found["name"], digest=digest(encoded(found)), pending=pending)


def dispatch(stack, args):
    """Use the unchanged classic path when no ordered batch is active."""
    chain = Chain(stack)
    track = args.chain
    if not track:
        require(not chain.active, "active ordered claims, resume the named batch")
        return None
    retired = chain.state["retired"].get(track)
    if retired:
        require((args.finish and retired == "finished") or (args.invalidate and retired == "invalidated"),
                "retired batch name")
        return dict(batch=track, status=retired)
    if args.lock_list and not chain.active:
        require(not os.environ.get("FM1_QUALIFIED"), "no active ordered batch")
        return ""
    if chain.state.get("release"):
        require(chain.state["release"] == args.invalidate, "resume the outstanding invalidation")
    found = next((row for row in chain.active if row["name"] == track), None)
    if not (args.freeze and not chain.active):
        chain.inspect()
    if args.freeze or args.batch or args.child:
        for ancestor in chain.active:
            if ancestor["name"] == track:
                break
            if ancestor["stage"] == "frozen":
                chain.verify(ancestor)
        if chain.active and chain.active[0]["stage"] == "frozen":
            chain.receiving(chain.active[0])
    if args.freeze:
        batch = chain.freeze(track, found)
    elif args.batch or args.child:
        batch = chain.reserve(args, found)
        if not batch:
            return dict(batch=track, tracks=[], complete=False)
    else:
        require(found, "unknown batch")
        if args.invalidate:
            return chain.invalidate(found)
        return chain.guard(found, args)
    return dict(batch=track, parent=batch["parent"], tracks=[m["track"] for m in batch["members"]],
                stage=batch["stage"], digest=digest(encoded(batch)))
