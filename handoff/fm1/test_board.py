"""Exercise dispatch, receipt checks and overlapping writers with isolated state."""
from contextlib import redirect_stdout
import io
import json
import runpy
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

directory = Path(__file__).resolve().parent
board = runpy.run_path(str(directory / "board-progress"))["Board"]
record = runpy.run_path(str(directory / "done"))["record"]


class BoardTest(unittest.TestCase):
    """The fixtures never share state with a running lane."""

    def setUp(self):
        """Create two lanes with a moved item and a partly delivered group."""
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.lanes = self.root / ".stack/scratch/lanes/fm1/lanes"
        self.state = self.root / ".stack/state/fm1"
        self.status = self.state / "status"
        self.lanes.mkdir(parents=True)
        self.lane("01-old", [dict(track="move", note="Moved to lane 02")])
        self.lane("02-active", [
            dict(track="head", kind="component", tracks=["head", "child"]),
            dict(track="move", kind="inventory", waitFor=["child"]),
            dict(track="hold", kind="special"),
        ])
        record(self.status, "head", "verified", "same tree")
        record(self.status, "hold", "deferred", "owner decision")

    def lane(self, lid, items):
        """Write a lane using the live board schema."""
        (self.lanes / (lid + ".json")).write_text(json.dumps(dict(id=lid, items=items)))

    def dispatch(self, *options):
        """Run the same selector the coordinator uses on a fresh receipt snapshot."""
        return subprocess.check_output([str(directory / "board-progress"), "--root",
                                        str(self.root), *options], text=True)

    def test_codex_assignments(self):
        """Hand off only current, ready members under the requested Codex profile."""
        [first] = json.loads(self.dispatch("--codex"))
        self.assertEqual(first["task_name"], "fm1_02_active")
        self.assertEqual(first["model"], "gpt-6.3-astra")
        self.assertEqual(first["reasoning_effort"], "xhigh")
        self.assertEqual(first["fork_turns"], "none")
        for phrase in ("02-active", "child", "BRIEF.md", "LANES.md", "connect/CODESTYLE.md",
                       "Objective", "Deliverables", "Acceptance", "--verify"):
            self.assertIn(phrase, first["message"])
        self.assertNotIn("01-old", first["message"])
        self.assertEqual(json.loads(self.dispatch("--codex", "--lane", "01-old")), [])
        record(self.status, "child", "queued", "handoff")
        self.assertEqual(json.loads(self.dispatch("--codex")), [])
        record(self.status, "child", "verified", "present")
        [next_task] = json.loads(self.dispatch("--codex", "--lane", "02-active"))
        self.assertIn("move", next_task["message"])

    def test_legacy_launch_inherits_model(self):
        """The legacy lane entry point keeps its existing arguments."""
        [launch] = [json.loads(line.split(": ", 1)[1])
                    for line in self.dispatch("--launch").splitlines() if "open items)" in line]
        self.assertNotIn("model", launch)
        self.assertEqual(launch["effort"], "xhigh")
        self.assertEqual(launch["lane"], "02-active")

    def test_codex_special_roles(self):
        """Merges and acceptance use Sol, while folds and repairs use Astra."""
        operations = ("lander", "server", "android", "verifier", "acceptance")
        for role in (*operations, "fold", "tip-0640", "tip-0710", "tip-1200"):
            [task] = json.loads(self.dispatch("--codex", "--role", role))
            profile = ("gpt-6.2-sol", "low") if role in operations else ("gpt-6.3-astra", "xhigh")
            self.assertEqual((task["model"], task["reasoning_effort"]), profile, role)
            self.assertIn("BRIEF.md", task["message"])
            self.assertIn("LANES.md", task["message"])
            self.assertIn("connect/CODESTYLE.md", task["message"])
            if role not in ("verifier", "acceptance"):
                self.assertIn("workflows/", task["message"])
            self.assertIn("independent", task["message"])
            self.assertIn("triage", task["message"])
            self.assertIn("conflicts", task["message"])

    def test_codex_delivery_and_mixed_lane(self):
        """Only ready source work needs a writer, and a lane still has one assignment."""
        for kind in ("land", "queued", "split-verify"):
            self.lane("02-active", [dict(track="child", kind=kind),
                                    dict(track="move", kind="component", waitFor=["child"])])
            [operation] = json.loads(self.dispatch("--codex", "--lane", "02-active"))
            self.assertEqual((operation["model"], operation["reasoning_effort"]), ("gpt-6.2-sol", "low"))
            self.assertNotIn("Implement ready code", operation["message"])
            self.assertNotIn("Queue eligible", operation["message"])
            [legacy] = [json.loads(line.split(": ", 1)[1])
                        for line in self.dispatch("--launch").splitlines() if "open items)" in line]
            self.assertEqual(legacy["effort"], "low")
            self.lane("02-active", [dict(track="child", kind=kind), dict(track="move", kind="component")])
            [mixed] = json.loads(self.dispatch("--codex"))
            self.assertEqual((mixed["model"], mixed["reasoning_effort"]), ("gpt-6.3-astra", "xhigh"))
            self.assertIn("move", mixed["message"])
            self.assertIn("Sol handoff: child", mixed["message"])

    def test_reporting_in_every_assignment(self):
        """Every Codex role keeps private evidence and relays material changes."""
        for role in ("", *runpy.run_path(str(directory / "board-progress"))["ROLES"]):
            options = ["--role", role] if role else []
            [task] = json.loads(self.dispatch("--codex", *options))
            for phrase in ("long interruptible waits", "changed blockers", "full evidence on disk",
                           "--json --verification", "Resume verification", "actual assignments"):
                self.assertIn(phrase, task["message"])

    def test_codex_schedule(self):
        """All assignments allow independent tests in parallel and preserve resource safeguards."""
        fixed_limit = r"\b(?:20[- ](?:active )?lanes?|normal or reduced schedule|root profiles sequential)\b"
        roles = runpy.run_path(str(directory / "board-progress"))["ROLES"]
        for role in ("", *roles):
            options = ["--role", role] if role else []
            [task] = json.loads(self.dispatch("--codex", *options))
            message = task["message"]
            self.assertNotRegex(message, fixed_limit, msg=role or "lane")
            for phrase in ("FINALIZE2 §9", "QD-2254", "QD-2259", "independent checks, profiles, trials and groups concurrently",
                           "without separate routine pre-admission review", "heavy-slot", "compile limits",
                           "never relaunch an existing job"):
                self.assertIn(phrase, message, msg=role or "lane")
        for guide, prefix in (("README.md", "1. Check current workers"), ("LANES.md", "- Full landcheck applies")):
            lines = (directory / guide).read_text().splitlines()
            schedule = next((line for line in lines if line.startswith(prefix)), "")
            self.assertIn("FINALIZE2 §9", schedule, msg=guide)
            self.assertIn("QD-2254", schedule, msg=guide)
            self.assertIn("QD-2259", schedule, msg=guide)
            self.assertIn("concurrently", schedule, msg=guide)
            self.assertNotRegex(schedule, fixed_limit, msg=guide)

    def test_scoped_assignment(self):
        """Every generated assignment preserves the protected search boundary."""
        for role in ("", *runpy.run_path(str(directory / "board-progress"))["ROLES"]):
            [task] = json.loads(self.dispatch("--codex", *(["--role", role] if role else [])))
            for phrase in ("explicit nonempty scoped paths", "resolved aliases", "no cwd fallback"):
                self.assertIn(phrase, task["message"])

    def test_installation_includes_legacy_aliases(self):
        """A stale alias or a lost executable bit must fail the installation check."""
        check = runpy.run_path(str(directory / "check_workflows.py"))
        files = check["manifest"]()
        stack = self.root / ".stack"
        for relative, expected in files.items():
            (stack / relative).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(expected, stack / relative)
        self.assertEqual(list(check["discrepancies"](stack, files)), [])
        fm = self.lanes.parent
        (fm / "fm1-lane.js").write_text("retired")
        (fm / "fm1-lane-v2.js").unlink()
        (fm / "workflows/unreviewed.js").write_text("")
        (fm / "board-progress").chmod(0o600)
        errors = list(check["discrepancies"](stack, files))
        self.assertCountEqual([e.split("/")[-1] for e in errors],
                              ["fm1-lane.js", "fm1-lane-v2.js", "unreviewed.js", "board-progress"])

    def test_pipeline_is_a_partition(self):
        """A saved revision cannot advance the completed count or hide a wait."""
        record(self.status, "child", "committed-not-landed", "checking", "example@1234567")
        record(self.status, "move", "waiting", "child first", "example@abcdef0")
        result = json.loads(subprocess.check_output(
            [str(directory / "board-progress"), "--root", str(self.root), "--json", "--pipeline"]))
        self.assertEqual(result["remaining"], 3)
        self.assertEqual(result["done"], 1)
        groups = result["pipeline"]
        self.assertEqual(groups["committed"], ["child"])
        self.assertEqual(groups["waiting_with_commits"], ["move"])
        self.assertEqual(groups["held"], ["hold"])
        self.assertCountEqual(sum(groups.values(), []), ["child", "move", "hold"])

    def test_pipeline_requires_queue_evidence(self):
        """A missing handoff or lost receipt is a recovery item, even after a status write."""
        record(self.status, "child", "queued", "recorded only")
        queue = self.state / "landq"
        queue.mkdir()
        self.assertEqual(board(self.root).pipeline()["incomplete_receipt"], ["child"])
        (queue / "child.json").write_text('{"track":"child"}')
        self.assertEqual(board(self.root).pipeline()["incomplete_receipt"], ["child"])
        handoff = self.root / ".stack/scratch/child/LAND-HANDOFF.md"
        handoff.parent.mkdir()
        handoff.write_text("Checked commits")
        self.assertEqual(board(self.root).pipeline()["queued"], ["child"])
        (queue / "claimed").mkdir()
        (queue / "child.json").rename(queue / "claimed/child.json")
        self.assertEqual(board(self.root).pipeline()["claimed"], ["child"])

    def test_pipeline_does_not_assume_a_commit(self):
        """A missing revision at handoff needs follow-up."""
        record(self.status, "child", "committed-not-landed", "unconfirmed")
        snapshot = board(self.root)
        self.assertEqual(snapshot.pipeline()["incomplete_receipt"], ["child"])
        self.assertEqual(snapshot.pipeline()["other"], ["move"])

    def test_close_count_requires_a_handoff_and_unique_queue_location(self):
        """Keep work in integration visible without claiming it has landed."""
        for stage, track in [("claimed", "child"), ("", "move")]:
            directory_path = self.state / "landq" / stage
            directory_path.mkdir(parents=True, exist_ok=True)
            (directory_path / (track + ".json")).write_text(json.dumps(dict(track=track)))
            handoff = self.root / ".stack/scratch" / track / "LAND-HANDOFF.md"
            handoff.parent.mkdir()
            handoff.write_text("Verified candidate")
        command = [str(directory / "board-progress"), "--root", str(self.root), "--pipeline"]

        def check(count):
            """Check numeric and human-facing readings of the same queue."""
            data = json.loads(subprocess.check_output(command + ["--json"]))
            self.assertEqual(data["close"], count)
            self.assertEqual((data["done"], data["remaining"]), (1, 3))
            bar = subprocess.check_output(command + ["--bar"], text=True).splitlines()[0]
            self.assertIn(f"{count} close to landing", bar)

        check(2)
        handoff.write_text(" ")
        check(1)
        (self.state / "landq/child.json").write_text('{"track":"child"}')
        check(0)
        self.assertCountEqual(board(self.root).pipeline()["incomplete_receipt"], ["child", "move"])

    def test_group_and_moved_item(self):
        """A finished first member cannot hide its open sibling or schedule a second writer."""
        snapshot = board(self.root)
        self.assertEqual((snapshot.done, snapshot.total), (1, 4))
        self.assertEqual(snapshot.work("01-old"), [])
        work = snapshot.work("02-active")
        self.assertEqual([item["tracks"] for item in work], [["child"], ["move"]])
        self.assertEqual(work[1]["waitFor"], ["child"])

    def test_queued_member_blocks_dependents(self):
        """A queue file is authoritative even before done writes the queued status."""
        queue = self.state / "landq"
        queue.mkdir()
        (queue / "child.json").write_text('{"track":"child"}')
        snapshot = board(self.root)
        self.assertEqual(snapshot.work("02-active")[0]["waitFor"], ["child"])
        with self.assertRaisesRegex(ValueError, "handoff"):
            snapshot.verify("child")
        handoff = self.root / ".stack/scratch/child/LAND-HANDOFF.md"
        handoff.parent.mkdir()
        handoff.write_text("Checks and commits")
        self.assertEqual(snapshot.verify("child"), "queued")
        (queue / "claimed").mkdir()
        (queue / "child.json").rename(queue / "claimed/child.json")
        self.assertEqual(board(self.root).verify("child"), "claimed")

    def test_late_status_cannot_reverse_landing(self):
        """The lander can finish between land-enqueue and done queued."""
        record(self.status, "child", "waiting", "earlier")
        record(self.status, "child", "landed", "batch", "example@1234567")
        record(self.status, "child", "queued", "late")
        snapshot = board(self.root)
        self.assertEqual(snapshot.status("child"), "landed")
        self.assertEqual(len(snapshot.records["child"]["history"]), 2)
        self.assertEqual(snapshot.work("02-active")[0]["waitFor"], [])
        with self.assertRaisesRegex(ValueError, "not on sidecar"):
            snapshot.verify("child")

    def test_commit_in_another_branch_is_unverified(self):
        """Reject a real revision until its receiving branch contains it."""
        repo = self.root / "example"

        def git(*args):
            return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()

        repo.mkdir()
        git("init", "-q", "-b", "sidecar")
        for branch in ("sidecar", "candidate"):
            if branch == "candidate":
                git("switch", "-q", "-c", branch)
            git("-c", "user.name=Fixture", "-c", "user.email=fixture@unit.example",
                "commit", "-qm", branch, "--allow-empty")
        rev = git("rev-parse", "HEAD")
        record(self.status, "child", "landed", "claimed", "example@" + rev)
        snapshot = board(self.root)
        with self.assertRaises(ValueError):
            snapshot.verify("child")
        git("switch", "-q", "sidecar")
        git("merge", "-q", "--ff-only", rev)
        self.assertEqual(snapshot.verify("child"), "landed")

    def test_batch_manifest_checks_every_revision(self):
        """Older batches list multiple repo heads in one receipt field."""
        repo = self.root / "example"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", "-b", "sidecar", str(repo)], check=True)
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=Fixture",
                        "-c", "user.email=fixture@unit.example", "commit", "-qm",
                        "receipt", "--allow-empty"], check=True)
        rev = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        ref = "example@" + rev
        record(self.status, "child", "landed", "batch", ref + " " + ref)
        self.assertEqual(board(self.root).verify("child"), "landed")
        record(self.status, "move", "landed", "batch", ref + " other@1234567")
        result = board(self.root).audit()
        self.assertEqual(result["ancestry"], ["child"])
        self.assertEqual(result["notes"], ["head"])
        self.assertIn("other@1234567", result["errors"]["move"])

    def test_blank_or_unrecorded_revision(self):
        """Distinguish a non-code outcome from a malformed revision."""
        record(self.status, "child", "landed", "stack change")
        record(self.status, "move", "landed", "no proof", "   ")
        result = board(self.root).audit()
        self.assertEqual(result["notes"], ["head", "child"])
        self.assertIn("move", result["errors"])
        with self.assertRaisesRegex(ValueError, "missing evidence"):
            board(self.root).verify("child")

    def test_corrupt_status_is_not_new_work(self):
        """Surface damaged evidence rather than dispatch a duplicate writer."""
        (self.status / "child.json").write_text("{")
        with self.assertRaises(ValueError):
            board(self.root)

    def project(self, track, path="source.go", text="package work\n"):
        """Give one member its own first-parent change on a real private branch."""
        repo = self.root / "sample"
        repo.mkdir()
        args = ["git", "-C", str(repo), "-c", "user.name=Fixture", "-c", "user.email=test@unit.example"]

        def git(*argv):
            return subprocess.check_output([*args, *argv], text=True).strip()

        git("init", "-q", "-b", "sidecar")
        git("commit", "-qm", "start", "--allow-empty")
        git("checkout", "-qb", "sc/" + track)
        (repo / path).write_text(text)
        git("add", path)
        git("commit", "-qm", "work")
        return git, git("rev-parse", "HEAD")

    def local_receipt(self, direct=False):
        """Simulate one real fast-forward and preserve the original backup and local receipt."""
        import hashlib

        def write(path, value):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(value if isinstance(value, str) else json.dumps(value))
            return hashlib.sha256(path.read_bytes()).hexdigest()

        git, head = self.project("child")
        before = git("rev-parse", "sidecar")
        git("switch", "-q", "sidecar")
        git("merge", "--ff-only", head)
        scope = "extra" if direct else "land-batch-1"
        members = ["extra"] if direct else ["child", "extra"]
        directory = self.root / ".stack/scratch" / scope / "verification-QD2204"
        archive = {}
        for stage, rev in (("before", before), ("after", head)):
            ref = f"refs/fm1/qd2204/{scope}/{stage}"
            git("update-ref", ref, rev)
            archive[stage] = dict(ref=ref, revision=rev, tree=git("rev-parse", rev + "^{tree}"))
        backups = write(directory / "backups.json", {"sample": archive})
        targets = {"sample": head}
        pending = dict(decision="QD-2204", local_only=True, track=scope, targets=targets,
                       backups_sha256=backups, verified=False, pending="both profiles")
        if not direct:
            pending["members"] = members
        receipt = write(directory / "pending.json", pending)
        log = write(directory / "track-land.log" if direct else directory.parent / "land-1.log",
                    "track-land exit=0\n")
        landing = dict(local=True, track=scope, targets=targets, receipt=receipt, verified=False, log=log)
        if not direct:
            landing["members"] = members
        landed = write(directory / "landed.json", landing)
        for member in members:
            record(self.status, member, "landed", "QD-2204 verification pending", "sample@" + head)
        review = dict(track=scope, verified=True, receipt=receipt, landing=landed, members=members,
                      targets=targets, coverage="all individual, combined and final checks reviewed",
                      full="two", attempts={})
        return directory, review, write, git

    def test_idle_lane_recovers_only_its_pending_members(self):
        """A moved member still needs review when every item has left the delivery list."""
        record(self.status, "move", "verified", "same tree")
        folder, review, write, _ = self.local_receipt()
        self.lane("01-old", [dict(track="child", note="Moved to lane 02")])
        self.lane("02-active", [dict(track="head", kind="component", tracks=["head", "child"])])
        query = ("--lane", "02-active")
        self.assertNotIn("02-active", self.dispatch("--ready"))
        [task] = json.loads(self.dispatch("--codex"))
        self.assertEqual(json.loads(self.dispatch("--lane", "01-old"))["verification"], [])
        self.assertEqual(task["task_name"], "fm1_02_active")
        self.assertEqual((task["model"], task["reasoning_effort"]), ("gpt-6.2-sol", "low"))
        self.assertIn("child (land-batch-1)", task["message"])
        self.assertNotIn("Queue eligible", task["message"])
        self.assertNotIn("extra", task["message"])
        snapshot = json.loads(self.dispatch(*query))
        self.assertEqual(snapshot["items"], [])
        [entry] = snapshot["verification"]
        self.assertEqual((entry["track"], entry["receipt"]), ("child", "land-batch-1"))
        self.assertEqual(snapshot, json.loads(self.dispatch(*query)))
        # An empty attempt is still unresolved. Only a real change should wake a new review.
        attempt = folder / "attempts/two"
        attempt.mkdir(parents=True)
        pending = json.loads(self.dispatch(*query))
        self.assertNotEqual(pending["verification"], snapshot["verification"])
        self.assertEqual(pending["cursor"], snapshot["cursor"])
        review["attempts"]["two"] = dict(
            result=write(attempt / "result.json", dict(state="finished", exit=0)),
            log=write(attempt / "output.log", "passed"))
        self.assertNotEqual(json.loads(self.dispatch(*query))["verification"], pending["verification"])
        write(folder / "accepted.json", review)
        self.assertEqual(json.loads(self.dispatch(*query))["verification"], [])
        self.assertEqual(json.loads(self.dispatch("--codex")), [])
        write(attempt / "output.log", "changed")
        self.assertIn("land-batch-1", board(self.root).verification()["reconcile"])
        self.assertEqual(json.loads(self.dispatch("--codex")), [])

    def test_verification_ancestry_can_unblock_source(self):
        folder, review, write, git = self.local_receipt()
        snapshot = json.loads(self.dispatch("--json", "--verification"))
        self.assertEqual((snapshot["done"], snapshot["remaining"]), (2, 2))
        self.assertEqual(snapshot["verification"]["pending"], ["child"])
        self.assertEqual(snapshot["verification"]["supplemental"], ["extra"])
        self.assertIn("move", self.dispatch("--ready"))
        [mixed] = json.loads(self.dispatch("--codex"))
        self.assertEqual((mixed["model"], mixed["reasoning_effort"]), ("gpt-6.3-astra", "xhigh"))
        self.assertIn("Sol handoff: child (land-batch-1)", mixed["message"])
        self.assertIn("Never reland", mixed["message"])
        self.assertIn("1 board, 1 supplemental", self.dispatch("--bar", "--verification"))
        self.assertEqual(self.dispatch("--verify", "child").strip(), "child landed")
        self.assertEqual(self.dispatch("--ready"), self.dispatch("--ready", "--verification"))
        git("commit", "-qm", "later delivery", "--allow-empty")
        self.assertEqual(board(self.root).verification()["pending"], ["child"])

    def test_verification_direct_and_partial(self):
        folder, review, write, git = self.local_receipt(True)
        data = board(self.root).verification()
        self.assertEqual(data["pending"], [])
        self.assertEqual(data["supplemental"], ["extra"])
        (folder / "landed.json").rename(folder / "preserved")
        data = board(self.root).verification()
        self.assertIn("extra", data["reconcile"])
        self.assertEqual(data["accepted"], [])

    def test_verification_stale_or_incomplete_fails_closed(self):
        folder, review, write, git = self.local_receipt()
        write(folder / "accepted.json", review)
        self.assertIn("land-batch-1", board(self.root).verification()["reconcile"])
        write(folder / "accepted.json", dict(review, targets={"sample": "1"*40}))
        self.assertEqual(board(self.root).verification()["pending"], ["child"])
        git("update-ref", "refs/fm1/qd2204/land-batch-1/after", git("rev-parse", "HEAD^"))
        self.assertIn("land-batch-1", board(self.root).verification()["reconcile"])
        self.assertEqual(board(self.root).verification()["accepted"], [])

    def test_verification_missing_receipt_keeps_local_members_pending(self):
        folder, review, write, git = self.local_receipt()
        for case in ["empty", "missing"]:
            if case == "empty":
                write(folder / "pending.json", {})
            else:
                folder.rename(folder.with_name("preserved"))
            data = board(self.root).verification()
            self.assertEqual(data["pending"], ["child"])
            self.assertEqual(data["supplemental"], ["extra"])
            self.assertEqual(data["accepted"], [])
            self.assertIn("child", data["reconcile"])
            self.assertIn("extra", data["reconcile"])

    def test_verification_legacy_and_commit_dependencies(self):
        """A legacy verified result needs its evidence. A commit only proves ancestry."""
        item = dict(track="move", kind="inventory", waitFor=["head"], acceptanceWaitFor=["head"])
        self.lane("02-active", [dict(track="head", kind="component", tracks=["head", "child"]), item])
        self.assertEqual(board(self.root).work("02-active")[-1]["waitFor"], [])
        record(self.status, "head", "verified", "missing pin", "sample@" + "7"*40)
        self.assertEqual(board(self.root).work("02-active")[-1]["waitFor"], ["head"])
        item["acceptanceWaitFor"] = item["waitFor"] = ["commit:sample:" + "7"*40]
        self.lane("02-active", [item])
        with self.assertRaisesRegex(ValueError, "track names"):
            board(self.root)

    def test_verification_duplicate_history(self):
        """An overlapping receipt invalidates the group even when both include real pins."""
        folder, review, write, git = self.local_receipt()
        attempt = folder / "attempts/two"
        review["attempts"]["two"] = dict(
            result=write(attempt / "result.json", dict(state="finished", exit=0)),
            log=write(attempt / "output.log", "full review"))
        write(folder / "accepted.json", review)
        other = folder.parents[1] / "land-batch-2" / folder.name
        pending = json.loads((folder / "pending.json").read_text())
        write(other / "pending.json", dict(pending, track="land-batch-2", members=["child"]))
        data = board(self.root).verification()
        self.assertEqual(data["accepted"], [])
        self.assertEqual(data["pending"], ["child"])
        self.assertEqual(data["supplemental"], ["extra"])
        self.assertIn("land-batch-1", data["reconcile"])
        self.assertIn("land-batch-2", data["reconcile"])

    def test_verification_read_only_review(self):
        """Draft reviewed evidence without granting acceptance or dropping a failed attempt."""
        folder, review, write, git = self.local_receipt()
        for key, code in (("one", 1), ("two", 0)):
            step = folder / "attempts" / key
            review["attempts"][key] = dict(result=write(step / "result.json", dict(state="finished", exit=code)),
                                            log=write(step / "output.log", "failed" if code else "checked all"))
        args = ("land-batch-1", "two", review["coverage"])
        self.assertEqual(json.loads(self.dispatch("--draft-acceptance", *args)), review)
        self.assertFalse((folder / "accepted.json").exists())
        self.assertEqual(board(self.root).verification()["accepted"], [])
        with self.assertRaises(ValueError):
            board(self.root).verification(("land-batch-1", "one", "wrong attempt"))
        for raw in ['{"state":"finished","exit":1,"exit":0}', '{"state":"running"}', '{"state":"finished","exit":false}']:
            review["attempts"]["one"]["result"] = write(folder / "attempts/one/result.json", raw)
            write(folder / "accepted.json", review)
            self.assertEqual(board(self.root).verification()["accepted"], [])

    def test_failed_launch_survives_successful_recovery(self):
        """A launch error is a real attempt, never a passing check or an indefinite hold."""
        folder, review, write, _ = self.local_receipt()
        failure = folder / "attempts/one"
        failed = dict(state="launch-failed", exit=127)
        write(failure / "result.json", failed)
        write(failure / "output.log", "executable not found")
        batch = review["track"]
        snapshot = board(self.root).verification()
        self.assertEqual(snapshot["reconcile"], {})
        self.assertEqual(snapshot["attempts"][batch]["other"], ["one"])
        self.assertEqual(snapshot["attempts"][batch]["successful"], [])
        self.assertEqual(board(self.root).lane_checks("02-active")[0]["receipt"], batch)
        replacement = folder / "attempts/two"
        write(replacement / "result.json", dict(state="finished", exit=0))
        write(replacement / "output.log", "all checks passed")
        with self.assertRaises(ValueError):
            board(self.root).verification((batch, "one", "wrong attempt"))
        proof = board(self.root).verification((batch, "two", review["coverage"]))
        self.assertEqual(sorted(proof["attempts"]), ["one", "two"])
        write(folder / "accepted.json", proof)
        self.assertEqual(board(self.root).verification()["accepted"], ["child", "extra"])
        for code in (0, False, 1, None):
            write(failure / "result.json", dict(failed, exit=code))
            self.assertEqual(board(self.root).verification()["accepted"], [])
            with self.assertRaises(ValueError):
                board(self.root).verification((batch, "one", "launch failure"))

    def test_incomplete_active_command_needs_reconciliation(self):
        """An orphaned command may outlive another successful check on the same candidate."""
        folder, review, write, _ = self.local_receipt()
        step = folder / "attempts/one"
        full = folder / "attempts/two"
        active = dict(state="incomplete", command_active=True, pid=27, started="fixture")
        review["attempts"]["one"] = dict(result=write(step / "result.json", active),
                                         log=write(step / "output.log", "partial"))
        review["attempts"]["two"] = dict(result=write(full / "result.json", dict(state="finished", exit=0)),
                                         log=write(full / "output.log", "checked all"))
        write(folder / "accepted.json", review)
        self.assertEqual(board(self.root).verification()["accepted"], [])
        (folder / "accepted.json").rename(folder / "rejected.json")
        args = (review["track"], "two", review["coverage"])
        snapshot = board(self.root).verification()
        self.assertEqual(snapshot["pending"], ["child"])
        self.assertEqual(snapshot["attempts"][review["track"]]["unresolved"], ["one"])
        with self.assertRaises(ValueError):
            board(self.root).verification(args)
        inactive = dict(review["attempts"]["one"], command_active=False, evidence="original child and descendants exited")
        for wrong in (dict(result="other"), dict(log="other"), dict(command_active=True),
                      dict(command_active=0), dict(evidence=" ")):
            write(step / "inactive.json", dict(inactive, **wrong))
            with self.assertRaises(ValueError):
                board(self.root).verification(args)
        digest = write(step / "inactive.json", inactive)
        proof = board(self.root).verification(args)
        self.assertEqual(proof["attempts"]["one"], dict(review["attempts"]["one"], inactive=digest))
        write(folder / "accepted.json", proof)
        self.assertEqual(board(self.root).verification()["accepted"], ["child", "extra"])
        write(step / "inactive.json", dict(inactive, evidence="different review"))
        self.assertEqual(board(self.root).verification()["accepted"], [])

    def test_incomplete_command_flags(self):
        """Only a reconciled inactive attempt is eligible as previous evidence."""
        folder, review, write, _ = self.local_receipt()
        args = (review["track"], "two", review["coverage"])
        old = folder / "attempts/one"
        write(old / "output.log", "partial")
        write(folder / "attempts/two/output.log", "checked all")
        write(folder / "attempts/two/result.json", dict(state="finished", exit=0))
        for active in [None, 0, "false", True]:
            write(old / "result.json", dict(state="incomplete", command_active=active))
            with self.assertRaises(ValueError):
                board(self.root).verification(args)
        for fields in ({}, dict(command_active=False)):
            write(old / "result.json", dict(state="incomplete", **fields))
            self.assertIn("one", board(self.root).verification(args)["attempts"])

    def test_verification_explicit_proof_and_failed_attempts(self):
        folder, review, write, git = self.local_receipt()
        path = self.lanes / "02-active.json"
        lane = json.loads(path.read_text())
        lane["items"][1]["acceptanceWaitFor"] = ["child"]
        write(path, lane)
        self.assertNotIn("02-active ready: move", self.dispatch("--ready"))
        for key, code in (("one", 1), ("two", 0)):
            attempt = folder / "attempts" / key
            review["attempts"][key] = dict(
                result=write(attempt / "result.json", dict(state="finished", exit=code)),
                log=write(attempt / "output.log", "fail" if code else "checked all cases"))
        self.assertEqual(board(self.root).verification()["pending"], ["child"])
        write(folder / "accepted.json", dict(review, full="one"))
        self.assertEqual(board(self.root).verification()["accepted"], [])
        write(folder / "accepted.json", review)
        result = board(self.root).verification()
        self.assertEqual(result["accepted"], ["child", "extra"])
        self.assertEqual(result["pending"], [])
        self.assertIn("02-active ready: move", self.dispatch("--ready"))
        write(folder / "attempts/one/output.log", "edited")
        self.assertEqual(board(self.root).verification()["pending"], ["child"])
        self.assertNotIn("02-active ready: move", self.dispatch("--ready"))

    def test_delivery_wait_preserves_usable_projection(self):
        """A real local input releases implementation only. A missing pin never does."""
        git, rev = self.project("child")
        record(self.status, "child", "waiting", "focused checks", "sample@" + rev)
        row = board(self.root).work("02-active")[1]
        self.assertEqual(row["waitFor"], ["child"])
        self.assertEqual(row["implementationWaitFor"], [])
        self.assertIn("implementation only: move", self.dispatch("--ready"))
        [assignment] = json.loads(self.dispatch("--codex"))
        self.assertIn("Implementation only", assignment["message"])
        self.assertIn("move", assignment["message"])
        self.assertIn("child", assignment["message"])
        self.assertFalse(board(self.root).ready("child"))
        record(self.status, "child", "waiting", "stale", "sample@badc0de")
        self.assertEqual(board(self.root).work("02-active")[1]["implementationWaitFor"], ["child"])
        record(self.status, "child", "waiting", "retry", "sample@" + rev)
        git("branch", "-m", "sc/prerequisite")
        self.assertEqual(board(self.root).work("02-active")[1]["implementationWaitFor"], ["child"])

    def test_interface_preserves_holds_and_required_inputs(self):
        """A known interface can support early work without erasing a real hold."""
        self.lane("02-active", [
            dict(track="child", kind="component"),
            dict(track="move", kind="component", waitFor=["child"], implementationWaitFor=[]),
        ])
        self.assertEqual(board(self.root).work("02-active")[1]["implementationWaitFor"], [])
        record(self.status, "child", "blocked", "owner hold")
        row = board(self.root).work("02-active")[0]
        self.assertEqual(row["implementationWaitFor"], ["child"])
        self.assertEqual(json.loads(self.dispatch("--codex")), [])
        self.lane("02-active", [dict(track="move", kind="component", waitFor=["child"],
                                     implementationWaitFor=["other"])])
        with self.assertRaisesRegex(ValueError, "implementationWaitFor"):
            board(self.root).work("02-active")

    def test_implementation_evidence_excludes_procedure_and_prerequisites(self):
        """A queue entry, setup note or fast-forward of another track earns no credit."""
        git, rev = self.project("child", "PREP.md", "planned\n")
        record(self.status, "child", "waiting", "plan", "sample@" + rev)
        git("checkout", "-qb", "sc/move", "sidecar")
        git("merge", "--ff-only", "sc/child")
        git("checkout", "-q", "sc/child")
        (self.root / "sample/worker.go").write_text("package work\n")
        git("add", "worker.go")
        git("commit", "-qm", "implementation")
        git("checkout", "-q", "sc/move")
        git("merge", "--ff-only", "sc/child")
        record(self.status, "move", "queued", "notes", "sample@" + git("rev-parse", "HEAD"))
        view = json.loads(self.dispatch("--json", "--implementation", "--pipeline"))
        self.assertEqual((view["done"], view["remaining"]), (1, 3))
        review = view["implementation"]
        self.assertEqual(list(review["evidence"]), ["child"])
        self.assertEqual(review["evidence"]["child"]["path"], "worker.go")
        self.assertCountEqual(review["missing"], ["move", "hold"])
        self.assertIn("move", self.dispatch("--bar", "--implementation"))
        git("checkout", "-q", "sc/child")
        git("revert", "--no-edit", "HEAD")
        self.assertFalse(json.loads(self.dispatch("--json", "--implementation"))["implementation"]["evidence"])

    def test_fold_receipt_is_not_the_fold(self):
        """Attribute a design fold to the source change even when a newer receipt exists."""
        git, rev = self.project("child", "DESIGN-SECOND-PASS.md", "recorded\n")
        record(self.status, "child", "waiting", "notes only", "sample@" + rev)
        view = json.loads(self.dispatch("--json", "--implementation"))
        self.assertNotIn("child", view["implementation"]["evidence"])
        self.assertEqual(view["lanes"]["02-active"][1]["implementationWaitFor"], ["child"])
        (self.root / "sample/DESIGN.md").write_text("new behavior\n")
        git("add", "DESIGN.md")
        git("commit", "-qm", "apply the fold")
        source = git("rev-parse", "HEAD")
        (self.root / "sample/DESIGN-SECOND-PASS.md").write_text("folded\n")
        git("commit", "-qam", "record the fold")
        result = json.loads(self.dispatch("--json", "--implementation"))
        self.assertEqual(result["implementation"]["evidence"]["child"]["commit"], source)
        self.assertEqual(result["lanes"]["02-active"][1]["implementationWaitFor"], [])

    def test_worktree_and_attributed_artifacts(self):
        """Only material source edits and exact reviewed artifacts count as provisional work."""
        import hashlib
        git, _ = self.project("child", "PREP.md", "pending\n")
        track = self.root / ".tracks/child"
        track.mkdir(parents=True)
        git("checkout", "-q", "sidecar")
        git("worktree", "add", "-q", str(track / "sample"), "sc/child")
        (track / "sample/test.py").write_text("assert True\n")
        scratch = self.root / ".stack/scratch/move"
        scratch.mkdir()
        proof = scratch / "app.jsx"
        proof.write_text("export const Panel = () => <main />\n")
        manifest = self.root / "review.json"
        manifest.write_text(json.dumps({"move": {"path": "app.jsx",
                                                  "sha256": hashlib.sha256(proof.read_bytes()).hexdigest()}}))

        def review():
            return json.loads(self.dispatch("--json", "--implementation", str(manifest)))["implementation"]

        result = review()
        self.assertEqual(result["evidence"]["child"]["source"], "worktree")
        normal = json.loads(self.dispatch("--json"))
        reported = json.loads(self.dispatch("--json", "--implementation", str(manifest)))
        reported.pop("implementation")
        self.assertEqual(normal, reported)
        for flags in ([], ["--implementation", str(manifest)]):
            ready = self.dispatch("--ready", *flags).splitlines()
            self.assertEqual([line for line in ready if line.startswith("02-active ")], ["02-active ready: child"])
        self.assertEqual(board(self.root).work("02-active")[1]["implementationWaitFor"], ["child"])
        self.assertEqual(result["evidence"]["move"]["source"], "reviewed")
        self.assertEqual(result["missing"], ["hold"])
        proof.write_text("changed\n")
        self.assertNotIn("move", review()["evidence"])
        self.assertIn("move", review()["uncertain"])
        proof.rename(scratch / "notes.md")
        manifest.write_text(json.dumps({"move": {"path": "notes.md",
                                                  "sha256": hashlib.sha256(b"changed\n").hexdigest()}}))
        self.assertNotIn("move", review()["evidence"])


    def test_case_insensitive_exclusions(self):
        """Check reserved names before accessing any repository or scratch file."""
        module = runpy.run_path(str(directory / "board-progress"))
        for reserved in ("Vault", "vAuLt", "VAULT"):
            with self.assertRaisesRegex(ValueError, "invalid name"):
                module["name"](reserved)
            path = reserved + "/work.go"
            self.assertEqual(list(module["sources"]([path, "src/" + path, ".TESTS.YML"])), [])
            with self.assertRaisesRegex(ValueError, "unsafe scratch path"):
                module["reviewed"](self.root, "move", dict(path=path))

    def test_projection_does_not_release_a_queue_without_proof(self):
        """A provisional queue needs a live receipt, a handoff and an attributable branch."""
        git, rev = self.project("child")
        record(self.status, "child", "queued", "ready for verification", "sample@" + rev)
        self.assertEqual(json.loads(self.dispatch("--codex")), [])
        queue = self.state / "landq"
        queue.mkdir()
        (queue / "child.json").write_text('{"track":"child"}')
        handoff = self.root / ".stack/scratch/child/LAND-HANDOFF.md"
        handoff.parent.mkdir()
        handoff.write_text("Pinned source and tests")
        [task] = json.loads(self.dispatch("--codex"))
        self.assertIn("Implementation only", task["message"])
        self.assertIn("Do not queue", task["message"])
        self.assertIn("QD-2167", task["message"])
        self.assertIn("coordinator and sole lander", task["message"])
        [lander] = json.loads(self.dispatch("--codex", "--role", "lander"))
        self.assertIn("before claiming", lander["message"])
        self.assertIn("QD-2167", lander["message"])
        for assignment in [task, lander]:
            self.assertIn("QD-2201", assignment["message"])
            self.assertIn("QD-2202", assignment["message"])
            self.assertIn("three consecutive", assignment["message"])
            self.assertIn("before acceptance", assignment["message"])
            self.assertIn("Independent isolated trials and broader groups may overlap", assignment["message"])
            self.assertNotIn("before the full rerun", assignment["message"])
        snapshot = board(self.root)
        self.assertFalse(snapshot.ready("child"))
        self.assertEqual(snapshot.verify("child"), "queued")
        self.lane("02-active", [dict(track="child", kind="component"),
                                dict(track="move", kind="inventory", waitFor=["child"],
                                     implementationWaitFor=["child"])])
        self.assertEqual(json.loads(self.dispatch("--codex")), [])

    def test_reviewed_commit_is_progress_only(self):
        """A manually attributed companion does not change dispatch or the completion count."""
        git, rev = self.project("related")
        manifest = self.root / "review.json"
        manifest.write_text(json.dumps({"child": {"repo": "sample", "commit": rev}}))
        baseline = json.loads(self.dispatch("--json"))
        summary = json.loads(self.dispatch("--json", "--implementation", str(manifest)))
        proof = summary.pop("implementation")
        self.assertEqual(proof["evidence"]["child"]["commit"], rev)
        self.assertEqual(summary, baseline)
        self.assertEqual(summary["lanes"]["02-active"][1]["implementationWaitFor"], ["child"])
        manifest.write_text(json.dumps({"child": {"path": "../foreign.py", "sha256": "0" * 64}}))
        rejected = json.loads(self.dispatch("--json", "--implementation", str(manifest)))
        self.assertIn("child", rejected["implementation"]["uncertain"])

    def test_original_branch_with_no_receipt_can_supply_input(self):
        """A private committed source releases early work. Worktree changes alone do not."""
        git, rev = self.project("child")
        track = self.root / ".tracks/child"
        track.mkdir(parents=True)
        git("checkout", "-q", "sidecar")
        git("worktree", "add", "-q", str(track / "sample"), "sc/child")
        rows = json.loads(self.dispatch("--lane", "02-active"))["items"]
        self.assertEqual(rows[1]["implementationWaitFor"], [])
        self.assertEqual(rows[1]["waitFor"], ["child"])
        self.assertIn(rev, self.dispatch("--json", "--implementation"))

    def test_wait_for_delivery_change(self):
        """An already prepared projection must not wake itself on every board read."""
        definition = self.lanes / "02-active.json"
        lane = json.loads(definition.read_text())
        lane["items"][1]["implementationWaitFor"] = []
        definition.write_text(json.dumps(lane))
        record(self.status, "child", "queued", "awaiting integration")
        query = ["--lane", "02-active"]
        current = json.loads(self.dispatch(*query))
        self.assertEqual(current["items"][0]["implementationWaitFor"], [])
        self.assertEqual(current["items"][0]["waitFor"], ["child"])
        argv = ["board-progress", "--root", str(self.root), *query,
                "--wait-minutes", "9", "--after-lane", current["cursor"]]
        output = io.StringIO()

        def land(seconds):
            self.assertEqual(seconds, 30)
            with redirect_stdout(io.StringIO()):
                record(self.status, "child", "verified", "replayed handoff")

        with patch("sys.argv", argv), patch("time.sleep", side_effect=land) as sleep, redirect_stdout(output):
            runpy.run_path(str(directory / "board-progress"))["main"]()
        sleep.assert_called_once()
        released = json.loads(output.getvalue())
        self.assertNotEqual(current["cursor"], released["cursor"])
        self.assertEqual(released["items"][0]["waitFor"], [])
        self.assertEqual(released, json.loads(self.dispatch(*query)))

    def test_changed_lane_does_not_sleep_on_a_new_blocker(self):
        """Return changed dependencies even if all implementations remain blocked."""
        record(self.status, "child", "blocked", "external")
        query = ["--lane", "02-active"]
        current = json.loads(self.dispatch(*query))
        self.lane("02-active", [dict(track="move", kind="inventory", waitFor=["hold"])])
        argv = ["board-progress", "--root", str(self.root), *query,
                "--wait-minutes", "9", "--after-lane", current["cursor"]]
        output = io.StringIO()
        with patch("sys.argv", argv), patch("time.sleep", side_effect=AssertionError), redirect_stdout(output):
            runpy.run_path(str(directory / "board-progress"))["main"]()
        self.assertEqual(json.loads(output.getvalue())["items"][0]["waitFor"], ["hold"])

    def test_lane_timeout_and_invalid_cursor(self):
        """The timed wait returns a fresh snapshot and rejects ambiguous options."""
        query = ["--lane", "02-active"]
        current = json.loads(self.dispatch(*query))
        argv = ["board-progress", "--root", str(self.root), *query,
                "--wait-minutes", "1", "--after-lane", current["cursor"]]
        output = io.StringIO()
        with (patch("sys.argv", argv), patch("time.monotonic", side_effect=[0, 58, 61]),
              patch("time.sleep") as sleep, redirect_stdout(output)):
            runpy.run_path(str(directory / "board-progress"))["main"]()
        sleep.assert_called_once_with(2)
        self.assertEqual(json.loads(output.getvalue()), current)
        for invalid in [argv[:-1] + ["bad"], argv[:5] + argv[-2:], argv + ["--watch", "1"]]:
            result = subprocess.run([str(directory / "board-progress"), *invalid[1:]],
                                    text=True, capture_output=True)
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("--after-lane requires", result.stderr)

    def test_hold_does_not_satisfy_dependency(self):
        """Only delivery releases dependent work."""
        record(self.status, "child", "blocked", "external")
        self.assertEqual(board(self.root).work("02-active")[0]["waitFor"], ["child"])

    def test_receipt_requires_a_queue_record(self):
        """Reject a reported handoff whose queue entry is absent."""
        record(self.status, "child", "queued", "waiting for batch")
        handoff = self.root / ".stack/scratch/child/LAND-HANDOFF.md"
        handoff.parent.mkdir()
        handoff.write_text("Checks and commits")
        with self.assertRaisesRegex(ValueError, "queue entry"):
            board(self.root).verify("child")


if __name__ == "__main__":
    unittest.main()
