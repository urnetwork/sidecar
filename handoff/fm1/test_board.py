"""Exercise dispatch, receipt checks and overlapping writers with isolated state."""
import json
import runpy
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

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
        """Legacy scripts use the host model and never downgrade evidence reviews."""
        [launch] = [json.loads(line.split(": ", 1)[1])
                    for line in self.dispatch("--launch").splitlines() if "open items)" in line]
        self.assertNotIn("model", launch)
        self.assertEqual(launch["effort"], "xhigh")
        self.assertEqual(launch["lane"], "02-active")

    def test_codex_special_roles(self):
        """The same model and common instructions reach every dedicated role."""
        for role in ("lander", "fold", "server", "android", "tip-0640", "tip-0710", "tip-1200"):
            [task] = json.loads(self.dispatch("--codex", "--role", role))
            self.assertEqual(task["model"], "gpt-6.3-astra")
            self.assertEqual(task["reasoning_effort"], "xhigh")
            self.assertIn("BRIEF.md", task["message"])
            self.assertIn("LANES.md", task["message"])
            self.assertIn("connect/CODESTYLE.md", task["message"])
            self.assertIn("workflows/", task["message"])

    def test_reporting_in_every_assignment(self):
        """Every Codex role keeps private evidence and relays material changes."""
        for role in ("", "lander", "fold", "server", "android", "tip-0640", "tip-0710", "tip-1200"):
            options = ["--role", role] if role else []
            [task] = json.loads(self.dispatch("--codex", *options))
            for phrase in ("long interruptible waits", "changed blockers", "full evidence on disk"):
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
