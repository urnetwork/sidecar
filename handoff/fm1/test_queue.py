"""Exercise queue recovery and dependency waits on a private board."""
import fcntl
import json
import os
import runpy
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


class QueueTest(unittest.TestCase):
    """Run the installed commands as lanes and the lander would."""

    def setUp(self):
        """Create a local board independent of any real checkout."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        stack = Path(temp.name) / ".stack"
        self.fm = stack / "scratch/lanes/fm1"
        self.queue = stack / "state/fm1/landq"
        (self.queue / "claimed").mkdir(parents=True)
        (self.fm / "lanes").mkdir(parents=True)
        (stack / "scratch/land-batch-42b").mkdir()
        for filename in ("land-enqueue", "done", "landq-batch-claim", "wait-any", "board-progress"):
            shutil.copy(Path(__file__).with_name(filename), self.fm)
        (self.fm / "lanes/01.json").write_text(json.dumps(
            dict(id="01", items=[dict(track="new", kind="component")])))

    def claim(self):
        """Read the next batch without waiting."""
        return json.loads(subprocess.check_output([self.fm / "landq-batch-claim", "--json", "--minutes", "0"]))

    def test_recovery_after_lost_response(self):
        """Arrival order and existing claims survive interruption and newer work."""
        for i, track in enumerate(("old", "new")):
            path = self.queue / (track + ".json")
            path.write_text(json.dumps(dict(track=track)))
            os.utime(path, (10 + i, 10 + i))
        batch = self.claim()
        self.assertEqual(batch, dict(tracks=["old", "new"], next=43, error="", complete=False))
        (self.queue / "later.json").write_text('{"track":"later"}')
        self.assertEqual(batch, self.claim())
        self.assertTrue((self.queue / "later.json").exists())

    def test_empty_queue_is_not_completion(self):
        """Only completed or explicitly held tracks end a quiet landing run."""
        self.assertFalse(self.claim()["complete"])
        subprocess.run([self.fm / "done", "new", "waiting", "dep"], check=True)
        self.assertFalse(self.claim()["complete"])
        subprocess.run([self.fm / "done", "new", "deferred", "owner hold"], check=True)
        self.assertTrue(self.claim()["complete"])

    def test_invalid_member_preserves_the_queue(self):
        """Validate the whole proposed batch before moving its first receipt."""
        for i, name in enumerate(("one", "two")):
            path = self.queue / (name + ".json")
            path.write_text(json.dumps(dict(track="one")))
            os.utime(path, (10 + i, 10 + i))
        result = subprocess.run([self.fm / "landq-batch-claim", "--json", "--minutes", "0"],
                                capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((self.queue / "one.json").exists())
        self.assertFalse(any((self.queue / "claimed").iterdir()))

    def enqueue(self, line, *commits):
        """Exercise the public lane command in this fixture."""
        return subprocess.run([self.fm / "land-enqueue", "new", "01", line, *commits],
                              capture_output=True, text=True)

    def worktrees(self):
        """Use the track launcher on two local repos and a private work volume."""
        stack = self.fm.parents[2].resolve()
        root = stack.parent
        disk = root / "volume"
        (disk / "tracks").mkdir(parents=True)
        (disk / "scratch").mkdir()
        (root / ".tracks").mkdir()
        (stack / "tools").mkdir()
        launcher = stack / "tools/track-new"
        source = Path(__file__).with_name("track-new").read_text()
        for original, fixture in [("/Users/builder/urnetwork-sidecar", root),
                                  ("/Volumes/Extend/urnetwork-sidecar", disk),
                                  ("/Volumes/SidecarWork", root / "other")]:
            literal = f'Path("{original}")'
            self.assertEqual(source.count(literal), 1)
            source = source.replace(literal, f"Path({str(fixture)!r})")
        launcher.write_text(source)
        launcher.chmod(0o755)
        for repo in ["sidecar", "connect"]:
            subprocess.run(["git", "init", "-q", "-b", "sidecar", root / repo], check=True)
            subprocess.run(["git", "-C", root / repo, "-c", "user.name=Fixture",
                            "-c", "user.email=fixture@unit.example", "commit", "--allow-empty",
                            "-qm", repo], check=True)
        subprocess.run([launcher, "new", "sidecar", "connect"], check=True, stdout=subprocess.DEVNULL)
        (stack / "scratch/new/LAND-HANDOFF.md").write_text("Tested both repos")
        self.status = self.queue.parent / "status/new.json"
        self.entry = self.queue / "new.json"
        self.track = disk / "tracks/new"
        return [repo + "@" + subprocess.check_output(["git", "-C", self.track / repo,
                "rev-parse", "HEAD"], text=True).strip() for repo in ["sidecar", "connect"]]

    def test_pinned_recovery(self):
        """Losing the final rename leaves reusable status and no claimable work."""
        pins = self.worktrees()
        submit = runpy.run_path(str(self.fm / "land-enqueue"))["submit"]
        replace = os.replace

        def interrupt(src, dest):
            """Inspect the exact point where a reader could first see the queue entry."""
            if Path(dest).resolve() == self.entry.resolve():
                with (self.queue / ".batch.lock").open("a") as other:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
                status = json.loads(self.status.read_text())
                self.assertEqual((status["status"], status["commits"]), ("queued", pins))
                raise InterruptedError
            replace(src, dest)

        with patch("os.replace", interrupt), self.assertRaises(InterruptedError):
            submit(self.fm.parents[2].resolve(), "new", "01", "ready", *pins)
        self.assertFalse(self.entry.exists())
        before = self.status.read_bytes()
        self.assertNotEqual(self.enqueue("ready", pins[0]).returncode, 0)
        first = self.enqueue("ready", *pins)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stdout, "queued new\n")
        entry = self.entry.read_bytes()
        self.assertEqual(self.enqueue("ready", *pins).returncode, 0)
        self.assertNotEqual(self.enqueue("different", *pins).returncode, 0)
        self.assertNotEqual(subprocess.run([self.fm / "land-enqueue", "new", "02", "ready", *pins],
                                          capture_output=True).returncode, 0)
        self.assertEqual(self.entry.read_bytes(), entry)
        self.assertEqual(self.claim()["tracks"], ["new"])
        self.assertEqual(self.enqueue("ready", *pins).returncode, 0)
        self.assertNotEqual(self.enqueue("ready", pins[0]).returncode, 0)
        self.assertEqual((self.queue / "claimed/new.json").read_bytes(), entry)
        self.assertEqual(self.status.read_bytes(), before)
        self.assertFalse(self.entry.exists())
        self.entry.write_bytes(entry)
        self.assertNotEqual(self.enqueue("ready", *pins).returncode, 0)
        self.assertEqual(self.entry.read_bytes(), entry)

    def test_require_registered_heads(self):
        """Reject bad revisions, duplicates, linked peers and unrelated HEADs before writing."""
        one, two = self.worktrees()
        for bad in [(one[:-1],), ("sidecar@" + "A" * 40,), ("absent@" + "0" * 40,),
                    (one, one), (one, "connect@" + one.split("@")[1]), ("../" + one,)]:
            with self.subTest(bad=bad):
                self.assertNotEqual(self.enqueue("ready", *bad).returncode, 0)
        checkout = self.track / "connect"
        subprocess.run(["git", "-C", checkout, "switch", "-q", "--detach"], check=True)
        self.assertNotEqual(self.enqueue("ready", two).returncode, 0)
        checkout.rename(self.track / "saved")
        checkout.symlink_to(self.fm.parents[3] / "connect")
        self.assertNotEqual(self.enqueue("ready", two).returncode, 0)
        self.assertFalse(self.status.exists())
        self.assertFalse(self.entry.exists())
        notes = self.fm.parents[1] / "new/LAND-HANDOFF.md"
        original = notes.rename(notes.with_name("saved"))
        notes.symlink_to(original)
        self.assertNotEqual(self.enqueue("ready", one).returncode, 0)
        original.replace(notes)
        self.assertEqual(self.enqueue("ready", one).returncode, 0)
        self.assertEqual(json.loads(self.status.read_text())["commits"], [one])

    def test_finished_during_submission(self):
        """The status writer can finish a track after validation but before it is queued."""
        pins = self.worktrees()
        writer = self.fm / "done"
        with writer.open("a") as stream:
            stream.write('\nrecord(Path(__file__).parents[3] / "state/fm1/status", '
                         '"new", "landed", "accepted")\n')
        self.assertEqual(self.enqueue("ready", *pins).returncode, 0)
        before = self.status.read_bytes()
        self.assertEqual(json.loads(before)["status"], "landed")
        self.assertEqual(self.enqueue("retry", *pins).returncode, 0)
        self.assertEqual(self.status.read_bytes(), before)
        self.assertFalse(self.entry.exists())

    def test_handoff_first(self):
        """Empty files and missing track directories do not describe completed work."""
        track = self.fm.parents[3] / ".tracks/new"
        track.mkdir(parents=True)
        handoff = self.fm.parents[1] / "new/LAND-HANDOFF.md"
        handoff.parent.mkdir()
        handoff.write_text("   ")
        self.assertNotEqual(self.enqueue("no details").returncode, 0)
        self.assertFalse((self.queue / "new.json").exists())

    def test_duplicate_enqueue_survives_claim_and_landing(self):
        """Late retries keep the original submission and cannot resurrect a delivered track."""
        track = self.fm.parents[3] / ".tracks/new"
        track.mkdir(parents=True)
        handoff = self.fm.parents[1] / "new/LAND-HANDOFF.md"
        handoff.parent.mkdir()
        handoff.write_text("Evidence")
        for line in ["first", "second"]:
            self.assertEqual(self.enqueue(line).returncode, 0)
        self.assertEqual(json.loads((self.queue / "new.json").read_text())["line"], "first")
        self.assertEqual(self.claim()["tracks"], ["new"])
        self.assertEqual(self.enqueue("third").returncode, 0)
        self.assertFalse((self.queue / "new.json").exists())
        subprocess.run([self.fm / "done", "new", "verified", "already present"], check=True)
        (self.queue / "claimed/new.json").rename(self.queue / "archived")
        self.assertEqual(self.enqueue("late").returncode, 0)
        self.assertFalse((self.queue / "new.json").exists())

    def test_dependency_wait(self):
        """An absent prerequisite cannot cause an implementation retry."""
        subprocess.run([self.fm / "done", "new", "verified", "equivalent"], check=True)
        request = json.dumps(dict(yes=["new"], no=["unknown"], partly=["new", "unknown"]))
        self.assertEqual(subprocess.check_output([self.fm / "wait-any"], text=True, input=request), "yes\n")


if __name__ == "__main__":
    unittest.main()
