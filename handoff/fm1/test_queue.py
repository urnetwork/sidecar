"""Exercise queue recovery and dependency waits on a private board."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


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

    def enqueue(self, line):
        """Exercise the public lane command in this fixture."""
        return subprocess.run([self.fm / "land-enqueue", "new", "01", line],
                              capture_output=True, text=True)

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
