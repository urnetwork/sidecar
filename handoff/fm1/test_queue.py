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
        for filename in ("done", "landq-batch-claim", "wait-any", "board-progress"):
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

    def test_dependency_wait(self):
        """An absent prerequisite cannot cause an implementation retry."""
        subprocess.run([self.fm / "done", "new", "verified", "equivalent"], check=True)
        request = json.dumps(dict(yes=["new"], no=["unknown"], partly=["new", "unknown"]))
        self.assertEqual(subprocess.check_output([self.fm / "wait-any"], text=True, input=request), "yes\n")


if __name__ == "__main__":
    unittest.main()
