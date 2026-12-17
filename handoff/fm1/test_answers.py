"""Exercise both decision paths with synthetic questions in a temporary stack."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class AnswersTest(unittest.TestCase):
    """A standing recommendation and an individual answer have distinct evidence."""

    def setUp(self):
        """Use the installed layout and a fresh ledger."""
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.stack = Path(workspace.name) / ".stack"
        self.lanes = self.stack / "scratch/lanes"
        self.decisions = self.stack / "decisions"
        self.questions = self.stack / "questions"
        for path in (self.decisions, self.questions, self.lanes / "lq", self.stack / "tools"):
            path.mkdir(parents=True)
        (self.decisions / "LEDGER.json").write_text('[{"id": "QD-001"}]')
        for name in ("RESOLUTIONS.md", "later-pending.md"):
            (self.decisions / name).write_text("")
        for name, path in (("record_auto.py", self.lanes), ("record-answer", self.stack / "tools")):
            text = Path(__file__).with_name(name).read_text().replace("/Users/builder/urnetwork-sidecar/.stack", str(self.stack))
            (path / name).write_text(text)
        (self.questions / "example.md").write_text(
            "# How many?\nTrack: fixture\n**Options.**\n1. One.\n2. Two.\n**Recommendation.** Option 2. Two fit.\n")

    def test_recommendation(self):
        """Never describe a standing recommendation as a direct owner answer."""
        cmd = [sys.executable, "-I", self.lanes / "record_auto.py", "example"]
        result = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("QD-002", result.stdout)
        ledger = self.decisions / "LEDGER.json"
        event = json.loads(ledger.read_text())[-1]
        self.assertIn("standing acceptance", event["decidedBy"])
        self.assertIn("Two fit", event["decision"])
        paths = [ledger, self.questions / "example.md", self.decisions / "RESOLUTIONS.md",
                 self.decisions / "later-pending.md"]
        before = [path.read_text() for path in paths]
        for text in before:
            self.assertIn("standing acceptance", text)
            self.assertNotIn("Decided by the owner", text)
            self.assertNotIn("Answer (owner,", text)
        self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
        self.assertEqual(before, [path.read_text() for path in paths])

    def test_individual_choice(self):
        """An explicit reply retains its original provenance."""
        answer = self.stack / "direct.json"
        answer.write_text(json.dumps(dict(stem="example", option="1", recommended=False, decision="One.")))
        subprocess.run([sys.executable, "-I", self.stack / "tools/record-answer", answer], check=True)
        self.assertIn("Answer (owner,", (self.questions / "example.md").read_text())
        self.assertIn("Decided by the owner", (self.decisions / "later-pending.md").read_text())


if __name__ == "__main__":
    unittest.main()
