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

    def test_heading_variants_preserve_source(self):
        """Markdown heading spelling cannot require editing the original question."""
        text = ("# Where?\nTrack file-editor\n## Options\n"
                "1. Keep the draft.\n2. Drop the draft.\n## Recommendation\n"
                "Option 1 preserves unsaved changes.\n")
        question = self.questions / "headings.md"
        question.write_text(text)
        subprocess.run([sys.executable, "-I", self.lanes / "record_auto.py", "headings"], check=True)
        event = json.loads((self.lanes / "lq/headings.json").read_text())
        self.assertEqual(event["option"], "1")
        self.assertEqual(event["raised_by"], "the file-editor track")
        self.assertNotIn("Drop", event["decision"])
        self.assertTrue(question.read_text().endswith(text.partition("\n")[2]))

    def test_inline_options_preserve_the_approved_effect(self):
        """A single-line list retains the exact middle choice and original question."""
        question = self.questions / "inline.md"
        body = ("Track: retry\n**Options.** 1. Ask again. 2. Keep the entry 2.1 target. "
                "Try once. 3. Clear every entry.\n**Recommendation.** Option 2. Respect the selection.\n")
        question.write_text("# Which request?\n" + body)
        subprocess.run([sys.executable, "-I", self.lanes / "record_auto.py", "inline"], check=True)
        event = json.loads((self.lanes / "lq/inline.json").read_text())
        self.assertEqual(event["decision"], "Option 2. Keep the entry 2.1 target. Try once. Respect the selection.")
        self.assertTrue(question.read_text().endswith(body))

    def test_lettered_choices(self):
        """Lettered recommendations keep their original label and exact scope."""
        question = self.questions / "letters.md"
        question.write_text("# Format?\nTrack: example\n**Options**\n"
                            "A) On site.\nB) On device.\n"
                            "**Recommendation** Option B. Reuse the local index.\n")
        subprocess.run([sys.executable, "-I", self.lanes / "record_auto.py", "letters"], check=True)
        event = json.loads((self.lanes / "lq/letters.json").read_text())
        self.assertEqual(event["option"], "B")
        self.assertEqual(event["decision"], "Option B. On device. Reuse the local index.")

    def test_unresolved_options_never_write(self):
        """Ambiguous, blank and missing options leave the ledger and question intact."""
        question = self.questions / "ambiguous.md"
        for options, recommendation in [
            ("1. One\n1. Two", "1"),
            ("1. One", "2"),
            ("1. One. 3. Three.", "1"),
            ("1. One. 1. Two.", "1"),
            ("1. One. 2.   ", "1"),
            ("1. Unfinished 2. Two.", "1"),
            ("1.   \n2. Two", "1"),
            ("1. One\n2. Two", "1 or 2"),
            ("1. One", "1. Yes.\n**Recommendation.** Option 2."),
        ]:
            text = f"# Count?\nTrack: example\n**Options.**\n{options}\n**Recommendation.** Option {recommendation}\n"
            question.write_text(text)
            result = subprocess.run([sys.executable, "-I", self.lanes / "record_auto.py", "ambiguous"],
                                    capture_output=True)
            self.assertNotEqual(result.returncode, 0, text)
            self.assertFalse((self.lanes / "lq/ambiguous.json").exists())
            self.assertEqual(question.read_text(), text)
            self.assertEqual(json.loads((self.decisions / "LEDGER.json").read_text()), [{"id": "QD-001"}])

    def test_plain_recommendation(self):
        """A separate prose recommendation following a numbered list is sufficient."""
        body = ("# Which copy?\n\nTrack example, AU-01.\n\nA local copy is available.\n\n"
                "1. Keep the local copy.\n2. Replace it.\n\n"
                "I recommend option 1. Retain the draft.\n")
        question = self.questions / "plain.md"
        question.write_text(body)
        subprocess.run([sys.executable, "-I", self.lanes / "record_auto.py", "plain"], check=True)
        event = json.loads((self.lanes / "lq/plain.json").read_text())
        self.assertEqual(event["decision"], "Option 1. Keep the local copy. Retain the draft.")
        self.assertEqual(event["raised_by"], "the example track")
        self.assertTrue(question.read_text().startswith("# Which copy?\n"))
        self.assertTrue(question.read_text().endswith(body.partition("\n")[2]))

    def test_ambiguous_prose_keeps_ledger_unchanged(self):
        """Only one complete list and one recommendation can be matched."""
        question = self.questions / "plain.md"
        for content in [
            "1. One\n2. Two\n\nI recommend option 1 or 2.",
            "1. One\n2. Two\n\nI recommend option 1. I recommend option 2.",
            "1. One\n3. Three\n\nI recommend option 1.",
            "1. One\n\nA different list\n\n2. Two\n\nI recommend option 2.",
            "1. One\n2. Two\n\nI recommend option 2.\n3. Three",
        ]:
            question.write_text("# How many?\n\n" + content)
            result = subprocess.run([sys.executable, "-I", self.lanes / "record_auto.py", "plain"],
                                    capture_output=True)
            self.assertNotEqual(result.returncode, 0, content)
            self.assertFalse((self.lanes / "lq/plain.json").exists())
            self.assertEqual(json.loads((self.decisions / "LEDGER.json").read_text()), [{"id": "QD-001"}])

    def test_individual_choice(self):
        """An explicit reply retains its original provenance."""
        answer = self.stack / "direct.json"
        answer.write_text(json.dumps(dict(stem="example", option="1", recommended=False, decision="One.")))
        subprocess.run([sys.executable, "-I", self.stack / "tools/record-answer", answer], check=True)
        self.assertIn("Answer (owner,", (self.questions / "example.md").read_text())
        self.assertIn("Decided by the owner", (self.decisions / "later-pending.md").read_text())


if __name__ == "__main__":
    unittest.main()
