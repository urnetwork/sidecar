"""Decision coverage must distinguish adopted wording from passing references."""
import runpy
import tempfile
import unittest
from pathlib import Path

check = runpy.run_path(str(Path(__file__).with_name("check_decisions.py")))["check"]


class DecisionsTest(unittest.TestCase):
    """Use a synthetic ledger spanning an earlier handoff."""

    def test_documents_and_ledger(self):
        """Catch partial, stale and duplicate entries without rejecting ordinary references."""
        with tempfile.TemporaryDirectory() as tmp:
            docs = Path(tmp)
            ledger = [dict(id="QD-2"), dict(id="QD-3")]
            compute = docs / "DESIGN-COMPUTE.md"
            ui = docs / "DESIGN-UI.md"
            entry = "- **QD-3 · Title.** Adopted text.\n"
            compute.write_text(entry)
            ui.write_text("See QD-3\n")
            self.assertEqual(list(check(ledger, docs, 2)), [])
            ui.write_text(entry)
            self.assertIn("multiple entries", next(check(ledger, docs, 2)))
            ui.write_text("- **QD-4 · Title.**\n")
            compute.write_text("See QD-3\n")
            self.assertIn("needs a design entry", next(check(ledger, docs, 2)))
            ui.write_text(entry.replace("QD-3", "QD-4"))
            self.assertIn("no ledger entry", next(check(ledger, docs, 2)))
            with self.assertRaisesRegex(ValueError, "duplicate"):
                list(check(ledger + ledger, docs, 2))


if __name__ == "__main__":
    unittest.main()
