"""Check lane lookup against a synthetic workspace with inaccessible sibling names."""
import contextlib
import io
import json
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


class ItemTest(unittest.TestCase):
    """Use only temporary paths for the full lookup."""

    def test_repository_and_current_owner(self):
        """A moved item has one delivering lane, even in a workspace with private paths."""
        with tempfile.TemporaryDirectory() as workspace:
            root = Path(workspace)
            lanes = root / ".stack/scratch/lanes"
            fm = lanes / "fm1"
            (fm / "lanes").mkdir(parents=True)
            for name in ("example", "vault", ".tests.yml"):
                (root / name / ".git").mkdir(parents=True)
            (root / "mirror").symlink_to(root / "example")
            for lid, note in (("01-old", "Moved to lane 02"), ("02-new", "Build the example")):
                lane = dict(id=lid, items=[dict(track="unit", note=note)])
                (fm / "lanes" / (lid + ".json")).write_text(json.dumps(lane))
            main = runpy.run_path(str(Path(__file__).with_name("item.py")))["main"]
            main.__globals__.update(ROOT=workspace, LANES=str(lanes), FM1=str(fm),
                                    BOARD=str(lanes / "empty"), SPLIT=str(root / "split"))
            self.assertEqual(list(main.__globals__["repositories"]()), ["example"])
            output = io.StringIO()
            with patch.object(sys, "argv", ["item.py", "unit"]), contextlib.redirect_stdout(output):
                main()
            self.assertIn("Build the example", output.getvalue())
            self.assertNotIn("Moved to lane", output.getvalue())
            with patch.object(sys, "argv", ["item.py", "../example"]):
                with self.assertRaisesRegex(SystemExit, "invalid track"):
                    main()


if __name__ == "__main__":
    unittest.main()
