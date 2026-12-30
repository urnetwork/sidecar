//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// SKL-21. Two lists of the same columns are told apart by whether they share a row, also where each was read in a call of its
// own, and again where a table is made from both. A draft in the run's own folder is held against the lists as a file of the
// person's is, and a new file is shown whole where it is short.
func TestATableIsHeldAgainstThoseItWasMadeFrom(t *testing.T) {
	world := newTestNoteWorld(t)
	own := world.network.identity.SidecarId
	world.repo.put("1/a.csv", "day,who,sum\n2025-05-04,Orin,2\n2025-05-09,Wren,4\n", own, &EvsPushProvenance{})
	world.repo.put("2/a.csv", "day,who,sum\n2026-05-04,Orin,3\n", own, &EvsPushProvenance{})
	for i, name := range []string{"1/a.csv", "2/a.csv"} {
		_, result := world.answer(t, "cat", func(script *testNoteScript) { script.end.Stdout, _ = script.read(world.repoId, name) })
		if isSaid := strings.Contains(result.Files, "the same columns; no row stands in both"); isSaid != (i == 1) {
			t.Errorf("%s:\n%s", name, result.Files)
		}
	}
	_, result := world.answer(t, "awk", func(script *testNoteScript) {
		script.read(world.repoId, "1/a.csv")
		script.read(world.repoId, "2/a.csv")
		script.save(world.repoId, &ScriptChange{Path: "sums.csv", Content: []byte("who,sum\nOrin,5\nWren,4\n")})
	})
	if !strings.Contains(result.Changed, "after reading 2 files: /evs/shed/1/a.csv (2 rows, 2025-05-04 to 2025-05-09), /evs/shed/2/a.csv (1 row, 2026-05-04); no row stands in both") {
		t.Errorf("made from both:\n%s", result.Changed)
	}
	_, result = world.answer(t, "awk", func(script *testNoteScript) {
		script.script.Workspace.Changing("sums.csv")
		if err := os.WriteFile(filepath.Join(script.script.Workspace.Directory, "sums.csv"), []byte("who,0\nOrin,5\nWren,4\n"), 0o600); err != nil {
			t.Error(err)
		}
	})
	if want := "new /tmp/sums.csv, 3 lines\n  it has no header of its own\n  line 1 is the header of a file that was read, counted as a row: \"who,0\""; !strings.HasPrefix(result.Changed, want) {
		t.Errorf("a draft:\n%s", result.Changed)
	}
	for _, count := range []int{12, 13} {
		_, result = world.answer(t, "awk", func(script *testNoteScript) {
			lines := ""
			for i := range count {
				lines += fmt.Sprintf("line %d\n", i+1)
			}
			script.save(world.repoId, &ScriptChange{Path: fmt.Sprintf("%d.md", count), Content: []byte(lines)})
		})
		if isWhole := strings.Contains(result.Changed, "  12 + \"line 12\""); isWhole != (count == 12) || !isWhole && !strings.Contains(result.Changed, "  3 + \"line 3\"\n  and 10 more lines") {
			t.Errorf("%d lines:\n%s", count, result.Changed)
		}
	}
}
