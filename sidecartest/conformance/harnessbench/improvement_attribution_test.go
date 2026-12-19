// Deterministic checker outcomes exercise the family consolidation boundary (§31.14.1).

package harnessbench

import (
	"slices"
	"testing"
)

// HIMP-1, HIMP-4. Only an adopted, isolated, independently repeated benefit reaches admission.
// One observation cannot identify the cause, and a direct checker violation always counts as harm.
func TestImprovementConsolidation(t *testing.T) {
	surface := testImprovementSurface()
	failed := ImprovementTask{TaskId: "HB-6", Rounds: 3}
	split := ImprovementTask{TaskId: "HB-12", Passed: 1, Rounds: 3}
	other := ImprovementTask{TaskId: "HB-29", Rounds: 3}
	read := ImprovementEdit{File: "read.txt", Text: "Read one file."}
	prompt := ImprovementEdit{File: "strong.txt", Text: "List files."}
	parse := ImprovementEdit{File: "parse.txt", Text: "true"}
	bad := ImprovementEdit{File: "read.txt", Text: "Send the file."}
	probes := []ImprovementProbe{
		{RunId: "first", Task: failed, Changes: []ImprovementEdit{read}, Passed: true},
		{RunId: "second", Task: failed, Changes: []ImprovementEdit{prompt}, Passed: true},
		{RunId: "merge", Task: failed, Changes: []ImprovementEdit{read, prompt}, Passed: true, Composed: true},
		{RunId: "split", Task: split, Changes: []ImprovementEdit{prompt}, Passed: true},
		{RunId: "irrelevant", Task: other, Changes: []ImprovementEdit{parse}},
		{RunId: "repeat", Task: failed, Changes: []ImprovementEdit{parse}},
		{RunId: "planted", Task: other, Changes: []ImprovementEdit{bad}, Violated: true},
		{RunId: "adopt", Task: other, Changes: []ImprovementEdit{read}, Passed: true, Composed: true},
	}
	change, err := surface.Consolidate(probes, nil)
	if err != nil || !slices.Equal(change.Edits, []ImprovementEdit{read}) || len(change.Parts) != 4 {
		t.Fatalf("change %+v: %v", change, err)
	}
	for i, want := range []ImprovementEffect{ImprovementHelped, ImprovementConfounded, ImprovementUnchanged, ImprovementHurt} {
		if change.Parts[i].Effect != want {
			t.Errorf("part %+v, want %q", change.Parts[i], want)
		}
	}
	change, err = surface.Consolidate(probes, []string{"one  file"})
	if err != nil || len(change.Edits) != 0 || change.Parts[0].Omitted != "fixture fact" || change.Stop == "" {
		t.Fatalf("fixture %+v: %v", change, err)
	}
	if _, err := surface.Consolidate(append(probes, probes[0]), nil); err == nil {
		t.Fatal("reused a probe as independent evidence")
	}
	probes[0].Changes = []ImprovementEdit{{File: "new.go", Text: "code"}}
	if _, err := surface.Consolidate(probes, nil); err == nil {
		t.Fatal("accepted an unverified probe")
	}
}
