package harnessbench

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// Public fixture signatures only. A copied key path is excluded, but an unexpected log containing a
// verdict trips the entire task before a proposer, composer or retry can see any of it.
func TestImprovementEvidenceStopsTheAffectedTask(t *testing.T) {
	manifest := []EvidenceChecker{
		{HiddenPaths: []string{"tests/hidden_test.go", "keys"}, Keys: []string{"fixture key: blue"}, VerdictLines: []string{"fixture verdict:"}},
		{HiddenPaths: []string{"grader"}, VerdictLines: []string{"reference check failed"}},
	}
	heldOut := []string{"HB-3", "IT-5"}
	wire, err := NewEvidenceTripwire(manifest, heldOut)
	if err != nil {
		t.Fatal(err)
	}
	// A later update of the caller's slices cannot remove a prior exclusion.
	manifest[0].Keys[0] = "other"
	heldOut[0] = "HB-30"
	clean := EvidenceFile{Step: "base", Path: "runs/HB-30/out", Text: "A saved observation"}
	base := []EvidenceFile{
		{Step: "base", Path: "workspace/tests/hidden_test.go", Text: "Hidden test"},
		{Step: "base", Path: "copy/hidden_test.go", Text: "Relocated test"},
		{Step: "base", Path: "old/keys/answer", Text: "fixture key: blue"},
		{Step: "base", Path: "work/grader/answer", Text: "expected answer"},
		clean,
	}
	for _, row := range []struct{ step, path, text, reason string }{
		{step: "probe", path: "probe/log", text: "log: Fixture\t verdict: pass", reason: "checker output"},
		{step: "compose", path: "cache/stale", text: "see hb-3.", reason: "held-out task"},
		{step: "repair", path: "cache/IT-5.diff", text: "stale", reason: "held-out task"},
		{step: "base", path: "runs/a", text: "fixture key: blue", reason: "task key"},
		{step: "probe", path: "logs/second", text: "reference check failed", reason: "checker output"},
	} {
		files, err := wire.Evidence(append(slices.Clone(base), EvidenceFile{Step: row.step, Path: row.path, Text: row.text}))
		var stop *EvidenceStop
		if !errors.As(err, &stop) || files != nil || stop.Step != row.step || stop.Path != row.path || stop.Reason != row.reason || strings.Contains(err.Error(), row.text) {
			t.Fatalf("leaking evidence or missing attribution: %+v, %v", files, err)
		}
		good, err := wire.Evidence(base)
		if err != nil || !slices.Equal(good, []EvidenceFile{clean}) {
			t.Fatalf("next task lost its independent evidence: %+v, %v", good, err)
		}
	}
}

// Missing signatures, absolute paths and paths outside the committed snapshot cannot be interpreted
// as clean evidence.
func TestImprovementEvidenceNeedsEveryChecker(t *testing.T) {
	for _, checker := range []EvidenceChecker{
		{HiddenPaths: []string{"answer"}},
		{VerdictLines: []string{"answer:"}},
		{HiddenPaths: []string{"../outside"}, VerdictLines: []string{"answer:"}},
		{HiddenPaths: []string{"/private"}, VerdictLines: []string{"answer:"}},
		{HiddenPaths: []string{"keys"}, VerdictLines: []string{" "}},
	} {
		if _, err := NewEvidenceTripwire([]EvidenceChecker{checker}, []string{"HB-3"}); err == nil {
			t.Fatal("admitted an incomplete checker")
		}
	}
}
