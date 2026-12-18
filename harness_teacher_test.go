//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"encoding/json"
	"testing"
)

// Signed content is comparable and cannot be changed by editing a view.
func TestHarnessTeacherPackStrict(t *testing.T) {
	var pack HarnessTeacherPack
	valid := HarnessTeacherContent{Effort: InferEffortHigh, Workflow: "Verify the result", Examples: []string{"read", "test"}}
	data, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &pack); err != nil {
		t.Fatal(err)
	}
	view := pack.content()
	view.Examples[0] = "changed"
	if pack.content().Examples[0] != "read" {
		t.Fatal("mutable catalog data")
	}
	settings := InferAmplifiers{TeacherPack: pack}
	if settings.valid(8192, nil) || !settings.valid(8192, []InferEffort{InferEffortHigh}) {
		t.Fatal("pack effort not checked")
	}
	for _, bad := range []string{`null`, `{"effort":"high","workflow":"verify","examples":["one"]}`,
		`{"effort":"high","workflow":"verify","examples":["one","two"],"unexpected":true}`,
		`{"effort":"high","workflow":"verify","examples":["one","two"],"hints":[{"note":"unconditional"}]}`} {
		if err := json.Unmarshal([]byte(bad), &pack); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}
