//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"strings"
	"testing"
)

// The last text is shorter before escaping, but saves 3,800 more bytes than
// an earlier one. The 64th slot must include it to fit the native journal.
func TestSessionNativeMixedWorkFitsByEncodedSavings(t *testing.T) {
	value := sessionWorkEntryFixture("work_items", 1)
	message := value["message"].(map[string]any)
	work := message["content"].([]any)[0].(map[string]any)
	work["id"] = "w1"
	work["arguments"].(map[string]any)["items"] = []any{map[string]any{"id": "x", "name": "sample", "state": "todo"}}
	content := []any{}
	for range 64 {
		content = append(content, map[string]any{"type": "text", "text": strings.Repeat("a", 4000)})
	}
	message["content"] = append(content, map[string]any{"type": "text", "text": strings.Repeat("\"", 3900)}, work)
	original := canonicalSessionWorkFixture(t, value)
	if len(original) != 265765 {
		t.Fatalf("mixed fixture size changed to %d", len(original))
	}
	world := newHarnessRecordTestWorld(t, nil, nil)
	node := &SessionNode{Key: "12345678", Type: SessionNodeMessage, Item: original}
	written, err := world.sessions.Journal(t.Context(), &SessionRun{RunId: NewId()}, node)
	if err != nil || len(written) != 1 {
		t.Fatalf("the native work item was refused, %v", err)
	}
	got := written[0]
	if len(got.Item) != 13891 || len(got.Parts) != 64 || got.Parts[0].GetPointer() != "/message/content/64/text" || got.Redactions != 0 {
		t.Fatalf("wrote %d bytes in %d parts with %d redactions", len(got.Item), len(got.Parts), got.Redactions)
	}
}
