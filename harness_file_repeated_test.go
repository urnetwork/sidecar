//go:build !ios_extension && !sidecar_http && !js

// Tool call ids come from the model. Two calls can reuse an id even
// within a single response and must keep independent journal results.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A refused call shares its id with a successful one. The subsequent
// two successful calls reuse another id, with different paths and bytes.
func TestFileLinkRepeatedCallId(t *testing.T) {
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh))
	world := newHarnessRecordTestWorld(t, router, map[string]*HarnessToolSpec{"write": harnessToolSpecs["write"]})
	router.script(harnessToolsCall(
		[3]string{"c", "write", `{"path":"refused.md"}`},
		[3]string{"c", "write", `{"path":"one.md","content":"one"}`},
		[3]string{"d", "write", `{"path":"two.md","content":"two"}`},
		[3]string{"d", "write", `{"path":"three.md","content":"three"}`},
	), harnessTextCall("done"))
	agent := world.agent(t, &HarnessAgentSpec{Name: "writer", Tools: []string{"write"}})
	agent.(*harnessAgent).workspace.names.setDevice(NewId())
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "write the files", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	drafts, _ := world.record.ofKind(RecordKindToolCall)
	if len(drafts) != 4 {
		t.Fatalf("recorded %d calls", len(drafts))
	}
	seen := map[Id]bool{}
	for i, text := range []string{"", "one", "two", "three"} {
		body := harnessRecordBody(t, drafts[i], &protocol.ToolCallBody{})
		if len(drafts[i].Content) != 1 || seen[drafts[i].Content[0].EntryId] {
			t.Fatalf("call %d lost its own result", i)
		}
		seen[drafts[i].Content[0].EntryId] = true
		if i == 0 {
			if len(body.Paths) != 0 || len(body.Links) != 0 {
				t.Error("refused call inherited another result")
			}
			continue
		}
		sum := sha256.Sum256([]byte(text))
		if len(body.Links) != 1 || len(body.Paths) != 1 || body.Paths[0] != text+".md" || body.Links[0].Path != body.Paths[0] || !bytes.Equal(body.Links[0].Sha256, sum[:]) {
			t.Errorf("call %d got %v", i, body.Paths)
		}
	}
}
