//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The calls whose file versions a run holds, read back from its record.

import (
	"context"
	"encoding/json"
	"maps"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// ENC-3. The file a write names stands on its call's own entry, and its result's entry names none, so the list of held
// versions read from the results alone was always empty. Two writes under one call id keep their own files.
func TestHarnessReleaseReadsRecordedCalls(t *testing.T) {
	repo := NewId()
	paths := []string{"one.md", "two.md"}
	pushes := []Id{NewId(), NewId()}
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh))
	world := newHarnessRecordTestWorld(t, router, map[string]*HarnessToolSpec{HarnessToolEvsWrite: harnessLoopTool(HarnessToolEvsWrite, HarnessToolSequential, HarnessToolTierRead,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			var in struct{ File int }
			if err := json.Unmarshal(args, &in); err != nil {
				return nil, err
			}
			call, _ := HarnessCallFromContext(ctx)
			call.noteFileActivity(&call.Workspace().names, &protocol.FileLink{Kind: 3, Who: 2, Where: 1, AgentId: call.AgentId().Bytes(), RepoId: repo.Bytes(),
				RefId: NewId().Bytes(), FileId: NewId().Bytes(), Written: paths[in.File], Path: paths[in.File], Version: 3})
			return testHarnessWritten(t, repo, pushes[in.File], 3), nil
		})})
	router.script(harnessToolsCall([3]string{"w", HarnessToolEvsWrite, `{"file":0}`}, [3]string{"w", HarnessToolEvsWrite, `{"file":1}`}), harnessTextCall("done"))
	agent := world.agent(t, &HarnessAgentSpec{Name: "writer"})
	harnessPromptIdle(t, agent, "write both")
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	run, writer := agent.Run().Id(), NewId()
	writing := &harnessWritingRun{owner: NewId(), writer: writer, run: &RunFile{RunId: run, NativeHarness: true, Tainted: true, TaintReasons: []RunTaintReason{RunTaintUntrustedData}}}
	read := func(draft *RecordDraft, ref *RecordEntryRef) *RecordReadEntry {
		record := testHarnessReleaseRecord(ref.EntryId, writer, *draft.AgentId, *draft.RunId, draft.Kind)
		for _, content := range draft.Content {
			record.Header.Header.Content = append(record.Header.Header.Content, &protocol.ContentRef{ObjectId: content.EntryId.Bytes()})
		}
		body, err := proto.Marshal(draft.Body)
		if err != nil {
			t.Fatal(err)
		}
		record.Body = body
		return record
	}
	calls, callRefs := world.record.ofKind(RecordKindToolCall)
	for i, draft := range calls {
		writing.note(read(draft, callRefs[i]))
	}
	proven := map[string]Id{}
	drafts, refs := world.record.ofKind(RecordKindSessionEntry)
	for i, draft := range drafts {
		body := harnessRecordBody(t, draft, &protocol.SessionEntryBody{})
		if len(body.Links) != 0 {
			t.Errorf("a session entry names %v", body.Links)
		}
		node := &SessionReadNode{EntryId: refs[i].EntryId, WriterSidecarId: writer, State: RecordEntryLive, Flagged: true, Source: RecordSourceObserved, Body: body}
		if proof, ok := writing.candidate(node, read(draft, refs[i])); ok {
			proven[proof.Path] = proof.PushId
		}
	}
	if len(calls) != 2 || !maps.Equal(proven, map[string]Id{paths[0]: pushes[0], paths[1]: pushes[1]}) {
		t.Fatalf("%d recorded calls prove %v, want %v by %v", len(calls), proven, paths, pushes)
	}
}
