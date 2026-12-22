//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"encoding/json"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The evidence one write leaves, each part already checked by the session and record readers: its result's node with
// that node's own entry, and its call's entry, which alone names the file.
type testHarnessReleaseWrite struct {
	writer *harnessWritingRun
	node   *SessionReadNode
	record *RecordReadEntry
	call   *RecordReadEntry
	body   *protocol.ToolCallBody
	link   *protocol.FileLink
}

// The result is the actual native tool's envelope and details.
func newTestHarnessReleaseWrite(t *testing.T) *testHarnessReleaseWrite {
	t.Helper()
	writer, owner, agent, run, repo, push := NewId(), NewId(), NewId(), NewId(), NewId(), NewId()
	file := &RunFile{RunId: run, NativeHarness: true, Tainted: true, TaintReasons: []RunTaintReason{RunTaintUntrustedData}}
	result := testHarnessWritten(t, repo, push, 3)
	message := NewHarnessPiToolResultMessage("write-1", HarnessToolEvsWrite, []*HarnessPiBlock{NewHarnessPiTextBlock(result.Text)}, result.Details, false, 1)
	item, err := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", time.Unix(1, 0), message).Json()
	if err != nil {
		t.Fatal(err)
	}
	record := testHarnessReleaseRecord(NewId(), writer, agent, run, RecordKindSessionEntry)
	node := &SessionReadNode{EntryId: record.EntryId, WriterSidecarId: writer, State: RecordEntryLive, Flagged: true, Source: RecordSourceObserved,
		Body: &protocol.SessionEntryBody{NodeId: NewId().Bytes(), Item: item}}
	call := testHarnessReleaseRecord(NewId(), writer, agent, run, RecordKindToolCall)
	call.Header.Header.Content = []*protocol.ContentRef{{ObjectId: record.EntryId.Bytes()}}
	link := &protocol.FileLink{Kind: 3, Who: 2, Where: 1, AgentId: agent.Bytes(), RepoId: repo.Bytes(), RefId: NewId().Bytes(), FileId: NewId().Bytes(),
		Written: "notes.md", Path: "notes.md", Version: 3}
	return &testHarnessReleaseWrite{writer: &harnessWritingRun{owner: owner, writer: writer, run: file}, node: node, record: record, call: call, link: link,
		body: &protocol.ToolCallBody{ToolName: HarnessToolEvsWrite, ToolUseId: "write-1", Links: []*protocol.FileLink{link}}}
}

// What evs_write answers for a finished write.
func testHarnessWritten(t *testing.T, repo, push Id, version uint64) *HarnessToolResult {
	t.Helper()
	details, err := json.Marshal(&harnessEvsWriteOut{Status: "written", Version: version, PushId: push.String()})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := json.Marshal(&harnessDesignEnvelope{Source: "evs:" + repo.String(), Data: details})
	if err != nil {
		t.Fatal(err)
	}
	return &HarnessToolResult{Text: string(envelope), Details: details, Trust: HarnessToolTrusted}
}

// A verified, observed entry of a tainted run, as the record reader gives it.
func testHarnessReleaseRecord(entryId, writer, agent, run Id, kind RecordKind) *RecordReadEntry {
	return &RecordReadEntry{EntryId: entryId, State: RecordEntryLive, AgentProvenance: RecordAgentProvenanceVerified,
		Header: &StoredRecordHeader{Header: &protocol.RecordHeader{EntryId: entryId.Bytes(), WriterSidecarId: writer.Bytes(), AgentId: agent.Bytes(), RunId: run.Bytes(),
			Tainted: true, Source: uint32(RecordSourceObserved), Kind: uint32(kind)}}}
}

// Reads the call, then what it proves of the result.
func (self *testHarnessReleaseWrite) proof(t *testing.T) (*HarnessHoldWriter, bool) {
	t.Helper()
	body, err := proto.Marshal(self.body)
	if err != nil {
		t.Fatal(err)
	}
	self.call.Body = body
	self.writer.note(self.call)
	return self.writer.candidate(self.node, self.record)
}

func TestHarnessReleaseVerifiedNativeWrite(t *testing.T) {
	write := newTestHarnessReleaseWrite(t)
	writer := write.writer
	proof, ok := write.proof(t)
	if !ok || proof.RunId != writer.run.RunId || proof.WriterId != writer.writer || proof.Path != "notes.md" || proof.Version != 3 || proof.Container || proof.ReachesOut {
		t.Fatal("missing or widened attribution")
	}
	proofs := map[harnessWriterKey]*HarnessHoldWriter{}
	harnessWriterRemember(proofs, proof)
	key := harnessWriterKey{repo: proof.RepoId, push: proof.PushId}
	if proofs[key] != proof {
		t.Fatal("missing proof")
	}
	harnessWriterRemember(proofs, proof)
	harnessWriterRemember(proofs, proof)
	if proofs[key] != nil {
		t.Fatal("ambiguous push attributed")
	}
}

func TestHarnessReleaseRefusesClaimedWriter(t *testing.T) {
	changes := []func(*testHarnessReleaseWrite){
		func(w *testHarnessReleaseWrite) { w.writer.run.NativeHarness = false },
		func(w *testHarnessReleaseWrite) { w.link.Who = 1 },
		func(w *testHarnessReleaseWrite) { w.record.Header.Header.EntryId = NewId().Bytes() },
		func(w *testHarnessReleaseWrite) { w.writer.run.TaintReasons = nil },
		func(w *testHarnessReleaseWrite) { w.writer.run.RunId = NewId() },
		func(w *testHarnessReleaseWrite) { w.node.Source = RecordSourceHook },
		func(w *testHarnessReleaseWrite) { w.node.WriterSidecarId = NewId() },
		func(w *testHarnessReleaseWrite) { w.link.AgentId = NewId().Bytes() },
		func(w *testHarnessReleaseWrite) { w.link.Version++ },
		func(w *testHarnessReleaseWrite) { w.link.RepoId = NewId().Bytes() },
		func(w *testHarnessReleaseWrite) { w.node.Body.Redactions = 1 },
		func(w *testHarnessReleaseWrite) { w.record.AgentProvenance = RecordAgentProvenanceAsserted },
		func(w *testHarnessReleaseWrite) { w.record.Header.Header.Tainted = false },
		func(w *testHarnessReleaseWrite) { w.record.State = RecordEntryErased },
		// a file the session claims beside its result is no evidence of the write
		func(w *testHarnessReleaseWrite) { w.node.Body.Links, w.body.Links = w.body.Links, nil },
		func(w *testHarnessReleaseWrite) { w.body.ToolName = "write" },
		func(w *testHarnessReleaseWrite) { w.call.AgentProvenance = RecordAgentProvenanceAsserted },
		func(w *testHarnessReleaseWrite) { w.call.Header.Header.RunId = NewId().Bytes() },
		func(w *testHarnessReleaseWrite) { w.call.Header.Header.WriterSidecarId = NewId().Bytes() },
		func(w *testHarnessReleaseWrite) { w.call.Header.Header.AgentId = NewId().Bytes() },
		func(w *testHarnessReleaseWrite) { w.call.Header.Header.Source = uint32(RecordSourceHook) },
		func(w *testHarnessReleaseWrite) { w.call.State = RecordEntryErased },
		// the call of another result
		func(w *testHarnessReleaseWrite) { w.call.Header.Header.Content[0].ObjectId = NewId().Bytes() },
		func(w *testHarnessReleaseWrite) {
			w.call.Header.Header.Content, w.body.ToolUseId = nil, "write-2"
		},
	}
	for i, change := range changes {
		write := newTestHarnessReleaseWrite(t)
		change(write)
		if _, ok := write.proof(t); ok {
			t.Fatalf("attributed changed evidence %d", i)
		}
	}
	// A call recorded before its result's entry had an id names it by the call's own.
	write := newTestHarnessReleaseWrite(t)
	write.call.Header.Header.Content = nil
	if _, ok := write.proof(t); !ok {
		t.Fatal("lost the write of a call that names no entry")
	}
}

func TestHarnessReleaseWrongVersionProof(t *testing.T) {
	test := newTestHarnessHold()
	test.proof.Container, test.proof.ReachesOut = true, true
	test.proof.Version++
	selected, err := test.hold.Select(t.Context(), test.path)
	if err != nil || !selected.Held || selected.Visible == nil || selected.Visible.Version != 1 {
		t.Fatal("wrong version exempted")
	}
}
