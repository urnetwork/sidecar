//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Model the evidence already checked by the session and record readers.
// The result is the actual native tool's envelope and details.
func testHarnessReleaseWrite(t *testing.T) (*harnessWritingRun, *SessionReadNode, *RecordReadEntry) {
	t.Helper()
	writer, owner, agent, run, repo, push := NewId(), NewId(), NewId(), NewId(), NewId(), NewId()
	file := &RunFile{RunId: run, NativeHarness: true, Tainted: true, TaintReasons: []RunTaintReason{RunTaintUntrustedData}}
	result, err := json.Marshal(&harnessEvsWriteOut{Status: "written", Version: 3, PushId: push.String()})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := json.Marshal(&harnessDesignEnvelope{Source: "evs:" + repo.String(), Data: result})
	if err != nil {
		t.Fatal(err)
	}
	message := NewHarnessPiToolResultMessage("write-1", HarnessToolEvsWrite, []*HarnessPiBlock{NewHarnessPiTextBlock(string(envelope))}, result, false, 1)
	item, err := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", time.Unix(1, 0), message).Json()
	if err != nil {
		t.Fatal(err)
	}
	node := &SessionReadNode{EntryId: NewId(), WriterSidecarId: writer, State: RecordEntryLive, Flagged: true, Source: RecordSourceObserved,
		Body: &protocol.SessionEntryBody{NodeId: NewId().Bytes(), Item: item, Links: []*protocol.FileLink{{Kind: 3, Who: 2, Where: 1,
			AgentId: agent.Bytes(), RepoId: repo.Bytes(), RefId: NewId().Bytes(), FileId: NewId().Bytes(), Written: "notes.md", Path: "notes.md", Version: 3}}}}
	record := &RecordReadEntry{EntryId: node.EntryId, State: RecordEntryLive, AgentProvenance: RecordAgentProvenanceVerified,
		Header: &StoredRecordHeader{Header: &protocol.RecordHeader{EntryId: node.EntryId.Bytes(), WriterSidecarId: writer.Bytes(), AgentId: agent.Bytes(), RunId: run.Bytes(),
			Tainted: true, Source: uint32(RecordSourceObserved), Kind: uint32(RecordKindSessionEntry)}}}
	return &harnessWritingRun{owner: owner, writer: writer, run: file}, node, record
}

func TestHarnessReleaseVerifiedNativeWrite(t *testing.T) {
	writer, node, record := testHarnessReleaseWrite(t)
	proof, ok := writer.candidate(node, record)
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
	changes := []func(*harnessWritingRun, *SessionReadNode, *RecordReadEntry){
		func(w *harnessWritingRun, n *SessionReadNode, r *RecordReadEntry) { w.run.NativeHarness = false },
		func(w *harnessWritingRun, n *SessionReadNode, r *RecordReadEntry) { n.Body.Links[0].Who = 1 },
		func(w *harnessWritingRun, n *SessionReadNode, r *RecordReadEntry) {
			r.Header.Header.EntryId = NewId().Bytes()
		},
		func(w *harnessWritingRun, n *SessionReadNode, r *RecordReadEntry) { w.run.TaintReasons = nil },
		func(w *harnessWritingRun, n *SessionReadNode, r *RecordReadEntry) { w.run.RunId = NewId() },
		func(w *harnessWritingRun, n *SessionReadNode, r *RecordReadEntry) { n.Source = RecordSourceHook },
		func(w *harnessWritingRun, n *SessionReadNode, r *RecordReadEntry) { n.WriterSidecarId = NewId() },
		func(w *harnessWritingRun, n *SessionReadNode, r *RecordReadEntry) {
			n.Body.Links[0].AgentId = NewId().Bytes()
		},
		func(w *harnessWritingRun, n *SessionReadNode, r *RecordReadEntry) { n.Body.Links[0].Version++ },
		func(w *harnessWritingRun, n *SessionReadNode, r *RecordReadEntry) {
			n.Body.Links[0].RepoId = NewId().Bytes()
		},
		func(w *harnessWritingRun, n *SessionReadNode, r *RecordReadEntry) { n.Body.Redactions = 1 },
		func(w *harnessWritingRun, n *SessionReadNode, r *RecordReadEntry) {
			r.AgentProvenance = RecordAgentProvenanceAsserted
		},
		func(w *harnessWritingRun, n *SessionReadNode, r *RecordReadEntry) { r.Header.Header.Tainted = false },
		func(w *harnessWritingRun, n *SessionReadNode, r *RecordReadEntry) { r.State = RecordEntryErased },
	}
	for i, change := range changes {
		writer, node, record := testHarnessReleaseWrite(t)
		change(writer, node, record)
		if _, ok := writer.candidate(node, record); ok {
			t.Fatalf("attributed changed evidence %d", i)
		}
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
