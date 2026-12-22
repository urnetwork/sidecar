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

// A summary is written by its own tool, whose record names the version, its push and the card the push is signed for.
func TestHarnessReleaseVerifiedNativeSummary(t *testing.T) {
	repo, push, card := NewId(), NewId(), NewId()
	record := func(change func(*agentSummaryRecord)) *agentSummaryRecord {
		record := &agentSummaryRecord{Name: "clerk", RepoId: repo.String(), Version: 2, PushId: push.String(), CardId: card.String()}
		if change != nil {
			change(record)
		}
		return record
	}
	// the evidence of an evs_write with the result of tool in its place
	attribute := func(tool, text string, record *agentSummaryRecord) (*HarnessHoldWriter, bool) {
		t.Helper()
		writing, node, entry := testHarnessReleaseWrite(t)
		details, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		message := NewHarnessPiToolResultMessage("summary-1", tool, []*HarnessPiBlock{NewHarnessPiTextBlock(text)}, details, false, 1)
		if node.Body.Item, err = NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", time.Unix(1, 0), message).Json(); err != nil {
			t.Fatal(err)
		}
		node.Body.Links = nil
		if !harnessWriteNode(node) && tool == AgentToolSummary {
			t.Fatal("the release passes over a summary's entry")
		}
		proof, ok := writing.candidate(node, entry)
		if ok && (proof.RunId != writing.run.RunId || proof.WriterId != writing.writer || proof.AgentId == card || proof.Container || proof.ReachesOut) {
			t.Fatalf("widened attribution: %+v", proof)
		}
		return proof, ok
	}
	proof, ok := attribute(AgentToolSummary, agentSummaryWrittenText, record(nil))
	if !ok || proof.Path != AgentSummaryPath("clerk") || proof.RepoId != repo || proof.PushId != push || proof.Version != 2 || proof.pushAgentId() != card {
		t.Fatalf("a native summary's writer: %+v, %t", proof, ok)
	}
	for i, claimed := range []*struct {
		tool, text string
		record     *agentSummaryRecord
	}{
		{tool: AgentToolList, text: agentSummaryWrittenText, record: record(nil)},
		{tool: AgentToolSummary, text: "Another's summary is written.", record: record(nil)},
		{tool: AgentToolSummary, text: agentSummaryWrittenText, record: record(func(record *agentSummaryRecord) { record.Name = "../cards/clerk" })},
		{tool: AgentToolSummary, text: agentSummaryWrittenText, record: record(func(record *agentSummaryRecord) { record.Version = 0 })},
		{tool: AgentToolSummary, text: agentSummaryWrittenText, record: record(func(record *agentSummaryRecord) { record.PushId = "" })},
		{tool: AgentToolSummary, text: agentSummaryWrittenText, record: record(func(record *agentSummaryRecord) { record.CardId = Id{}.String() })},
	} {
		if proof, ok := attribute(claimed.tool, claimed.text, claimed.record); ok {
			t.Errorf("claim %d attributed as %+v", i, proof)
		}
	}
}

// The push names the card, so the proof does too: another card's, or the running agent's own id, is no match.
func TestHarnessReleaseSummaryNamesItsCard(t *testing.T) {
	test := newTestHarnessHold()
	card := *test.history.Versions[0].Provenance.AgentId
	for _, expected := range []*struct {
		agent, card Id
		attributed  bool
	}{
		{agent: testConfigId("running agent"), card: card, attributed: true},
		{agent: testConfigId("running agent")},
		{agent: card, card: testConfigId("another card")},
		{card: card},
	} {
		test.proof.AgentId, test.proof.CardId = expected.agent, expected.card
		held, err := test.hold.Held(t.Context(), []HarnessHoldPath{test.path})
		if err != nil || len(held) != 1 || held[0].Attributed != expected.attributed || expected.attributed && held[0].AgentId != expected.agent {
			t.Errorf("agent %s, card %s: %+v, %v", expected.agent, expected.card, held, err)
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
