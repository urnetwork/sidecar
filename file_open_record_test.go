//go:build !ios_extension && !sidecar_http

// Only a complete, versioned file can be recorded as a file disclosure.
package sidecar

import (
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A disclosure may never carry a file's plaintext or an ambiguous act.
func TestFileEditorDisclosure(t *testing.T) {
	hash := sha256.Sum256([]byte("content"))
	link := &protocol.FileLink{Where: 1, Kind: 8, Who: 1, Path: "name", FileId: NewId().Bytes(), RepoId: NewId().Bytes(), RefId: NewId().Bytes(), Sha256: hash[:], Version: 1}
	body := &protocol.DisclosureBody{Act: RecordDisclosureActFile, Destination: 1, Target: "Mail", File: link}
	if err := RecordBodyValidate(RecordKindDisclosure, body); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*protocol.DisclosureBody){
		func(row *protocol.DisclosureBody) { row.Act = RecordDisclosureActOpening },
		func(row *protocol.DisclosureBody) { row.Destination = 0 },
		func(row *protocol.DisclosureBody) { row.Bodies = true },
		func(row *protocol.DisclosureBody) { row.Target = strings.Repeat("x", 65) },
		func(row *protocol.DisclosureBody) { row.File.Kind = 7 },
		func(row *protocol.DisclosureBody) { row.File.Version = 0 },
		func(row *protocol.DisclosureBody) { row.File.Sha256 = nil },
	} {
		invalid := proto.CloneOf(body)
		mutate(invalid)
		if err := RecordBodyValidate(RecordKindDisclosure, invalid); err == nil {
			t.Fatal("incomplete disclosure accepted")
		}
	}
	for _, attribution := range []uint32{4, 5} {
		body := &protocol.ChangeBody{PathCount: 1, Paths: []*protocol.ChangedPath{{Path: "name", Attribution: attribution}}}
		if err := RecordBodyValidate(RecordKindChange, body); (err == nil) != (attribution == 4) {
			t.Fatalf("attribution %d: %v", attribution, err)
		}
	}
}

// The native save has its own session type while rendering as a custom
// message. Neither an ordinary custom entry nor a forged write can claim it.
func TestFileEditorJournalAndReplay(t *testing.T) {
	link := &protocol.FileLink{Kind: 3, Who: 1, Where: 2, FileId: NewId().Bytes(), SidecarId: NewId().Bytes(), Path: "notes.md"}
	message := NewHarnessPiCustomMessageEntry(NewHarnessPiEntryId(), "", time.Unix(123, 0), "file_edit", "The person saved notes.md", false)
	node := &HarnessJournalNode{RunId: NewId(), AgentId: NewId(), Entry: message, fileEdit: &fileAgentNotice{link: link}}
	_, session, err := SessionNodeOfHarness(node, nil)
	if err != nil || session.Type != SessionNodeFileEdit || session.check() != nil {
		t.Fatalf("native edit rejected %v", err)
	}
	body := &protocol.SessionEntryBody{NodeId: NewId().Bytes(), Type: uint32(session.Type), Item: session.Item, ItemSha256: make([]byte, sha256.Size), ChainSha256: make([]byte, sha256.Size), Links: []*protocol.FileLink{link}}
	if err := RecordBodyValidate(RecordKindSessionEntry, body); err != nil {
		t.Fatal(err)
	}
	replay, err := sessionHarnessEntryOf(body.Item)
	if err != nil || !SessionNodeType(body.Type).MatchesPi(replay) {
		t.Fatalf("file edit cannot replay %v", err)
	}
	link.Who = 2
	link.AgentId = NewId().Bytes()
	if err := RecordBodyValidate(RecordKindSessionEntry, body); err == nil {
		t.Fatal("agent write became a person's edit")
	}
	if _, _, err := SessionNodeOfHarness(node, nil); err == nil {
		t.Fatal("forged save accepted")
	}
	session.FromHarness = true
	if err := session.check(); err == nil {
		t.Fatal("a hook supplied an editor event")
	}
	body.Links = nil
	if err := RecordBodyValidate(RecordKindSessionEntry, body); err == nil {
		t.Fatal("missing link accepted")
	}
	body.Redactions = 1
	if err := RecordBodyValidate(RecordKindSessionEntry, body); err != nil {
		t.Fatal("redacted link required", err)
	}
	other := NewHarnessPiCustomMessageEntry(NewHarnessPiEntryId(), "", message.Timestamp(), "other", "", false)
	if SessionNodeFileEdit.MatchesPi(other) || !SessionNodeCustomMessage.MatchesPi(other) {
		t.Fatal("custom message was misclassified")
	}
}

// Opening a session file is a person action with that run's scope.
// Reject a mismatched run and keep standalone opens outside every run.
func TestFileEditorOpenedLinkScope(t *testing.T) {
	agentId, runId := NewId(), NewId()
	link := &protocol.FileLink{Kind: 7, Who: 1, Where: 2, FileId: NewId().Bytes(), SidecarId: NewId().Bytes(), Path: "notes.md"}
	workspace := &fileWorkspaceTarget{agent: &harnessAgent{id: agentId, run: &HarnessRun{agentId: agentId, runId: runId}}}
	draft, err := fileOpenedDraft(workspace, nil, link, 123)
	if err != nil || draft.NoSession || draft.RunId == nil || *draft.RunId != runId || draft.AgentId == nil || *draft.AgentId != agentId || draft.Source != RecordSourceApprover {
		t.Fatal("lost session scope", err)
	}
	if err := RecordBodyValidate(draft.Kind, draft.Body); err != nil {
		t.Fatal(err)
	}
	body := draft.Body.(*protocol.ToolCallBody)
	if len(body.Links) != 1 || body.Links[0].Who != 1 || len(body.Links[0].AgentId) > 0 {
		t.Fatal("person attributed to agent")
	}
	workspace.agent.id = NewId()
	if _, err := fileOpenedDraft(workspace, nil, link, 123); err == nil {
		t.Fatal("mismatched run accepted")
	}
	// a repo's file opened from a session is that session's too
	workspace.agent.id = agentId
	shared, err := fileOpenedDraft(&fileEvsTarget{}, workspace.agent, link, 123)
	if err != nil || shared.NoSession || shared.RunId == nil || *shared.RunId != runId || shared.AgentId == nil || *shared.AgentId != agentId {
		t.Fatal("a repo's file lost the session it was opened from", err)
	}
	standalone, err := fileOpenedDraft(&fileEvsTarget{}, nil, link, 123)
	if err != nil || !standalone.NoSession || standalone.AgentId != nil || standalone.RunId != nil {
		t.Fatal("standalone file attributed to a run")
	}
	// and so is the copy the person exports from it, until the session ends
	for _, session := range []*harnessAgent{workspace.agent, nil} {
		exported := &RecordDraft{Kind: RecordKindDisclosure, Source: RecordSourceApprover, NoSession: true}
		if err := bindFileSession(exported, session); err != nil || exported.NoSession != (session == nil) || (exported.RunId == nil) != (session == nil) {
			t.Fatalf("the export of session %v is filed as %+v: %v", session != nil, exported, err)
		}
	}
	workspace.agent.id = NewId()
	if err := bindFileSession(&RecordDraft{NoSession: true}, workspace.agent); err == nil {
		t.Fatal("an export was filed under another agent's run")
	}
}
