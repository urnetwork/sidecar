//go:build !ios_extension && !sidecar_http && !js

// The run a person's export of an open file is filed under, read from a Harness with a live session.
package sidecar

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Keeps the drafts a record could not seal yet, and drains none.
type testFileExportSpool struct {
	records []*SpoolRecord
}

func (self *testFileExportSpool) Append(record *SpoolRecord) error {
	self.records = append(self.records, record)
	return nil
}

func (self *testFileExportSpool) Drain(ctx context.Context, consume func(id SpoolRecordId, record *SpoolRecord) error) error {
	return nil
}

// The copy a person exports from a file they opened in a session goes to their record under that session's run, and
// under none once the session is gone.
func TestFileEditorExportIsFiledUnderItsSession(t *testing.T) {
	core, _, _ := testFileEditorHost(t)
	world := newHarnessTestWorld(t, nil, nil, nil)
	opened := world.agent(t, nil)
	world.harness.stateLock.Lock()
	agent := world.harness.agents[opened.Id()]
	world.harness.stateLock.Unlock()
	harness, err := core.Harness()
	if err != nil {
		t.Fatal(err)
	}
	identity, vaultId, spool := core.Identity(), NewId(), &testFileExportSpool{}
	auth := &testRecordVaultAuth{fuzzRecordAuth: &fuzzRecordAuth{writerId: identity.SidecarId, logId: vaultId, publicKey: identity.IdentityPublicKey}, memberId: NewId()}
	core.records.stateLock.Lock()
	core.records.forNetworkWithLock(*core.knownNetworkId())
	// loaded, with older drafts in the spool that are not due: what is appended goes to the spool as it stands
	core.records.record = &SidecarRecord{writer: &recordWriter{
		sidecarId: identity.SidecarId, identityPublicKey: identity.IdentityPublicKey, settings: defaultSidecarRecordSettings(), clock: core.clock, log: core.log,
		authFunc: func() RecordAuthView { return auth }, runs: RecordRunViewMissing{}, spool: spool, wake: make(chan struct{}, 1),
		loaded: true, spoolBacklog: true, drainRetryMillis: core.clock.Now().Add(time.Hour).UnixMilli(),
	}}
	core.records.stateLock.Unlock()
	hash := sha256.Sum256([]byte("content"))
	link := &protocol.FileLink{Where: 1, Kind: 8, Who: 1, Path: "name", FileId: NewId().Bytes(), RepoId: NewId().Bytes(), RefId: NewId().Bytes(), Sha256: hash[:], Version: 1}
	base := &fileEditorVersion{path: "name", link: link, token: fileVersionToken(link), data: []byte("content")}
	editor := &fileOpenSession{
		session: &fileEditorSession{settings: DefaultFileEditorSettings(), base: base},
		store:   &fileOpenStore{sidecar: core, route: fileSaveRoute{AgentId: agent.id.String()}},
	}
	for index, live := range []bool{true, false} {
		harness.stateLock.Lock()
		delete(harness.agents, agent.id)
		if live {
			harness.agents[agent.id] = agent
		}
		harness.stateLock.Unlock()
		packet, err := editor.prepareExport(base, "share", link, vaultId)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := core.recordFileExport(editor, packet.Ticket, &FileDestination{Kind: "share", Target: "Mail"}); err != nil {
			t.Fatalf("the export with the session live %t: %v", live, err)
		}
		if len(spool.records) != index+1 {
			t.Fatalf("%d drafts were filed for %d exports", len(spool.records), index+1)
		}
		draft, ok := decodeRecordSpoolDraft(spool.records[index].Bytes)
		if !ok || RecordKind(draft.Kind) != RecordKindDisclosure || draft.LogId == nil || *draft.LogId != vaultId {
			t.Fatalf("the export was filed as %+v", draft)
		}
		if draft.NoSession == live || (draft.RunId != nil) != live || (draft.AgentId != nil) != live ||
			live && (*draft.RunId != agent.run.Id() || *draft.AgentId != agent.id) {
			t.Errorf("with the session live %t the export is of the run %v and the agent %v", live, draft.RunId, draft.AgentId)
		}
	}
}
