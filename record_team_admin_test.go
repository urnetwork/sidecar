//go:build !js && !ios_extension && !sidecar_http

package sidecar_test

// The team record once the device that made it is gone.

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// An Owner's or Admin's device that administers the team record by its member's role, while a device a row names keeps
// it: it holds every right there, and its own entries go there as deposits (§8.8's team_record row).
func (self *testTeamWorld) roleAdminDevice() *testRecordDevice {
	self.t.Helper()
	device := self.memberDevice(true)
	repo := self.fixture.Repos[self.teamRecordId]
	repo.Readers = append(repo.Readers, device.sidecarId)
	repo.Writers = append(repo.Writers, device.sidecarId)
	repo.Admins = append(repo.Admins, device.sidecarId)
	repo.ByRole = append(repo.ByRole, device.sidecarId)
	repo.RoleAdmins = append(repo.RoleAdmins, device.sidecarId)
	scope := sidecartest.RecordStreamsScope{Read: true, Write: true, Deposit: true, Admin: true}
	if err := self.streams.Grant(self.teamRecordId, device.sidecarId, scope); err != nil {
		self.t.Fatal(err)
	}
	self.publish()
	return device
}

// The team record's entries as a reader of it holds them, by id, which raised no alarm.
func (self *testTeamWorld) readTeam() map[sidecar.Id]*sidecar.RecordReadEntry {
	self.t.Helper()
	reader := self.newReader(nil, nil)
	if err := reader.reader.Sync(self.t.Context(), self.teamRecordId); err != nil {
		self.t.Fatal(err)
	}
	if reasons := reader.reasons(); len(reasons) != 0 {
		self.t.Errorf("a reader of the team record raises %v", reasons)
	}
	entries := map[sidecar.Id]*sidecar.RecordReadEntry{}
	for _, entry := range reader.reader.Entries(self.teamRecordId) {
		entries[entry.EntryId] = entry
	}
	return entries
}

// The ids of the entries a run's drafts leave in the team record, deposited or in the device's own stream, all sent.
func (self *testTeamWorld) filesRun(record *sidecar.SidecarRecord) []sidecar.Id {
	self.t.Helper()
	runId := sidecar.NewId()
	self.runs.StartRun(runId)
	entryIds := []sidecar.Id{}
	for _, draft := range testTeamRunDrafts(&runId) {
		for _, ref := range testRecordAppendAll(self.t, record, draft) {
			if ref.LogId == self.teamRecordId {
				entryIds = append(entryIds, ref.EntryId)
			}
		}
	}
	if len(entryIds) != 3 {
		self.t.Fatalf("a run left %d entries for the team record", len(entryIds))
	}
	if err := record.Flush(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
	return entryIds
}

// Takes in the team record's deposits on record's device: writes them, then consumes them.
func (self *testTeamWorld) ingest(record *sidecar.SidecarRecord) {
	self.t.Helper()
	for range 2 {
		if err := record.Ingester().Ingest(self.t.Context(), self.teamRecordId); err != nil {
			self.t.Fatal(err)
		}
		if err := record.Flush(self.t.Context()); err != nil {
			self.t.Fatal(err)
		}
	}
}

// A device that administers the team record by its role deposits its entries as a member's does while the record's maker
// stands, and takes none in. Once the maker is gone it writes its own stream there and takes in what everyone deposits,
// so no entry waits for a computer that never comes back.
func TestRecordTeamRoleAdminKeepsItOnceItsMakerIsGone(t *testing.T) {
	world := newTestTeamWorld(t)
	maker, member, role := world.adminDevice(), world.memberDevice(true), world.roleAdminDevice()
	makerRecord, memberRecord, roleRecord := maker.open(), member.open(), role.open()
	filed := append(world.filesRun(memberRecord), world.filesRun(roleRecord)...)
	if deposits := world.teamDeposits(role.sidecarId, role.sidecarId); len(deposits) != 3 {
		t.Fatalf("the role's device left %d entries as deposits", len(deposits))
	}
	if err := roleRecord.Ingester().Ingest(t.Context(), world.teamRecordId); !errors.Is(err, sidecar.ErrRecordNotIngester) {
		t.Fatalf("the role's device takes deposits in beside the maker: %v", err)
	}
	world.ingest(makerRecord)

	repo := world.fixture.Repos[world.teamRecordId]
	repo.Readers, repo.Writers = removeTestId(repo.Readers, maker.sidecarId), removeTestId(repo.Writers, maker.sidecarId)
	repo.ByRole = nil
	world.publish()
	// what the record's loop does for a log it may write from now on: a draft spools until the stream's head is read
	if err := roleRecord.PrepareDirectWrites(t.Context()); err != nil {
		t.Fatal(err)
	}
	filed = append(filed, world.filesRun(memberRecord)...)
	filed = append(filed, world.filesRun(roleRecord)...)
	if deposits := world.teamDeposits(role.sidecarId, role.sidecarId); len(deposits) != 0 {
		t.Errorf("the role's device still leaves %d entries as deposits", len(deposits))
	}
	world.ingest(roleRecord)
	if deposits := world.teamDeposits(member.sidecarId, role.sidecarId); len(deposits) != 0 {
		t.Errorf("%d of the member's entries wait with nobody to take them in", len(deposits))
	}
	held := world.readTeam()
	if len(held) != len(filed) {
		t.Errorf("the team record holds %d entries of %d", len(held), len(filed))
	}
	for _, entryId := range filed {
		if entry := held[entryId]; entry == nil || entry.State != sidecar.RecordEntryLive || len(entry.Body) == 0 {
			t.Errorf("entry %s reads as %+v", entryId, entry)
		}
	}
}

// The first erasure a person confirms at such a device names the device in the network's log before anything goes, and
// takes the deposit holding the entry in first, so the other entries of that deposit stay: here while the record's maker
// stands.
func TestRecordTeamRoleAdminErasesUnderItsOwnRow(t *testing.T) {
	testRecordTeamRoleAdminErases(t, false)
}

// As TestRecordTeamRoleAdminErasesUnderItsOwnRow, once the record's maker is gone and the device keeps the record by its role
// alone.
func TestRecordTeamRoleAdminErasesUnderItsOwnRowOnceTheMakerIsGone(t *testing.T) {
	testRecordTeamRoleAdminErases(t, true)
}

// A member's role admin erases what the member wrote to the team record, whether or not the entry's maker is still in
// the network.
func testRecordTeamRoleAdminErases(t *testing.T, makerGone bool) {
	world := newTestTeamWorld(t)
	member, role := world.memberDevice(true), world.roleAdminDevice()
	if makerGone {
		world.fixture.Repos[world.teamRecordId].ByRole = nil
		world.publish()
	}
	memberRecord, roleRecord := member.open(), role.open()
	filed := world.filesRun(memberRecord)
	rows := 0
	args := &sidecar.RecordEraseArgs{LogId: world.teamRecordId, EntryIds: filed[1:2], Reason: sidecar.RecordErasureReasonPerson,
		Statements: func(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
			admin, ok := body.(*protocol.RepoAdmin)
			if !ok || kind != bridge.SignedType_SIGNED_REPO_ADMIN || !bytes.Equal(admin.GetRepoId(), world.teamRecordId.Bytes()) ||
				!bytes.Equal(admin.GetSidecarId(), role.sidecarId.Bytes()) || admin.GetChange() != protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD {
				t.Errorf("the erasure filed %v, %v", kind, body)
			}
			rows++
			repo := world.fixture.Repos[world.teamRecordId]
			repo.ByRole, repo.RoleAdmins = nil, nil
			world.publish()
			return nil
		}}
	if _, err := roleRecord.Eraser().Erase(t.Context(), args); !errors.Is(err, sidecar.ErrRecordEraseUnconfirmed) || rows != 0 {
		t.Fatalf("an unconfirmed erasure filed %d rows: %v", rows, err)
	}
	confirmed := *args
	confirmed.Confirmed = true
	if _, err := memberRecord.Eraser().Erase(t.Context(), &confirmed); !errors.Is(err, sidecar.ErrRecordEraseNotAdmin) || rows != 0 {
		t.Fatalf("a member's erasure filed %d rows: %v", rows, err)
	}
	result, err := roleRecord.Eraser().Erase(t.Context(), &confirmed)
	if err != nil || rows != 1 || len(result.Erased) != 1 || result.Erased[0] != filed[1] {
		t.Fatalf("the erasure after %d rows: %+v, %v", rows, result, err)
	}
	world.ingest(roleRecord)
	held := world.readTeam()
	for _, entryId := range []sidecar.Id{filed[0], filed[2]} {
		if entry := held[entryId]; entry == nil || entry.State != sidecar.RecordEntryLive || len(entry.Body) == 0 {
			t.Errorf("an entry of the same deposit reads as %+v", entry)
		}
	}
	// the named one was still a deposit, so the record never takes it in, and the erasure entry says who erased it
	if entry := held[filed[1]]; entry != nil {
		t.Errorf("the erased entry reads as %+v", entry)
	}
	erasures := 0
	for _, entry := range held {
		if entry.Kind() == sidecar.RecordKindErasure && bytes.Equal(entry.Header.Header.GetWriterSidecarId(), role.sidecarId.Bytes()) {
			erasures++
		}
	}
	if erasures != 1 || len(held) != 3 {
		t.Errorf("the team record holds %d entries, %d of them the device's erasure", len(held), erasures)
	}
}

// A member that deposits an erasure entry of its own making erases nothing: a reader goes on showing what it names, and
// the ingester goes on taking it in.
func TestRecordTeamDepositedErasureErasesNothing(t *testing.T) {
	world := newTestTeamWorld(t)
	maker, member := world.adminDevice(), world.memberDevice(true)
	makerRecord, memberRecord := maker.open(), member.open()
	logId := world.teamRecordId
	named := sidecar.NewId()
	forge := func(entryIds ...sidecar.Id) {
		t.Helper()
		body := &protocol.ErasureBody{ErasureId: sidecar.NewId().Bytes(), Reason: uint32(sidecar.RecordErasureReasonPerson)}
		for _, entryId := range append(entryIds, named) {
			body.EntryIds = append(body.EntryIds, entryId.Bytes())
		}
		testRecordAppendAll(t, memberRecord, &sidecar.RecordDraft{
			Kind: sidecar.RecordKindErasure, Source: sidecar.RecordSourceApprover, NoSession: true, Body: body, LogId: &logId,
		})
		if err := memberRecord.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	first := world.filesRun(memberRecord)
	forge(first...)
	world.ingest(makerRecord)
	held := world.readTeam()
	if len(held) != len(first)+1 {
		t.Errorf("the team record holds %d entries", len(held))
	}
	for _, entryId := range first {
		if entry := held[entryId]; entry == nil || entry.State != sidecar.RecordEntryLive || len(entry.Body) == 0 {
			t.Errorf("an entry a member's erasure names reads as %+v", entry)
		}
	}
	if makerRecord.Reader().Erased(logId, named) {
		t.Error("the ingester refuses an entry only a member's erasure names")
	}
}
