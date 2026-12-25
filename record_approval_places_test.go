//go:build !js && !ios_extension && !sidecar_http

package sidecar

// One request in two logs, counted once.

import (
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An owner's rights: their device reads and writes the member's vault and the team record.
type testBothLogsAuth struct {
	RecordAuthUnavailable
	memberId     Id
	vaultId      Id
	teamRecordId Id
	// whose device a sidecar is, where it is not memberId's, and the keys that sign their answers
	otherMemberIds map[Id]Id
	identityKeys   map[Id][]byte
}

// The key the test gave the device.
func (self *testBothLogsAuth) IdentityKey(sidecarId Id) []byte { return self.identityKeys[sidecarId] }

// The device's own member; everyone else's is the owner.
func (self *testBothLogsAuth) Member(sidecarId Id) (Id, bool) {
	if memberId, ok := self.otherMemberIds[sidecarId]; ok {
		return memberId, true
	}
	return self.memberId, true
}

// The one vault, whoever is asked for.
func (self *testBothLogsAuth) Vault(memberId Id) (Id, bool) { return self.vaultId, true }

// The device is consented to the vault alone.
func (self *testBothLogsAuth) Consented(repoId Id, sidecarId Id) bool { return repoId == self.vaultId }

// The device reads both logs.
func (self *testBothLogsAuth) Reads(repoId Id, sidecarId Id) bool { return true }

// The device writes both logs.
func (self *testBothLogsAuth) Writes(repoId Id, sidecarId Id) bool { return true }

// The vault and the team record.
func (self *testBothLogsAuth) Logs() *RecordLogIds {
	return &RecordLogIds{Team: true, TeamRecordId: &self.teamRecordId}
}

// An owner's device takes a request that its vault and the team record hold once, with the approval an admin filed in the
// team record alone, and no more once it is cancelled there. A denial or a cancel by a colleague whom the
// request does not ask, in the admin's name or their own, takes nothing from the list.
func TestApprovedCountsTheAnswersOfEveryLog(t *testing.T) {
	spend := newTestSpendWorld(t)
	world := newTestApproverWorld(t)
	ownId, adminId := world.sidecar.currentIdentity().SidecarId, spend.admin
	auth := &testBothLogsAuth{
		memberId: world.memberId, vaultId: world.vaultId, teamRecordId: NewId(),
		otherMemberIds: map[Id]Id{spend.adminDevice: adminId, spend.otherDevice: spend.other},
		identityKeys: map[Id][]byte{
			spend.adminDevice: testIdentityPublicKey(spend.keys[spend.adminDevice]),
			spend.otherDevice: testIdentityPublicKey(spend.keys[spend.otherDevice]),
		},
	}
	stored := world.put(world.requesterId, testDeliverPublish(t, world.requesterId), "").Request
	stored.Approvers = [][]byte{world.memberId.Bytes(), adminId.Bytes()}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	request, err := ParseStoredApprovalRequest(encoded)
	if err != nil {
		t.Fatal(err)
	}
	row := func(kind RecordKind, writer Id, seq uint64, body []byte) *RecordReadEntry {
		return &RecordReadEntry{
			EntryId: Id{byte(seq)}, State: RecordEntryLive, Body: body,
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
				Kind: uint32(kind), WriterSidecarId: writer.Bytes(), Seq: seq, ActionId: request.Request.GetActionId(),
			}},
		}
	}
	reader := NewRecordReader(&RecordReaderArgs{SidecarId: ownId, Auth: func() RecordAuthView { return auth }})
	approvals := &RecordApprovals{
		writer: &recordWriter{sidecarId: ownId, authFunc: func() RecordAuthView { return auth }, clock: world.sidecar.clock, loaded: true},
		reader: reader,
	}
	reader.readLog(auth.vaultId).ordered = []*RecordReadEntry{row(RecordKindApproval, world.requesterId, 1, request.Bytes)}
	team := []*RecordReadEntry{row(RecordKindApproval, world.requesterId, 2, request.Bytes)}
	reader.readLog(auth.teamRecordId).ordered = team
	lists := func(name string, count int, approvalCount int) {
		t.Helper()
		approved, err := approvals.approved()
		if err != nil || len(approved) != count {
			t.Fatalf("%s: %d requests, want %d: %v", name, len(approved), count, err)
		}
		if 0 < count && (approved[0].LogId != auth.vaultId || len(approved[0].Approvals) != approvalCount || !approved[0].Approved) {
			t.Errorf("%s: %d approvals on the request of %s, want %d", name, len(approved[0].Approvals), approved[0].LogId, approvalCount)
		}
	}
	lists("before any answer", 0, 0)
	approve := testQuorumDecision(t, spend, request, adminId, spend.adminDevice, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE)
	team = append(team, row(RecordKindApprovalDecision, spend.adminDevice, 3, approve))
	reader.readLog(auth.teamRecordId).ordered = team
	lists("after an admin's approval", 1, 1)
	cancel := testDeliveryCancel(t, spend, request.ApprovalId(), spend.adminDevice)
	// a colleague the request does not ask answers in their own name, or in the admin's
	forgedCancel := &bridge.Signed{}
	if err := proto.Unmarshal(testDeliveryCancel(t, spend, request.ApprovalId(), spend.otherDevice), forgedCancel); err != nil {
		t.Fatal(err)
	}
	forgedCancel.SignerId = spend.adminDevice.Bytes()
	for _, colleagues := range []*RecordReadEntry{
		row(RecordKindApprovalDecision, spend.otherDevice, 4, testQuorumDecision(t, spend, request, adminId, spend.otherDevice, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY)),
		row(RecordKindApprovalCancel, spend.otherDevice, 5, testRecordStored(t, forgedCancel)),
		row(RecordKindApprovalDecision, spend.otherDevice, 6, testQuorumDecision(t, spend, request, spend.other, spend.otherDevice, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY)),
		row(RecordKindApprovalCancel, spend.otherDevice, 7, testDeliveryCancel(t, spend, request.ApprovalId(), spend.otherDevice)),
	} {
		team = append(team, colleagues)
		reader.readLog(auth.teamRecordId).ordered = team
		lists("after a colleague's answer", 1, 1)
	}
	reader.readLog(auth.teamRecordId).ordered = append(slices.Clone(team), row(RecordKindApprovalCancel, spend.adminDevice, 8, cancel))
	lists("after a cancel there", 0, 0)
	denial := testQuorumDecision(t, spend, request, adminId, spend.adminDevice, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY)
	reader.readLog(auth.teamRecordId).ordered = append(slices.Clone(team), row(RecordKindApprovalDecision, spend.adminDevice, 8, denial))
	lists("after a denial there", 0, 0)
}
