//go:build !js && !ios_extension && !sidecar_http

package sidecar

// One request in two logs, counted once.

import (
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
}

func (self *testBothLogsAuth) Member(sidecarId Id) (Id, bool)         { return self.memberId, true }
func (self *testBothLogsAuth) Vault(memberId Id) (Id, bool)           { return self.vaultId, true }
func (self *testBothLogsAuth) Consented(repoId Id, sidecarId Id) bool { return repoId == self.vaultId }
func (self *testBothLogsAuth) Reads(repoId Id, sidecarId Id) bool     { return true }
func (self *testBothLogsAuth) Writes(repoId Id, sidecarId Id) bool    { return true }
func (self *testBothLogsAuth) Logs() *RecordLogIds {
	return &RecordLogIds{Team: true, TeamRecordId: &self.teamRecordId}
}

// An owner's device takes a request that its vault and the team record hold once, with the approval an admin filed in the
// team record alone, and no more once it is cancelled there.
func TestApprovedCountsTheAnswersOfEveryLog(t *testing.T) {
	spend := newTestSpendWorld(t)
	world := newTestApproverWorld(t)
	ownId, adminId := world.sidecar.currentIdentity().SidecarId, spend.admin
	auth := &testBothLogsAuth{memberId: world.memberId, vaultId: world.vaultId, teamRecordId: NewId()}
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
	cancel := testRecordStored(t, &bridge.Signed{
		Body: testRecordStored(t, &protocol.ApprovalCancel{ApprovalId: request.Request.GetApprovalId()}),
		Type: uint32(bridge.SignedType_SIGNED_APPROVAL_CANCEL),
	})
	reader.readLog(auth.teamRecordId).ordered = append(team, row(RecordKindApprovalCancel, spend.adminDevice, 4, cancel))
	lists("after a cancel there", 0, 0)
}
