//go:build !js && !sidecar_http && !ios_extension

// Denials and cancels in a record log that close nothing, on sidecartest's streams: what approval_status, the request's
// notice and the device that would file one make of them. External, as record_approval_log_test.go, on its world.

package sidecar_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// device's cancel of request with the name of another device on it.
func (self *testRecordDevice) cancelAs(request *sidecar.StoredApprovalRequest, named *testRecordDevice) []byte {
	self.t.Helper()
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(self.cancel(request), signed); err != nil {
		self.t.Fatal(err)
	}
	signed.SignerId = named.sidecarId.Bytes()
	stored, err := proto.Marshal(signed)
	if err != nil {
		self.t.Fatal(err)
	}
	return stored
}

// The requester reads every cancel that closes its request, in the log's order and the same bytes once, and none that a
// device signed in another's name.
func TestRecordApprovalsReadEveryCancel(t *testing.T) {
	world := newTestRecordWorld(t)
	requester, phone, tablet := world.device(true), world.device(true), world.device(true)
	requesterRecord, phoneRecord, tabletRecord := requester.open(), phone.open(), tablet.open()
	request := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, "198.51.100.7").Bytes, "set it", nil))
	if _, err := requesterRecord.Approvals().FileRequest(request); err != nil {
		t.Fatal(err)
	}
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := requesterRecord.Approvals().Cancels(t.Context(), request.ApprovalId()); !errors.Is(err, sidecar.ErrRecordApprovalPending) {
		t.Errorf("before any cancel: %v", err)
	}
	phones, tablets := phone.cancel(request), tablet.cancel(request)
	for _, filed := range []struct {
		record *sidecar.SidecarRecord
		cancel []byte
	}{{tabletRecord, tablet.cancelAs(request, phone)}, {phoneRecord, phones}, {phoneRecord, phones}, {tabletRecord, tablets}} {
		if _, err := filed.record.Approvals().FileCancel(t.Context(), world.vaultId, filed.cancel); err != nil {
			t.Fatal(err)
		}
		if err := filed.record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	cancels, err := requesterRecord.Approvals().Cancels(t.Context(), request.ApprovalId())
	if err != nil || len(cancels) != 2 {
		t.Fatalf("%d cancels, %v", len(cancels), err)
	}
	for _, cancel := range [][]byte{phones, tablets} {
		if !bytes.Equal(cancels[0], cancel) && !bytes.Equal(cancels[1], cancel) {
			t.Error("a cancel that closes the request is not read")
		}
	}
	if cancel, err := requesterRecord.Approvals().Cancel(t.Context(), request.ApprovalId()); err != nil || !bytes.Equal(cancel, cancels[0]) {
		t.Errorf("the first cancel is not the first of all: %v", err)
	}
}

// approval_status goes on saying pending after a cancel in another device's name, as the approvers' lists do, and says
// cancelled after the approver's own.
func TestApprovalStatusTakesNoAnswerInAnothersName(t *testing.T) {
	world := newTestRecordWorld(t)
	requester, phone, writer := world.device(true), world.device(true), world.device(true)
	requesterRecord, phoneRecord, writerRecord := requester.open(), phone.open(), writer.open()
	request := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, "198.51.100.7").Bytes, "set it", nil))
	if _, err := requesterRecord.Approvals().FileRequest(request); err != nil {
		t.Fatal(err)
	}
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	projection := testRecordProjection(t, requesterRecord, 64)
	for _, step := range []struct {
		record *sidecar.SidecarRecord
		cancel []byte
		want   sidecar.ApprovalStatusState
	}{
		{record: writerRecord, cancel: writer.cancelAs(request, phone), want: sidecar.ApprovalStatusPending},
		{record: phoneRecord, cancel: phone.cancel(request), want: sidecar.ApprovalStatusCancelled},
	} {
		if _, err := step.record.Approvals().FileCancel(t.Context(), world.vaultId, step.cancel); err != nil {
			t.Fatal(err)
		}
		if err := step.record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		page, err := projection.Approvals(t.Context(), &sidecar.RecordApprovalArgs{})
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Rows) != 1 || page.Rows[0].State != step.want {
			t.Fatalf("want %s: %+v", step.want, page.Rows)
		}
	}
}

// An admin whom a request in the team record does not ask, and whose sidecar did not ask it, files no cancel of it: it
// would close nothing. The admin it asks files theirs.
func TestRecordTeamCancelOfAnothersRequestIsRefused(t *testing.T) {
	world := newTestTeamWorld(t)
	device, admin, colleague := world.memberDevice(true), world.adminDevice(), world.adminDevice()
	record, adminRecord, colleagueRecord := device.open(), admin.open(), colleague.open()
	adminMemberId := world.fixture.Members[admin.sidecarId]
	request := testRecordParsedRequest(t, world.approvalRequest(device, testRecordDnsSet(t, "198.51.100.7").Bytes, "set it", [][]byte{adminMemberId.Bytes()}))
	if _, err := record.Approvals().FileRequest(request); err != nil {
		t.Fatal(err)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := adminRecord.Ingester().Ingest(t.Context(), world.teamRecordId); err != nil {
			t.Fatal(err)
		}
		if err := adminRecord.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	waits := func(count int) {
		t.Helper()
		pending, err := adminRecord.Approvals().Pending(t.Context())
		if err != nil || len(pending) != count {
			t.Fatalf("the admin lists %d requests, want %d: %v", len(pending), count, err)
		}
	}
	waits(1)
	_, err := colleagueRecord.Approvals().FileCancel(t.Context(), world.teamRecordId, colleague.cancel(request))
	if !errors.Is(err, sidecar.ErrRecordApprovalNotAsked) {
		t.Errorf("a cancel by an admin it does not ask: %v", err)
	}
	if err := colleagueRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	waits(1)
	if _, err := adminRecord.Approvals().FileCancel(t.Context(), world.teamRecordId, admin.cancel(request)); err != nil {
		t.Fatal(err)
	}
	if err := adminRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	waits(0)
}

// A cancel in another device's name leaves the request its pending notice, by which the phones are woken: the repair
// removes none, and writes one that is gone. After the approver's own cancel it removes it.
func TestApprovalNoticeStandsUnderACancelInAnothersName(t *testing.T) {
	world := newTestRecordWorld(t)
	requester, phone, writer := world.device(true), world.device(true), world.device(true)
	vault := newTestApprovalNoticeVault()
	requesterRecord, notices := testApprovalNoticeRecord(requester, vault)
	phoneRecord, writerRecord := phone.open(), writer.open()
	request := testApprovalNoticeRequest(t, world, requester, "198.51.100.7")
	if _, err := requesterRecord.Approvals().FileRequest(request); err != nil {
		t.Fatal(err)
	}
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := notices.Pass(t.Context()); err != nil {
		t.Fatal(err)
	}
	stands := func(name string, want bool) {
		t.Helper()
		if _, err := notices.Repair(t.Context()); err != nil {
			t.Fatal(err)
		}
		notice, _ := testApprovalNoticeAt(t, vault, request.ApprovalId())
		if stands := notice != nil && sidecar.ApprovalNoticeState(notice.GetState()) == sidecar.ApprovalNoticeStatePending; stands != want {
			t.Fatalf("%s: a pending notice stands: %t", name, stands)
		}
	}
	stands("before any answer", true)
	files := func(record *sidecar.SidecarRecord, cancel []byte) {
		t.Helper()
		if _, err := record.Approvals().FileCancel(t.Context(), world.vaultId, cancel); err != nil {
			t.Fatal(err)
		}
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	files(writerRecord, writer.cancelAs(request, phone))
	stands("after a cancel in the phone's name", true)
	file := vault.file(testApprovalNoticePath(request.ApprovalId()))
	if err := vault.as(requester.sidecarId)(world.vaultId).RemoveNotice(t.Context(), testApprovalNoticePath(request.ApprovalId()), file.version); err != nil {
		t.Fatal(err)
	}
	stands("once its notice is gone", true)
	files(phoneRecord, phone.cancel(request))
	stands("after the phone's own cancel", false)
}

// A request that a member's sidecar filed in the team record under the id of another's keeps nobody from cancelling the
// other's: the admin it asks files theirs, and it waits no more.
func TestRecordTeamCancelFindsItsRequestBehindAnothers(t *testing.T) {
	world := newTestTeamWorld(t)
	device, other, admin, colleague := world.memberDevice(true), world.memberDevice(true), world.adminDevice(), world.adminDevice()
	adminRecord := admin.open()
	adminMemberId, colleagueMemberId := world.fixture.Members[admin.sidecarId], world.fixture.Members[colleague.sidecarId]
	action := testRecordDnsSet(t, "198.51.100.7").Bytes
	request := testRecordParsedRequest(t, world.approvalRequest(device, action, "set it", [][]byte{adminMemberId.Bytes()}))
	same := &protocol.ApprovalRequest{}
	if err := proto.Unmarshal(request.Bytes, same); err != nil {
		t.Fatal(err)
	}
	same.RequesterSidecarId, same.Approvers = other.sidecarId.Bytes(), [][]byte{colleagueMemberId.Bytes()}
	stored, err := proto.MarshalOptions{Deterministic: true}.Marshal(same)
	if err != nil {
		t.Fatal(err)
	}
	for _, filed := range []struct {
		device  *testRecordDevice
		request *sidecar.StoredApprovalRequest
	}{{device: other, request: testRecordParsedRequest(t, stored)}, {device: device, request: request}} {
		record := filed.device.open()
		if _, err := record.Approvals().FileRequest(filed.request); err != nil {
			t.Fatal(err)
		}
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		// each is ingested by itself, so that the other's stands first
		for range 2 {
			if err := adminRecord.Ingester().Ingest(t.Context(), world.teamRecordId); err != nil {
				t.Fatal(err)
			}
			if err := adminRecord.Flush(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}
	waits := func() (own bool, others bool) {
		t.Helper()
		pending, err := adminRecord.Approvals().Pending(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, waiting := range pending {
			if bytes.Equal(waiting.Request.Bytes, request.Bytes) {
				own = true
			} else {
				others = true
			}
		}
		return own, others
	}
	if own, others := waits(); !own || !others {
		t.Fatalf("before the cancel the admin lists their own %t, the other %t", own, others)
	}
	if _, err := adminRecord.Approvals().FileCancel(t.Context(), world.teamRecordId, admin.cancel(request)); err != nil {
		t.Fatalf("the admin it asks: %v", err)
	}
	if err := adminRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if own, others := waits(); own || !others {
		t.Errorf("after the cancel the admin lists their own %t, the other %t", own, others)
	}
}

// Another request of device's, under the id of request.
func testRecordSameId(world *testRecordWorld, device *testRecordDevice, request *sidecar.StoredApprovalRequest, approvers [][]byte) *sidecar.StoredApprovalRequest {
	world.t.Helper()
	action := testRecordDnsSet(world.t, "198.51.100.8").Bytes
	same := &protocol.ApprovalRequest{}
	if err := proto.Unmarshal(world.approvalRequest(device, action, "set the other", approvers), same); err != nil {
		world.t.Fatal(err)
	}
	actionId := sidecar.ApprovalActionId(request.ApprovalId(), action)
	same.ApprovalId, same.ActionId = request.ApprovalId().Bytes(), actionId[:]
	stored, err := proto.MarshalOptions{Deterministic: true}.Marshal(same)
	if err != nil {
		world.t.Fatal(err)
	}
	return testRecordParsedRequest(world.t, stored)
}

// A request that stands behind another's under the same id is decided as itself: its decision is filed under its own
// action, and its requester reads it, though the other's request is the first of that id both devices read.
func TestRecordDecisionFindsItsRequestBehindAnothers(t *testing.T) {
	world := newTestRecordWorld(t)
	requester, other, phone := world.device(true), world.device(true), world.device(true)
	requesterRecord, otherRecord, phoneRecord := requester.open(), other.open(), phone.open()
	request := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, "198.51.100.7").Bytes, "set it", nil))
	for _, filed := range []struct {
		record  *sidecar.SidecarRecord
		request *sidecar.StoredApprovalRequest
	}{{record: otherRecord, request: testRecordSameId(world, other, request, nil)}, {record: requesterRecord, request: request}} {
		if _, err := filed.record.Approvals().FileRequest(filed.request); err != nil {
			t.Fatal(err)
		}
		if err := filed.record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		// both read each as it lands, so that the other's stands first
		for _, record := range []*sidecar.SidecarRecord{requesterRecord, phoneRecord} {
			if err := record.Reader().Sync(t.Context(), world.vaultId); err != nil {
				t.Fatal(err)
			}
		}
	}
	decision := phone.decide(request)
	ref, err := phoneRecord.Approvals().FileDecision(t.Context(), world.vaultId, decision, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := phoneRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := phoneRecord.Reader().Sync(t.Context(), world.vaultId); err != nil {
		t.Fatal(err)
	}
	entry, ok := phoneRecord.Reader().Entry(world.vaultId, ref.EntryId)
	if !ok || !bytes.Equal(entry.Header.Header.GetActionId(), request.Request.GetActionId()) {
		t.Errorf("the decision is not filed under its request's action: %+v", entry)
	}
	want, err := sidecar.ParseStoredApprovalDecision(decision)
	if err != nil {
		t.Fatal(err)
	}
	decided, err := requesterRecord.Approvals().Decision(t.Context(), request.ApprovalId())
	if err != nil || !proto.Equal(decided.Signed, want.Signed) || !bytes.Equal(decided.Bytes, want.Bytes) {
		t.Errorf("the requester reads %+v, %v", decided, err)
	}
}

// An answer on a request of the member's own goes by their vault, where its requester waits for it, also where the team
// record's first request under that id is another's, which only the team record holds.
func TestRecordAnswerGoesByTheVaultBehindAnothersRequest(t *testing.T) {
	for _, cancels := range []bool{false, true} {
		world := newTestTeamWorld(t)
		admin, approver := world.adminDevice(), world.roleAdminDevice()
		requester, other := world.memberDevice(true), world.memberDevice(true)
		adminRecord, approverRecord, requesterRecord, otherRecord := admin.open(), approver.open(), requester.open(), other.open()
		request := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, "198.51.100.7").Bytes, "set it", nil))
		others := testRecordSameId(world.testRecordWorld, other, request, [][]byte{world.fixture.Members[admin.sidecarId].Bytes()})
		for _, filed := range []struct {
			record  *sidecar.SidecarRecord
			request *sidecar.StoredApprovalRequest
		}{{record: otherRecord, request: others}, {record: requesterRecord, request: request}} {
			if _, err := filed.record.Approvals().FileRequest(filed.request); err != nil {
				t.Fatal(err)
			}
			if err := filed.record.Flush(t.Context()); err != nil {
				t.Fatal(err)
			}
			// each is ingested by itself, so that the other's stands first
			world.ingest(adminRecord)
		}
		var err error
		if cancels {
			_, err = approverRecord.Approvals().FileCancel(t.Context(), world.teamRecordId, approver.cancel(request))
		} else {
			_, err = approverRecord.Approvals().FileDecision(t.Context(), world.teamRecordId, approver.decide(request), nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := approverRecord.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		if cancels {
			_, err = requesterRecord.Approvals().Cancel(t.Context(), request.ApprovalId())
		} else {
			_, err = requesterRecord.Approvals().Decision(t.Context(), request.ApprovalId())
		}
		if err != nil {
			t.Errorf("cancels %t: the requester reads no answer in its vault: %v", cancels, err)
		}
	}
}

// A request that asks an admin alone stands in the team record and never in its author's vault. Another that the author's
// other device filed there under the same id keeps its requester from neither the admin's decision nor their cancel.
func TestRecordRequesterLooksPastAnothersRequestInItsVault(t *testing.T) {
	for _, cancels := range []bool{false, true} {
		world := newTestTeamWorld(t)
		admin, requester, other := world.adminDevice(), world.roleAdminDevice(), world.memberDevice(true)
		adminRecord, requesterRecord, otherRecord := admin.open(), requester.open(), other.open()
		request := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, "198.51.100.7").Bytes, "set it",
			[][]byte{world.fixture.Members[admin.sidecarId].Bytes()}))
		for _, filed := range []struct {
			record  *sidecar.SidecarRecord
			request *sidecar.StoredApprovalRequest
		}{{record: otherRecord, request: testRecordSameId(world.testRecordWorld, other, request, nil)}, {record: requesterRecord, request: request}} {
			if _, err := filed.record.Approvals().FileRequest(filed.request); err != nil {
				t.Fatal(err)
			}
			if err := filed.record.Flush(t.Context()); err != nil {
				t.Fatal(err)
			}
			world.ingest(adminRecord)
		}
		if _, err := requesterRecord.Approvals().Decision(t.Context(), request.ApprovalId()); !errors.Is(err, sidecar.ErrRecordApprovalPending) {
			t.Fatalf("before any answer: %v", err)
		}
		answer := admin.decide(request)
		var err error
		if cancels {
			answer = admin.cancel(request)
			_, err = adminRecord.Approvals().FileCancel(t.Context(), world.teamRecordId, answer)
		} else {
			_, err = adminRecord.Approvals().FileDecision(t.Context(), world.teamRecordId, answer, nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := adminRecord.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		if cancels {
			cancel, err := requesterRecord.Approvals().Cancel(t.Context(), request.ApprovalId())
			if err != nil || !bytes.Equal(cancel, answer) {
				t.Errorf("the requester reads no cancel of the admin's: %v", err)
			}
			continue
		}
		want, err := sidecar.ParseStoredApprovalDecision(answer)
		if err != nil {
			t.Fatal(err)
		}
		decision, err := requesterRecord.Approvals().Decision(t.Context(), request.ApprovalId())
		if err != nil || !proto.Equal(decision.Signed, want.Signed) {
			t.Errorf("the requester reads %+v and not the admin's decision: %v", decision, err)
		}
	}
}

// The logs an inbox follows for its answers are those its requests are answered in: the author's vault, whose hints come
// from the record's own streams. A device that only deposits there follows none.
func TestRecordAnswersAreHintedByTheVaultTheyAreIn(t *testing.T) {
	world := newTestRecordWorld(t)
	requester, phone := world.device(true), world.device(true)
	request := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, "198.51.100.7").Bytes, "set it", nil))
	requesterRecord, phoneRecord := requester.open(), phone.open()
	if _, err := requesterRecord.Approvals().FileRequest(request); err != nil {
		t.Fatal(err)
	}
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	streams, _, logIds := requesterRecord.Approvals().AnswerLogs()
	if !slices.Equal(logIds, []sidecar.Id{world.vaultId}) {
		t.Fatalf("a requester's answers are read from %v", logIds)
	}
	hinted := make(chan struct{}, 8)
	defer streams.Subscribe(logIds[0], func(sidecar.Id) { hinted <- struct{}{} })()
	if _, err := phoneRecord.Approvals().FileCancel(t.Context(), world.vaultId, phone.cancel(request)); err != nil {
		t.Fatal(err)
	}
	if err := phoneRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	testRecordAwaitCommit(t, hinted)
	if _, _, logIds := world.device(false).open().Approvals().AnswerLogs(); len(logIds) != 0 {
		t.Fatalf("a depositor's answers are read from %v", logIds)
	}
}
