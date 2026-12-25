//go:build !sidecar_http && !ios_extension

// Denials and cancels in a record log that close nothing, on sidecartest's streams: what approval_status, the request's
// notice and the device that would file one make of them. External, as record_approval_log_test.go, on its world.

package sidecar_test

import (
	"bytes"
	"errors"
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
