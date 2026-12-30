//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

// The approver while the store gives no answer (record_approval_away.go).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// An approver's log that also answers from what it read before.
type testApproverAwayLog struct {
	*testApproverLog
	read []*RecordPendingApproval
	// the decisions filed with nothing read first
	own [][]byte
}

func (self *testApproverAwayLog) pendingRead() ([]*RecordPendingApproval, error) {
	return self.read, nil
}

func (self *testApproverAwayLog) fileOwnDecision(request *StoredApprovalRequest, storedSigned []byte) (*RecordEntryRef, error) {
	self.own = append(self.own, storedSigned)
	return &RecordEntryRef{LogId: NewId(), EntryId: NewId()}, nil
}

// An approver whose device's gate asked the person for two actions, one of which a server checks.
func newTestAwayApprover(t *testing.T) (*ApprovalApprover, *testApproverAwayLog, *testApprovalWorld, *StoredApprovalRequest, *StoredApprovalRequest) {
	t.Helper()
	world, own := newTestApproverWorld(t), newTestApprovalWorld(t)
	log := &testApproverAwayLog{testApproverLog: world.log}
	t.Cleanup(world.sidecar.installGate(own.gate, false))
	ask := func(action *StoredCanonicalAction) *StoredApprovalRequest {
		return own.pendingRequest(own.gate.Authorize(t.Context(), own.action(action), nil))
	}
	return NewApprovalApprover(world.sidecar, log), log, own, ask(own.mailAction("a@example.com")), ask(testApproverDnsSet(t, "198.51.100.7"))
}

// Only silence has this device list its own requests from its ledger, beside what it read of others' before. With none of its own, and at
// any answer, the log's error stands.
func TestApproverListsItsOwnWhileTheStoreIsSilent(t *testing.T) {
	approver, log, own, mail, dns := newTestAwayApprover(t)
	other := &RecordPendingApproval{LogId: NewId(), EntryId: NewId(), Request: testApproverOthersRequest(t)}
	log.read = []*RecordPendingApproval{other, {LogId: NewId(), EntryId: NewId(), Request: mail}}
	log.pendingErr = errTestNoRoute
	pending, err := approver.waiting(t.Context())
	if err != nil || len(pending) != 3 {
		t.Fatalf("%d requests, %v", len(pending), err)
	}
	for _, waiting := range pending {
		approvalId := waiting.Request.ApprovalId()
		if isOwn := approvalId == mail.ApprovalId() || approvalId == dns.ApprovalId(); waiting.isAway != isOwn || !isOwn && waiting != other {
			t.Errorf("%+v", waiting)
		}
	}
	refused := &EvsError{Status: http.StatusForbidden, Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE}
	log.pendingErr = refused
	if _, err := approver.waiting(t.Context()); !errors.Is(err, refused) {
		t.Fatal("refused:", err)
	}
	log.pendingErr = errTestNoRoute
	for _, request := range []*StoredApprovalRequest{mail, dns} {
		if _, err := own.inbox.Receive(t.Context(), own.approveOn(request, true, 1)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := approver.waiting(t.Context()); !errors.Is(err, errTestNoRoute) {
		t.Fatal("with none of its own:", err)
	}
}

// The decision goes into the journal and to the gate at once, which knows that it was given here. One that doesn't count leaves nothing.
func TestApproverDecidesItsOwnWhileTheStoreIsSilent(t *testing.T) {
	approver, log, own, mail, dns := newTestAwayApprover(t)
	log.pendingErr = errTestNoRoute
	start := own.clock.Now()
	own.clock.advance(1)
	find := func(request *StoredApprovalRequest) *RecordPendingApproval {
		waiting, err := approver.find(t.Context(), request.ApprovalId())
		if err != nil {
			t.Fatal(err)
		}
		return waiting
	}
	if err := approvalAwayRefusal(find(dns)); !errors.Is(err, ErrApprovalNeedsServer) {
		t.Fatal("one that a server checks:", err)
	}
	waiting := find(mail)
	if err := approvalAwayRefusal(waiting); err != nil {
		t.Fatal(err)
	}
	decision := own.approveOn(mail, true, 1)
	if err := approver.fileDecision(context.Background(), waiting, decision); err != nil {
		t.Fatal(err)
	}
	if len(log.own) != 1 || !bytes.Equal(log.own[0], decision) || len(log.decisions) != 0 || own.status(mail.ApprovalId()) != ApprovalStatusApproved {
		t.Fatalf("%d filed here, %d in the log, the approval is %s", len(log.own), len(log.decisions), own.status(mail.ApprovalId()))
	}
	if !own.inbox.approvedAway(mail.ApprovalId(), start) || own.inbox.approvedAway(mail.ApprovalId(), own.clock.Now()) {
		t.Fatal("when it was given")
	}
	// signed for another request
	if err := own.inbox.receiveAway(t.Context(), dns.ApprovalId(), []byte("no decision")); err == nil || own.inbox.approvedAway(dns.ApprovalId(), start) {
		t.Fatal("a decision that doesn't read:", err)
	}
	own.open()
	if own.inbox.approvedAway(mail.ApprovalId(), start) {
		t.Fatal("known after a restart")
	}
}

// A request that another device filed.
func testApproverOthersRequest(t *testing.T) *StoredApprovalRequest {
	t.Helper()
	other := newTestApproverWorld(t)
	return other.put(other.requesterId, testApproverDnsSet(t, "198.51.100.9"), "")
}
