//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A support host at the approval world's gate as it is now, over its reopening.
type testSupportApprovalHost struct {
	*testSupportHost
	approvals *testApprovalWorld
}

func (self *testSupportApprovalHost) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	return self.approvals.gate.Authorize(ctx, action, decision)
}

// An agent's message to support at §16.6's own gate: it waits in the outbox over the end of the process, goes once after
// the person's yes, and never after their no.
func TestSupportMessageWaitsAtTheApprovalGate(t *testing.T) {
	approvals := newTestApprovalWorld(t)
	world := newTestSupportWorld(t)
	host := &testSupportApprovalHost{testSupportHost: world.host, approvals: approvals}
	store := newTestMemoryStore()
	open := func() {
		t.Helper()
		world.client.Close()
		client, err := NewSupportClient(&SupportClientArgs{
			Host: host, Settings: world.client.settings, Log: world.log, Clock: world.clock, HttpClient: world.service.client(),
			Store: func() (SidecarStore, error) { return store, nil }, Sources: world.sources.all(), manual: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.Close)
		world.client = client
		approvals.lookups[SidecarActionSupportSend] = client.lookup
		approvals.open()
	}
	open()
	ask := func(text string) (clientRef string, request *StoredApprovalRequest) {
		t.Helper()
		run := &SupportRun{RunId: approvals.runId, ToolCallId: text, Private: true, MarksKnown: true}
		result, err := world.send(world.harnessArgs(text, run))
		if err != nil || result.Outcome != SupportOutcomeApprovalPending || result.ApprovalId == nil {
			t.Fatalf("%q waits for the person: %+v, %v", text, result, err)
		}
		return result.ClientRef, approvals.pendingRequest(&ApprovalPendingError{ApprovalId: *result.ApprovalId})
	}
	answer := func(request *StoredApprovalRequest, verdict protocol.ApprovalVerdict) {
		t.Helper()
		approvals.log.putDecision(request.ApprovalId(), approvals.decision(request, approvals.spend.phone,
			protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, verdict, 1))
		if err := approvals.inbox.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	passes := func() {
		for range 3 {
			world.pass()
		}
	}
	wanted, approved := ask("the tunnel stops every hour")
	unwanted, denied := ask("the page is slow")
	if approved.ApprovalId() == denied.ApprovalId() || SidecarActionKind(approved.Action.Action.GetKind()) != SidecarActionSupportSend {
		t.Fatalf("each message asks for itself: %s, %s", approved.ApprovalId(), denied.ApprovalId())
	}
	passes()
	open()
	passes()
	if posts := world.service.snapshot(); len(posts) != 0 || len(world.outbox()) != 2 {
		t.Fatalf("%d messages went before the person answered", len(posts))
	}
	answer(denied, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY)
	answer(approved, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE)
	for range 2 {
		open()
		passes()
		if posts := world.service.snapshot(); len(posts) != 1 || posts[0].approved != SupportApprovedPerson {
			t.Fatalf("%d messages went after one yes and one no", len(posts))
		}
	}
	if sent := testSupportOutboxMessage(world.outbox(), wanted); sent != nil && sent.State == "awaiting_approval" {
		t.Fatalf("the approved message still waits: %+v", sent)
	}
	// a message its person refused waits for nothing any more
	if held := testSupportOutboxMessage(world.outbox(), unwanted); held != nil {
		t.Fatalf("the refused message: %+v", held)
	}
	if status := approvals.status(approved.ApprovalId()); status != ApprovalStatusSpent {
		t.Fatalf("the approval is %s", status)
	}
}
