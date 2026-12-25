//go:build !ios_extension && !sidecar_http

// The person's decision that an enclave's request is answered with (enclavePersonDecision).

package sidecar

import (
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An approval given again on the tablet, once the phone that gave it was revoked, is the one an enclave is handed: it
// refuses the phone's. A decision that no person gave, and a request with none, hand it nothing.
func TestEnclaveIsHandedTheApprovalThatStands(t *testing.T) {
	world := newTestApprovalWorld(t)
	request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("someone@example.com")), nil))
	if decision, err := enclavePersonDecision(world.inbox, world.state(request.ApprovalId()), request); decision != nil || !errors.Is(err, ErrSidecarGateDenied) {
		t.Errorf("a request nobody answered hands %v, %v", decision, err)
	}
	world.answers(request, world.spend.phone, 1)
	tablet := world.admitTablet()
	world.revokePhone()
	want := &bridge.Signed{}
	if err := proto.Unmarshal(world.answers(request, tablet, 1), want); err != nil {
		t.Fatal(err)
	}
	if status := world.status(request.ApprovalId()); status != ApprovalStatusApproved {
		t.Fatalf("approved again it is %s", status)
	}
	decision, err := enclavePersonDecision(world.inbox, world.state(request.ApprovalId()), request)
	if err != nil || !proto.Equal(decision, want) {
		signerId, _ := IdFromBytes(decision.GetSignerId())
		t.Errorf("the enclave is handed the decision of %s, not of the tablet %s: %v", signerId, tablet, err)
	}

	harnessed := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("another@example.com")), nil))
	if _, err := world.inbox.Receive(t.Context(), world.decision(harnessed, world.spend.laptop, protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS,
		protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, 1)); err != nil {
		t.Fatal(err)
	}
	if decision, err := enclavePersonDecision(world.inbox, world.state(harnessed.ApprovalId()), harnessed); decision != nil || !errors.Is(err, ErrSidecarGateDenied) {
		t.Errorf("a harness's decision hands %v, %v", decision, err)
	}
}
