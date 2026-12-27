//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Local presence stays mandatory. On its own word an app over the daemon of this
// computer may only withdraw this computer's request. Where the network takes
// the computer's own unlock (owner decision 1151) the app shows the card, and
// still only the unlock approves it. The original deadline survives all of it.
func TestHarnessReviewAppOwnRequest(t *testing.T) {
	unlocks := newTestUnlockWorld(t)
	world := unlocks.testApproverWorld
	world.approver = world.approver.ForHost(ApprovalHostAppLocal)
	id := testDeliveryCardOf(t, world, world.sidecar.currentIdentity().SidecarId, testReviewMailPreview)
	card := world.item(id)
	if card.ReviewBinding == "" || card.Channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE {
		t.Fatal("no local presence row")
	}
	decision := &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: card.RequestSha256, ReviewBinding: card.ReviewBinding}
	if err := world.approver.Decide(t.Context(), id, decision, SidecarActConfirmed, nil); !errors.Is(err, ErrApprovalOwnRequest) {
		t.Fatal("presence bypass")
	}
	remote := world.approver.ForHost(ApprovalHostAppRemote)
	prompts := 0
	// a key in the app's hand changes nothing: this host asks it for no request of its own
	check := func(message []byte) (*bridge.WebAuthnEvidence, error) {
		prompts += 1
		return nil, errors.New("no key here")
	}
	refused := func(name string, binding string, want error) {
		t.Helper()
		for _, check := range []SidecarPresenceCheck{nil, check} {
			decision := &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: card.RequestSha256, ReviewBinding: binding}
			if err := remote.Decide(t.Context(), id, decision, SidecarActConfirmed, check); !errors.Is(err, want) || world.decisionCount() != 0 || prompts != 0 {
				t.Fatalf("%s: approved on the app's word: %v, %d decisions, %d prompts", name, err, world.decisionCount(), prompts)
			}
		}
	}

	unlocks.statesErr = errors.New("no policy reads")
	closed := unlocks.listed(remote, id)
	if closed.Channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_UNSPECIFIED || closed.ReviewBinding != "" || closed.Delivery != nil ||
		closed.Review != "" || closed.Code != "" || !slices.Equal(closed.Decisions, []string{SidecarDecisionDeny}) {
		t.Fatalf("without the unlock the app may only withdraw: %+v", closed)
	}
	refused("no unlock", "", ErrApprovalRemoteOwnRequest)
	refused("no unlock, the phone's binding", card.ReviewBinding, ErrApprovalRemoteOwnRequest)

	unlocks.statesErr = nil
	open := unlocks.listed(remote, id)
	if open.Channel != ApprovalChannelUnlock || open.ReviewBinding == "" || open.ReviewBinding == card.ReviewBinding || open.Delivery == nil ||
		open.Review == "" || open.Code == "" || !slices.Equal(open.Decisions, []string{SidecarDecisionApprove, SidecarDecisionDeny}) {
		t.Fatalf("the card that an unlock approves: %+v", open)
	}
	for name, binding := range map[string]string{"no binding": "", "the phone's binding": card.ReviewBinding, "its own binding": open.ReviewBinding} {
		refused(name, binding, ErrApprovalTakesUnlock)
	}
	asked, err := remote.UnlockAsk(t.Context(), id, nil)
	if err != nil || asked.Review != open.Review || asked.Code != open.Code {
		t.Fatalf("the unlock asks for another card: %+v, %v", asked, err)
	}

	if err := remote.Decide(t.Context(), id, &SidecarRequestDecision{Decision: SidecarDecisionDeny, RequestSha256: card.RequestSha256}, SidecarActConfirmed, nil); err != nil ||
		len(world.log.cancels) != 1 || world.decisionCount() != 0 {
		t.Fatalf("a withdrawal: %v, %d cancels, %d decisions", err, len(world.log.cancels), world.decisionCount())
	}

	world.sidecar.clock.(*identityTestClock).advance(7 * 24 * time.Hour)
	if world.item(id).ReviewBinding != "" {
		t.Fatal("expired review")
	}
	if late := unlocks.listed(remote, id); late.ReviewBinding != "" || late.Review != "" || late.Code != "" || slices.Contains(late.Decisions, SidecarDecisionApprove) {
		t.Fatalf("an expired review for the unlock: %+v", late)
	}
	if err := remote.ApproveUnlocked(t.Context(), asked, nil); err == nil || world.decisionCount() != 0 {
		t.Fatalf("an unlock approved an expired review: %v", err)
	}
}

// What an unlock may no longer approve: asked while the card stood, and refused once it doesn't.
func testUnlockWithoutItsCard(t *testing.T, end func(world *testUnlockWorld)) {
	t.Helper()
	world := newTestUnlockWorld(t)
	id := testDeliveryCard(t, world.testApproverWorld, world.hostId)
	asked, err := world.remote.UnlockAsk(t.Context(), id, nil)
	if err != nil {
		t.Fatal(err)
	}
	end(world)
	if again, err := world.remote.UnlockAsk(t.Context(), id, nil); !errors.Is(err, ErrApprovalUnshown) {
		t.Errorf("a prompt for a card that is gone: %+v, %v", again, err)
	}
	if err := world.remote.ApproveUnlocked(t.Context(), asked, nil); err == nil || world.decisionCount() != 0 {
		t.Errorf("signed for a card that is gone: %v, %d decisions", err, world.decisionCount())
	}
	if item := world.listed(world.remote, id); item.ReviewBinding != "" || item.Review != "" || item.Code != "" || slices.Contains(item.Decisions, SidecarDecisionApprove) {
		t.Errorf("listed as %+v", item)
	}
}

// A held delivery's own time ends the unlock too, also one that was asked before.
func TestUnlockTakesNoReviewPastItsDeadline(t *testing.T) {
	testUnlockWithoutItsCard(t, func(world *testUnlockWorld) {
		world.sidecar.clock.(*identityTestClock).advance(7 * 24 * time.Hour)
	})
}

// An entry that another device wrote in this computer's name is no request of this computer's.
func TestUnlockTakesNoReviewAnotherDeviceFiled(t *testing.T) {
	testUnlockWithoutItsCard(t, func(world *testUnlockWorld) {
		world.change(func(waiting *RecordPendingApproval) { waiting.WriterSidecarId = NewId() })
	})
}
