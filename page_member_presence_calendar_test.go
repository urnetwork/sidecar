//go:build !sidecar_http && !ios_extension && !js

package sidecar

import (
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A calendar write of the browser's own: the person's selection is checked before any prompt, and only the event they
// selected is signed.
func TestPageWorkerApprovesOnlyTheSelectedEventOfItsOwnCalendarWrite(t *testing.T) {
	world := newTestCalendarApproveWorld(t)
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	entry := world.save("fixture", "calendar")
	identity := world.sidecar.currentIdentity()
	request := world.put(identity.SidecarId, testCalendarApproveAction(t, entry,
		testCalendarApproveAddition("First", 10, ""), testCalendarApproveAddition("Second", 11, "")), "")
	channel := newTestPresencePageChannel(t, world.testApproverWorld)
	channel.approver = func() (*ApprovalApprover, error) { return world.approver, nil }
	browser := newTestPageBrowser(t)
	row := enrollTestPageKey(t, world.testApproverWorld, channel, browser)
	browser.operations = nil

	card := testPageCard(t, channel, request.ApprovalId())
	if card.Presence != PagePresenceReady || card.Calendar == nil || len(card.Calendar.Events) != 2 {
		t.Fatalf("own calendar card: %+v", card)
	}
	decision := PageApprovalDecision{ApprovalId: request.ApprovalId(), Decision: SidecarDecisionApprove, Confirmation: card.Confirmation}
	for _, selection := range [][]uint32{nil, {}, {2}} {
		decision.Selected = selection
		if _, err := channel.DecideWithPresence(t.Context(), decision); !errors.Is(err, ErrApprovalSelected) || len(browser.operations) != 0 {
			t.Fatalf("selection %v: %v, ceremonies %v", selection, err, browser.operations)
		}
	}
	decision.Selected = []uint32{card.Calendar.Events[0].Index}
	step, err := channel.DecideWithPresence(t.Context(), decision)
	if err != nil {
		t.Fatal(err)
	}
	if step, err = browser.complete(channel, step); err != nil || !step.Done {
		t.Fatalf("decision: %+v %v", step, err)
	}
	signed := world.lastDecision()
	if got := signed.Decision.GetSelected(); !slices.Equal(got, []uint32{0}) {
		t.Fatalf("signed events %v", got)
	}
	if err := VerifyPresenceSigned(signed.Signed, ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, identity.IdentityPublicKey, row); err != nil {
		t.Fatalf("the presence decision does not verify: %v", err)
	}
}
