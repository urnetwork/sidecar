//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A yes is held to what its own card rested on, whichever call spends it (SidecarRestingEffect; DESIGN-COMPUTE §7.8): an
// agent outside the Harness asks, is told to wait, and asks again once its person decided, with an effect that has read
// what holds by then. The approval world is record_approval_state_test.go's.

package sidecar

import (
	"bytes"
	"testing"
)

// The approval world's effect, over what it read as it was made.
type testRestingGateEffect struct {
	*testGateEffect
	reads []byte
	held  []byte
	holds int
}

// What it read as it was made.
func (self *testRestingGateEffect) RestsOn() []byte { return self.reads }

// Keeps what the yes was given for, and counts it.
func (self *testRestingGateEffect) HeldTo(rests []byte) {
	self.held = rests
	self.holds += 1
}

// A spend is held to the card its approval was made from, also after a restart and where a second call joined the
// waiting card.
func TestApprovalSpendIsHeldToItsOwnCard(t *testing.T) {
	for _, test := range []struct {
		name    string
		card    []byte
		restart bool
	}{
		{name: "the next call", card: []byte("as the card was made")},
		{name: "the next call after a restart", card: []byte("as the card was made"), restart: true},
		{name: "a card that kept nothing"},
	} {
		world := newTestApprovalWorld(t)
		stored := world.mailAction("someone@example.com")
		call := func(reads []byte) (*testRestingGateEffect, *SidecarAction, error) {
			effect := &testRestingGateEffect{testGateEffect: world.effect, reads: reads}
			action := world.action(stored)
			action.Effect = effect
			return effect, action, world.gate.Authorize(t.Context(), action, nil)
		}
		asked, _, err := call(test.card)
		request := world.pendingRequest(err)
		// a second call joins the waiting card, and leaves it as it was made
		if _, _, err := call([]byte("as a second call read it")); world.pendingRequest(err).ApprovalId() != request.ApprovalId() {
			t.Fatalf("%s: the same action asked twice", test.name)
		}
		world.log.putDecision(request.ApprovalId(), world.approve(request))
		if test.restart {
			world.open()
		}
		if err := world.inbox.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		spent, action, err := call([]byte("as it is by now"))
		testGateExpectOutcome(t, test.name, err, action, ApprovalOutcomeDone)
		if !bytes.Equal(spent.held, test.card) || spent.holds != 1 || asked.holds != 0 {
			t.Errorf("%s: the use was held %d times, to %q", test.name, spent.holds, spent.held)
		}
	}
}
