//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A use left uncertain whose result a person ended before the action was asked again (SidecarEndedEffect): an exposure
// whose filing's answer was lost, landed by itself, and was withdrawn by `ur bridge close`. The call that finds it done
// completes that use, and is itself a new act, which asks the person. The approval world is
// record_approval_state_test.go's.

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The approval world's effect whose result a person ends as a test says.
type testEndedGateEffect struct {
	*testGateEffect
	ended bool
}

// Whether the test ended the result it is asked of.
func (self *testEndedGateEffect) Ended(ctx context.Context, effectRef []byte, doneAt time.Time) bool {
	return self.ended && len(effectRef) != 0
}

// NET-2: while what an uncertain use filed stands, the action asked again answers it; once it ended, the action asks
// the person again, under another approval, and the first use is done with one effect.
func TestApprovalSpendUncertainUseEndedSinceAsksAgain(t *testing.T) {
	for _, ended := range []bool{false, true} {
		world := newTestApprovalWorld(t)
		stored := world.mailAction("someone@example.com")
		request := world.approved(stored)
		effect := &testEndedGateEffect{testGateEffect: world.effect}
		call := func() (*SidecarAction, error) {
			action := world.action(stored)
			action.Effect = effect
			return action, world.gate.Authorize(t.Context(), action, nil)
		}
		world.effect.answer = errors.New("the answer was lost")
		action, err := call()
		testGateExpectOutcome(t, "a lost answer", err, action, ApprovalOutcomeUncertain)

		world.effect.answer = nil
		effect.ended = ended
		again, err := call()
		pending := &ApprovalPendingError{}
		if !ended {
			testGateExpectOutcome(t, "asked again while it stands", err, again, ApprovalOutcomeDone)
		} else if !errors.As(err, &pending) || pending.ApprovalId == request.ApprovalId() || again.Outcome != nil {
			t.Fatalf("asked again once it ended: %v, outcome %+v, not a request of its own", err, again.Outcome)
		}
		actionId := stored.ActionId(request.ApprovalId())
		if outcome := world.state(request.ApprovalId()).Outcome(actionId[:]); outcome == nil || outcome.State != ApprovalOutcomeDone {
			t.Errorf("ended %t: the first use's outcome is %+v", ended, outcome)
		}
		if runCount, effectCount := world.effect.counts(); runCount != 2 || effectCount != 1 {
			t.Errorf("ended %t: %d runs and %d effects", ended, runCount, effectCount)
		}
	}
}
