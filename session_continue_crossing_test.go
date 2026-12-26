//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

// The turn a crossing's card counts up to.

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A model that tells asked of every call as it is made, while the turn that makes it goes on.
type testSessionCrossingRouter struct {
	*testSessionRouter
	asked func(ctx context.Context)
}

// Tells asked of the call, then infers.
func (self *testSessionCrossingRouter) Infer(ctx context.Context, request *sidecar.InferRequest) (<-chan *sidecar.InferEvent, error) {
	self.asked(ctx)
	return self.testSessionRouter.Infer(ctx, request)
}

// The card of a crossing counts the run up to the turn that asks. What a turn wrote leaves its device when it ends, so
// the plan sends it first: it ends with the entry the agent stands at, in the run's first turn and in its later ones.
func TestHarnessPrivateCrossingPlansTheTurnThatAsks(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	source, _ := testSessionContinueSource(t, world, "Which venue fits forty people?", "The loft on Fifth Street.")
	router := &testSessionCrossingRouter{testSessionRouter: newTestSessionRouter(t), asked: func(context.Context) {}}
	enclave := newTestSessionHostWithRouter(t, world.world, false, testSessionSkill{}, nil, router)
	enclave.router = router.testSessionRouter
	continued, err := enclave.continues.Continue(t.Context(), &sidecar.SessionContinueSpec{RunId: source.run.RunId})
	if err != nil {
		t.Fatal(err)
	}
	agent, ok := enclave.harness.Agent(continued.AgentId)
	if !ok {
		t.Fatal("the run has no agent")
	}
	counts, before := []int{}, 0
	router.asked = func(ctx context.Context) {
		count, err := sidecar.HarnessCrossingPlanForTest(ctx, agent, enclave.record, enclave.continues)
		if err != nil {
			t.Errorf("turn %d plans no crossing: %v", len(counts)+1, err)
		}
		// what the run keeps beside its agent's path is newer than the entry the agent stands at, and no part of the plan
		if err := sidecar.HarnessRememberReaderTargetsForTest(ctx, agent, "the loft's booking page"); err != nil {
			t.Errorf("turn %d keeps no reader's targets: %v", len(counts)+1, err)
		}
		beside, err := sidecar.HarnessCrossingPlanForTest(ctx, agent, enclave.record, enclave.continues)
		if err != nil || beside != count {
			t.Errorf("turn %d plans %d entries beside a newer one of the run's own state, and %d before: %v", len(counts)+1, beside, count, err)
		}
		counts = append(counts, count)
	}
	for _, text := range []string{"Book it for Friday.", "And the caterer."} {
		enclave.prompt(agent, text)
	}
	if len(counts) != 2 {
		t.Fatalf("%d turns asked", len(counts))
	}
	for _, count := range counts {
		if count <= before {
			t.Fatalf("the turns were planned from %v entries", counts)
		}
		before = count
	}
	// between its turns the agent asks for nothing
	if _, err := sidecar.HarnessCrossingPlanForTest(t.Context(), agent, enclave.record, enclave.continues); err == nil {
		t.Fatal("a crossing was planned for an agent that waits")
	}
}
