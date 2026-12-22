//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"testing"
	"time"
)

// The earlier scheduled start holds the run. Once started, only the
// batch call waits. Cancellation never purchases the interactive fallback.
func TestTeePlacementRunWaits(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, &HarnessAgentSpec{Name: "entry"}).(*harnessAgent)
	_, picked, offer := testTeeSellerOffers()
	offer.name, offer.provider = picked.name, picked.provider
	offer.tier.Name = inferTierBatch
	offer.tier.WindowSeconds = 3600
	offer.start = world.clock.Now().Add(time.Hour)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var calls []string
	admitted := make(chan struct{}, 2)
	ctx, _ = testTimingOccurrence(t, ctx, agent, picked.name)
	step := &inferTeeScheduleStep{agent: agent, clock: world.clock, eligible: func(context.Context, inferTeeOffer) bool { return true }, dispatch: func(ctx context.Context, sale inferTeeOffer) error {
		calls = append(calls, sale.tier.Name)
		admitted <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	}}
	done := make(chan error, 1)
	go func() { done <- step.run(ctx, offer, picked, time.Time{}) }()
	check := func(row string, holds HarnessWaitHolds) {
		t.Helper()
		if err := world.clock.AwaitTimers(ctx, 1); err != nil {
			t.Fatal(err)
		}
		open := agent.harness.RunWaits(agent.run.Id()).Open
		if len(open) != 1 || open[0].Row != row || open[0].Holds != holds || open[0].Cause != HarnessWaitProvider {
			t.Fatalf("wrong wait %s %#v", row, open)
		}
	}
	check("K-137", HarnessWaitHoldsRun)
	world.clock.Advance(time.Hour)
	check("K-138", HarnessWaitHoldsCall)
	select {
	case <-admitted:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	cancel()
	if err := <-done; err != context.Canceled || len(calls) != 1 || calls[0] != inferTierBatch || len(agent.harness.RunWaits(agent.run.Id()).Open) != 0 {
		t.Fatalf("canceled step %v %v", calls, err)
	}
}
