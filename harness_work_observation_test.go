//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Verifies the final local Work read through the same admitted agent as the listener.

package sidecar

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

// Keeps the closed projection and each reader's copy independent of later reads.
func TestHarnessWorkObservationFreezesFinalSnapshot(t *testing.T) {
	world, agent := newHarnessWorkEventWorld(t, nil)
	harnessWorkPrompt(t, world, agent, [3]string{"plan", AgentToolWorkPlan,
		`{"goal":"Keep the queue moving","open_ended":true,"steps":[{"id":"sample","title":"First sample","state":"done"}]}`})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	initial, observation, stop, err := world.harness.ObserveWork(ctx, agent.Id(), agent.Run().Id(), func(*HarnessEvent) {})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if initial == nil || initial.Revision != 1 || initial.Work == nil || !observation.Live() {
		t.Fatalf("missing live observation: %+v", initial)
	}
	if update, closed := observation.Final(); update != nil || closed {
		t.Fatalf("live agent produced a final report: %+v", update)
	}

	agent.Close()
	final, closed := observation.Final()
	if !closed || observation.Live() || final == nil || final.RunId != agent.Run().Id() || final.Revision != 1 ||
		final.Work == nil || !final.Work.OpenEnded || len(final.Work.Steps) != 1 ||
		final.Work.Progress == nil || final.Work.Progress.Ended == nil {
		t.Fatalf("missing terminal observation: %+v", final)
	}
	if _, err := world.harness.WorkState(agent.Id(), agent.Run().Id()); !errors.Is(err, ErrHarnessAgentUnknown) {
		t.Fatalf("the ordinary live read accepted a closed agent: %v", err)
	}
	unexpected, newObservation, unexpectedStop, err := world.harness.ObserveWork(ctx, agent.Id(), agent.Run().Id(), func(*HarnessEvent) {})
	if err == nil {
		unexpectedStop()
	}
	if !errors.Is(err, ErrHarnessAgentUnknown) || unexpected != nil || newObservation != nil {
		t.Fatalf("a new observer recovered a closed agent: %+v, %v", unexpected, err)
	}

	// A late read that already held the run can age its working copy.
	window := world.harness.workSettings().FinishedStepWindow
	agedAt := world.clock.Now().Add(window + time.Second)
	aged := agent.Run().workUpdate(agedAt, world.harness.workSettings())
	if aged == nil || aged.Work == nil || len(aged.Work.Steps) != 0 {
		t.Fatalf("the late read did not exercise ageing: %+v", aged)
	}
	another, _ := observation.Final()
	if !reflect.DeepEqual(another, final) {
		t.Fatalf("late ageing changed the final projection: %+v, %+v", final, another)
	}
	another.Work.Steps[0].Title = "Changed by the reader"
	if again, _ := observation.Final(); !reflect.DeepEqual(again, final) {
		t.Fatal("one reader could change the final projection")
	}

	cancel()
	if update, closed := observation.Final(); update != nil || closed {
		t.Fatal("a canceled observer retained the final report")
	}
}

// Does not make the final clear readable while its native publication is pending.
func TestHarnessWorkObservationWaitsForFinalClear(t *testing.T) {
	world, agent := newHarnessWorkEventWorld(t, nil)
	harnessWorkPrompt(t, world, agent, [3]string{"plan", AgentToolWorkPlan, `{"goal":"Prior goal"}`})
	initial, observation, stop, err := world.harness.ObserveWork(t.Context(), agent.Id(), agent.Run().Id(), func(*HarnessEvent) {})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if initial == nil || initial.Revision != 1 || initial.Work == nil {
		t.Fatalf("missing initial report: %+v", initial)
	}

	harnessWorkPrompt(t, world, agent, [3]string{"clear", AgentToolWorkPlan, `{"goal":null}`})
	closed := make(chan struct{})
	go func() {
		agent.Close()
		close(closed)
	}()
	<-harnessAgentDone(agent)
	interval := world.harness.settings.WorkUpdateMinInterval
	world.clock.Advance(interval - time.Millisecond)
	if final, ready := observation.Final(); final != nil || ready {
		t.Fatalf("the observer read before the publication watermark: %+v", final)
	}
	world.clock.Advance(time.Millisecond)
	<-closed

	final, ready := observation.Final()
	if !ready || final == nil || final.RunId != agent.Run().Id() || final.Revision != 2 || final.Work != nil {
		t.Fatalf("the final state is not the accepted clear: %+v", final)
	}
	stop()
	if final, ready := observation.Final(); final != nil || ready {
		t.Fatal("a stopped observation could still read the final clear")
	}
}

// Refuses a different run and does not manufacture a report for an unreported one.
func TestHarnessWorkObservationScopesUnreportedClose(t *testing.T) {
	world, agent := newHarnessWorkEventWorld(t, nil)
	initial, observation, stop, err := world.harness.ObserveWork(t.Context(), agent.Id(), NewId(), func(*HarnessEvent) {})
	if err == nil {
		stop()
	}
	if !errors.Is(err, ErrHarnessAgentUnknown) || initial != nil || observation != nil {
		t.Fatalf("another run was admitted: %+v, %v", initial, err)
	}
	initial, observation, stop, err = world.harness.ObserveWork(t.Context(), agent.Id(), agent.Run().Id(), func(*HarnessEvent) {})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if initial != nil {
		t.Fatalf("an unreported agent supplied a snapshot: %+v", initial)
	}
	agent.Close()
	if final, ready := observation.Final(); !ready || final != nil {
		t.Fatalf("unreported close supplied a report: ready=%v, %+v", ready, final)
	}
}
