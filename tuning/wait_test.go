//go:build !js && !ios && !android

package tuning

import (
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bench/paired"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A tuning on a plan whose limit was reached, and which would go on by itself. The plan serves again.
func newTestWaiting(t *testing.T) (*testWorld, sidecar.Id) {
	t.Helper()
	world := newTestWorld(t, nil)
	limited := true
	world.models.play = func(arm Arm, task string, number int) testOutcome {
		outcome := testMediumIsBetter(arm, task, number)
		world.models.stateLock.Lock()
		defer world.models.stateLock.Unlock()
		if limited && task == "sort-1" {
			outcome.failure = &sidecar.InferError{Code: sidecar.InferErrorPlanLimit, RetryAtMs: time.Now().Add(time.Hour).UnixMilli()}
		}
		return outcome
	}
	world.models.entry = testEntry(sidecar.InferCatalogKindPlan)
	view, err := world.tuner.Start(t.Context(), testModel, Limit{Runs: 400})
	if err != nil {
		t.Fatal(err)
	}
	if view = world.stands(view.Id); view.State != StatePaused || view.Pause != PausePlanLimit || view.UntilMs == 0 {
		t.Fatalf("%+v", view)
	}
	world.models.stateLock.Lock()
	defer world.models.stateLock.Unlock()
	limited = false
	return world, view.Id
}

// TUNE-8. A tuning that would go on by itself, and can't yet, says what it waits for and goes on after that: once this
// computer can write its ledger again, and once another tuning stands. A stop ends either wait.
func TestTuningGoesOnOnceItCan(t *testing.T) {
	for why, test := range map[string]struct {
		pause Pause
		block func(world *testWorld)
		clear func(world *testWorld)
	}{
		"a locked keychain": {PauseComputer, func(world *testWorld) { world.store.setWrites(0) }, func(world *testWorld) { world.store.setWrites(-1) }},
		"another tuning":    {PauseTurn, func(world *testWorld) { world.slot.take() }, func(world *testWorld) { world.slot.give() }},
	} {
		for _, stops := range []bool{false, true} {
			world, id := newTestWaiting(t)
			test.block(world)
			// its time has come
			world.tuner.goOn(id)
			if view, err := world.tuner.Show(id); err != nil || view.State != StatePaused || view.Pause != test.pause || view.UntilMs != 0 {
				t.Fatalf("%s: it says %+v, %v", why, view, err)
			}
			if stops {
				if view, err := world.tuner.Stop(t.Context(), id); test.pause == PauseTurn && (err != nil || view.Pause != PauseStopped) {
					t.Fatalf("%s: %+v, %v", why, view, err)
				}
				test.clear(world)
				if world.goesOn(id) {
					t.Fatalf("%s: it goes on after a stop", why)
				}
				// one that was on its way when the stop came
				world.tuner.goOn(id)
				if view, err := world.tuner.Show(id); err != nil || view.State != StatePaused || view.Pause != PauseStopped {
					t.Fatalf("%s: after a stop %+v, %v", why, view, err)
				}
				continue
			}
			_, changed := world.tuner.Changes()
			test.clear(world)
			select {
			case <-changed:
			case <-time.After(time.Minute):
				t.Fatalf("%s: it never went on", why)
			}
			if view := world.stands(id); view.State != StateDone || view.Result.Verdict != paired.Better {
				t.Fatalf("%s: %+v", why, view)
			}
		}
	}
}

// A model that is gone by the time a tuning would go on is the person's to see to, and nothing asks for it again.
func TestTuningWaitsNoLongerForAModelThatIsGone(t *testing.T) {
	world, id := newTestWaiting(t)
	world.models.entry.Model = "glm-6"
	world.tuner.goOn(id)
	if view, err := world.tuner.Show(id); err != nil || view.State != StatePaused || view.Pause != PauseRefused || view.UntilMs != 0 || len(world.tuner.waits) != 0 {
		t.Fatalf("%+v, %v", view, err)
	}
}

// TUNE-8. Two tunings that both wait for the person's return go on one after the other.
func TestTuningsWaitTheirTurnAfterTheReturn(t *testing.T) {
	world, first := newTestWaiting(t)
	world.tuner.Leave()
	world.tuner.goOn(first)
	second, err := world.tuner.Start(t.Context(), testModel, Limit{Runs: 400})
	if err != nil {
		t.Fatal(err)
	}
	if view := world.stands(second.Id); view.Pause != PauseAway {
		t.Fatalf("%+v", view)
	}
	world.tuner.Return()
	for _, id := range []sidecar.Id{first, second.Id} {
		for deadline := time.Now().Add(time.Minute); ; runtime.Gosched() {
			view, err := world.tuner.Show(id)
			if err != nil || time.Now().After(deadline) {
				t.Fatalf("%+v, %v", view, err)
			}
			if view.State == StateDone {
				break
			}
		}
	}
}

// Decisions 1246 and 1282. What was paid or may have been is never played again by itself: neither a run whose call was
// lost, nor one that paid for turns before its model was too busy. The tuning pauses at once and says so, and going on,
// the person's act, plays it once more. On a plan and on this computer it is played again, and so is a run that a model
// refused before it took anything.
func TestTuningAsksOnceWhereItMayHavePaid(t *testing.T) {
	limits := map[sidecar.InferCatalogKind]Limit{sidecar.InferCatalogKindDirect: {NanoUsd: 100_000_000_000}, sidecar.InferCatalogKindKey: {NanoUsd: testAmpleNanoUsd},
		sidecar.InferCatalogKindPlan: {Runs: 400}, sidecar.InferCatalogKindLocal: {Runs: 400}}
	for why, failure := range map[string]testOutcome{
		"a lost call":             {failure: &sidecar.InferError{Code: sidecar.InferErrorEngineFailed}, lost: true},
		"busy after a paid turn":  {failure: &sidecar.InferError{Code: sidecar.InferErrorCapacity}, paid: 1},
		"busy at the first call":  {failure: &sidecar.InferError{Code: sidecar.InferErrorCapacity}},
		"a cost that never comes": {failure: &sidecar.InferError{Code: sidecar.InferErrorCapacity}, paid: 1, lost: true},
	} {
		for kind, limit := range limits {
			always := true
			world := newTestWorld(t, nil)
			world.models.play = func(arm Arm, task string, number int) testOutcome {
				outcome := testMediumIsBetter(arm, task, number)
				world.models.stateLock.Lock()
				defer world.models.stateLock.Unlock()
				if task == "sort-1" && arm.Effort == sidecar.InferEffortHigh && always {
					outcome.failure, outcome.paid, outcome.lost = failure.failure, failure.paid, failure.lost
				}
				return outcome
			}
			model := testModel
			if world.models.entry = testEntry(kind); kind == sidecar.InferCatalogKindKey {
				world.models.entry, model = testKeyEntry("anthropickey", "glm-5.2", testPrice(3, .3, 3.75, 15)), testKeyModel
			}
			view, err := world.tuner.Start(t.Context(), model, limit)
			if err != nil {
				t.Fatal(err)
			}
			asked := func() int {
				world.models.stateLock.Lock()
				defer world.models.stateLock.Unlock()
				return world.models.times["high sort-1"]
			}
			pause, times := PauseLost, 1
			if limit.Runs != 0 || !failure.lost && failure.paid == 0 {
				pause, times = PauseOutage, 1+world.tuner.settings.ReplayMaxCount
			}
			for round := 1; round <= 2; round++ {
				if view = world.stands(view.Id); view.State != StatePaused || view.Pause != pause || view.UntilMs != 0 || asked() != round*times || len(world.tuner.waits) != 0 {
					t.Fatalf("%s, %s: asked %d times, %+v", why, kind, asked(), view)
				}
				world.models.stateLock.Lock()
				always = round < 2
				world.models.stateLock.Unlock()
				if _, err := world.tuner.Go(t.Context(), view.Id, nil); err != nil {
					t.Fatal(err)
				}
			}
			if view = world.stands(view.Id); view.State != StateDone || asked() < 2*times+1 {
				t.Fatalf("%s, %s: asked %d times, %+v", why, kind, asked(), view)
			}
		}
	}
}

// A run whose time was up is a failed task, though its last call was cut and says no cost: the tuning gets past it, and
// plays it once.
func TestTuningGetsPastARunThatTakesTooLong(t *testing.T) {
	for kind, limit := range map[sidecar.InferCatalogKind]Limit{sidecar.InferCatalogKindDirect: {NanoUsd: 100_000_000_000}, sidecar.InferCatalogKindLocal: {Runs: 400}} {
		world := newTestWorld(t, func(arm Arm, task string, number int) testOutcome {
			outcome := testMediumIsBetter(arm, task, number)
			outcome.late = task == "sort-1"
			return outcome
		})
		world.models.entry = testEntry(kind)
		view, err := world.tuner.Start(t.Context(), testModel, limit)
		if err != nil {
			t.Fatal(err)
		}
		if view = world.stands(view.Id); view.State != StateDone || view.Tries != view.Runs {
			t.Fatalf("%s: %+v", kind, view)
		}
		if _, err := world.tuner.File(t.Context(), view.Id, false); err != nil {
			t.Fatalf("%s: its file: %v", kind, err)
		}
	}
}

// What the person did meanwhile comes before a tuning that goes on by itself.
func TestTuningGoesOnOnlyFromTheWaitItKnows(t *testing.T) {
	world, id := newTestWaiting(t)
	kept, err := world.tuner.ledger(id)
	if err != nil {
		t.Fatal(err)
	}
	kept.halt(func(record *Record) { record.Pause = PauseLost })
	if _, err := world.tuner.goWithin(t.Context(), id, nil, PausePlanLimit); !errors.Is(err, ErrState) {
		t.Fatalf("it went on after a lost try: %v", err)
	}
	world.tuner.wait(kept, PausePlanLimit, PauseTurn, nil)
	world.tuner.goOn(id)
	if view, err := world.tuner.Show(id); err != nil || view.State != StatePaused || view.Pause != PauseLost {
		t.Fatalf("%+v, %v", view, err)
	}
}

// A model that can't be used now may be there again in a minute, and it isn't this computer's disk that is wrong.
func TestTuningWaitsForAModelThatIsAway(t *testing.T) {
	world, id := newTestWaiting(t)
	world.models.setAbsent(sidecar.ErrInferModelUnavailable)
	world.tuner.goOn(id)
	if view, err := world.tuner.Show(id); err != nil || view.State != StatePaused || view.Pause != PauseOutage || view.UntilMs != 0 {
		t.Fatalf("%+v, %v", view, err)
	}
	world.models.setAbsent(nil)
	for deadline := time.Now().Add(time.Minute); ; runtime.Gosched() {
		if view, err := world.tuner.Show(id); err != nil || time.Now().After(deadline) {
			t.Fatalf("%+v, %v", view, err)
		} else if view.State == StateDone {
			break
		}
	}
}

// Who is back within the time that the runs under way have loses none of them: they end, and the tuning goes on after
// them. Another leaving begins that time again.
func TestTuningKeepsItsRunsOverAShortLeaving(t *testing.T) {
	for _, again := range []bool{false, true} {
		var world *testWorld
		holding := true
		world = newTestWorld(t, func(arm Arm, task string, number int) testOutcome {
			outcome := testMediumIsBetter(arm, task, number)
			world.models.stateLock.Lock()
			defer world.models.stateLock.Unlock()
			if holding && 20 <= len(world.models.played) {
				outcome.hold, holding = true, false
			}
			return outcome
		})
		world.models.held, world.models.release = make(chan struct{}, 1), make(chan struct{})
		clock := sidecartest.NewFakeClock(time.Now())
		world.tuner.clock = clock
		view, err := world.tuner.Start(t.Context(), testModel, Limit{NanoUsd: 100_000_000_000})
		if err != nil {
			t.Fatal(err)
		}
		<-world.models.held
		world.tuner.Leave()
		world.tuner.Return()
		if again {
			world.tuner.Leave()
			clock.Advance(world.tuner.settings.LeaveTimeout)
			if view = world.stands(view.Id); view.State != StatePaused || view.Pause != PauseLost || view.Tries != view.Runs+1 {
				t.Fatalf("%+v", view)
			}
			continue
		}
		clock.Advance(2 * world.tuner.settings.LeaveTimeout)
		if view, err = world.tuner.Show(view.Id); err != nil || view.State != StateRunning {
			t.Fatalf("cut off with the app open: %+v, %v", view, err)
		}
		close(world.models.release)
		for deadline := time.Now().Add(time.Minute); view.State != StateDone; runtime.Gosched() {
			if view, err = world.tuner.Show(view.Id); err != nil || time.Now().After(deadline) || view.Pause == PauseLost {
				t.Fatalf("%+v, %v", view, err)
			}
		}
		if view.Runs != 288 || view.Tries != 288 {
			t.Fatalf("a run was played twice: %+v", view)
		}
	}
}
