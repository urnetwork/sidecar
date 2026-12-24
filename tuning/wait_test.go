//go:build !js && !ios && !android

package tuning

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bench/paired"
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
				time.Sleep(5 * world.tuner.settings.RetryWait)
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
		for deadline := time.Now().Add(time.Minute); ; time.Sleep(10 * time.Millisecond) {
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

// Decision 1246. What may have been paid is never asked again by itself: a lost call pauses the tuning at once and says
// so, and going on, the person's act, asks once more. A model that costs nothing is asked again.
func TestTuningAsksOnceWhereItMayHavePaid(t *testing.T) {
	failure := &sidecar.InferError{Code: sidecar.InferErrorEngineFailed}
	lose := func(kind sidecar.InferCatalogKind, limit Limit) (*testWorld, *View) {
		world := newTestWorld(t, func(arm Arm, task string, number int) testOutcome {
			outcome := testMediumIsBetter(arm, task, number)
			if task == "sort-1" && arm.Effort == sidecar.InferEffortHigh && number == 1 {
				outcome.failure, outcome.lost = failure, true
			}
			return outcome
		})
		world.models.entry = testEntry(kind)
		view, err := world.tuner.Start(t.Context(), testModel, limit)
		if err != nil {
			t.Fatal(err)
		}
		return world, world.stands(view.Id)
	}
	for kind, limit := range map[sidecar.InferCatalogKind]Limit{sidecar.InferCatalogKindDirect: {NanoUsd: 100_000_000_000}, sidecar.InferCatalogKindPlan: {Runs: 400}} {
		world, view := lose(kind, limit)
		asked := func() int {
			world.models.stateLock.Lock()
			defer world.models.stateLock.Unlock()
			return world.models.times["high sort-1"]
		}
		if view.State != StatePaused || view.Pause != PauseLost || view.UntilMs != 0 || asked() != 1 || len(world.tuner.waits) != 0 {
			t.Fatalf("%s: asked %d times, %+v", kind, asked(), view)
		}
		world.models.play = func(arm Arm, task string, number int) testOutcome {
			outcome := testMediumIsBetter(arm, task, number)
			if task == "sort-1" && arm.Effort == sidecar.InferEffortHigh {
				outcome.failure, outcome.lost = failure, true
			}
			return outcome
		}
		if _, err := world.tuner.Go(t.Context(), view.Id, nil); err != nil {
			t.Fatal(err)
		}
		if view = world.stands(view.Id); view.Pause != PauseLost || asked() != 2 {
			t.Fatalf("%s: going on asked %d times, %+v", kind, asked(), view)
		}
	}
	if _, view := lose(sidecar.InferCatalogKindLocal, Limit{Runs: 400}); view.State != StateDone {
		t.Fatalf("a local model: %+v", view)
	}
}
