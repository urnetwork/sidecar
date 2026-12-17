//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"testing"
)

// A run view with the scheduler's current origin. The existing safety
// fixture supplies a classifier which would otherwise allow this action.
type testProgramScheduledView struct {
	RecordRunView
	id Id
}

// The fixture's only scheduled run.
func (self *testProgramScheduledView) RunScheduled(run Id) bool { return self.id == run }

// An outward call after untrusted input must reach a person. No automatic
// verdict, request approval or effect is permitted even for a low score.
func TestScheduledRunClassifierDecidesNothing(t *testing.T) {
	world := newTestSafetyDecisionWorld(t)
	world.gate.args.Runs = &testProgramScheduledView{RecordRunView: world.gate.args.Runs, id: world.runId}
	err := world.gate.Authorize(t.Context(), world.action(world.fetchAction("https://docs.example/scheduled")), nil)
	world.pendingRequest(err)
	if world.autoOk.count() != 0 || len(world.filer.journaled()) != 0 || len(world.autoLog.filedAutos()) != 0 || world.log.filedCount() != 1 {
		t.Fatal("a scheduled approval reached the classifier", world.autoOk.count(), world.log.filedCount())
	}
}

// A restart reads the scheduled origin from the native file. Reusing
// an earlier interactive run id must not discard that restriction.
func TestScheduledOriginSurvivesNativeRun(t *testing.T) {
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	args := &HarnessRunArgs{RunId: NewId(), AgentId: NewId(), Runs: runs}
	ctx := context.WithValue(t.Context(), approvalScheduleContextKey{}, args.RunId)
	run, err := NewHarnessRun(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	file, err := runs.Get(run.Id())
	if err != nil || !file.Scheduled || !file.NativeHarness {
		t.Fatal(file, err)
	}
	if _, err := NewHarnessRun(t.Context(), args); err != nil {
		t.Fatal(err)
	}
	file, err = runs.Get(run.Id())
	if err != nil || !file.Scheduled {
		t.Fatal(file, err)
	}
	args.RunId = NewId()
	if _, err := NewHarnessRun(t.Context(), args); err != nil {
		t.Fatal(err)
	}
	if _, err := NewHarnessRun(ctx, args); !errors.Is(err, ErrHarnessRunInvalid) {
		t.Fatal(err)
	}
}
