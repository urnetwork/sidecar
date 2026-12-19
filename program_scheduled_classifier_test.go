//go:build !ios_extension && !sidecar_http && !js

// A classifier cannot act for a schedule, even on otherwise eligible requests.
package sidecar

import "testing"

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
