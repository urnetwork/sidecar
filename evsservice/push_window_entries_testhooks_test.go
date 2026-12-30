//go:build sidecar_testhooks

package evsservice

import (
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A push whose entries alone take the store longer than step 7's window to answer (FILE-1: a push of 20,000 notes):
// the run after the one whose window passed keeps the entries, reads the head and the rest again, and commits, or
// refuses by what committed meanwhile.

// Counts the entry reads of the fixture's ref, each taking a quarter of step 7's window on the fixture's clock, and
// runs act, which may be nil, once at the first step 6, with the hooks off.
func slowEntryReads(t *testing.T, fixture *pushFixture, act func()) *atomic.Int64 {
	t.Helper()
	refKey := barrierRefKey(fixture.check.repoId, fixture.check.refId)
	readCount := &atomic.Int64{}
	acted := false
	var hooks *sidecar.TestHooks
	hooks = &sidecar.TestHooks{Barrier: func(name string, key string) {
		switch {
		case key != refKey:
		case name == BarrierEntryReadAfter:
			readCount.Add(1)
			fixture.clock.Advance(fixture.settings.PushStepSevenWindow / 4)
		case name == BarrierPushStep6Before && !acted && act != nil:
			acted = true
			sidecar.SetTestHooks(nil)
			act()
			sidecar.SetTestHooks(hooks)
		}
	}}
	sidecar.SetTestHooks(hooks)
	t.Cleanup(func() { sidecar.SetTestHooks(nil) })
	return readCount
}

func TestPushWhoseEntriesOutlastStepSevensWindowCommits(t *testing.T) {
	fixture := newPushFixture(t, nil)
	plan := fixture.plan()
	labels := []string{"a", "b", "c", "d", "e", "f"}
	for _, label := range labels {
		fixture.create(plan, label)
	}
	readCount := slowEntryReads(t, fixture, nil)
	fixture.requireCommitted(fixture.push(plan), 1)
	if got := readCount.Load(); got != int64(len(labels)) {
		t.Fatalf("%d entry reads for %d changed paths", got, len(labels))
	}
}

// Another writer's push commits while the slow one is between its reads and its head write: the next run judges its
// kept entries against the head that push left.
func TestPushThatKeepsItsEntriesMeetsWhatCommittedMeanwhile(t *testing.T) {
	for _, test := range []struct {
		name      string
		other     string
		conflicts bool
	}{
		{name: "another path", other: "other"},
		{name: "one of its paths", other: "b", conflicts: true},
	} {
		t.Log(test.name)
		fixture := newPushFixture(t, nil)
		// both stand on a head: a push planned on none is refused once there is one
		first := fixture.plan()
		fixture.create(first, "first")
		fixture.requireCommitted(fixture.push(first), 1)
		fixture.awaitStepEights()
		plan := fixture.plan()
		for _, label := range []string{"a", "b", "c", "d", "e", "f"} {
			fixture.create(plan, label)
		}
		body := fixture.body(plan)
		otherPlan := fixture.plan()
		fixture.create(otherPlan, test.other)
		readCount := slowEntryReads(t, fixture, func() {
			fixture.requireCommitted(fixture.push(otherPlan), 2)
			fixture.awaitStepEights()
		})
		recorder := fixture.post(fixture.token(fixture.check.signerId), body)
		// the next case starts without them
		sidecar.SetTestHooks(nil)
		if test.conflicts {
			requireRefusal(t, recorder, http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT)
		} else {
			fixture.requireCommitted(recorder, 3)
		}
		if got := readCount.Load(); got != 6 {
			t.Fatalf("%d entry reads for 6 changed paths", got)
		}
	}
}
