// What a one-off pass of the sweep must not lose (sweep.go, sweep_task.go): what another hold keeps, what a hold/ that did
// not answer or cannot be read kept, and what a host whose purge is not on yet passed over.

package evsservice

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A ref whose paths are each written once and then replaced, and the sweep's job over its repo.
type sweepRestFixture struct {
	*evacuateFixture
	ref    *recomputeRef
	newest *fakePurgeNewest
	gate   *testFormat2Gate
	// a queue of the job's own
	tasks       *sidecartest.FakeTasks
	serviceHost *sidecar.ServiceHost
}

func newSweepRestFixture(t *testing.T) *sweepRestFixture {
	fixture := &sweepRestFixture{evacuateFixture: newEvacuateFixture(t, nil), newest: &fakePurgeNewest{}, gate: &testFormat2Gate{purge: sidecar.Format2On}}
	fixture.ref = newRecomputeRef(fixture.evacuateFixture)
	// months pass here, with nobody at the engine's routes
	fixture.engine.Close()
	fixture.tasks = sidecartest.NewFakeTasks(fixture.clock, sidecartest.NewFaultQueue(), nil)
	fixture.serviceHost = fixture.host.ServiceHost()
	fixture.serviceHost.Tasks = fixture.tasks
	fixture.tasks.Register(EvsSweepTaskName, func(ctx context.Context, args []byte) error {
		return fixture.runTask(ctx, args)
	})
	return fixture
}

// One run of the job, as its queue makes it.
func (self *sweepRestFixture) runTask(ctx context.Context, args []byte) error {
	_, err := RunSweepTask(ctx, self.serviceHost, self.deps(), args)
	return err
}

func (self *sweepRestFixture) deps() *SweepDeps {
	return &SweepDeps{Format2: self.gate, Newest: self.newest, EvsSettings: self.settings2()}
}

// A path's first version, written now: its segment.
func (self *sweepRestFixture) write(label string) []byte {
	self.t.Helper()
	segment := self.recomputeSegment(label+" 1", 300)
	self.ref.push(func(plan *sidecar.EvsPushPlan) []*sidecar.EvsPlannedChange {
		return []*sidecar.EvsPlannedChange{{TokenPath: checkTestPath(label), EntryVersion: recomputeTestEntry(self.t, plan, 1, true, nil, 0, recomputeTestKind5(segment))}}
	}, nil)
	self.newest.name(checkTestPath(label), segment)
	return segment
}

// Its second, written now, whose push at commitVersion wrote the first: the segment that stays.
func (self *sweepRestFixture) replace(label string, commitVersion uint64, segment []byte) []byte {
	self.t.Helper()
	path := checkTestPath(label)
	next := self.recomputeSegment(label+" 2", 300)
	self.ref.push(func(plan *sidecar.EvsPushPlan) []*sidecar.EvsPlannedChange {
		return []*sidecar.EvsPlannedChange{{TokenPath: path, BaseEntryVersion: 1,
			EntryVersion: recomputeTestEntry(self.t, plan, 2, true, &self.ref.pushIds[commitVersion-1], commitVersion, recomputeTestKind5(next))}}
	}, &protocol.EvsPurgeList{Candidates: []*protocol.EvsPurgeCandidate{{TokenPath: path.Components(), ReplacedVersion: 1, SegmentIds: [][]byte{segment}}}})
	self.newest.name(path, next)
	return next
}

// A hold of the fixture's network from now on, placed or, under a label placed before, renewed.
func (self *sweepRestFixture) hold(label string, placeTime time.Time, expireTime time.Time) *sidecar.HoldRecord {
	self.t.Helper()
	record := &sidecar.HoldRecord{
		NetworkId: self.check.networkId, CaseId: testId(label), Kind: sidecar.HoldKindPreserve2703f,
		Scope: sidecar.HoldScopeNetwork(), PlaceTime: placeTime, ExpireTime: expireTime,
	}
	if err := sidecartest.PlaceHold(self.ctx, self.host.Blobs, record); err != nil {
		self.t.Fatal(err)
	}
	return record
}

// The repo's run of kind, over the window placeTime to endTime for a hold's.
func (self *sweepRestFixture) repoRun(kind string, placeTime time.Time, endTime time.Time) *evsSweepArgs {
	args := &evsSweepArgs{run: evsSweepRunRepo, kind: kind, clusterId: "meta-1", repoIds: []sidecar.Id{self.check.repoId}}
	if kind == evsSweepKindHoldEnd {
		args.placeMs, args.endMs = placeTime.UnixMilli(), endTime.UnixMilli()
	}
	return args
}

func (self *sweepRestFixture) runDue() {
	self.t.Helper()
	if _, err := self.tasks.RunDue(self.ctx); err != nil {
		self.t.Fatal(err)
	}
}

// One run waits, for at.
func (self *sweepRestFixture) requireWaits(at time.Time, what string) {
	self.t.Helper()
	if waiting := self.tasks.Pending(); len(waiting) != 1 || !waiting[0].RunAt.Equal(at) {
		self.t.Fatalf("%s: the queue holds %+v, not one run at %s", what, waiting, at)
	}
}

// §21.9's overlap row: content stays until the last hold that covers it ends, and goes then. What was replaced long before
// the other hold's placement, under the hold that ended or while the purge observed, is not in that hold's own pass, which
// starts 26 h before its placement. So the pass that finds it held comes again when that hold ends, or later where it was
// renewed meanwhile.
func TestSweepPassComesAgainWhenAnotherHoldEnds(t *testing.T) {
	for _, kind := range []string{evsSweepKindHoldEnd, evsSweepKindTurnOn} {
		fixture := newSweepRestFixture(t)
		first := fixture.write("x")
		placeTime := fixture.clock.Now()
		fixture.clock.Advance(time.Hour)
		second := fixture.replace("x", 1, first)
		fixture.clock.Advance(30 * 24 * time.Hour)
		other := fixture.hold("other case", fixture.clock.Now(), fixture.clock.Now().Add(90*24*time.Hour))
		fixture.clock.Advance(24 * time.Hour)
		if err := fixture.tasks.Schedule(fixture.ctx, fixture.repoRun(kind, placeTime, fixture.clock.Now()).request()); err != nil {
			t.Fatal(err)
		}
		fixture.runDue()
		if !fixture.recomputeStored(first) {
			t.Fatalf("%s: the pass deleted what another hold keeps", kind)
		}
		fixture.requireWaits(other.ExpireTime, kind+" under the other hold")

		renewed := fixture.hold("other case", other.PlaceTime, other.ExpireTime.Add(90*24*time.Hour))
		fixture.clock.Advance(other.ExpireTime.Sub(fixture.clock.Now()))
		fixture.runDue()
		if !fixture.recomputeStored(first) {
			t.Fatalf("%s: the pass deleted what the renewed hold keeps", kind)
		}
		fixture.requireWaits(renewed.ExpireTime, kind+" under the renewed hold")

		fixture.clock.Advance(renewed.ExpireTime.Sub(fixture.clock.Now()))
		sweep, err := NewSweep(fixture.serviceHost, fixture.deps())
		if err != nil {
			t.Fatal(err)
		}
		own, err := sweep.HoldEndPass(fixture.ctx, "meta-1", fixture.check.repoId, renewed.PlaceTime, renewed.ExpireTime)
		if err != nil || own.RecordCount != 0 || !fixture.recomputeStored(first) {
			t.Fatalf("%s: the other hold's own pass read %+v %v", kind, own, err)
		}
		fixture.runDue()
		if fixture.recomputeStored(first) || !fixture.recomputeStored(second) || len(fixture.tasks.Pending()) != 0 {
			t.Fatalf("%s: with every hold over the replaced version is stored %t, the newest %t, and %+v waits",
				kind, fixture.recomputeStored(first), fixture.recomputeStored(second), fixture.tasks.Pending())
		}
	}
}

// Each version goes as the last hold that keeps it ends: one written after the longer hold's placement, which that one
// does not keep, with the shorter, and an older one with the longer.
func TestSweepPassComesAgainAtEachHoldsEnd(t *testing.T) {
	fixture := newSweepRestFixture(t)
	older := fixture.write("x")
	fixture.clock.Advance(time.Minute)
	longer := fixture.hold("longer case", fixture.clock.Now(), fixture.clock.Now().Add(180*24*time.Hour))
	fixture.clock.Advance(time.Hour)
	younger := fixture.write("y")
	fixture.clock.Advance(time.Hour)
	fixture.replace("x", 1, older)
	fixture.replace("y", 2, younger)
	fixture.clock.Advance(10 * 24 * time.Hour)
	shorter := fixture.hold("shorter case", fixture.clock.Now(), fixture.clock.Now().Add(90*24*time.Hour))
	fixture.clock.Advance(time.Hour)
	if err := fixture.tasks.Schedule(fixture.ctx, fixture.repoRun(evsSweepKindTurnOn, time.Time{}, time.Time{}).request()); err != nil {
		t.Fatal(err)
	}
	fixture.runDue()
	if !fixture.recomputeStored(older) || !fixture.recomputeStored(younger) {
		t.Fatal("the pass deleted what a hold keeps")
	}
	fixture.requireWaits(shorter.ExpireTime, "under both holds")
	fixture.clock.Advance(shorter.ExpireTime.Sub(fixture.clock.Now()))
	fixture.runDue()
	if !fixture.recomputeStored(older) || fixture.recomputeStored(younger) {
		t.Fatalf("at the shorter hold's end the older version is stored %t, the younger %t", fixture.recomputeStored(older), fixture.recomputeStored(younger))
	}
	fixture.requireWaits(longer.ExpireTime, "under the longer hold")
	fixture.clock.Advance(longer.ExpireTime.Sub(fixture.clock.Now()))
	fixture.runDue()
	if fixture.recomputeStored(older) || len(fixture.tasks.Pending()) != 0 {
		t.Fatalf("at the longer hold's end the older version is stored %t, and %+v waits", fixture.recomputeStored(older), fixture.tasks.Pending())
	}
}

// What a pass left for readers and what it left to a hold are one next pass, from the first of both, when the readers are
// done: that one judges the held again.
func TestSweepResultNamesOneNextPass(t *testing.T) {
	at := time.Unix(1_800_000_000, 0).UTC().Truncate(time.Minute)
	readable := func(result *SweepResult) { result.leave(at, at.Add(2*time.Minute)) }
	held := func(minutes int, until time.Duration) func(result *SweepResult) {
		return func(result *SweepResult) {
			result.leaveHeld(at.Add(time.Duration(minutes)*time.Minute), at.Add(until))
		}
	}
	for _, c := range []struct {
		what  string
		left  []func(result *SweepResult)
		from  time.Time
		runAt time.Time
	}{
		{what: "nothing"},
		{what: "readers", left: []func(result *SweepResult){readable}, from: at, runAt: at.Add(2 * time.Minute)},
		{what: "two holds", left: []func(result *SweepResult){held(-5, 48*time.Hour), held(-9, 72*time.Hour)}, from: at.Add(-9 * time.Minute), runAt: at.Add(48 * time.Hour)},
		{what: "an older held one", left: []func(result *SweepResult){held(-5, 48*time.Hour), readable}, from: at.Add(-5 * time.Minute), runAt: at.Add(2 * time.Minute)},
		{what: "a younger held one", left: []func(result *SweepResult){readable, held(1, 48*time.Hour)}, from: at, runAt: at.Add(2 * time.Minute)},
	} {
		result := &SweepResult{}
		for _, leave := range c.left {
			leave(result)
		}
		if from, runAt, left := result.next(); left != (len(c.left) != 0) || !from.Equal(c.from) || !runAt.Equal(c.runAt) {
			t.Fatalf("%s: the next pass is %t, from %s at %s, not from %s at %s", c.what, left, from, runAt, c.from, c.runAt)
		}
	}
}

// hold/ is the store's: while it does not answer, whether a hold keeps a candidate is not known, and the sweep is owed
// again. To count it as held would keep it for good, since evacuation takes the record next and no hold ends for it.
func TestSweepRetriesWhileHoldsAreUnread(t *testing.T) {
	path := checkTestPath("x")
	for _, slot := range []bool{false, true} {
		fixture := newSweepFixture(t)
		var list *protocol.EvsPurgeList
		var stored func() bool
		if slot {
			id := fixture.slot("unread holds")
			list, stored = sweepTestList(path, nil, nil, [][]byte{id}), func() bool { return fixture.slotStored(id) }
		} else {
			id := fixture.segment("unread holds", 100)
			list, stored = sweepTestList(path, [][]byte{id}, nil, nil), func() bool { return fixture.segmentStored(id) }
		}
		if _, err := fixture.host.Blobs.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpList, KeyPrefix: "hold/", Result: sidecartest.FailBeforeApply, Repeat: -1}); err != nil {
			t.Fatal(err)
		}
		if result, err := fixture.sweepList(list); !errors.Is(err, ErrSweepRetry) || result.HeldCount != 0 || !stored() {
			t.Fatalf("slot %t with hold/ unread: %+v %v, stored %t", slot, result, err, stored())
		}
		fixture.host.Blobs.Faults().Clear()
		if result, err := fixture.sweepList(list); err != nil || result.DeletedCount != 1 || stored() {
			t.Fatalf("slot %t once hold/ answers: %+v %v, stored %t", slot, result, err, stored())
		}
	}
}

// A hold/ object that no reader can read covers its network with no end to wait for. Evacuation leaves the content where it
// is and goes on; a one-off pass is owed again until the object is mended or gone, since nothing else comes for what it
// passed over.
func TestSweepPassIsOwedWhileAHoldCannotBeRead(t *testing.T) {
	fixture := newSweepRestFixture(t)
	first := fixture.write("x")
	fixture.clock.Advance(time.Hour)
	second := fixture.replace("x", 1, first)
	fixture.clock.Advance(time.Hour)
	caseId := testId("unreadable case")
	if err := sidecartest.PlaceHoldBytes(fixture.ctx, fixture.host.Blobs, sidecar.HoldObjectKey(fixture.check.networkId, caseId), []byte("not a hold")); err != nil {
		t.Fatal(err)
	}
	sweep, err := NewSweep(fixture.serviceHost, fixture.deps())
	if err != nil {
		t.Fatal(err)
	}
	list, err := fixture.ref.tails[1].PurgeListValue()
	if err != nil {
		t.Fatal(err)
	}
	swept, err := sweep.SweepList(fixture.ctx, fixture.cluster, fixture.ref.target(2, fixture.ref.records[1], list), sidecar.WriteP2RankEvacuation, true, fixture.clock.Now())
	if err != nil || swept.HeldCount != 1 {
		t.Fatalf("evacuation's sweep: %+v %v", swept, err)
	}
	args := fixture.repoRun(evsSweepKindTurnOn, time.Time{}, time.Time{}).encode()
	if err := fixture.runTask(fixture.ctx, args); !errors.Is(err, ErrSweepRetry) || !fixture.recomputeStored(first) {
		t.Fatalf("a pass under a hold that cannot be read: %v, stored %t", err, fixture.recomputeStored(first))
	}
	if err := sidecartest.RemoveHold(fixture.ctx, fixture.host.Blobs, fixture.check.networkId, caseId); err != nil {
		t.Fatal(err)
	}
	if err := fixture.runTask(fixture.ctx, args); err != nil || fixture.recomputeStored(first) || !fixture.recomputeStored(second) {
		t.Fatalf("the pass with the hold gone: %v, the replaced version stored %t, the newest %t", err, fixture.recomputeStored(first), fixture.recomputeStored(second))
	}
}

// Owner decision 412 for the repos' runs: the start saw the purge on, but another taskworker, one the config push has not
// reached, may take a repo's run. It waits there too, and does not count the repo as passed with everything kept.
func TestEvsSweepTurnOnRepoWaitsForAPurgeThatIsOn(t *testing.T) {
	fixture := newSweepRestFixture(t)
	first := fixture.write("x")
	fixture.clock.Advance(time.Hour)
	fixture.replace("x", 1, first)
	fixture.clock.Advance(time.Hour)
	fixture.gate.set(sidecar.Format2Observe)
	args := fixture.repoRun(evsSweepKindTurnOn, time.Time{}, time.Time{}).encode()
	if err := fixture.runTask(fixture.ctx, args); !errors.Is(err, ErrSweepRetry) || !fixture.recomputeStored(first) {
		t.Fatalf("a repo's run on a host that observes: %v, stored %t", err, fixture.recomputeStored(first))
	}
	fixture.gate.set(sidecar.Format2On)
	if err := fixture.runTask(fixture.ctx, args); err != nil || fixture.recomputeStored(first) {
		t.Fatalf("the same run with the purge on: %v, stored %t", err, fixture.recomputeStored(first))
	}
}

// A held store whose purge goes back to observing, while a version replaced just now waits for its readers, leaves
// nothing that runs and fails until it is on: the pass is dropped, and the next open with the purge on takes the version.
func TestLocalEvsDropsAPassOnceThePurgeIsOff(t *testing.T) {
	fixture := newEvacuateFixture(t, nil)
	ref := newRecomputeRef(fixture)
	host := installFixtureLocalWriteOrder(t, fixture.pushFixture)
	fixture.engine.Close()
	fixture.writeRepo(fixture.fullRepo(protocol.EvsRepoState_EVS_REPO_ACTIVE, sidecar.EvsRepoFormat2))
	gates := sidecartest.NewFakeServiceGates(nil)
	purge := func(mode sidecar.Format2Mode) {
		if err := gates.Set(fmt.Sprintf("sidecar:\n  format2: {purge: %q}\n", mode)); err != nil {
			t.Fatal(err)
		}
	}
	purge(sidecar.Format2On)
	host.Gates = gates
	tasks := sidecartest.NewFakeTasks(fixture.clock, sidecartest.NewFaultQueue(), nil)
	watched := &localTestTaskErrors{Tasks: tasks, name: EvsSweepTaskName}
	host.Tasks = watched
	x := checkTestPath("x")
	s1, s2 := fixture.recomputeSegment("s1", 300), fixture.recomputeSegment("s2", 300)
	ref.push(func(plan *sidecar.EvsPushPlan) []*sidecar.EvsPlannedChange {
		return []*sidecar.EvsPlannedChange{{TokenPath: x, EntryVersion: recomputeTestEntry(t, plan, 1, true, nil, 0, recomputeTestKind5(s1))}}
	}, nil)
	version := ref.push(func(plan *sidecar.EvsPushPlan) []*sidecar.EvsPlannedChange {
		return []*sidecar.EvsPlannedChange{{TokenPath: x, BaseEntryVersion: 1, EntryVersion: recomputeTestEntry(t, plan, 2, true, &ref.pushIds[0], 1, recomputeTestKind5(s2))}}
	}, &protocol.EvsPurgeList{Candidates: []*protocol.EvsPurgeCandidate{{TokenPath: x.Components(), ReplacedVersion: 1, SegmentIds: [][]byte{s1}}}})
	settings := LocalEvsSettings(sidecar.DefaultStorageMemorySettings().MemoryByteCount)
	opened, err := NewLocalEvs(fixture.ctx, host, settings, localTestEvsDeps(host))
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	waits := func() int {
		if _, err := tasks.RunDue(fixture.ctx); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(watched.errs...); err != nil {
			t.Fatalf("a run of the sweep failed: %v", err)
		}
		return len(slices.DeleteFunc(tasks.Pending(), func(request *sidecar.TaskRequest) bool { return request.Name != EvsSweepTaskName }))
	}
	if waiting := waits(); waiting != 1 {
		t.Fatalf("after the pass at the open %d runs wait, not the one for the version just replaced", waiting)
	}
	purge(sidecar.Format2Observe)
	fixture.clock.Advance(collectedFrom(ref.places[version-1], settings.Engine.ReadCollectedAfter).Sub(fixture.clock.Now()))
	if waiting := waits(); waiting != 0 || !fixture.recomputeStored(s1) {
		t.Fatalf("with the purge off %d runs wait, and the replaced version is stored %t", waiting, fixture.recomputeStored(s1))
	}
	purge(sidecar.Format2On)
	opened.Close()
	tasks = sidecartest.NewFakeTasks(fixture.clock, sidecartest.NewFaultQueue(), nil)
	watched = &localTestTaskErrors{Tasks: tasks, name: EvsSweepTaskName}
	host.Tasks = watched
	reopened, err := NewLocalEvs(fixture.ctx, host, settings, localTestEvsDeps(host))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if waiting := waits(); waiting != 0 || fixture.recomputeStored(s1) || !fixture.recomputeStored(s2) {
		t.Fatalf("with the purge on again %d runs wait, the replaced version is stored %t and the newest %t", waiting, fixture.recomputeStored(s1), fixture.recomputeStored(s2))
	}
}
