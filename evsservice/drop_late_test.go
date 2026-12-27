package evsservice

// drop_late.go: a committed DROP whose table append is lost, evs then off for more than EvictGuard (27 h), so what makes
// the append again, evacuation (§11.13's who row) or a read that meets the DROP in the head's window (§11.9's serve
// row), comes to it late. It runs once: a drop that ran already, one cancelled and one nothing shows the past of delete
// nothing.

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// x at three versions behind a table whose appends are lost until the sink stops failing.
type dropLateFixture struct {
	*dropTestFixture
	sink  *dropTestSink
	lines []string
}

func newDropLateFixture(t *testing.T) *dropLateFixture {
	fixture := &dropLateFixture{dropTestFixture: newDropTestFixture(t, 3)}
	fixture.sink = &dropTestSink{failing: true, next: fixture.engine.drops}
	fixture.engine.deps.Drops = fixture.sink
	return fixture
}

// evs off for longer than EvictGuard and on again: a new process's memory of the drops it met, and appends that land.
func (self *dropLateFixture) outage() {
	self.t.Helper()
	self.clock.Advance(self.settings.Drop.EvictGuard + time.Hour)
	self.sink.stateLock.Lock()
	self.sink.failing = false
	self.sink.stateLock.Unlock()
	if err := self.host.Redis.Delete(self.ctx, []string{HeadCacheKey(self.check.repoId)}); err != nil {
		self.t.Fatal(err)
	}
	self.engine.dropIndex = NewDropIndex(self.settings.Drop, self.engine.records, self.engine.locator)
}

// taskworker's evacuation with the drop table, to its end.
func (self *dropLateFixture) evacuate() *EvacuationResult {
	self.t.Helper()
	settings := DefaultEvacuatorSettings()
	settings.SpoolDirectory = self.t.TempDir()
	evacuator, err := NewEvacuator(self.host.ServiceHost(), &EvacuatorDeps{
		Settings: settings, EvsSettings: self.settings, Drops: self.engine.drops, Log: &capturingLogger{lines: &self.lines},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	result, err := evacuator.Run(self.ctx, "meta-1")
	if err != nil {
		self.t.Fatalf("evacuation: %v (%+v)", err, result)
	}
	return result
}

// What GET .../drops lists.
func (self *dropLateFixture) listed() []*protocol.EvsDropStatus {
	self.t.Helper()
	// past the answer the process keeps
	self.clock.Advance(self.settings.Drop.TableCacheTtl + time.Second)
	recorder := self.call(self.adminToken(), http.MethodGet, "/drops", nil)
	if recorder.Code != http.StatusOK {
		self.t.Fatalf("GET .../drops answers %d", recorder.Code)
	}
	reply := &protocol.EvsDropsReply{}
	if err := proto.Unmarshal(recorder.Body.Bytes(), reply); err != nil {
		self.t.Fatal(err)
	}
	return reply.GetDrops()
}

// The owner finds the drop in GET .../drops, pending: it is to run, and nothing has to be asked of anyone.
func (self *dropLateFixture) requirePending(history *protocol.EvsDropHistory) {
	self.t.Helper()
	entry := self.table().Drop(sidecar.Id(history.GetDropId()))
	if entry == nil {
		self.t.Errorf("the table holds no entry of the drop, so no job runs it")
	} else if entry.State != DropStatePending || entry.NotBeforeMs != history.GetNotBeforeMs() {
		self.t.Errorf("the table holds %+v, want the drop pending", entry)
	}
	listed := self.listed()
	if len(listed) != 1 || sidecar.Id(listed[0].GetDropId()) != sidecar.Id(history.GetDropId()) {
		self.t.Errorf("GET .../drops lists %d drops, want the one: %v", len(listed), listed)
	}
}

// Evacuation meets the DROP 28 h after it committed, its append lost: the drop is to run, or to be reported.
func TestEvacuationAppendsADropLostPastTheEvictGuard(t *testing.T) {
	fixture := newDropLateFixture(t)
	plan, history := fixture.dropPlan(false, fixture.listedBelow(4))
	fixture.commitDrop(plan, 4)
	fixture.outage()
	result := fixture.evacuate()
	t.Logf("evacuation deleted %d minutes and logged %q", result.MinuteDeletedCount, fixture.lines)
	if result.MinuteDeletedCount == 0 {
		t.Fatal("evacuation deleted no minute, so it settled no DROP")
	}
	fixture.requirePending(history)
}

// The same where a read meets the DROP in the head's window before evacuation does.
func TestReadAppendsADropLostPastTheEvictGuard(t *testing.T) {
	fixture := newDropLateFixture(t)
	plan, history := fixture.dropPlan(false, fixture.listedBelow(4))
	fixture.commitDrop(plan, 4)
	fixture.outage()
	read := readTestOnePath(t, fixture.readX(2))
	fixture.awaitStepEights()
	t.Logf("the read answers %s after %d appends", read.GetState(), fixture.sink.count())
	if read.GetState() != protocol.EvsReadPathState_EVS_READ_PATH_DROP_PENDING {
		t.Fatalf("a listed version reads %s", read.GetState())
	}
	if fixture.sink.count() == 0 {
		t.Error("the read made no append")
	}
	fixture.requirePending(history)
}

// A cancelled drop never runs, the appends of the drop and of its cancel both lost in the outage and made late in
// either order, each twice.
func TestADropCancelledInTheOutageNeverRuns(t *testing.T) {
	for _, cancelFirst := range []bool{false, true} {
		fixture := newDropLateFixture(t)
		plan, history := fixture.dropPlan(false, fixture.listedBelow(4))
		fixture.commitDrop(plan, 4)
		drop := fixture.commitOf(4, history)
		cancel := fixture.cancelPlan(history.GetDropId(), 4)
		cancelHistory := &protocol.EvsDropHistory{}
		if err := proto.Unmarshal(cancel.DropBody, cancelHistory); err != nil {
			t.Fatal(err)
		}
		fixture.requireCommitted(fixture.postDrop(cancel), 5)
		fixture.awaitStepEights()
		commits := []*DropCommit{drop, fixture.commitOf(5, cancelHistory)}
		if cancelFirst {
			commits[0], commits[1] = commits[1], commits[0]
		}
		fixture.outage()
		for range 2 {
			for _, commit := range commits {
				if err := fixture.engine.drops.Append(fixture.paidContext(), commit, fixture.clock.Now().UnixMilli()); err != nil {
					t.Fatal(err)
				}
			}
		}
		if entry := fixture.table().Drop(sidecar.Id(history.GetDropId())); entry != nil && entry.State != DropStateCancelled {
			t.Errorf("cancel first %t: the table holds %+v, want the drop cancelled", cancelFirst, entry)
		}
		if void := fixture.table().Void(sidecar.Id(history.GetDropId())); void == nil || void.State != DropStateCancelled {
			t.Errorf("cancel first %t: the table holds the void record %+v, want cancelled", cancelFirst, void)
		}
	}
}

// The commit an append names, for the DROP or cancel at version.
func (self *dropLateFixture) commitOf(version uint64, history *protocol.EvsDropHistory) *DropCommit {
	entry := self.windowEntryAt(version)
	return &DropCommit{
		ClusterId: "meta-1", RepoId: self.check.repoId, RefId: self.check.refId, PushId: entry.PushId, Version: version, Place: entry.Place, Body: history,
	}
}

// The owner reads in GET .../drops why a late drop waits: from its not_before_ms, while a job's files cannot be read
// whole, and no longer than that.
func TestDropsRouteSaysWhyALateDropWaits(t *testing.T) {
	fixture := newDropLateFixture(t)
	plan, history := fixture.dropPlan(false, fixture.listedBelow(4))
	fixture.commitDrop(plan, 4)
	fixture.outage()
	fixture.readX(2)
	fixture.awaitStepEights()
	segmentCluster, err := fixture.host.Blobs.SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	damaged := DropFileKey(fixture.check.repoId, testId("damaged job"), DropFileSnap, 0)
	if _, err := segmentCluster.PutIfNoneMatch(fixture.paidContext(), damaged, []byte("no snap-0"), nil); err != nil {
		t.Fatal(err)
	}
	reason := func() protocol.EvsDropRefusal {
		listed := fixture.listed()
		if len(listed) != 1 || listed[0].GetState() != protocol.EvsDropState_EVS_DROP_PENDING {
			t.Fatalf("GET .../drops lists %v", listed)
		}
		return listed[0].GetReason()
	}
	if got := reason(); got != protocol.EvsDropRefusal_EVS_DROP_REFUSAL_UNSPECIFIED {
		t.Errorf("before its not_before_ms the drop waits with the reason %s", got)
	}
	fixture.clockTo(time.UnixMilli(history.GetNotBeforeMs()))
	if got := reason(); got != protocol.EvsDropRefusal_EVS_DROP_REFUSAL_UNPROVEN {
		t.Errorf("with a job's snap-0 damaged the drop waits with the reason %s", got)
	}
	if err := segmentCluster.Delete(fixture.ctx, damaged); err != nil {
		t.Fatal(err)
	}
	if got := reason(); got != protocol.EvsDropRefusal_EVS_DROP_REFUSAL_UNSPECIFIED {
		t.Errorf("with the evidence whole again the drop has the reason %s", got)
	}
}

// A DROP of label committed at the head's version now, as its append names it.
func (self *dropJobFixture) commitOf(label string, notBefore time.Time) *DropCommit {
	world := self.world
	return &DropCommit{
		ClusterId: "meta-1", RepoId: world.repoId, RefId: world.refId, PushId: testId("push-" + label), Version: world.head.Version(),
		Place: &protocol.EvsPlace{Minute: BatchMinute(world.clock.Now()), Instance: 1, Seq: 1, Length: 100},
		Body:  &protocol.EvsDropHistory{DropId: testId(label).Bytes(), Action: 1, NotBeforeMs: notBefore.UnixMilli()},
	}
}

// The append of commit now, seen a minute ago.
func (self *dropJobFixture) append(commit *DropCommit) {
	self.t.Helper()
	if err := self.job.Table().Append(self.world.paidCtx, commit, self.world.clock.Now().Add(-time.Minute).UnixMilli()); err != nil {
		self.t.Fatal(err)
	}
}

// evs off past EvictGuard.
func (self *dropJobFixture) outage() {
	self.advance(DefaultDropSettings().EvictGuard+time.Hour, 0)
}

// What GET .../drops answers.
func (self *dropJobFixture) listed() []*protocol.EvsDropStatus {
	self.t.Helper()
	state, now := self.table(), self.world.clock.Now()
	reply := DropStatuses(state, now, self.job.Settings())
	self.job.Table().explainLate(self.world.ctx, self.world.repoId, state, now, reply)
	return reply.GetDrops()
}

// Overwrites or writes key on the segment cluster; nil deletes it. What stood there, nil for nothing.
func (self *dropJobFixture) replaceFile(key string, encoded []byte) []byte {
	self.t.Helper()
	segmentCluster, err := self.world.host.Blobs.SegmentCluster()
	if err != nil {
		self.t.Fatal(err)
	}
	var before []byte
	if object, err := segmentCluster.Get(self.world.ctx, key); err == nil {
		defer object.Body.Close()
		if before, err = io.ReadAll(object.Body); err != nil {
			self.t.Fatal(err)
		}
		if err := segmentCluster.Delete(self.world.ctx, key); err != nil {
			self.t.Fatal(err)
		}
	}
	if encoded != nil {
		if _, err := segmentCluster.PutIfNoneMatch(self.world.paidCtx, key, encoded, nil); err != nil {
			self.t.Fatal(err)
		}
	}
	return before
}

// How many DELETEs took an id, over every job.
func (self *dropJobFixture) deleteCount() int {
	count := 0
	for _, each := range self.deleter.deleteCounts {
		count += each
	}
	return count
}

// A run that starts nothing for want of evidence, and asks to run again only later.
func (self *dropJobFixture) requireUnproven(label string, why string) {
	self.t.Helper()
	resolves, deletes := self.events.count("resolve"), self.deleteCount()
	result := self.run()
	if result.Waiting != DropWaitUnproven || !result.Next.Equal(self.world.clock.Now().Add(self.job.Settings().HorizonRetryInterval)) {
		self.t.Errorf("%s: the run waits for %q until %s", why, result.Waiting, result.Next)
	}
	if self.events.count("resolve") != resolves || self.deleteCount() != deletes {
		self.t.Errorf("%s: the drop started", why)
	}
	if entry := self.table().Drop(testId(label)); entry == nil || entry.State != DropStatePending {
		self.t.Errorf("%s: the table holds %+v, want the drop pending", why, entry)
	}
	listed := self.listed()
	if len(listed) != 1 || listed[0].GetState() != protocol.EvsDropState_EVS_DROP_PENDING || listed[0].GetReason() != protocol.EvsDropRefusal_EVS_DROP_REFUSAL_UNPROVEN {
		self.t.Errorf("%s: GET .../drops lists %v, want it pending with its reason", why, listed)
	}
}

// A DROP no job covered runs once from its late append as any other: seen_ms is the append's own clock, so its cite
// bound runs from then, and a dry run's files are no evidence of a job.
func TestALateDropThatNeverRanRunsOnce(t *testing.T) {
	fixture := newDropJobFixture(t)
	world := fixture.world
	commit := fixture.commitOf("drop-1", world.clock.Now())
	fixture.outage()
	fixture.replaceFile(DropFileKey(world.repoId, testId("dry run"), DropFileCand, 0), []byte("a dry run's candidates"))
	fixture.append(commit)
	entry := fixture.entry("drop-1")
	if entry.State != DropStatePending || entry.SeenMs != world.clock.Now().UnixMilli() || entry.NotBeforeMs != commit.Body.GetNotBeforeMs() {
		t.Fatalf("the late append left %+v", entry)
	}
	// not before the horizon has passed the append by the cite bound
	early := fixture.run()
	if early.Waiting != DropWaitHorizon || fixture.deleteCount() != 0 {
		t.Fatalf("a run at the append's own time: %+v, %d deletes", early, fixture.deleteCount())
	}
	// its next try, the horizon past the bound
	fixture.advance(early.Next.Sub(world.clock.Now()), 0)
	if result := fixture.run(); !result.Ended || fixture.entry("drop-1").State != DropStateDone || fixture.deleteCount() != 3 {
		t.Fatalf("the run: %+v, %d deletes", result, fixture.deleteCount())
	}
	// evacuation and a reader come once more
	fixture.append(commit)
	fixture.ripen()
	fixture.run()
	if count := fixture.events.count("resolve"); count != 1 || fixture.deleteCount() != 3 {
		t.Errorf("%d resolves and %d deletes, want one run of the drop", count, fixture.deleteCount())
	}
}

// A drop that ran and whose entry has left the table: its append made once more adds nothing, lists nothing and starts
// nothing.
func TestALateAppendOfADropThatRanAddsNothing(t *testing.T) {
	fixture := newDropJobFixture(t)
	commit := fixture.commitOf("drop-1", fixture.world.clock.Now())
	fixture.append(commit)
	fixture.runAndForget("drop-1")
	fixture.append(commit)
	if entry := fixture.table().Drop(testId("drop-1")); entry != nil {
		t.Errorf("the append of a drop that ran left %+v", entry)
	}
	fixture.ripen()
	fixture.run()
	if count := fixture.events.count("resolve"); count != 1 || fixture.deleteCount() != 3 || len(fixture.listed()) != 0 {
		t.Errorf("%d resolves, %d deletes and %d listed drops, want the one run and nothing listed", count, fixture.deleteCount(), len(fixture.listed()))
	}
}

// The drop run to its end and its entry gone from the table by age.
func (self *dropJobFixture) runAndForget(label string) {
	self.t.Helper()
	self.ripen()
	if result := self.run(); !result.Ended || self.entry(label).State != DropStateDone {
		self.t.Fatalf("the first run: %+v", result)
	}
	self.advance(self.job.Settings().EndedRetention+48*time.Hour, 0)
	self.run()
	if table := self.table(); table.Drop(testId(label)) != nil || table.Void(testId(label)) != nil {
		self.t.Fatal("an ended drop's entry stayed past its retention")
	}
}

// While the evidence cannot be read whole nothing starts, at the append and at every try of the job; once it can, a
// drop that never ran runs once, and one that ran leaves the table with nothing more deleted.
func TestALateDropWaitsWhileNothingShowsWhetherItRan(t *testing.T) {
	for _, ran := range []bool{false, true} {
		for _, damage := range []string{"a broken snap-0", "a job with a list file and no snap-0", "a listing that fails"} {
			fixture := newDropJobFixture(t)
			world := fixture.world
			lines := []string{}
			fixture.job.log = &capturingLogger{lines: &lines}
			why := damage
			commit := fixture.commitOf("drop-1", world.clock.Now())
			wantDeletes, wantResolves := 3, 1
			if ran {
				why += ", the drop ran"
				fixture.append(commit)
				fixture.runAndForget("drop-1")
			} else {
				fixture.outage()
			}
			jobId := testId("another job")
			if ran {
				jobId = fixture.resolver.requests[0].JobId
			}
			snapKey, listKey := DropFileKey(world.repoId, jobId, DropFileSnap, 0), DropFileKey(world.repoId, jobId, DropFileList, 0)
			var snap []byte
			switch damage {
			case "a broken snap-0":
				snap = fixture.replaceFile(snapKey, []byte("no snap-0"))
			case "a job with a list file and no snap-0":
				snap = fixture.replaceFile(snapKey, nil)
				fixture.replaceFile(listKey, []byte("a list file"))
			default:
				if _, err := world.host.Blobs.Faults().Add(&sidecartest.FaultPlan{
					Op: sidecartest.FaultOpList, KeyPrefix: dropscanKeyPrefix, Result: sidecartest.FailBeforeApply, Repeat: -1,
				}); err != nil {
					t.Fatal(err)
				}
			}
			fixture.append(commit)
			if damage == "a listing that fails" {
				// the job's tidy lists the same files first and ends the run, so it is met at the start itself
				world.host.Blobs.Faults().Clear()
				fixture.ripen()
				snap = fixture.replaceFile(snapKey, []byte("no snap-0"))
			} else {
				fixture.ripen()
			}
			for range 3 {
				fixture.requireUnproven("drop-1", why)
				fixture.advance(fixture.job.Settings().HorizonRetryInterval, 0)
			}
			paged := 0
			for _, line := range lines {
				if strings.Contains(line, "page drop_unproven") {
					paged += 1
				}
			}
			if paged != 3 {
				t.Errorf("%s: %d pages for 3 tries: %q", why, paged, lines)
			}

			// the evidence whole again
			fixture.replaceFile(snapKey, snap)
			fixture.replaceFile(listKey, nil)
			listed := fixture.listed()
			result := fixture.run()
			if ran {
				if entry := fixture.table().Drop(testId("drop-1")); entry != nil || len(listed) != 0 {
					t.Errorf("%s: a drop that ran is listed %v and left %+v", why, listed, entry)
				}
			} else {
				if len(listed) != 1 || listed[0].GetReason() != protocol.EvsDropRefusal_EVS_DROP_REFUSAL_UNSPECIFIED {
					t.Errorf("%s: with the evidence whole GET .../drops lists %v", why, listed)
				}
				if entry := fixture.table().Drop(testId("drop-1")); entry == nil || entry.State != DropStateDone {
					t.Errorf("%s: the run %+v left %+v", why, result, entry)
				}
			}
			if count := fixture.events.count("resolve"); count != wantResolves || fixture.deleteCount() != wantDeletes {
				t.Errorf("%s: %d resolves and %d deletes, want one run in all", why, count, fixture.deleteCount())
			}
		}
	}
}

// A late drop whose cancel's own append is lost too never runs: its start finds the cancel in the ref's history, with
// the evidence whole or not.
func TestALateDropWithItsCancelLostNeverRuns(t *testing.T) {
	for _, damaged := range []bool{false, true} {
		fixture := newDropJobFixture(t)
		world := fixture.world
		commit := fixture.commitOf("drop-1", world.clock.Now().Add(time.Hour))
		cancelBody, err := proto.Marshal(&protocol.EvsDropHistory{
			DropId: testId("cancel-1").Bytes(), Action: 2, CancelsDropId: testId("drop-1").Bytes(), CancelsVersion: commit.Version,
		})
		if err != nil {
			t.Fatal(err)
		}
		commitDropPushForTest(t, world, cancelBody)
		fixture.outage()
		if damaged {
			fixture.replaceFile(DropFileKey(world.repoId, testId("another job"), DropFileSnap, 0), []byte("no snap-0"))
		}
		fixture.append(commit)
		fixture.ripen()
		result := fixture.run()
		table := fixture.table()
		if void := table.Void(testId("drop-1")); result.Moved[DropStateCancelled] != 1 || void == nil || void.State != DropStateCancelled || table.Job != nil {
			t.Errorf("evidence damaged %t: the run %+v left the void record %+v", damaged, result, void)
		}
		if fixture.events.count("resolve") != 0 || fixture.deleteCount() != 0 {
			t.Errorf("evidence damaged %t: a cancelled drop ran", damaged)
		}
	}
}

// A late drop's not_before_ms and a hold count as for any drop: it does not start before the one, and under the other it
// deletes nothing.
func TestALateDropKeepsItsWindowAndAHold(t *testing.T) {
	fixture := newDropJobFixture(t)
	world := fixture.world
	notBefore := world.clock.Now().Add(7 * 24 * time.Hour)
	commit := fixture.commitOf("drop-1", notBefore)
	fixture.outage()
	fixture.append(commit)
	fixture.ripen()
	start := notBefore.Add(fixture.job.Settings().StartDelay)
	if result := fixture.run(); result.Waiting != DropWaitStart || !result.Next.Equal(start.Truncate(time.Millisecond)) || fixture.events.count("resolve") != 0 {
		t.Fatalf("a run before not_before_ms: %+v", result)
	}
	fixture.placeHold()
	fixture.deleter.held = true
	fixture.advance(start.Sub(world.clock.Now())+time.Minute, 0)
	result := fixture.run()
	if entry := fixture.entry("drop-1"); result.Waiting != DropWaitHold || entry.State != DropStateHeld || fixture.deleteCount() != 0 {
		t.Fatalf("a run under a hold: %+v left %+v after %d deletes", result, entry, fixture.deleteCount())
	}
}

// One drop nothing can be told of holds up no other: the next one runs, and the repo asks to run again only later.
func TestADropRunsBesideALateOneThatWaits(t *testing.T) {
	fixture := newDropJobFixture(t)
	world := fixture.world
	late := fixture.commitOf("drop-1", world.clock.Now())
	fixture.outage()
	fixture.replaceFile(DropFileKey(world.repoId, testId("another job"), DropFileSnap, 0), []byte("no snap-0"))
	fixture.append(late)
	fixture.appendDrop("drop-2", world.clock.Now())
	fixture.ripen()
	result := fixture.run()
	if fixture.entry("drop-2").State != DropStateDone || fixture.entry("drop-1").State != DropStatePending {
		t.Fatalf("the run %+v left drop-1 %+v and drop-2 %+v", result, fixture.entry("drop-1"), fixture.entry("drop-2"))
	}
	if covered := fixture.resolver.requests[0].Drops; len(covered) != 1 || covered[0].DropId != testId("drop-2") {
		t.Errorf("the job covered %+v", covered)
	}
	if want := world.clock.Now().Add(fixture.job.Settings().HorizonRetryInterval); !result.Next.Equal(want) {
		t.Errorf("the repo asks to run again at %s, want %s", result.Next, want)
	}
}

// What a second run of a drop would do if the rule let it start, forced with a guard no append is ever late by, over
// the real resolve, mark and deletes: it finds every id gone, deletes none, takes no stored byte off the network again
// and leaves what other versions name.
func TestASecondRunOfADropDeletesAndBillsNothing(t *testing.T) {
	history := newDropResolveHistory(t)
	world := history.world
	settings := dropTestSettings()
	settings.EvictGuard = 10 * 365 * 24 * time.Hour
	put := func(cluster sidecar.BlobCluster, key string, byteCount int) {
		if _, err := cluster.PutIfNoneMatch(world.paidCtx, key, make([]byte, byteCount), nil); err != nil {
			t.Fatal(err)
		}
	}
	for i, segmentId := range [][32]byte{history.s1, history.s2, history.s9} {
		put(world.segment, SegmentKey(world.repoId, segmentId), 100*(i+1))
	}
	put(world.cluster, SlotKey(world.repoId, history.k1), 50)
	drop := history.dropX(testId("drop-x"), history.xVersions)
	commit := &DropCommit{
		ClusterId: "meta-1", RepoId: world.repoId, RefId: drop.RefId, PushId: drop.PushId, Version: drop.Version, Place: drop.Place,
		Body: &protocol.EvsDropHistory{DropId: drop.DropId.Bytes(), Action: 1, NotBeforeMs: world.clock.Now().UnixMilli()},
	}
	format2 := &fakeDropFormat2{mode: sidecar.Format2On}
	deleter, err := NewDropDelete(world.host.ServiceHost(), &DropDeleteDeps{Format2: format2, Settings: settings, EvsSettings: world.settings})
	if err != nil {
		t.Fatal(err)
	}
	events := &dropJobEvents{}
	horizon := &fakeDropHorizon{events: events}
	job, err := NewDropJob(world.host.ServiceHost(), &DropJobDeps{
		Resolver: world.resolver(), Marker: world.marker(settings), Verifier: &fakeDropVerifier{events: events}, Deleter: deleter,
		Locks: &fakeDropLocks{answer: EvsAuthAllowed}, Horizon: horizon, Format2: format2, Settings: settings, EvsSettings: world.settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	advance := func(advance time.Duration) {
		world.clock.Advance(advance)
		horizon.horizon = world.clock.Now()
		if err := publishHddFigures(world.ctx, world.host.Redis, &HddFigures{
			ClusterId: "seg-1", TimeMs: world.clock.Now().UnixMilli(), DriveOpsPerSecond: 10, CapacityOps: 1000,
		}, 1000*time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	run := func() *DropTableEntry {
		if err := job.Table().Append(world.paidCtx, commit, world.clock.Now().UnixMilli()); err != nil {
			t.Fatal(err)
		}
		advance(30 * time.Hour)
		result, err := job.Run(world.ctx, "meta-1", world.repoId)
		if err != nil || !result.Ended {
			t.Fatalf("the run: %+v, %v", result, err)
		}
		read, err := job.Table().Read(world.ctx, world.cluster, world.repoId)
		if err != nil {
			t.Fatal(err)
		}
		return read.State.Drop(drop.DropId)
	}
	stored := func() []bool {
		found := []bool{}
		for _, segmentId := range [][32]byte{history.s1, history.s2, history.s9} {
			_, err := world.segment.Head(world.ctx, SegmentKey(world.repoId, segmentId))
			found = append(found, err == nil)
		}
		return found
	}
	billed := func() int64 {
		return world.host.Quota.StoredDelta(connect.Id(testId("network-a")))
	}

	first := run()
	if first.State != DropStateDone || first.FreedByteCount != 300 || billed() != -300 || !slices.Equal(stored(), []bool{false, false, true}) {
		t.Fatalf("the first run left %+v, %d bytes billed, stored %v", first, billed(), stored())
	}
	advance(settings.EndedRetention + 48*time.Hour)
	if _, err := job.Run(world.ctx, "meta-1", world.repoId); err != nil {
		t.Fatal(err)
	}
	second := run()
	if second.State != DropStateDone || second.FreedByteCount != 0 || billed() != -300 || !slices.Equal(stored(), []bool{false, false, true}) {
		t.Errorf("the second run left %+v, %d bytes billed, stored %v", second, billed(), stored())
	}
}
