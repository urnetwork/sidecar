package evsservice

// EVS2-M10-33's observe check (D-TEST-12), on T2: on an honest history every candidate of a committed record's list is
// clean; a seeded bug, a candidate a later version of the ref names, is retained, paged and counted; a candidate a
// version on another ref names, as a cross-ref copy's would be, is retained too; a marked list is counted unchecked;
// and the sweep under purge: observe runs the check and keeps every candidate, deleting nothing. Under purge: on, the
// sample before the sweep's DELETEs keeps a list that names what a version that stays names (owner decision 1586).

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The record of the push the fixture committed at version, as the sweep takes its list.
func (self *pushFixture) sweepTargetAt(version uint64, list *protocol.EvsPurgeList) *SweepTarget {
	self.t.Helper()
	entry := self.windowEntryAt(version)
	recordBytes, err := self.engine.readRecordBytesAt(self.ctx, self.cluster, self.check.repoId, self.check.refId, entry.Place)
	if err != nil {
		self.t.Fatal(err)
	}
	record, tail, err := sidecar.ParseEvsBatchRecordFormat2(recordBytes)
	if err != nil {
		self.t.Fatal(err)
	}
	if list == nil {
		if list, err = tail.PurgeListValue(); err != nil {
			self.t.Fatal(err)
		}
	}
	object, _ := self.repo()
	return &SweepTarget{
		RepoId: self.check.repoId, RefId: self.check.refId, Repo: object, PathEpoch: 1, Record: record, CommitVersion: version, List: list,
	}
}

// A check over the fixture's host, its alarms kept.
func (self *pushFixture) observeCheck() (*PurgeObserveCheck, *format2Lines) {
	self.t.Helper()
	lines := &format2Lines{}
	check, err := NewPurgeObserveCheck(self.host.ServiceHost(), &PurgeObserveDeps{EvsSettings: self.settings, Log: lines})
	if err != nil {
		self.t.Fatal(err)
	}
	return check, lines
}

// Two versionless versions of x: the second's record lists the first's segment, which no retained version names.
func (self *pushFixture) versionlessTwice() ([32]byte, [32]byte) {
	self.t.Helper()
	x := checkTestPath("x")
	token := self.token(self.check.signerId)
	first := self.plan()
	firstId, firstReceipt := self.versionlessWrite(first, x, 0, 1, "observe one")
	body := self.bodyFormat2(first)
	body.Receipts = append(body.Receipts, firstReceipt)
	self.requireCommitted(self.post(token, body), 1)
	second := self.plan()
	secondId, secondReceipt := self.versionlessWrite(second, x, 1, 2, "observe two")
	body = self.bodyFormat2(second)
	body.Receipts = append(body.Receipts, secondReceipt)
	self.requireCommitted(self.post(token, body), 2)
	self.awaitStepEights()
	return firstId, secondId
}

func TestPurgeObserveCleanOnAnHonestHistory(t *testing.T) {
	fixture := newPushFixture(t, nil)
	fixture.checkFormat2Pushes()
	firstId, _ := fixture.versionlessTwice()
	target := fixture.sweepTargetAt(2, nil)
	if target.List == nil || len(target.List.GetCandidates()) != 1 || [32]byte(target.List.GetCandidates()[0].GetSegmentIds()[0]) != firstId {
		t.Fatalf("the replacing record lists %v", target.List)
	}
	check, lines := fixture.observeCheck()
	result := check.Check(fixture.ctx, fixture.cluster, target)
	if result.CleanCount != 1 || result.RetainedCount != 0 || result.UncheckedCount != 0 {
		t.Fatalf("an honest history: %+v", result)
	}
	if got := fixture.host.Metrics.Value(purgeObserveMetricName, purgeObserveClean); got != 1 {
		t.Fatalf("clean counted %v", got)
	}
	if lines.count("purge_observe_retained") != 0 {
		t.Fatal("an honest history paged")
	}
}

// A seeded bug: the first record's list naming the second version's segment, which the retained newest version names.
func TestPurgeObserveCatchesACandidateALaterVersionNames(t *testing.T) {
	fixture := newPushFixture(t, nil)
	fixture.checkFormat2Pushes()
	_, secondId := fixture.versionlessTwice()
	seeded := &protocol.EvsPurgeList{Candidates: []*protocol.EvsPurgeCandidate{{
		TokenPath: checkTestPath("x").Components(), ReplacedVersion: 1, SegmentIds: [][]byte{secondId[:]},
	}}}
	check, lines := fixture.observeCheck()
	result := check.Check(fixture.ctx, fixture.cluster, fixture.sweepTargetAt(1, seeded))
	if result.RetainedCount != 1 || result.CleanCount != 0 {
		t.Fatalf("a seeded bug: %+v", result)
	}
	if lines.count("purge_observe_retained") != 1 {
		t.Fatal("a retained candidate did not page")
	}
	if got := fixture.host.Metrics.Value(purgeObserveMetricName, purgeObserveRetained); got != 1 {
		t.Fatalf("retained counted %v", got)
	}
}

// A marked list names no ids: unchecked, its content kept.
func TestPurgeObserveCountsAMarkedListUnchecked(t *testing.T) {
	fixture := newPushFixture(t, nil)
	fixture.checkFormat2Pushes()
	fixture.versionlessTwice()
	check, _ := fixture.observeCheck()
	result := check.Check(fixture.ctx, fixture.cluster, fixture.sweepTargetAt(2, &protocol.EvsPurgeList{Marked: true}))
	if result.UncheckedCount != 1 || result.CleanCount != 0 || result.RetainedCount != 0 {
		t.Fatalf("a marked list: %+v", result)
	}
}

// The sweep under purge: observe hands the list to the check and keeps every candidate: nothing is deleted.
func TestSweepUnderObserveRunsTheCheckAndKeepsEverything(t *testing.T) {
	fixture := newPushFixture(t, nil)
	fixture.checkFormat2Pushes()
	fixture.versionlessTwice()
	check, _ := fixture.observeCheck()
	sweep, err := NewSweep(fixture.host.ServiceHost(), &SweepDeps{
		Format2: NewFormat2Gate(fixture.host.ServiceHost()), EvsSettings: fixture.settings, Observe: check,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := sweep.SweepList(context.WithoutCancel(fixture.ctx), fixture.cluster, fixture.sweepTargetAt(2, nil), sidecar.WriteP2RankGc, true, fixture.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if result.DeletedCount != 0 || result.KeptCount != 1 {
		t.Fatalf("observe's sweep: %+v", result)
	}
	if got := fixture.host.Metrics.Value(purgeObserveMetricName, purgeObserveClean); got != 1 {
		t.Fatalf("the sweep's check counted %v clean", got)
	}
	if got := fixture.host.Blobs.RequestCount("seg-1", sidecartest.FaultOpDelete); got != 0 {
		t.Fatalf("observe's sweep issued %d DELETEs", got)
	}
}

// The sweep under purge: on: a list naming live content under another path, which the newest-version reread of that path
// cannot see, is kept whole by the sample and pages; the honest list of the same repo is swept, and later ones of a repo
// that passed are not sampled again.
func TestSweepUnderOnKeepsAListTheSampleFindsRetained(t *testing.T) {
	fixture := newPushFixture(t, nil)
	fixture.checkFormat2Pushes()
	firstId, secondId := fixture.versionlessTwice()
	segmentCluster, err := fixture.host.Blobs.SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range [][32]byte{firstId, secondId} {
		if _, err := segmentCluster.PutIfNoneMatch(fixture.ctx, SegmentKey(fixture.check.repoId, id), bytes.Repeat([]byte{1}, 4096), nil); err != nil {
			t.Fatal(err)
		}
	}
	check, lines := fixture.observeCheck()
	sweep, err := NewSweep(fixture.host.ServiceHost(), &SweepDeps{
		Format2: &testFormat2Gate{purge: sidecar.Format2On}, EvsSettings: fixture.settings, Observe: check,
	})
	if err != nil {
		t.Fatal(err)
	}
	run := func(list *protocol.EvsPurgeList, version uint64) *SweepResult {
		t.Helper()
		result, err := sweep.SweepList(context.WithoutCancel(fixture.ctx), fixture.cluster, fixture.sweepTargetAt(version, list), sidecar.WriteP2RankGc, true, fixture.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	stored := func(id [32]byte) bool {
		t.Helper()
		cluster, err := fixture.host.ServiceHost().Blobs.SegmentCluster()
		if err != nil {
			t.Fatal(err)
		}
		_, err = cluster.Head(fixture.ctx, SegmentKey(fixture.check.repoId, id))
		if err != nil && !errors.Is(err, sidecar.ErrBlobNotFound) {
			t.Fatal(err)
		}
		return err == nil
	}
	// a seeded bug: x's newest content and its replaced one, listed under y
	seeded := &protocol.EvsPurgeList{Candidates: []*protocol.EvsPurgeCandidate{{
		TokenPath: checkTestPath("y").Components(), ReplacedVersion: 1, SegmentIds: [][]byte{firstId[:], secondId[:]},
	}}}
	if result := run(seeded, 1); result.DeletedCount != 0 || result.KeptCount != 2 {
		t.Fatalf("a list naming live content: %+v", result)
	}
	if !stored(firstId) || !stored(secondId) || lines.count("purge_observe_retained") != 1 {
		t.Fatalf("first stored %t, second stored %t, %d pages", stored(firstId), stored(secondId), lines.count("purge_observe_retained"))
	}
	if result := run(nil, 2); result.DeletedCount != 1 || stored(firstId) || !stored(secondId) {
		t.Fatalf("the honest list: %+v, first stored %t, second stored %t", result, stored(firstId), stored(secondId))
	}
	clean := fixture.host.Metrics.Value(purgeObserveMetricName, purgeObserveClean)
	if result := run(nil, 2); result.AbsentCount != 1 {
		t.Fatalf("the honest list again: %+v", result)
	}
	if got := fixture.host.Metrics.Value(purgeObserveMetricName, purgeObserveClean); got != clean {
		t.Fatalf("a repo that passed was sampled again: %v clean, was %v", got, clean)
	}
}
