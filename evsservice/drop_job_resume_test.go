package evsservice

import (
	"bytes"
	"context"
	"net/http"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// F7 across an interrupted round: round 1's deletes find a young and leave b unanswered, so the run parks in phase
// delete with its cursor past a. The run that goes on meets a again and waits for its bound, and round 2 deletes it.
// Were a taken as answered, that run would see no young id and end the drop done with a's content never deleted.
func TestDropJobKeepsAYoungIdThroughAnInterruptedDelete(t *testing.T) {
	fixture := newDropJobFixture(t)
	fixture.appendDrop("drop-1", fixture.world.clock.Now())
	fixture.deleter.youngBound = fixture.world.clock.Now().Add(30 * time.Hour)
	fixture.deleter.outcomeOf = func(candidate *DropCandidate) DropOutcome {
		switch candidate.DropScanId {
		case fixture.a:
			return DropOutcomeYoung
		case fixture.b:
			return fakeDropUnanswered
		}
		return DropOutcomeDeleted
	}
	fixture.ripen()
	result := fixture.run()
	job := fixture.table().Job
	if result.Waiting != DropWaitUnanswered || job == nil || job.Phase != protocol.EvsDropPhase_EVS_DROP_DELETE || job.Cursor == (DropCursor{}) {
		t.Fatalf("after an unanswered id: %+v %+v", result, job)
	}

	fixture.deleter.outcomeOf = func(candidate *DropCandidate) DropOutcome {
		if candidate.DropScanId == fixture.a {
			return DropOutcomeYoung
		}
		return DropOutcomeDeleted
	}
	fixture.world.clock.Advance(fixture.job.settings.PauseRetryInterval)
	fixture.hddKnown()
	result = fixture.run()
	resumed := fixture.deleter.requests[1].Candidates
	if len(resumed) != 3 || resumed[0].DropScanId != fixture.a {
		t.Fatalf("the resumed deletes took %d ids, not the young one first", len(resumed))
	}
	job = fixture.table().Job
	wantRetry := fixture.deleter.youngBound.Add(fixture.job.settings.HorizonRetryLag).Truncate(time.Millisecond)
	if result.Waiting != DropWaitHorizon || job == nil || job.Phase != protocol.EvsDropPhase_EVS_DROP_HORIZON || job.RetryMs != wantRetry.UnixMilli() {
		t.Fatalf("the resumed round forgot its young id: %+v %+v", result, job)
	}

	fixture.deleter.outcomeOf = nil
	fixture.world.clock.AdvanceTo(wantRetry)
	fixture.horizon.horizon = fixture.world.clock.Now()
	fixture.hddKnown()
	result = fixture.run()
	entry := fixture.entry("drop-1")
	if !result.Ended || result.Round != 2 || entry.State != DropStateDone || entry.FreedByteCount != 300 || fixture.deleter.deleteCounts[fixture.a] != 1 {
		t.Fatalf("round 2: %+v, entry %+v", result, entry)
	}
}

// Has verify find a lock standing from round on.
func (self *dropJobFixture) lockFrom(round uint32) {
	self.verifier.result = func(request *DropVerifyRequest) *DropVerifyResult {
		return &DropVerifyResult{Snapshot: request.Marked, Locked: round <= request.Round}
	}
}

// Runs a drop's round 1, a found young and every other id answered others, then its round 2, each id left deleted.
func (self *dropJobFixture) runTwoRounds(others DropOutcome) *DropJobResult {
	self.t.Helper()
	self.appendDrop("drop-1", self.world.clock.Now())
	self.deleter.youngBound = self.world.clock.Now().Add(30 * time.Hour)
	self.deleter.outcomeOf = func(candidate *DropCandidate) DropOutcome {
		if candidate.DropScanId == self.a {
			return DropOutcomeYoung
		}
		return others
	}
	self.ripen()
	if result := self.run(); result.Waiting != DropWaitHorizon || result.Round != 1 {
		self.t.Fatalf("round 1: %+v", result)
	}
	self.deleter.outcomeOf = nil
	self.world.clock.AdvanceTo(self.deleter.youngBound.Add(self.job.settings.HorizonRetryLag))
	self.horizon.horizon = self.world.clock.Now()
	self.hddKnown()
	return self.run()
}

// §11.13's verify row: a lock placed after round 1 deleted some of what the drop lists no longer refuses it. A refusal
// would leave a void record, which shows the listed versions live with their content gone.
func TestDropJobFinishesADropLockedAfterItDeleted(t *testing.T) {
	fixture := newDropJobFixture(t)
	fixture.lockFrom(2)
	result := fixture.runTwoRounds(DropOutcomeDeleted)
	table := fixture.table()
	if entry := table.Drop(testId("drop-1")); !result.Ended || entry.State != DropStateDone || entry.FreedByteCount != 300 {
		t.Fatalf("round 2 under a lock: %+v, entry %+v", result, entry)
	}
	if table.Void(testId("drop-1")) != nil {
		t.Fatal("a drop that deleted content left a void record")
	}
}

// The same lock refuses a drop that has deleted nothing, however many rounds it waited through: everything it lists is
// still there and reads on.
func TestDropJobRefusesALockedDropThatDeletedNothing(t *testing.T) {
	fixture := newDropJobFixture(t)
	fixture.lockFrom(2)
	result := fixture.runTwoRounds(DropOutcomeYoung)
	table := fixture.table()
	if result.Moved[DropStateRefusedLocked] != 1 || table.Drop(testId("drop-1")).State != DropStateRefusedLocked || table.Void(testId("drop-1")) == nil {
		t.Fatalf("round 2 under a lock: %+v", result)
	}
	if len(fixture.deleter.deleteCounts) != 0 || len(fixture.deleter.requests) != 1 {
		t.Fatalf("a refused drop deleted %d ids", len(fixture.deleter.deleteCounts))
	}
}

// Verify has no checkpoint of its own, so its paced reads renew the job's lease: a scan three times LeaseTime keeps it.
func TestDropJobRenewsItsLeaseThroughVerify(t *testing.T) {
	fixture := newDropJobFixture(t)
	settings := fixture.job.settings
	fixture.appendDrop("drop-1", fixture.world.clock.Now())
	fixture.verifier.result = func(request *DropVerifyRequest) *DropVerifyResult {
		for range int(3*settings.LeaseTime/settings.CheckpointInterval) + 1 {
			fixture.world.clock.Advance(settings.CheckpointInterval)
			if err := request.Pace(t.Context(), 0); err != nil {
				t.Errorf("verify's pace: %v", err)
			}
			job := fixture.table().Job
			if want := fixture.world.clock.Now().Add(settings.LeaseTime).UnixMilli(); job == nil || job.UntilMs != want {
				t.Fatalf("the lease was not renewed during verify: %+v, want until %d", job, want)
			}
		}
		return &DropVerifyResult{Snapshot: request.Marked}
	}
	fixture.ripen()
	if result := fixture.run(); !result.Ended || fixture.entry("drop-1").State != DropStateDone {
		t.Fatalf("the run: %+v", result)
	}
}

// §11.13's bound row, one job a segment cluster: the lease lives as long as the job does, past its own LeaseTime, and
// is given up at the job's end.
func TestDropJobKeepsTheSegmentClustersLease(t *testing.T) {
	fixture := newDropJobFixture(t)
	world := fixture.world
	settings := fixture.job.settings
	key := dropClusterLeaseKey("seg-1")
	holder := func() []byte {
		value, _, err := world.host.Redis.Get(world.ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	instanceId := testId("instance-a")
	fixture.appendDrop("drop-1", world.clock.Now())
	fixture.verifier.result = func(request *DropVerifyRequest) *DropVerifyResult {
		for range 4 {
			world.clock.Advance(settings.LeaseTime - settings.CheckpointInterval/2)
			if err := request.Pace(t.Context(), 0); err != nil {
				t.Errorf("verify's pace: %v", err)
			}
			if !bytes.Equal(holder(), instanceId[:]) {
				t.Error("the segment cluster's lease lapsed under a running job")
			}
		}
		return &DropVerifyResult{Snapshot: request.Marked}
	}
	fixture.ripen()
	if result := fixture.run(); !result.Ended {
		t.Fatalf("the run: %+v", result)
	}
	if value := holder(); value != nil {
		t.Fatalf("the ended job left the segment cluster's lease: %x", value)
	}
}

// A job whose segment cluster another instance's job took meanwhile, its own lease lost with Redis, stops before its
// next phase and waits; it deletes nothing beside the other, leaves the other's lease alone, and goes on after.
func TestDropJobWaitsForTheSegmentClusterBetweenPhases(t *testing.T) {
	fixture := newDropJobFixture(t)
	world := fixture.world
	key := dropClusterLeaseKey("seg-1")
	other := testId("instance-b")
	fixture.appendDrop("drop-1", world.clock.Now())
	fixture.verifier.result = func(request *DropVerifyRequest) *DropVerifyResult {
		if err := world.host.Redis.Set(t.Context(), key, other[:], 0); err != nil {
			t.Error(err)
		}
		return &DropVerifyResult{Snapshot: request.Marked}
	}
	fixture.ripen()
	result := fixture.run()
	job := fixture.table().Job
	if result.Waiting != DropWaitCluster || job == nil || job.Phase != protocol.EvsDropPhase_EVS_DROP_DELETE || job.Owner != (sidecar.Id{}) || len(fixture.deleter.requests) != 0 {
		t.Fatalf("a job beside another on its segment cluster: %+v %+v", result, job)
	}
	if value, _, err := world.host.Redis.Get(world.ctx, key); err != nil || !bytes.Equal(value, other[:]) {
		t.Fatalf("the other instance's lease: %x %v", value, err)
	}
	if _, err := world.host.Redis.CompareAndDelete(world.ctx, key, other[:]); err != nil {
		t.Fatal(err)
	}
	fixture.world.clock.Advance(fixture.job.settings.PauseRetryInterval)
	fixture.hddKnown()
	if result := fixture.run(); !result.Ended || fixture.entry("drop-1").State != DropStateDone {
		t.Fatalf("once the cluster was free: %+v", result)
	}
}

// A run whose last table write landed with its answer lost finds the job no longer its own. It still says when the
// repo runs next: a drop pending behind the ended job would else wait for the daily LIST of drops/.
func TestDropJobAsksForItsNextRunAfterALostAnswer(t *testing.T) {
	fixture := newDropJobFixture(t)
	world := fixture.world
	fixture.appendDrop("drop-1", world.clock.Now())
	fixture.ripen()
	// a second drop, whose window ends an hour from now
	nextDrop := world.clock.Now().Add(time.Hour)
	fixture.appendDrop("drop-2", nextDrop)
	fixture.deleter.outcomeOf = func(candidate *DropCandidate) DropOutcome {
		if candidate.DropScanId == fixture.c {
			// the last id: the deleter's checkpoint is the next write of the table, and the job's end the one after
			if _, err := world.host.Blobs.Faults().Add(&sidecartest.FaultPlan{
				Op: sidecartest.FaultOpPut, KeyPrefix: DropsKey(world.repoId), ClusterId: "meta-1", Nth: 2, Result: sidecartest.ApplyThenDrop,
			}); err != nil {
				t.Error(err)
			}
		}
		return DropOutcomeDeleted
	}
	result := fixture.run()
	if fixture.entry("drop-1").State != DropStateDone || fixture.table().Job != nil {
		t.Fatalf("the ending write did not land: %+v", fixture.table())
	}
	if want := nextDrop.Add(fixture.job.settings.StartDelay).Truncate(time.Millisecond); !result.Next.Equal(want) {
		t.Fatalf("the next run %s, want %s", result.Next, want)
	}
}

// Queues one dry run and gives the runner over its fakes, with the resolver's results and the marker.
func (self *dropRoutesFixture) queueDryRun(events *dropJobEvents, onMark func(request *DropMarkRequest)) (*DropPreviews, sidecar.Id) {
	self.t.Helper()
	adminToken := self.token(self.admin, repoScope(self.repoId, "admin"))
	body, err := proto.Marshal(dropTestPreviewRequest(testId("ref"), 3))
	if err != nil {
		self.t.Fatal(err)
	}
	queued := &protocol.EvsDropPreviewReply{}
	if err := proto.Unmarshal(self.serve(http.MethodPost, self.path("/preview"), adminToken, body).Body.Bytes(), queued); err != nil {
		self.t.Fatal(err)
	}
	previews, err := NewDropPreviews(self.host.ServiceHost(), &DropPreviewDeps{
		Resolver: &fakeDropResolver{events: events, candidates: []DropScanId{DropSegmentId([32]byte{1})}, preview: &DropPreviewResolveResult{SnapshotVersion: 9}},
		Marker:   &hookedDropMarker{fakeDropMarker: fakeDropMarker{events: events}, onMark: onMark},
		Horizon:  &fakeDropHorizon{events: events, horizon: self.clock.Now()},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	previewId, err := sidecar.IdFromBytes(queued.PreviewId)
	if err != nil {
		self.t.Fatal(err)
	}
	return previews, previewId
}

// A marker that calls onMark before it marks.
type hookedDropMarker struct {
	fakeDropMarker
	onMark func(request *DropMarkRequest)
}

func (self *hookedDropMarker) Mark(ctx context.Context, request *DropMarkRequest) (*DropMarkResult, error) {
	if self.onMark != nil {
		self.onMark(request)
	}
	return self.fakeDropMarker.Mark(ctx, request)
}

// A dry run killed between writing its results and its table write is finished by the next run from those results: they
// name the moment they were computed, so computing them again could only meet its own file with other bytes, and every
// later run of the repo, its drop job's included, would stop there.
func TestDropPreviewsFinishFromStandingResults(t *testing.T) {
	fixture := newDropRoutesFixture(t)
	events := &dropJobEvents{}
	previews, previewId := fixture.queueDryRun(events, nil)
	if result, err := previews.Run(fixture.ctx, "meta-1", fixture.repoId); err != nil || result.State != protocol.EvsDropPreviewState_EVS_DROP_PREVIEW_DONE {
		t.Fatalf("the first run: %+v %v", result, err)
	}
	computedMs := fixture.clock.Now().UnixMilli()
	// the table as the kill left it: running, its lease about to lapse
	fixture.setTable(func(state *DropTableState, now time.Time) {
		preview := state.Preview(previewId)
		preview.State = protocol.EvsDropPreviewState_EVS_DROP_PREVIEW_RUNNING
		preview.UntilMs = now.UnixMilli()
		preview.SnapshotVersion = 0
	})
	fixture.clock.Advance(time.Hour)
	result, err := previews.Run(fixture.ctx, "meta-1", fixture.repoId)
	if err != nil || result.State != protocol.EvsDropPreviewState_EVS_DROP_PREVIEW_DONE || result.PreviewId != previewId {
		t.Fatalf("the run over standing results: %+v %v", result, err)
	}
	if count := events.count("preview"); count != 1 {
		t.Fatalf("the results were computed %d times", count)
	}
	if preview := fixture.table().Preview(previewId); preview.State != protocol.EvsDropPreviewState_EVS_DROP_PREVIEW_DONE || preview.SnapshotVersion != 9 {
		t.Fatalf("the dry run's record: %+v", preview)
	}
	adminToken := fixture.token(fixture.admin, repoScope(fixture.repoId, "admin"))
	reply := &protocol.EvsDropPreviewReply{}
	recorder := fixture.serve(http.MethodGet, fixture.path("/preview/"+sidecar.EvsKeyId(previewId)), adminToken, nil)
	if recorder.Code != http.StatusOK || proto.Unmarshal(recorder.Body.Bytes(), reply) != nil || reply.SnapshotMs != computedMs {
		t.Fatalf("the results served: %d %+v, want those of %d", recorder.Code, reply, computedMs)
	}
}

// A dry run longer than LeaseTime keeps its lease, so a second instance starts none beside it.
func TestDropPreviewsRenewTheirLease(t *testing.T) {
	fixture := newDropRoutesFixture(t)
	settings := DefaultDropSettings()
	events := &dropJobEvents{}
	var previews *DropPreviews
	markCount := 0
	previews, previewId := fixture.queueDryRun(events, func(request *DropMarkRequest) {
		markCount += 1
		if 1 < markCount {
			// another instance took the lease, which the count below tells
			return
		}
		for range int(2*settings.LeaseTime/settings.CheckpointInterval) + 1 {
			fixture.clock.Advance(settings.CheckpointInterval)
			if err := request.Renew(t.Context()); err != nil {
				t.Errorf("the dry run's renewal: %v", err)
			}
		}
		if beside, err := previews.Run(t.Context(), "meta-1", fixture.repoId); err != nil || beside.PreviewId != (sidecar.Id{}) || beside.Next.IsZero() {
			t.Errorf("a run beside a long dry run: %+v %v", beside, err)
		}
	})
	result, err := previews.Run(fixture.ctx, "meta-1", fixture.repoId)
	if err != nil || result.State != protocol.EvsDropPreviewState_EVS_DROP_PREVIEW_DONE || result.PreviewId != previewId {
		t.Fatalf("the long dry run: %+v %v", result, err)
	}
	if count := events.count("preview"); count != 1 {
		t.Fatalf("%d instances ran one dry run", count)
	}
}

// The dry run's reads renew the lease as its marks do: each read of its scan asks for its pace first.
func TestDropPreviewsRenewTheirLeaseAtEachRead(t *testing.T) {
	fixture := newDropRoutesFixture(t)
	settings := DefaultDropSettings()
	events := &dropJobEvents{}
	var previews *DropPreviews
	markCount := 0
	previews, previewId := fixture.queueDryRun(events, func(request *DropMarkRequest) {
		markCount += 1
		if 1 < markCount {
			// another instance took the lease, which the count below tells
			return
		}
		for range int(2*settings.LeaseTime/settings.CheckpointInterval) + 1 {
			fixture.clock.Advance(settings.CheckpointInterval)
			if err := request.Pace(t.Context(), 0); err != nil {
				t.Errorf("the dry run's pace: %v", err)
			}
		}
		if beside, err := previews.Run(t.Context(), "meta-1", fixture.repoId); err != nil || beside.PreviewId != (sidecar.Id{}) || beside.Next.IsZero() {
			t.Errorf("a run beside a dry run that reads on: %+v %v", beside, err)
		}
	})
	result, err := previews.Run(fixture.ctx, "meta-1", fixture.repoId)
	if err != nil || result.State != protocol.EvsDropPreviewState_EVS_DROP_PREVIEW_DONE || result.PreviewId != previewId {
		t.Fatalf("the long dry run: %+v %v", result, err)
	}
	if markCount != 1 {
		t.Fatalf("%d instances ran one dry run", markCount)
	}
}

// A dry run whose lease lapsed under it, and which another instance took over and finished, ends with that one's
// results: they stand, and its own, of a later moment, are not the ones read.
func TestDropPreviewsEndWithTheResultsAnotherInstanceWrote(t *testing.T) {
	fixture := newDropRoutesFixture(t)
	settings := DefaultDropSettings()
	events := &dropJobEvents{}
	var previews *DropPreviews
	var previewId sidecar.Id
	markCount := 0
	finishedMs := int64(0)
	previews, previewId = fixture.queueDryRun(events, func(request *DropMarkRequest) {
		markCount += 1
		if 1 < markCount {
			return
		}
		fixture.clock.Advance(settings.LeaseTime + settings.LeaseLapse)
		finishedMs = fixture.clock.Now().UnixMilli()
		if beside, err := previews.Run(t.Context(), "meta-1", fixture.repoId); err != nil || beside.PreviewId != previewId ||
			beside.State != protocol.EvsDropPreviewState_EVS_DROP_PREVIEW_DONE {
			t.Errorf("the instance that took the lapsed dry run over: %+v %v", beside, err)
		}
		fixture.clock.Advance(time.Minute)
	})
	result, err := previews.Run(fixture.ctx, "meta-1", fixture.repoId)
	if err != nil || result.State != protocol.EvsDropPreviewState_EVS_DROP_PREVIEW_DONE || result.PreviewId != previewId {
		t.Fatalf("the dry run another instance finished first: %+v %v", result, err)
	}
	if markCount != 2 {
		t.Fatalf("%d instances ran the dry run, not two", markCount)
	}
	adminToken := fixture.token(fixture.admin, repoScope(fixture.repoId, "admin"))
	reply := &protocol.EvsDropPreviewReply{}
	recorder := fixture.serve(http.MethodGet, fixture.path("/preview/"+sidecar.EvsKeyId(previewId)), adminToken, nil)
	if recorder.Code != http.StatusOK || proto.Unmarshal(recorder.Body.Bytes(), reply) != nil || reply.SnapshotMs != finishedMs {
		t.Fatalf("the results served: %d %+v, want those of %d", recorder.Code, reply, finishedMs)
	}
}
