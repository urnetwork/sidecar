//go:build sidecar_testhooks

package evsservice

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A move's mirror of the world's store, not copied yet.
func (self *dropIndexClientWorld) moveMirror() *sidecar.EvsMirror {
	self.t.Helper()
	mirror, err := self.secondDevice(self.t).MigrationMirrorForTest(self.repoId, testId("a move past a drop"))
	if err != nil {
		self.t.Fatal(err)
	}
	return mirror
}

// The store's history from a move's mirror at the store it moves to, read there as at the source.
func (self *dropIndexClientWorld) checkMoved(mirror *sidecar.EvsMirror, entries [][]byte, count int, newest string) *dropIndexClientWorld {
	t := self.t
	t.Helper()
	next := self.nextSite(t)
	result, err := next.repo.ReplayMigrationForTest(next.ctx, mirror.Store())
	if err != nil || !result.Whole() {
		t.Fatalf("the replay: %+v, %v", result, err)
	}
	for key, object := range next.objects() {
		for i, entry := range entries {
			if bytes.Contains(object, entry) {
				t.Errorf("%s holds the entry of dropped version %d", key, i+1)
			}
		}
	}
	next.checkDroppedVersionReaders(next.mirrored(), count, newest)
	return next
}

// A store's move goes on past what a DROP took (DESIGN §11.13.1's copy row; EVS2-M10-22): the copy holds the zeros to
// the DROP, and the replay carries both to the store it moves to.
func TestMoveGoesPastDroppedVersions(t *testing.T) {
	world := newDropIndexClientWorld(t)
	preview := world.historyAndPreview()
	entries := world.entriesOf(3)
	world.dropAndWriteOn(preview)
	mirror := world.moveMirror()
	if _, err := mirror.SyncMigrationForTest(world.ctx); err != nil {
		t.Fatalf("the copy: %v", err)
	}
	world.checkMoved(mirror, entries, 3, "gamma")
}

// The same of a push in parts, whose changes the copy keeps on disk.
func TestMoveGoesPastDroppedVersionsOfAPushInParts(t *testing.T) {
	world := newDropIndexClientWorld(t)
	_, preview := world.partsAndPreview()
	world.dropAndWriteOn(preview)
	mirror := world.moveMirror()
	if _, err := mirror.SyncMigrationForTest(world.ctx); err != nil {
		t.Fatalf("the copy: %v", err)
	}
	world.checkMoved(mirror, nil, 2, "beta")
}

// Segments the source's drop job deleted: the copy leaves out those the dropped versions alone named and counts them.
func TestMoveGoesPastDroppedSegments(t *testing.T) {
	world := newDropIndexClientWorld(t)
	contents, preview := world.segmentsAndPreview()
	written := world.segments()
	world.dropAndWriteOn(preview)
	deleted := world.deleteDroppedSegments(written)
	mirror := world.moveMirror()
	result, err := mirror.SyncMigrationForTest(world.ctx)
	if err != nil || deleted != 3 || result.DroppedMissingCount != deleted {
		t.Fatalf("the copy left out %+v of %d deleted segments: %v", result, deleted, err)
	}
	world.checkMoved(mirror, nil, 3, contents[2]).checkKeptSegment(written)
}

// A DROP whose job has not ended when its store moves, not begun or killed after its first DELETE, takes its segments at
// the store it moved to: the replayed push puts it in that store's table, and the job there deletes what the move carried.
func TestMoveCarriesAPendingDropToItsJob(t *testing.T) {
	for _, deletedCount := range []int{0, 1} {
		world := newDropIndexClientWorld(t)
		contents, preview := world.segmentsAndPreview()
		written := world.segments()
		world.dropAndWriteOn(preview)
		deleted := 0
		for _, key := range slices.Sorted(maps.Keys(written)) {
			if deleted == deletedCount {
				break
			}
			deleted += world.deleteDroppedSegments(map[string]bool{key: true})
		}
		mirror := world.moveMirror()
		if _, err := mirror.SyncMigrationForTest(world.ctx); err != nil {
			t.Fatalf("the copy: %v", err)
		}
		next := world.checkMoved(mirror, nil, 3, contents[2])
		next.runDropJob()
		next.checkKeptSegment(written)
		next.checkDroppedVersionReaders(next.mirrored(), 3, contents[2])
	}
}

// Runs the site's drop job until it ends.
func (self *dropIndexClientWorld) runDropJob() {
	t := self.t
	t.Helper()
	job, horizon := self.dropJob()
	waits := []string{}
	for range 20 {
		result := self.runDropJobOnce(job, horizon)
		if result.Ended {
			return
		}
		waits = append(waits, result.Waiting)
		self.clock.Advance(max(time.Minute, result.Next.Sub(self.clock.Now())))
	}
	t.Fatalf("the drop job did not end: it waited %v", waits)
}

// One run of the site's drop job, the segment cluster's load known and the horizon at now.
func (self *dropIndexClientWorld) runDropJobOnce(job *DropJob, horizon *fakeDropHorizon) *DropJobResult {
	t := self.t
	t.Helper()
	if err := publishHddFigures(self.ctx, self.host.ServiceHost().Redis, &HddFigures{
		ClusterId: "seg-1", TimeMs: self.clock.Now().UnixMilli(), DriveOpsPerSecond: 10, CapacityOps: 1000,
	}, 1000*time.Hour); err != nil {
		t.Fatal(err)
	}
	horizon.horizon = self.clock.Now()
	result, err := job.Run(self.ctx, "meta-1", self.repoId)
	if err != nil {
		t.Fatalf("the drop job: %v", err)
	}
	return result
}

// The site's drop job, resolve, mark and deletes its own, and the horizon it reads.
func (self *dropIndexClientWorld) dropJob() (*DropJob, *fakeDropHorizon) {
	t := self.t
	t.Helper()
	host, settings, events := self.host.ServiceHost(), dropTestSettings(), &dropJobEvents{}
	resolver, err := NewDropResolve(host, &DropResolveDeps{Settings: settings, EvsSettings: self.engine.settings})
	if err != nil {
		t.Fatal(err)
	}
	marker, err := NewDropMark(host, &DropMarkDeps{Settings: settings, EvsSettings: self.engine.settings})
	if err != nil {
		t.Fatal(err)
	}
	format2, horizon := &fakeDropFormat2{mode: sidecar.Format2On}, &fakeDropHorizon{events: events}
	deleter, err := NewDropDelete(host, &DropDeleteDeps{Format2: format2, Settings: settings, EvsSettings: self.engine.settings})
	if err != nil {
		t.Fatal(err)
	}
	job, err := NewDropJob(host, &DropJobDeps{
		Resolver: resolver, Marker: marker, Verifier: &fakeDropVerifier{events: events}, Deleter: deleter, Locks: &fakeDropLocks{answer: EvsAuthAllowed},
		Horizon: horizon, Format2: format2, OwnStore: self.ownStore, Settings: settings, EvsSettings: self.engine.settings, Instance: testId("moved drop job"),
	})
	if err != nil {
		t.Fatal(err)
	}
	return job, horizon
}

// Drops a.txt's history with the window that a cancel can come in.
func (self *dropIndexClientWorld) dropWithWindow(preview *sidecar.EvsDropPreview) *sidecar.EvsDropPushResult {
	t := self.t
	t.Helper()
	dropped, err := self.repo.DropHistory(self.ctx, &sidecar.EvsDropHistoryArgs{PreviewId: preview.PreviewId, ConfirmPath: "a.txt"})
	if err != nil || len(dropped.Pushes) != 1 {
		t.Fatalf("a drop with its window: %+v, %v", dropped, err)
	}
	return dropped.Pushes[0]
}

// The site's table entry of a drop.
func (self *dropIndexClientWorld) dropEntry(job *DropJob, dropId sidecar.Id) *DropTableEntry {
	t := self.t
	t.Helper()
	cluster, err := self.host.Blobs.Cluster("meta-1")
	if err != nil {
		t.Fatal(err)
	}
	read, err := job.Table().Read(self.ctx, cluster, self.repoId)
	if err != nil {
		t.Fatal(err)
	}
	entry := read.State.Drop(dropId)
	if entry == nil {
		t.Fatal("the site's table lacks the drop")
	}
	return entry
}

// The history from mirror at the site, by a device that holds nothing else.
func (self *dropIndexClientWorld) reseedFrom(mirror *sidecar.EvsMirror) {
	t := self.t
	t.Helper()
	result, err := self.secondDevice(t).Repo(self.repoId).Reseed(self.ctx, &sidecar.EvsReseedArgs{Mirror: mirror.Store()})
	if err != nil || !result.Whole() {
		t.Fatalf("the re-seed: %+v, %v", result, err)
	}
}

// Runs the site's drop job past the drop's start with re-seeding on: it starts nothing and looks again soon.
func (self *dropIndexClientWorld) checkDropWaits(job *DropJob, horizon *fakeDropHorizon, dropId sidecar.Id, written map[string]bool) {
	t := self.t
	t.Helper()
	for range 3 {
		self.clock.Advance(job.Settings().StartDelay)
		result := self.runDropJobOnce(job, horizon)
		if result.Waiting != DropWaitReseed || !result.Next.Equal(self.clock.Now().Add(job.Settings().HorizonRetryInterval)) {
			t.Fatalf("the job of a DROP whose cancel may still come: %+v", result)
		}
	}
	// a copied table's entry says nothing of a cancel
	if entry := self.dropEntry(job, dropId); entry.State != DropStatePending || entry.CancelMayCome == self.ownStore {
		t.Fatalf("the waiting drop: %+v", entry)
	}
	self.checkHolds(written)
}

// With the drop's cancel back and re-seeding over, the job runs nothing, and every version of a.txt reads.
func (self *dropIndexClientWorld) checkDropCancelled(job *DropJob, horizon *fakeDropHorizon, dropId sidecar.Id, written map[string]bool, contents []string) {
	t := self.t
	t.Helper()
	self.endReseeding()
	self.clock.Advance(job.Settings().StartDelay)
	if result := self.runDropJobOnce(job, horizon); result.Ended || !result.Next.IsZero() {
		t.Errorf("a job over a cancelled drop: %+v", result)
	}
	if entry := self.dropEntry(job, dropId); entry.State != DropStateCancelled {
		t.Errorf("the drop whose cancel came back: %+v", entry)
	}
	self.checkHolds(written)
	reader := self.secondDevice(t).Repo(self.repoId)
	for i, content := range contents {
		out := &bytes.Buffer{}
		if _, err := reader.ReadHead(self.ctx, &sidecar.EvsReadArgs{Path: "a.txt", Version: uint64(i + 1)}, out); err != nil || out.String() != content {
			t.Errorf("version %d after the cancel came back: %d bytes, %v", i+1, out.Len(), err)
		}
	}
}

// A device's full copy of the site in the lost holder's place (storage_take_over.go), which holds every object as it was,
// the table of drops too, and takes what the devices still bring.
func (self *dropIndexClientWorld) copiedSite() *dropIndexClientWorld {
	t := self.t
	t.Helper()
	next := self.nextSite(t)
	next.ownStore = true
	for _, clusterOf := range []func(host *sidecartest.FakeHost) (sidecar.BlobCluster, error){
		func(host *sidecartest.FakeHost) (sidecar.BlobCluster, error) { return host.Blobs.Cluster("meta-1") },
		func(host *sidecartest.FakeHost) (sidecar.BlobCluster, error) { return host.Blobs.SegmentCluster() },
	} {
		from, err := clusterOf(self.host)
		if err != nil {
			t.Fatal(err)
		}
		to, err := clusterOf(next.host)
		if err != nil {
			t.Fatal(err)
		}
		objects := map[string][]byte{}
		self.objectsOf(from, objects)
		for key, content := range objects {
			info, err := from.Head(self.ctx, key)
			if err != nil {
				t.Fatal(err)
			}
			if err := to.Delete(self.ctx, key); err != nil {
				t.Fatal(err)
			}
			if _, err := to.PutIfNoneMatch(self.ctx, key, content, &sidecar.BlobPutOptions{Metadata: info.Metadata}); err != nil {
				t.Fatal(err)
			}
		}
	}
	return next
}

// The site holds every one of the segments.
func (self *dropIndexClientWorld) checkHolds(written map[string]bool) {
	self.t.Helper()
	held := self.segments()
	for key := range written {
		if !held[key] {
			self.t.Errorf("the site lacks the segment %s", key)
		}
	}
}

// The operator ends the site's re-seeding.
func (self *dropIndexClientWorld) endReseeding() {
	self.t.Helper()
	if err := self.host.Gates.Set(fmt.Sprintf("sidecar:\n  evs: {enabled: true, networks: [%q]}\n", connect.Id(self.networkId).String())); err != nil {
		self.t.Fatal(err)
	}
}

// After a site loss a DROP comes back before its cancel, its window long over (§11.13's re-seed row). Its job waits while
// re-seeding is on, so the cancel that a later version of the ref holds still commits, from another device that has it,
// and the owner keeps what they had kept. The ref returns whole.
func TestReseededDropWaitsForItsCancel(t *testing.T) {
	world := newDropIndexClientWorld(t)
	contents, preview := world.segmentsAndPreview()
	written := world.segments()
	dropped := world.dropWithWindow(preview)
	first := world.mirrored()
	for _, content := range []string{"one", "two"} {
		if _, err := world.repo.WritePaths(world.ctx, &sidecar.EvsWritePathsArgs{Writes: []*sidecar.EvsPathWrite{{Path: "b.txt", Content: strings.NewReader(content)}}}); err != nil {
			t.Fatal(err)
		}
	}
	lostJob, _ := world.dropJob()
	if entry := world.dropEntry(lostJob, dropped.DropId); entry.CancelMayCome {
		t.Errorf("a new DROP's entry: %+v", entry)
	}
	if _, err := world.repo.CancelDrop(world.ctx, &sidecar.EvsCancelDropArgs{DropId: dropped.DropId}); err != nil {
		t.Fatal(err)
	}
	second := world.mirrored()
	world.clock.Advance(8 * 24 * time.Hour)

	next := world.nextSite(t)
	next.reseedFrom(first)
	job, horizon := next.dropJob()
	next.checkDropWaits(job, horizon, dropped.DropId, written)
	next.reseedFrom(second)
	next.checkDropCancelled(job, horizon, dropped.DropId, written, contents)
}

// A device's full copy takes the lost holder's place with a DROP pending in it whose cancel came after the copy, off for
// longer than the window. The drop waits while the devices bring what the copy lacked, also in a store that was closed and
// opened again, until the cancel is there.
func TestCopiedDropWaitsForItsCancel(t *testing.T) {
	world := newDropIndexClientWorld(t)
	contents, preview := world.segmentsAndPreview()
	written := world.segments()
	dropped := world.dropWithWindow(preview)
	next := world.copiedSite()
	if _, err := world.repo.CancelDrop(world.ctx, &sidecar.EvsCancelDropArgs{DropId: dropped.DropId}); err != nil {
		t.Fatal(err)
	}
	mirror := world.mirrored()
	world.clock.Advance(8 * 24 * time.Hour)

	job, horizon := next.dropJob()
	next.checkDropWaits(job, horizon, dropped.DropId, written)
	job, horizon = next.dropJob()
	next.checkDropWaits(job, horizon, dropped.DropId, written)
	next.reseedFrom(mirror)
	next.checkDropCancelled(job, horizon, dropped.DropId, written, contents)
}

// The same DROP with no cancel in what came back runs once re-seeding is off, and takes what it lists.
func TestReseededDropRunsOnceReseedingIsOff(t *testing.T) {
	world := newDropIndexClientWorld(t)
	_, preview := world.segmentsAndPreview()
	written := world.segments()
	dropped := world.dropWithWindow(preview)
	mirror := world.mirrored()
	world.clock.Advance(8 * 24 * time.Hour)

	next := world.nextSite(t)
	next.reseedFrom(mirror)
	job, horizon := next.dropJob()
	next.checkDropWaits(job, horizon, dropped.DropId, written)
	next.endReseeding()
	next.runDropJob()
	if entry := next.dropEntry(job, dropped.DropId); entry.State != DropStateDone {
		t.Errorf("the drop once re-seeding is off: %+v", entry)
	}
	next.checkKeptSegment(written)
}

// A DROP that commits while the copy runs, past the head it listed: the source serves the versions as zeros at once, and
// the copy lists it again and finds the DROP.
func TestMoveListsAgainForADropPastItsHead(t *testing.T) {
	world := newDropIndexClientWorld(t)
	preview := world.historyAndPreview()
	source := world.clientArgs.Transport
	racing := &moveRacingTransport{next: source, race: func() { world.dropAndWriteOn(preview) }}
	world.clientArgs.Transport = racing
	mirror := world.moveMirror()
	world.clientArgs.Transport = source
	if _, err := mirror.SyncMigrationForTest(world.ctx); err != nil {
		t.Fatalf("the copy: %v", err)
	}
	if racing.listCount != 3 {
		t.Errorf("the source's refs were listed %d times", racing.listCount)
	}
	world.checkMoved(mirror, nil, 3, "gamma")
}

// Zeros no DROP took end a move's copy, though the ref dropped other versions.
func TestMoveRefusesZerosNoDropTook(t *testing.T) {
	world := newDropIndexClientWorld(t)
	preview := world.historyAndPreview()
	pushId := world.dropAndWriteOn(preview)
	zeroing := &entryZeroingTransport{next: world.clientArgs.Transport, pushId: pushId, zero: true}
	world.clientArgs.Transport = zeroing
	if _, err := world.moveMirror().SyncMigrationForTest(world.ctx); !errors.Is(err, sidecar.ErrEvsEntryRefused) || errors.Is(err, sidecar.ErrEvsReadStale) {
		t.Errorf("a move took zeros no DROP covers: %v", err)
	}
	if zeroing.zeroedCount == 0 {
		t.Error("no entry version was zeroed on the way")
	}
}

// Runs race once, before the first read after the source's refs were listed.
type moveRacingTransport struct {
	next      http.RoundTripper
	race      func()
	listCount int
}

func (self *moveRacingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if strings.HasSuffix(request.URL.Path, "/refs") {
		self.listCount += 1
	}
	if strings.HasSuffix(request.URL.Path, "/read") && self.race != nil {
		race := self.race
		self.race = nil
		race()
	}
	return self.next.RoundTrip(request)
}

// A store whose first drop table was never written, its append lost or waiting for a clock it can trust, answers the
// versions that came to it as dropped all the same, the head's window naming the DROP.
func TestMovedDroppedVersionsReadAsDroppedWithoutTheirTable(t *testing.T) {
	world := newDropIndexClientWorld(t)
	preview := world.historyAndPreview()
	world.dropAndWriteOn(preview)
	mirror := world.moveMirror()
	if _, err := mirror.SyncMigrationForTest(world.ctx); err != nil {
		t.Fatalf("the copy: %v", err)
	}
	next := world.nextSite(t)
	if result, err := next.repo.ReplayMigrationForTest(next.ctx, mirror.Store()); err != nil || !result.Whole() {
		t.Fatalf("the replay: %+v, %v", result, err)
	}
	cluster, err := next.host.Blobs.Cluster("meta-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := cluster.Delete(next.ctx, DropsKey(next.repoId)); err != nil {
		t.Fatal(err)
	}
	next.clock.Advance(DefaultDropSettings().TableCacheTtl)
	for version := uint64(1); version <= 3; version += 1 {
		var content bytes.Buffer
		_, err := next.repo.ReadVersion(next.ctx, &sidecar.EvsReadArgs{Path: "a.txt", Version: version}, &content)
		if !errors.Is(err, sidecar.ErrEvsDropped) || content.Len() != 0 {
			t.Errorf("version %d reads %d bytes: %v", version, content.Len(), err)
		}
	}
}

// A version that came without its content, and whose DROP the store's own table calls void, is never answered as a version,
// which no reader could check, and never as dropped. While histories return to the store it reads as one that may still come
// back, and once none does any more as lost (read_absent.go; owner decision 1612), so nobody waits for it for good.
func TestMovedDroppedVersionsAreNotServedWithoutTheirDrop(t *testing.T) {
	world := newDropIndexClientWorld(t)
	preview := world.historyAndPreview()
	world.dropAndWriteOn(preview)
	mirror := world.moveMirror()
	if _, err := mirror.SyncMigrationForTest(world.ctx); err != nil {
		t.Fatalf("the copy: %v", err)
	}
	next := world.nextSite(t)
	if result, err := next.repo.ReplayMigrationForTest(next.ctx, mirror.Store()); err != nil || !result.Whole() {
		t.Fatalf("the replay: %+v, %v", result, err)
	}
	cluster, err := next.host.Blobs.Cluster("meta-1")
	if err != nil {
		t.Fatal(err)
	}
	grant, err := next.host.Budget.AdmitP1(next.ctx, "meta-1", connect.Id(next.networkId), sidecar.WriteCost{ImmediateByteCount: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer grant.Close()
	if _, err := next.engine.drops.Update(grant.Context(), cluster, next.repoId, func(state *DropTableState, now time.Time) (bool, error) {
		for _, drop := range state.Drops {
			state.Voids = append(state.Voids, &DropVoidRecord{DropId: drop.DropId, State: DropStateRefusedMismatch})
		}
		state.Drops = nil
		return 0 < len(state.Voids), nil
	}); err != nil {
		t.Fatal(err)
	}
	next.clock.Advance(DefaultDropSettings().TableCacheTtl)
	check := func(repo *sidecar.EvsRepo, want error, others []error, state string) {
		t.Helper()
		for version := uint64(1); version <= 3; version += 1 {
			var content bytes.Buffer
			_, err := repo.ReadVersion(next.ctx, &sidecar.EvsReadArgs{Path: "a.txt", Version: version}, &content)
			if !errors.Is(err, want) || slices.ContainsFunc(others, func(other error) bool { return errors.Is(err, other) }) || content.Len() != 0 {
				t.Errorf("version %d reads %d bytes, want it %s: %v", version, content.Len(), state, err)
			}
		}
		history, err := repo.History(next.ctx, &sidecar.EvsReadArgs{Path: "a.txt"})
		if err != nil {
			t.Fatal(err)
		}
		states := map[uint64]string{}
		for _, version := range history.Versions {
			states[version.Version] = version.State
		}
		if states[1] != state || states[2] != state || states[3] != state || states[4] != "kept" || len(states) != 4 {
			t.Errorf("history says %v, want the first three %s", states, state)
		}
		var kept bytes.Buffer
		if _, err := repo.ReadHead(next.ctx, &sidecar.EvsReadArgs{Path: "a.txt"}, &kept); err != nil || kept.Len() == 0 {
			t.Errorf("the head reads %d bytes: %v", kept.Len(), err)
		}
	}
	check(next.repo, sidecar.ErrEvsContentProvisional, []error{sidecar.ErrEvsDropped, sidecar.ErrEvsContentLost, sidecar.ErrEvsObjectMissing}, sidecar.EvsVersionStateProvisional)
	next.endReseeding()
	// for the device that read them before, and for one that never did
	for _, repo := range []*sidecar.EvsRepo{next.repo, next.secondDevice(t).Repo(next.repoId)} {
		check(repo, sidecar.ErrEvsContentLost, []error{sidecar.ErrEvsDropped, sidecar.ErrEvsContentProvisional}, sidecar.EvsVersionStateLost)
	}
}
