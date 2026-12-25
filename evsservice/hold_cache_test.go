package evsservice

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The bound a hold binds evs's deleters by (owner decision 629), and a stall past it.
var (
	holdTestBound = DefaultHoldCacheSettings().HoldSet.RereadInterval
	holdTestStall = holdTestBound + time.Second
)

// A store whose first cluster counts the LISTs of hold/ a HoldCache makes, its reads of the holds, and runs afterList,
// when set, once each LIST has read the store and before its answer comes back: a LIST slow to answer, during which
// the hook can place a hold the answer does not show.
type holdReadCountingBlobs struct {
	sidecar.BlobStore
	stateLock sync.Mutex
	listCount int
	afterList func(count int)
}

func (self *holdReadCountingBlobs) FirstCluster() (sidecar.BlobCluster, error) {
	cluster, err := self.BlobStore.FirstCluster()
	if err != nil {
		return nil, err
	}
	return &holdReadCountingCluster{BlobCluster: cluster, blobs: self}, nil
}

func (self *holdReadCountingBlobs) reads() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.listCount
}

type holdReadCountingCluster struct {
	sidecar.BlobCluster
	blobs *holdReadCountingBlobs
}

func (self *holdReadCountingCluster) List(ctx context.Context, keyPrefix string, startAfter string, limit int) ([]*sidecar.BlobInfo, bool, error) {
	objects, more, err := self.BlobCluster.List(ctx, keyPrefix, startAfter, limit)
	if strings.HasPrefix(keyPrefix, "hold/") {
		count := func() int {
			self.blobs.stateLock.Lock()
			defer self.blobs.stateLock.Unlock()
			self.blobs.listCount += 1
			return self.blobs.listCount
		}()
		if self.blobs.afterList != nil {
			self.blobs.afterList(count)
		}
	}
	return objects, more, err
}

// A cluster whose HEADs and DELETEs first run a hook: a store whose HEAD, or a DELETE before the next, stalls, the
// hook moving the clock on and placing what the stall's time brings.
type holdStallingCluster struct {
	sidecar.BlobCluster
	stateLock   sync.Mutex
	headCount   int
	deleteCount int
	onHead      func(count int, key string)
	onDelete    func(count int, key string)
}

func (self *holdStallingCluster) Delete(ctx context.Context, key string) error {
	count := func() int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.deleteCount += 1
		return self.deleteCount
	}()
	if self.onDelete != nil {
		self.onDelete(count, key)
	}
	return self.BlobCluster.Delete(ctx, key)
}

func (self *holdStallingCluster) deletes() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.deleteCount
}

func (self *holdStallingCluster) Head(ctx context.Context, key string) (*sidecar.BlobInfo, error) {
	count := func() int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.headCount += 1
		return self.headCount
	}()
	if self.onHead != nil {
		self.onHead(count, key)
	}
	return self.BlobCluster.Head(ctx, key)
}

// A network-wide §2703(f) hold of networkId placed at the clock's now, which api acknowledged then.
func placeTestHold(t *testing.T, ctx context.Context, blobs sidecar.BlobStore, clock sidecar.Clock, networkId sidecar.Id, label string) {
	t.Helper()
	if err := sidecartest.PlaceHold(ctx, blobs, &sidecar.HoldRecord{
		NetworkId: networkId, CaseId: testId(label), Kind: sidecar.HoldKindPreserve2703f,
		Scope: sidecar.HoldScopeNetwork(), PlaceTime: clock.Now(), ExpireTime: clock.Now().Add(90 * 24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
}

// A stall of holdTestStall: a hold is acknowledged half a second in when hold is set, and the caller comes back past
// the bound.
func stallPastTheBound(t *testing.T, ctx context.Context, blobs sidecar.BlobStore, clock *sidecartest.FakeClock, networkId sidecar.Id, hold bool) {
	t.Helper()
	clock.Advance(500 * time.Millisecond)
	if hold {
		placeTestHold(t, ctx, blobs, clock, networkId, "stall case")
	}
	clock.Advance(holdTestStall - 500*time.Millisecond)
}

// The drop deletes with their own HoldCache over a store that counts its hold/ reads, and a segment cluster whose
// HEADs can stall.
func newDropDeleteStallFixture(t *testing.T) (*dropDeleteFixture, *holdReadCountingBlobs, *holdStallingCluster) {
	fixture := newDropDeleteFixture(t)
	world := fixture.world
	counting := &holdReadCountingBlobs{BlobStore: world.host.Blobs}
	deleter, err := NewDropDelete(world.host.ServiceHost(), &DropDeleteDeps{
		Format2: fixture.format2, Holds: NewHoldCache(counting, world.clock, nil), Settings: dropTestSettings(), EvsSettings: world.settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	fixture.deleter = deleter
	stalling := &holdStallingCluster{BlobCluster: world.segment}
	fixture.segment = &dropHookedCluster{BlobCluster: stalling}
	return fixture, counting, stalling
}

// Owner decision 629 at a drop's DELETE: a hold acknowledged while a HEAD stalled past the bound is in the read the
// DELETE acts on, so no DELETE issues, and this id and the rest of D move to held.
func TestDropDeleteHoldAcknowledgedDuringAStalledHeadStopsTheDelete(t *testing.T) {
	fixture, counting, stalling := newDropDeleteStallFixture(t)
	world := fixture.world
	a, b := fixture.putSegment("a", 100), fixture.putSegment("b", 200)
	world.clock.Advance(30 * time.Hour)
	fixture.horizon = world.clock.Now()
	stalling.onHead = func(count int, key string) {
		if count == 1 {
			stallPastTheBound(t, world.ctx, world.host.Blobs, world.clock, testId("network-a"), true)
		}
	}
	result := fixture.run(a, b)
	if !result.Held || fixture.segment.deletes() != 0 || !fixture.stored(a) || !fixture.stored(b) {
		t.Fatalf("held %t, %d DELETEs", result.Held, fixture.segment.deletes())
	}
	if answers := fixture.answers(); answers[a] != DropOutcomeHeld || answers[b] != DropOutcomeHeld {
		t.Fatalf("answers %v", answers)
	}
	if got := counting.reads(); got != 2 {
		t.Fatalf("%d hold/ reads, want the one before the HEAD and the one at the DELETE", got)
	}
}

// A quick HEAD deletes on the cached read, as before: a hold acknowledged under the bound before the DELETE does not
// bind it yet, and no read of hold/ is added.
func TestDropDeleteQuickHeadDeletesOnTheCachedRead(t *testing.T) {
	fixture, counting, _ := newDropDeleteStallFixture(t)
	world := fixture.world
	a := fixture.putSegment("a", 100)
	world.clock.Advance(30 * time.Hour)
	fixture.horizon = world.clock.Now()
	// the job's cache read hold/ a moment ago; a hold is acknowledged since, under the bound before the DELETE
	if _, err := fixture.deleter.holds.Covering(world.ctx, testId("network-a"), world.repoId); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(time.Second)
	placeTestHold(t, world.ctx, world.host.Blobs, world.clock, testId("network-a"), "recent case")
	result := fixture.run(a)
	if result.Held || fixture.segment.deletes() != 1 || fixture.stored(a) {
		t.Fatalf("held %t, %d DELETEs", result.Held, fixture.segment.deletes())
	}
	if got := counting.reads(); got != 1 {
		t.Fatalf("%d hold/ reads, want the cached one alone", got)
	}
}

// A stall costs one read of hold/, not one per id: the read at the stalled id's DELETE serves every later id's.
func TestDropDeleteStallCostsOneHoldRead(t *testing.T) {
	fixture, counting, stalling := newDropDeleteStallFixture(t)
	world := fixture.world
	ids := []DropScanId{fixture.putSegment("a", 100), fixture.putSegment("b", 100), fixture.putSegment("c", 100), fixture.putSegment("d", 100)}
	world.clock.Advance(30 * time.Hour)
	fixture.horizon = world.clock.Now()
	stalling.onHead = func(count int, key string) {
		if count == 1 {
			stallPastTheBound(t, world.ctx, world.host.Blobs, world.clock, testId("network-a"), false)
		}
	}
	result := fixture.run(ids...)
	if result.Held || fixture.segment.deletes() != len(ids) {
		t.Fatalf("held %t, %d DELETEs", result.Held, fixture.segment.deletes())
	}
	if got := counting.reads(); got != 2 {
		t.Fatalf("%d hold/ reads, want 2: the first and one after the stall", got)
	}
}

// A store whose segment cluster is a stalling one, and one metadata cluster too when metadata is set; its other
// clusters, its first among them, are the store's own.
type holdStallingBlobs struct {
	sidecar.BlobStore
	segment  *holdStallingCluster
	metadata *holdStallingCluster
}

func (self *holdStallingBlobs) SegmentCluster() (sidecar.BlobCluster, error) {
	return self.segment, nil
}

func (self *holdStallingBlobs) Cluster(clusterId string) (sidecar.BlobCluster, error) {
	if clusterId == self.segment.ClusterId() {
		return self.segment, nil
	}
	if self.metadata != nil && clusterId == self.metadata.ClusterId() {
		return self.metadata, nil
	}
	return self.BlobStore.Cluster(clusterId)
}

// The fake host's ServiceHost with its segment cluster's HEADs stalling, and a HoldCache over a store that counts its
// reads of hold/.
func newHoldStallHost(t *testing.T, host *sidecartest.FakeHost, clock sidecar.Clock) (*sidecar.ServiceHost, *HoldCache, *holdReadCountingBlobs, *holdStallingCluster) {
	t.Helper()
	segment, err := host.Blobs.SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	stalling := &holdStallingCluster{BlobCluster: segment}
	serviceHost := host.ServiceHost()
	serviceHost.Blobs = &holdStallingBlobs{BlobStore: host.Blobs, segment: stalling}
	counting := &holdReadCountingBlobs{BlobStore: host.Blobs}
	return serviceHost, NewHoldCache(counting, clock, nil), counting, stalling
}

// The purge fixture with a purger whose segment HEADs can stall, whose hold/ reads are counted, and whose barriers
// run onStep, when set, after the fixture's own.
func newPurgeStallFixture(t *testing.T, onStep func(name string)) (*purgeFixture, *holdReadCountingBlobs, *holdStallingCluster) {
	fixture := newPurgeFixture(t, nil)
	serviceHost, holds, counting, stalling := newHoldStallHost(t, fixture.host, fixture.clock)
	purger, err := newPurger(fixture.ctx, serviceHost, &PurgerDeps{
		Format2: fixture.gate, Newest: fixture.newest, Holds: holds, Usage: fixture.usage,
		atStep: func(name string, key string) error {
			if err := fixture.atStep(name, key); err != nil {
				return err
			}
			if onStep != nil {
				onStep(name)
			}
			return nil
		},
		wait: fixture.clock.Advance,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(purger.Close)
	fixture.purger = purger
	return fixture, counting, stalling
}

// Owner decision 629 at the purge's DELETE: a hold acknowledged while the first candidate's HEAD stalled past the
// bound keeps it, as it keeps every candidate after it, each existing at the hold's placement.
func TestPurgerHoldAcknowledgedDuringAStalledHeadStopsTheDelete(t *testing.T) {
	fixture, counting, stalling := newPurgeStallFixture(t, nil)
	path := checkTestPath("x")
	first, second := fixture.segment("first", 100), fixture.segment("second", 100)
	fixture.purger.Certain(fixture.commit(path, fixture.clock.Now().Add(-time.Hour), [][]byte{first, second}, nil, nil))
	fixture.clock.Advance(time.Minute)
	stalling.onHead = func(count int, key string) {
		if count == 1 {
			stallPastTheBound(t, fixture.ctx, fixture.host.Blobs, fixture.clock, fixture.networkId, true)
		}
	}
	fixture.purger.runDue()
	if !fixture.segmentStored(first) || !fixture.segmentStored(second) {
		t.Fatal("a DELETE issued past the bound on a read that missed the hold")
	}
	if stats := fixture.purger.Stats(); stats.DeletedCount != 0 || stats.HeldCount != 2 {
		t.Fatalf("stats %+v", stats)
	}
	if got := counting.reads(); got != 2 {
		t.Fatalf("%d hold/ reads, want the first and the one at the stalled DELETE", got)
	}
}

// A quick HEAD deletes on the cached read: a hold acknowledged under the bound before the DELETE does not bind it yet.
func TestPurgerQuickHeadDeletesOnTheCachedRead(t *testing.T) {
	fixture, counting, _ := newPurgeStallFixture(t, nil)
	path := checkTestPath("x")
	gone := fixture.segment("gone", 100)
	fixture.purger.Certain(fixture.commit(path, fixture.clock.Now().Add(-time.Hour), [][]byte{gone}, nil, nil))
	fixture.clock.Advance(time.Minute)
	if _, err := fixture.purger.holds.Covering(fixture.ctx, fixture.networkId, fixture.repoId); err != nil {
		t.Fatal(err)
	}
	fixture.clock.Advance(time.Second)
	placeTestHold(t, fixture.ctx, fixture.host.Blobs, fixture.clock, fixture.networkId, "recent case")
	fixture.purger.runDue()
	if fixture.segmentStored(gone) {
		t.Fatal("a quick HEAD's DELETE waited on a read it did not need")
	}
	if got := counting.reads(); got != 1 {
		t.Fatalf("%d hold/ reads, want the cached one alone", got)
	}
}

// A stall costs the purge one read of hold/: the read at the stalled DELETE serves every candidate after it.
func TestPurgerStallCostsOneHoldRead(t *testing.T) {
	fixture, counting, stalling := newPurgeStallFixture(t, nil)
	path := checkTestPath("x")
	ids := [][]byte{fixture.segment("a", 100), fixture.segment("b", 100), fixture.segment("c", 100), fixture.segment("d", 100)}
	fixture.purger.Certain(fixture.commit(path, fixture.clock.Now().Add(-time.Hour), ids, nil, nil))
	fixture.clock.Advance(time.Minute)
	stalling.onHead = func(count int, key string) {
		if count == 1 {
			stallPastTheBound(t, fixture.ctx, fixture.host.Blobs, fixture.clock, fixture.networkId, false)
		}
	}
	fixture.purger.runDue()
	if stats := fixture.purger.Stats(); stats.DeletedCount != len(ids) {
		t.Fatalf("stats %+v", stats)
	}
	if got := counting.reads(); got != 2 {
		t.Fatalf("%d hold/ reads, want 2: the first and one after the stall", got)
	}
}

// A slot whose DELETE waits on the budget: a hold placed since the purge's read, which made no HEAD of the slot, now
// covers it at the DELETE, and the slot is left to the sweep, which reads its LastModified under that hold.
func TestPurgerLeavesASlotAHoldCoversAtItsDelete(t *testing.T) {
	var fixture *purgeFixture
	stalled := false
	fixture, _, _ = newPurgeStallFixture(t, func(name string) {
		// the time between the read and the budget's turn, which a hold is acknowledged in
		if name == BarrierPurgeHoldsAfter && !stalled {
			stalled = true
			stallPastTheBound(t, fixture.ctx, fixture.host.Blobs, fixture.clock, fixture.networkId, true)
		}
	})
	path := checkTestPath("x")
	slot := fixture.slot("x slot")
	fixture.purger.Certain(fixture.commit(path, fixture.clock.Now().Add(-time.Hour), nil, nil, [][]byte{slot}))
	fixture.clock.Advance(time.Minute)
	fixture.purger.runDue()
	if !fixture.slotStored(slot) {
		t.Fatal("a slot went on a read that missed the hold")
	}
	if stats := fixture.purger.Stats(); stats.DeletedCount != 0 || stats.HeldCount != 0 {
		t.Fatalf("stats %+v", stats)
	}
}

// The sweep fixture with a sweep whose segment HEADs can stall and whose hold/ reads are counted.
func newSweepStallFixture(t *testing.T) (*sweepFixture, *holdReadCountingBlobs, *holdStallingCluster) {
	fixture := newSweepFixture(t)
	serviceHost, holds, counting, stalling := newHoldStallHost(t, fixture.host, fixture.clock)
	sweep, err := NewSweep(serviceHost, &SweepDeps{Format2: fixture.gate, Newest: fixture.newest, Holds: holds})
	if err != nil {
		t.Fatal(err)
	}
	fixture.sweep = sweep
	return fixture, counting, stalling
}

// Owner decision 629 at the sweep's DELETE: a hold acknowledged while a HEAD stalled past the bound keeps the
// candidate, and every one after it.
func TestSweepHoldAcknowledgedDuringAStalledHeadStopsTheDelete(t *testing.T) {
	fixture, counting, stalling := newSweepStallFixture(t)
	path := checkTestPath("x")
	first, second := fixture.segment("first", 100), fixture.segment("second", 100)
	fixture.clock.Advance(time.Minute)
	stalling.onHead = func(count int, key string) {
		if count == 1 {
			stallPastTheBound(t, fixture.ctx, fixture.host.Blobs, fixture.clock, fixture.networkId, true)
		}
	}
	result, err := fixture.sweepList(sweepTestList(path, [][]byte{first, second}, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if !fixture.segmentStored(first) || !fixture.segmentStored(second) || result.DeletedCount != 0 || result.HeldCount != 2 {
		t.Fatalf("result %+v", result)
	}
	if got := counting.reads(); got != 2 {
		t.Fatalf("%d hold/ reads, want the first and the one at the stalled DELETE", got)
	}
}

// A quick HEAD deletes on the cached read, and a stall costs one read of hold/ across the candidates after it.
func TestSweepStallCostsOneHoldRead(t *testing.T) {
	fixture, counting, stalling := newSweepStallFixture(t)
	path := checkTestPath("x")
	ids := [][]byte{fixture.segment("a", 100), fixture.segment("b", 100), fixture.segment("c", 100)}
	fixture.clock.Advance(time.Minute)
	stalling.onHead = func(count int, key string) {
		if count == 2 {
			stallPastTheBound(t, fixture.ctx, fixture.host.Blobs, fixture.clock, fixture.networkId, false)
		}
	}
	result, err := fixture.sweepList(sweepTestList(path, ids, nil, nil))
	if err != nil || result.DeletedCount != len(ids) {
		t.Fatalf("result %+v %v", result, err)
	}
	if got := counting.reads(); got != 2 {
		t.Fatalf("%d hold/ reads, want 2: the first, which the quick HEAD's DELETE used, and one after the stall", got)
	}
}

// Owner decision 629 at a collection's DELETEs: a marker carrying two segments, whose first DELETE stalls past the
// bound while a hold is acknowledged. That DELETE, issued before the hold bound it, completes; the second issues
// nothing, and the marker stays for a later window.
func TestMarkerCollectionStopsAMarkersDeletesAtAHoldAcknowledgedDuringAStall(t *testing.T) {
	world, marked, _ := newCollectWorld(t)
	carrier := marked[0]
	segment, err := world.host.Blobs.SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	first, second := make([]byte, 32), make([]byte, 32)
	copy(first, "carried first")
	copy(second, "carried second")
	for _, id := range [][]byte{first, second} {
		if _, err := segment.PutIfNoneMatch(world.ctx, SegmentKey(world.repoId, [32]byte(id)), []byte("carried"), nil); err != nil {
			t.Fatal(err)
		}
	}
	stored := func(id []byte) bool {
		_, err := segment.Head(world.ctx, SegmentKey(world.repoId, [32]byte(id)))
		return err == nil
	}
	read := world.entryOf(carrier)
	carrying := proto.Clone(read.Entry).(*protocol.EvsIndexEntry)
	carrying.Marker.SegmentIds = [][]byte{first, second}
	carryingBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(carrying)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.cluster.PutIfMatch(sidecartest.InspectContext(world.ctx), IndexEntryKey(world.repoId, world.refId, read.Epoch, carrier), read.Etag, carryingBytes, nil); err != nil {
		t.Fatal(err)
	}
	serviceHost, holds, _, stalling := newHoldStallHost(t, world.host, world.clock)
	collector, err := NewMarkerCollector(serviceHost, &MarkerCollectorDeps{
		EvsSettings: world.settings, Holds: holds,
		wait: func(wait time.Duration) { world.clock.Advance(wait) },
	})
	if err != nil {
		t.Fatal(err)
	}
	stalling.onDelete = func(count int, key string) {
		if count == 1 {
			stallPastTheBound(t, world.ctx, world.host.Blobs, world.clock, testId("network-a"), true)
		}
	}
	result := world.collect(collector)
	if stalling.deletes() != 1 || stored(first) || !stored(second) {
		t.Fatalf("%d segment DELETEs; first stored %t, second stored %t", stalling.deletes(), stored(first), stored(second))
	}
	if result.CarriedDeletedCount != 1 || result.MarkerLeftCount != 1 || world.entryOf(carrier).Entry.GetMarker() == nil {
		t.Fatalf("result %+v", result)
	}
}

// The nightly fixture's pass with its own HoldCache over a store that counts its reads of hold/ and can slow them.
func (self *nightlyFixture) passWithHolds(holds *HoldCache) *NightlyPass {
	self.t.Helper()
	deps := self.deps()
	deps.Holds = holds
	pass, err := NewNightlyPass(self.host.ServiceHost(), deps)
	if err != nil {
		self.t.Fatal(err)
	}
	return pass
}

// Arms a slow read: the next LIST of hold/ after arm reads the store, then a hold of networkId is acknowledged and the
// answer comes back past the bound, without it.
func slowNextHoldRead(t *testing.T, ctx context.Context, blobs sidecar.BlobStore, clock *sidecartest.FakeClock, counting *holdReadCountingBlobs, networkId sidecar.Id) (arm func()) {
	armed := false
	counting.afterList = func(count int) {
		if armed {
			armed = false
			stallPastTheBound(t, ctx, blobs, clock, networkId, true)
		}
	}
	return func() { armed = true }
}

// Owner decision 629 at orphan GC's DELETE: its read of hold/ just before a DELETE, made after the cached one aged
// past the bound, answers past the bound itself and misses a hold acknowledged while it was out; the DELETE does not
// issue, and the repo stops for the night as a repo whose hold/ read fails does.
func TestOrphanGcStopsOnAHoldReadPastItsBound(t *testing.T) {
	fixture := newNightlyFixture(t)
	first, firstId, _ := fixture.putSegment("first")
	fixture.clock.Advance(time.Minute)
	second, _, _ := fixture.putSegment("second")
	fixture.pastTheHorizon()
	counting := &holdReadCountingBlobs{BlobStore: fixture.host.Blobs}
	arm := slowNextHoldRead(t, fixture.ctx, fixture.host.Blobs, fixture.clock, counting, fixture.check.networkId)
	fixture.onStep = func(name string, key string) {
		if name == BarrierGcDeleteAfter && key == barrierSegmentKey(fixture.check.repoId, firstId[:]) {
			// the cached read ages past the bound before the next DELETE's read
			fixture.clock.Advance(holdTestStall)
			arm()
		}
	}
	result, err := fixture.passWithHolds(NewHoldCache(counting, fixture.clock, nil)).Run(fixture.ctx, "meta-1", "", "")
	if err != nil {
		t.Fatal(err)
	}
	seg := fixture.segmentCluster()
	if result.Orphans.DeletedCount != 1 || fixture.stands(seg, first) || !fixture.stands(seg, second) || result.OrphanSkippedRepoCount != 1 {
		t.Fatalf("result %+v", result)
	}
}

// Owner decision 629 at the nightly pass's container DELETE: the budget's recheck, its last read before the DELETE,
// answers past the bound and misses a hold acknowledged while it was out; the container stays, and the read is the
// pass's error, as one that fails is.
func TestNightlyPassKeepsAnUnnamedContainerOnAHoldReadPastItsBound(t *testing.T) {
	fixture := newNightlyFixture(t)
	parcelCluster, parcel := fixture.putUnnamed("parcel", false)
	fixture.clock.Advance(25*time.Hour + time.Minute)
	counting := &holdReadCountingBlobs{BlobStore: fixture.host.Blobs}
	arm := slowNextHoldRead(t, fixture.ctx, fixture.host.Blobs, fixture.clock, counting, fixture.check.networkId)
	fixture.onStep = func(name string, key string) {
		if name == BarrierGcDeleteBefore && key == barrierRepoKey(fixture.check.repoId) {
			fixture.onStep = nil
			// the cached read ages past the bound before the delete's recheck
			fixture.clock.Advance(holdTestStall)
			arm()
		}
	}
	_, err := fixture.passWithHolds(NewHoldCache(counting, fixture.clock, nil)).Run(fixture.ctx, "meta-1", "", "")
	if !errors.Is(err, sidecar.ErrHoldReadStale) {
		t.Fatalf("the pass's error %v", err)
	}
	if !fixture.stands(parcelCluster, parcel) {
		t.Fatal("the container went on a read that missed the hold")
	}
}

// Owner decision 629 at evacuation's batch DELETE: a shredding repo's records go with their batch, and a hold
// acknowledged while the run waited past the bound before that DELETE keeps the batch: the minute waits, and the next
// run moves the records for the hold and then deletes the batch.
func TestEvacuationKeepsAShredsBatchForAHoldAcknowledgedBeforeItsDelete(t *testing.T) {
	fixture := newEvacuateFixture(t, nil)
	fixture.commit("a")
	fixture.putRepo(protocol.RepoKind_REPO_KIND_GENERAL, protocol.EvsRepoState_EVS_REPO_SHREDDING)
	fixture.age()
	stalled := false
	evacuator, err := NewEvacuator(fixture.host.ServiceHost(), &EvacuatorDeps{
		Settings: fixture.settings, EvsSettings: fixture.settings2(),
		atStep: func(name string, key string) error {
			if name == BarrierEvacuateBatchDeleteBefore && !stalled {
				stalled = true
				stallPastTheBound(t, fixture.ctx, fixture.host.Blobs, fixture.clock, fixture.check.networkId, true)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := evacuator.Run(fixture.ctx, "meta-1")
	if err != nil {
		t.Fatal(err)
	}
	if result.ShreddedCount != 1 || result.BatchDeletedCount != 0 || len(fixture.keys("meta-1", batchKeyPrefix)) != 1 {
		t.Fatalf("a shred's batch went past a hold acknowledged before its DELETE: %+v", result)
	}
	fixture.clock.Advance(time.Hour)
	if again := fixture.mustRun(); again.KeptCount != 1 || again.BatchDeletedCount != 1 {
		t.Fatalf("the next run under the hold: %+v", again)
	}
}

// Owner decision 629 at evacuation's batch DELETE for a staged segment it dropped: a hold acknowledged after the
// decision, the run back past the bound before the DELETE, keeps the batch, whose minute predates the hold; with no
// hold the batch goes.
func TestEvacuationKeepsABatchWhoseDroppedStagedSegmentAHoldNowKeeps(t *testing.T) {
	for _, hold := range []bool{false, true} {
		fixture := newEvacuateFixture(t, nil)
		newest := &fakePurgeNewest{}
		record, tail, _, id := fixture.stagedRecord("dropped", nil)
		path := checkTestPath("dropped")
		newest.name(path)
		// replaced ten minutes ago: the segment is dropped
		newest.committed(path, fixture.clock.Now().Add(-10*time.Minute))
		run := fixture.format2Run(newest, &testFormat2Gate{purge: sidecar.Format2On}, &fakeStoredDeltas{})
		minute := &evacuateMinute{minute: BatchMinute(fixture.clock.Now().Add(-25 * time.Hour))}
		if why, err := run.decideStaged(minute, &protocol.EvsPlace{Minute: minute.minute}, record, tail); why != "" {
			t.Fatalf("hold %t: the decision waits: %s %v", hold, why, err)
		}
		if fixture.segmentAt(id) != nil || !minute.stagedDropRepoIds[fixture.check.repoId] {
			t.Fatalf("hold %t: the segment was not dropped, or its repo not noted", hold)
		}
		batchKey := BatchKey(minute.minute, 1, 1)
		if _, err := fixture.cluster.PutIfNoneMatch(fixture.ctx, batchKey, []byte("the minute's batch"), nil); err != nil {
			t.Fatal(err)
		}
		minute.batches = []*evacuateBatch{{key: batchKey, header: sidecar.EvsBatchHeader{Minute: minute.minute, Instance: 1, Seq: 1}}}
		stallPastTheBound(t, fixture.ctx, fixture.host.Blobs, fixture.clock, fixture.check.networkId, hold)
		run.deleteMinute(minute)
		stands := fixture.object("meta-1", batchKey) != nil
		if stands != hold || (minute.waiting != "") != hold || run.firstErr != nil {
			t.Fatalf("hold %t: the batch stands %t, the minute waits %q, the run's error %v", hold, stands, minute.waiting, run.firstErr)
		}
	}
}

// Owner decision 629 at the shred's step 5: a hold acknowledged while a DELETE of the repo's ciphertext stalled past
// the bound stops every DELETE after it; the shred reads as held, queued again a recheck interval on, and the rest of
// the ciphertext stays.
func TestRepoShredStopsStepFiveAtAHoldAcknowledgedDuringAStall(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, admin := testId("repo"), testId("sidecar-a")
	fixture.activeRepo(repoId, admin)
	fixture.plantRepoObjects(repoId)
	deletion := &EvsRepoDeletionFacts{DeletionId: testId("deletion"), Now: true, Time: fixture.clock.Now(), SignerSidecarId: admin}
	fixture.projectDeletion(repoId, deletion)
	if status := fixture.lifecycle(http.MethodDelete, repoId, "?now=1", admin); status != http.StatusOK {
		t.Fatalf("delete now: %d", status)
	}
	fixture.clock.Advance(evsShredSettleWait)
	metadata, err := fixture.host.Blobs.Cluster("meta-1")
	if err != nil {
		t.Fatal(err)
	}
	segment, err := fixture.host.Blobs.SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	stalling := &holdStallingCluster{BlobCluster: metadata}
	host := fixture.host.ServiceHost()
	host.Blobs = &holdStallingBlobs{BlobStore: fixture.host.Blobs, segment: &holdStallingCluster{BlobCluster: segment}, metadata: stalling}
	stalled := false
	stalling.onDelete = func(count int, key string) {
		if strings.HasPrefix(key, indexKeyPrefix) && !stalled {
			stalled = true
			stallPastTheBound(t, fixture.ctx, fixture.host.Blobs, fixture.clock, sidecar.Id(fixture.networkId), true)
		}
	}
	probe := &shredProbe{}
	lines := []string{}
	deps := probe.deps(nil)
	deps.Log = &capturingLogger{lines: &lines}
	outcome, err := RunShred(fixture.ctx, host, deps, EvsShredArgs(repoId, deletion.DeletionId, false))
	if err != nil || outcome != EvsShredHeld {
		t.Fatalf("a step 5 stall under a new hold: %v %v", outcome, err)
	}
	if len(lines) != 0 {
		t.Errorf("the log says of a held repo: %q", lines)
	}
	families := fixture.repoFamilies(repoId)
	if !stalled || slices.Contains(families, "idx") || !slices.Contains(families, "head") || !slices.Contains(families, "seg") {
		t.Fatalf("the ciphertext after the stall: %v", families)
	}
	requeued := false
	for _, request := range fixture.host.Tasks.AllRequests() {
		requeued = requeued || (request.Name == EvsShredTaskName && request.RunAt.Equal(fixture.clock.Now().Add(DefaultEvsSettings().ShredHoldRecheckInterval)))
	}
	if !requeued {
		t.Errorf("not queued again: %v", fixture.host.Tasks.AllRequests())
	}
}
