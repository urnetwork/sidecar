// EVSB-M2-11's tests: the hourly evacuation on T2's fakes, over records the push route really wrote, on one fake
// clock. Resolve's four answers and what each deletes, the fence and its two refusals (an unsure clock, a ref with
// no head), the skip row's repo states and holds, parcels, packs at their size and at 7 d, the resume row with a
// stop at every barrier, a seal evacuated a run after its parts, an unknown batch format, the job's chain, and
// HoldCache. A reader here is a fresh RecordLocator, so nothing a process cached answers for the store.
//
// These run with the brake EvacuatorSettings.DeleteDeadSlots off, so every slot a dead record lists stays, counted.
// evacuate_slot_test.go holds FS-8's clause as DESIGN-DETAILS 14.8 amends it, with the delete on, as every release
// runs it: a dead record's own slots are gone at 26 h and a slot it listed and did not create stands; and 14.6's
// evacuation rows and schedules for the origin (QD-765).

package evsservice

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The push fixture with an evacuator's settings and a stop at one barrier.
type evacuateFixture struct {
	// whether the purge deletes, as the tests of a dead record's slots set it; nil for the host's own
	format2 Format2Gate
	*pushFixture
	settings *EvacuatorSettings
	// barriers a run passed, in order
	steps []string
	// the barrier the next run stops at, once
	stopAt string
}

// Where a test's spools are made: a folder of its own, and none in a browser's program, whose spools are memory.
func testSpoolDirectory(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "js" {
		return ""
	}
	return t.TempDir()
}

func newEvacuateFixture(t *testing.T, adjust func(settings *EvacuatorSettings)) *evacuateFixture {
	settings := DefaultEvacuatorSettings()
	settings.SpoolDirectory = testSpoolDirectory(t)
	settings.DeleteDeadSlots = false
	if adjust != nil {
		adjust(settings)
	}
	return &evacuateFixture{pushFixture: newPushFixture(t, nil), settings: settings}
}

// A new evacuator, as a new taskworker run builds one: no cache of an earlier run.
func (self *evacuateFixture) evacuator() *Evacuator {
	self.t.Helper()
	evacuator, err := NewEvacuator(self.host.ServiceHost(), &EvacuatorDeps{
		Settings:    self.settings,
		EvsSettings: self.settings2(),
		Format2:     self.format2,
		atStep: func(name string, key string) error {
			self.steps = append(self.steps, name)
			if name == self.stopAt {
				self.stopAt = ""
				return errors.New("killed here")
			}
			return nil
		},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return evacuator
}

// The engine's settings, which the evacuator reads repo/'s cache age and the fence's retries from.
func (self *evacuateFixture) settings2() *EvsSettings {
	return self.pushFixture.settings
}

// One run on meta-1.
func (self *evacuateFixture) run() (*EvacuationResult, error) {
	self.t.Helper()
	return self.evacuator().Run(self.ctx, "meta-1")
}

// One run that must end clean.
func (self *evacuateFixture) mustRun() *EvacuationResult {
	self.t.Helper()
	result, err := self.run()
	if err != nil {
		self.t.Fatalf("run: %v (%+v)", err, result)
	}
	return result
}

// The keys under prefix on a cluster.
func (self *evacuateFixture) keys(clusterId string, prefix string) []string {
	self.t.Helper()
	cluster, err := self.host.Blobs.Cluster(clusterId)
	if err != nil {
		self.t.Fatal(err)
	}
	keys := []string{}
	startAfter := ""
	for {
		objects, more, err := cluster.List(self.ctx, prefix, startAfter, 1000)
		if err != nil {
			self.t.Fatal(err)
		}
		for _, object := range objects {
			keys = append(keys, object.Key)
			startAfter = object.Key
		}
		if !more {
			return keys
		}
	}
}

// The record at place as a reader with no cache finds it: in its batch, or through pidx/.
func (self *evacuateFixture) readRecord(refId sidecar.Id, place *protocol.EvsPlace) ([]byte, error) {
	return NewRecordLocator(self.host.Blobs, nil).ReadRecord(self.ctx, self.cluster, self.check.repoId, refId, place)
}

// The record must read as want.
func (self *evacuateFixture) requireRecord(place *protocol.EvsPlace, want []byte) {
	self.t.Helper()
	got, err := self.readRecord(self.check.refId, place)
	if err != nil {
		self.t.Fatalf("the record at %s: %v", placeKey(place), err)
	}
	if !bytes.Equal(got, want) {
		self.t.Fatalf("the record at %s reads other bytes", placeKey(place))
	}
}

// A one-part push committed, creating label: its place in the head's window and its record's bytes.
func (self *evacuateFixture) commit(label string) (*protocol.EvsPlace, []byte) {
	self.t.Helper()
	plan := self.plan()
	self.create(plan, label)
	self.requireCommitted(self.push(plan), plan.BaseVersion+1)
	self.awaitStepEights()
	window, err := EvsHeadWindow(self.head().Head)
	if err != nil || len(window) == 0 {
		self.t.Fatalf("window %v", err)
	}
	place := window[len(window)-1].Place
	recordBytes, err := self.readRecord(self.check.refId, place)
	if err != nil {
		self.t.Fatal(err)
	}
	return place, recordBytes
}

// A push record of plan, built and signed but never posted, its payload as evs keeps it, with no slot body (QD-806).
func (self *evacuateFixture) unposted(plan *sidecar.EvsPushPlan) *sidecar.EvsBatchRecord {
	self.t.Helper()
	body := self.body(plan)
	recordPayload, err := sidecar.EvsRecordPayload(body.Payload)
	if err != nil {
		self.t.Fatal(err)
	}
	return &sidecar.EvsBatchRecord{
		Type: protocol.EvsBatchRecordType_EVS_BATCH_PUSH, RepoId: plan.RepoId, RefId: plan.RefId,
		PushId: plan.PushId, SignerSidecarId: self.check.signerId, TimeMs: plan.TimeMs,
		Body: sidecar.EvsPushRecordBody(body.Statement, recordPayload),
	}
}

// A batch of records written by hand in the clock's minute, as another evs process would have: its key and places.
func (self *evacuateFixture) putBatch(seq uint32, records ...*sidecar.EvsBatchRecord) (string, []*protocol.EvsPlace) {
	self.t.Helper()
	now := self.clock.Now()
	writer := sidecar.NewEvsBatchWriter(0x7e57, BatchMinute(now), seq, now.UnixMilli())
	places := []*protocol.EvsPlace{}
	for _, record := range records {
		place, err := writer.Add(record)
		if err != nil {
			self.t.Fatal(err)
		}
		places = append(places, place)
	}
	batchBytes, err := writer.Bytes()
	if err != nil {
		self.t.Fatal(err)
	}
	key := BatchKey(BatchMinute(now), 0x7e57, seq)
	if _, err := self.cluster.PutIfNoneMatch(self.ctx, key, batchBytes, nil); err != nil {
		self.t.Fatal(err)
	}
	return key, places
}

// Past the 25 h mark of everything written so far.
func (self *evacuateFixture) age() {
	self.clock.Advance(25*time.Hour + 2*time.Minute)
}

// A committed record leaves its batch for a parcel with its pidx/ entry, the batch is deleted whole, and a reader
// finds the record's bytes as its batch held them.
func TestEvacuationMovesACommittedRecordToAParcel(t *testing.T) {
	fixture := newEvacuateFixture(t, nil)
	place, recordBytes := fixture.commit("a")

	// under 25 h: nothing is due
	fixture.clock.Advance(24*time.Hour + 58*time.Minute)
	early := fixture.mustRun()
	if early.MinuteCount != 0 || len(fixture.keys("meta-1", batchKeyPrefix)) != 1 {
		t.Fatalf("a batch under 25 h old was taken: %+v", early)
	}
	if !early.HasBatches || early.OldestBatchAge < 24*time.Hour {
		t.Fatalf("oldest batch %s %t", early.OldestBatchAge, early.HasBatches)
	}

	fixture.clock.Advance(4 * time.Minute)
	result := fixture.mustRun()
	if result.KeptCount != 1 || result.ParcelCount != 1 || result.PackCount != 0 || result.BatchDeletedCount != 1 || result.MinuteDeletedCount != 1 || result.MinuteWaitingCount != 0 {
		t.Fatalf("result %+v", result)
	}
	if result.HasBatches {
		t.Fatal("a batch is still listed")
	}
	if keys := fixture.keys("meta-1", batchKeyPrefix); len(keys) != 0 {
		t.Fatalf("batches left: %v", keys)
	}
	parcels := fixture.keys("meta-1", parcelKeyPrefix)
	entries := fixture.keys("meta-1", pidxKeyPrefix)
	if len(parcels) != 1 || len(entries) != 1 {
		t.Fatalf("parcels %v entries %v", parcels, entries)
	}
	if !strings.HasPrefix(entries[0], PidxRefPrefix(fixture.check.repoId, fixture.check.refId)+keyNumber(1)+"-") {
		t.Fatalf("the entry's key %s does not name version 1", entries[0])
	}
	fixture.requireRecord(place, recordBytes)
	// the order a kill may land in: container, entry, then the batch
	want := []string{
		BarrierEvacuateContainerPutBefore, BarrierEvacuateContainerPutAfter,
		BarrierEvacuatePidxPutBefore, BarrierEvacuatePidxPutAfter,
		BarrierEvacuateBatchDeleteBefore, BarrierEvacuateBatchDeleteAfter,
	}
	if !slices.Equal(fixture.steps, want) {
		t.Fatalf("steps %v", fixture.steps)
	}
	// every write was P2 funded work, and none went unpriced
	if fixture.host.Budget.P2ByteCount("meta-1", true) == 0 || len(fixture.host.Budget.Violations()) != 0 {
		t.Fatalf("funded P2 %d, violations %v", fixture.host.Budget.P2ByteCount("meta-1", true), fixture.host.Budget.Violations())
	}
	if got := fixture.host.Metrics.Value(evacuateRecordsMetricName, "meta-1", evacuateOutcomeKept); got != 1 {
		t.Fatalf("kept counter %v", got)
	}
	// a run with nothing due does nothing
	if again := fixture.mustRun(); again.MinuteCount != 0 {
		t.Fatalf("a second run took %+v", again)
	}
}

// A second copy of a committed push, at a place its ref's history does not name, is dropped with its batch and
// nothing else: the committed copy is the one a container holds.
func TestEvacuationDropsACopyCommittedAtAnotherPlace(t *testing.T) {
	fixture := newEvacuateFixture(t, nil)
	place, recordBytes := fixture.commit("a")
	committed, err := sidecar.ParseEvsBatchRecord(recordBytes)
	if err != nil {
		t.Fatal(err)
	}
	_, copies := fixture.putBatch(1, committed)
	fixture.age()
	result := fixture.mustRun()
	if result.KeptCount != 1 || result.DuplicateCount != 1 || result.BatchDeletedCount != 2 || result.FenceCount != 0 {
		t.Fatalf("result %+v", result)
	}
	fixture.requireRecord(place, recordBytes)
	if _, err := fixture.readRecord(fixture.check.refId, copies[0]); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("the uncommitted copy still reads: %v", err)
	}
}

// A pending record on an idle ref: the ref is fenced by one head CAS that sets fence_ms and changes no version, the
// record then resolves dead and its batch goes, and the new slot its record lists stays, counted (DESIGN-DETAILS
// 14.2.8's interim). The committed record beside it is kept.
func TestEvacuationFencesThenDropsAPendingRecord(t *testing.T) {
	fixture := newEvacuateFixture(t, nil)
	place, recordBytes := fixture.commit("a")
	slotId, slotObject, slotBody := checkTestSlot(t, "dead push")
	pending := fixture.plan()
	pending.Changes = append(pending.Changes, &sidecar.EvsPlannedChange{
		TokenPath: checkTestPath("b"), EntryVersion: fixture.check.fileEntry(pending, 2, nil, slotId),
	})
	pending.NewObjects = append(pending.NewObjects, slotObject)
	pending.SlotBodies = append(pending.SlotBodies, slotBody)
	_, deadPlaces := fixture.putBatch(1, fixture.unposted(pending))
	// step 6 wrote its slot before the attempt died
	if _, err := fixture.cluster.PutIfNoneMatch(fixture.ctx, SlotKey(fixture.check.repoId, slotId), slotBody, nil); err != nil {
		t.Fatal(err)
	}
	before := fixture.head()
	fixture.age()
	result := fixture.mustRun()
	if result.FenceCount != 1 || result.DeadCount != 1 || result.KeptCount != 1 || result.SlotDeletedCount != 0 || result.SlotKeptCount != 1 ||
		result.BatchDeletedCount != 2 || result.HasBatches {
		t.Fatalf("result %+v", result)
	}
	after := fixture.head()
	if after.Version() != before.Version() || after.Head.GetFence() != before.Head.GetFence()+1 || after.Head.GetFenceMs() != fixture.clock.Now().UnixMilli() {
		t.Fatalf("the fence wrote version %d fence %d fence_ms %d", after.Version(), after.Head.GetFence(), after.Head.GetFenceMs())
	}
	fixture.requireSlot(slotId, slotBody)
	if _, err := fixture.readRecord(fixture.check.refId, deadPlaces[0]); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("the dead record still reads: %v", err)
	}
	fixture.requireRecord(place, recordBytes)
	if !slices.Contains(fixture.steps, BarrierEvacuateFenceBefore) || !slices.Contains(fixture.steps, BarrierEvacuateFenceAfter) {
		t.Fatalf("steps %v", fixture.steps)
	}
}

// While this process's clock is unsure no fence is raised: the pending record stays, and its minute waits with every
// batch of it, while an older minute with nothing pending is evacuated. Once the clock is sure the next run fences.
func TestEvacuationRaisesNoFenceOnAnUnsureClock(t *testing.T) {
	fixture := newEvacuateFixture(t, nil)
	place, recordBytes := fixture.commit("a")
	fixture.clock.Advance(2 * time.Minute)
	pending := fixture.plan()
	fixture.create(pending, "b")
	pendingKey, _ := fixture.putBatch(1, fixture.unposted(pending))
	before := fixture.head()
	fixture.age()

	fixture.host.ClockCheck.SetUnknown()
	result := fixture.mustRun()
	if result.FenceCount != 0 || result.WaitingCount != 1 || result.MinuteWaitingCount != 1 || result.KeptCount != 1 || result.BatchDeletedCount != 1 {
		t.Fatalf("result %+v", result)
	}
	if head := fixture.head(); head.Etag != before.Etag {
		t.Fatal("an unsure clock wrote the head")
	}
	if keys := fixture.keys("meta-1", batchKeyPrefix); !slices.Equal(keys, []string{pendingKey}) {
		t.Fatalf("batches %v", keys)
	}
	fixture.requireRecord(place, recordBytes)

	fixture.host.ClockCheck.SetOffset(0)
	result = fixture.mustRun()
	if result.FenceCount != 1 || result.DeadCount != 1 || result.BatchDeletedCount != 1 || result.HasBatches {
		t.Fatalf("result once sure %+v", result)
	}
}

// A pending record on a ref with no head, as a creating push that passed step 5 and died before step 7 leaves: the
// ref is fenced by a placeholder head created with its fence raised and fence_ms set, the record then resolves dead
// and its batch goes (DESIGN-DETAILS 2.2.3), and its new slot stays (14.2.8's interim). The ref still reads as
// absent, and a later push to that name commits on the placeholder.
func TestEvacuationFencesARefWithNoHeadByPlaceholderAndDropsItsPendingRecord(t *testing.T) {
	fixture := newEvacuateFixture(t, nil)
	slotId, slotObject, slotBody := checkTestSlot(t, "dead creating push")
	pending := fixture.plan()
	pending.Changes = append(pending.Changes, &sidecar.EvsPlannedChange{
		TokenPath: checkTestPath("a"), EntryVersion: fixture.check.fileEntry(pending, 1, nil, slotId),
	})
	pending.NewObjects = append(pending.NewObjects, slotObject)
	pending.SlotBodies = append(pending.SlotBodies, slotBody)
	fixture.putBatch(1, fixture.unposted(pending))
	if _, err := fixture.cluster.PutIfNoneMatch(fixture.ctx, SlotKey(fixture.check.repoId, slotId), slotBody, nil); err != nil {
		t.Fatal(err)
	}
	fixture.age()
	result := fixture.mustRun()
	if result.FenceCount != 1 || result.DeadCount != 1 || result.WaitingCount != 0 || result.SlotDeletedCount != 0 || result.SlotKeptCount != 1 ||
		result.BatchDeletedCount != 1 || result.HasBatches {
		t.Fatalf("result %+v", result)
	}
	placeholder := fixture.head()
	if placeholder.Absent() || placeholder.Version() != 0 || placeholder.Head.GetFence() != 1 || placeholder.Head.GetFenceMs() != fixture.clock.Now().UnixMilli() ||
		len(placeholder.Head.GetWindow()) != 0 || placeholder.Head.GetRefKind() != 0 || placeholder.Head.GetRefMode() != 0 {
		t.Fatalf("placeholder %v", placeholder.Head)
	}
	fixture.requireSlot(slotId, slotBody)
	if keys := fixture.keys("meta-1", batchKeyPrefix); len(keys) != 0 {
		t.Fatalf("batches %v", keys)
	}
	if !slices.Contains(fixture.steps, BarrierEvacuateFenceBefore) || !slices.Contains(fixture.steps, BarrierEvacuateFenceAfter) {
		t.Fatalf("steps %v", fixture.steps)
	}

	// the ref reads and lists as absent
	token := fixture.token(fixture.check.signerId)
	if reply := fixture.read(token, &protocol.EvsReadRequest{RefId: fixture.check.refId.Bytes()}); reply.head.GetVersion() != 0 || reply.head.GetRefMode() != 0 {
		t.Fatalf("a fenced placeholder read as %v", reply.head)
	}
	recorder := fixture.call(token, http.MethodGet, "/refs", nil)
	refs := &protocol.EvsRefsReply{}
	if recorder.Code != http.StatusOK || proto.Unmarshal(recorder.Body.Bytes(), refs) != nil || len(refs.GetRefs()) != 0 {
		t.Fatalf("refs: %d %v", recorder.Code, refs)
	}

	// the dead push's own retry is refused, a day past its statement's time
	if retry := fixture.push(pending); retry.Code == http.StatusOK {
		t.Fatal("a push evacuation called dead committed")
	}
	// a later push to that name commits on the placeholder by If-Match, keeping its fence count
	fixture.clock.Advance(time.Second)
	later := fixture.plan()
	fixture.create(later, "b")
	fixture.requireCommitted(fixture.push(later), 1)
	if head := fixture.head(); head.Version() != 1 || head.Head.GetFence() < placeholder.Head.GetFence() {
		t.Fatalf("the first commit on the placeholder: version %d fence %d", head.Version(), head.Head.GetFence())
	}
}

// A head write stalled at the store holds the key of a ref with no head: evacuation's read, or its placeholder's
// creation, fails ErrBlobHeld, the record's minute waits and nothing of it is dropped. Once the key is released the
// next run fences and settles the record.
func TestEvacuationWaitsOnAHeldHeadOfARefWithNoHead(t *testing.T) {
	for _, op := range []string{sidecartest.FaultOpGet, sidecartest.FaultOpPut} {
		fixture := newEvacuateFixture(t, nil)
		pending := fixture.plan()
		fixture.create(pending, "a")
		key, _ := fixture.putBatch(1, fixture.unposted(pending))
		fixture.age()
		if _, err := fixture.host.Blobs.Faults().Add(&sidecartest.FaultPlan{Op: op, KeyPrefix: "head/", Result: sidecartest.Held}); err != nil {
			t.Fatal(err)
		}
		result, _ := fixture.run()
		if result == nil || result.DeadCount != 0 || result.BatchDeletedCount != 0 || result.MinuteWaitingCount != 1 {
			t.Fatalf("held %s: result %+v", op, result)
		}
		if !fixture.head().Absent() {
			t.Fatalf("held %s: a head was written", op)
		}
		if keys := fixture.keys("meta-1", batchKeyPrefix); !slices.Equal(keys, []string{key}) {
			t.Fatalf("held %s: batches %v", op, keys)
		}

		result = fixture.mustRun()
		if result.FenceCount != 1 || result.DeadCount != 1 || result.BatchDeletedCount != 1 {
			t.Fatalf("released after a held %s: result %+v", op, result)
		}
	}
}

// The skip row: an unheld repo in shredding loses its batched records with nothing written for it; a deleted,
// restorable repo keeps them.
func TestEvacuationDropsAnUnheldShreddingReposRecordsAndKeepsADeletedRepos(t *testing.T) {
	shredding := newEvacuateFixture(t, nil)
	shredding.commit("a")
	shredding.putRepo(protocol.RepoKind_REPO_KIND_GENERAL, protocol.EvsRepoState_EVS_REPO_SHREDDING)
	shredding.age()
	result := shredding.mustRun()
	if result.ShreddedCount != 1 || result.KeptCount != 0 || result.BatchDeletedCount != 1 {
		t.Fatalf("shredding: %+v", result)
	}
	if keys := append(shredding.keys("meta-1", parcelKeyPrefix), shredding.keys("meta-1", pidxKeyPrefix)...); len(keys) != 0 {
		t.Fatalf("a shredding repo had objects written: %v", keys)
	}

	deleted := newEvacuateFixture(t, nil)
	place, recordBytes := deleted.commit("a")
	deleted.putRepo(protocol.RepoKind_REPO_KIND_GENERAL, protocol.EvsRepoState_EVS_REPO_DELETED)
	deleted.age()
	result = deleted.mustRun()
	if result.KeptCount != 1 || result.ParcelCount != 1 || result.BatchDeletedCount != 1 {
		t.Fatalf("deleted: %+v", result)
	}
	deleted.requireRecord(place, recordBytes)
}

// repo/ of repoId rewritten to state as a migration leaves it, a moved one's frees as far as frees says.
func (self *evacuateFixture) putMigratedRepo(repoId sidecar.Id, state protocol.EvsRepoState, frees protocol.EvsMovedFrees) {
	self.t.Helper()
	object := &protocol.EvsRepoObject{
		RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, State: state, StateMs: self.clock.Now().UnixMilli(), Format: 1,
		NetworkId: self.check.networkId.Bytes(), MigrationId: testId("migration").Bytes(), MovedFrees: frees,
	}
	switch state {
	case protocol.EvsRepoState_EVS_REPO_MOVED:
		object.MovedTo = protocol.EvsStoreMode_EVS_STORE_ISLAND
	case protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING, protocol.EvsRepoState_EVS_REPO_MERGE_SEALED:
		object.MigrationSourceGenesis = bytes.Repeat([]byte{2}, 32)
	case protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED:
		object.MovedGkmFloor = 1
		object.MigrationGroupForms = bytes.Repeat([]byte{4}, sidecar.GkmWholeFormsInventoryByteCount)
	}
	self.replaceRepo(repoId, object)
}

// repo/ of repoId as object, whatever stands there.
func (self *evacuateFixture) replaceRepo(repoId sidecar.Id, object *protocol.EvsRepoObject) {
	self.t.Helper()
	objectBytes, err := sidecar.MarshalEvsRepoObject(object)
	if err != nil {
		self.t.Fatal(err)
	}
	info, err := self.cluster.Head(self.ctx, RepoKey(repoId))
	if err == nil {
		_, err = self.cluster.PutIfMatch(self.ctx, RepoKey(repoId), info.Etag, objectBytes, nil)
	} else {
		_, err = self.cluster.PutIfNoneMatch(self.ctx, RepoKey(repoId), objectBytes, nil)
	}
	if err != nil {
		self.t.Fatal(err)
	}
	self.engine.repos.Forget(repoId)
}

// The hold every repo of the fixture's network is under for 90 days from now.
func (self *evacuateFixture) placeNetworkHold() {
	self.t.Helper()
	if err := sidecartest.PlaceHold(self.ctx, self.host.Blobs, &sidecar.HoldRecord{
		NetworkId: self.check.networkId, CaseId: testId("hold case"), Kind: sidecar.HoldKindPreserve2703f,
		Scope: sidecar.HoldScopeNetwork(), PlaceTime: self.clock.Now(), ExpireTime: self.clock.Now().Add(90 * 24 * time.Hour),
	}); err != nil {
		self.t.Fatal(err)
	}
}

// A moved repo's records go once its frees have begun to delete its history, with nothing written for it, and another
// repo's record of the same minute leaves with it. Before that the minute waits: a repo that moves back up then goes on
// with the versions its heads name.
func TestEvacuationDropsAMovedReposRecordsOnceItsFreesHaveBegun(t *testing.T) {
	for _, frees := range []protocol.EvsMovedFrees{protocol.EvsMovedFrees_EVS_MOVED_FREES_BEGUN, protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE} {
		t.Log(frees.String())
		fixture := newEvacuateFixture(t, nil)
		movedId := testId("moved repo")
		place, recordBytes := fixture.commit("a")
		pending := fixture.plan()
		pending.RepoId = movedId
		fixture.create(pending, "b")
		fixture.putBatch(1, fixture.unposted(pending))
		fixture.putMigratedRepo(movedId, protocol.EvsRepoState_EVS_REPO_MOVED, protocol.EvsMovedFrees_EVS_MOVED_FREES_UNSPECIFIED)
		fixture.age()
		result := fixture.mustRun()
		if result.KeptCount != 1 || result.ShreddedCount != 0 || result.WaitingCount != 1 || result.BatchDeletedCount != 0 {
			t.Fatalf("before the frees: %+v", result)
		}

		fixture.putMigratedRepo(movedId, protocol.EvsRepoState_EVS_REPO_MOVED, frees)
		fixture.clock.Advance(time.Hour)
		result = fixture.mustRun()
		if result.ShreddedCount != 1 || result.WaitingCount != 0 || result.FenceCount != 0 || result.BatchDeletedCount != 2 || result.HasBatches {
			t.Fatalf("with the frees begun: %+v", result)
		}
		fixture.requireRecord(place, recordBytes)
		for key := range fixture.host.Blobs.Dump() {
			if strings.Contains(key, sidecar.EvsKeyId(movedId)) && !strings.HasSuffix(key, "/"+RepoKey(movedId)) {
				t.Errorf("an object of the moved repo: %s", key)
			}
		}
	}
}

// A repo/ of repoId in a shred's state under the deletion testId("deletion").
func (self *evacuateFixture) shredRepo(repoId sidecar.Id, state protocol.EvsRepoState) *protocol.EvsRepoObject {
	return &protocol.EvsRepoObject{
		RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, State: state, StateMs: self.clock.Now().UnixMilli(), Format: 1,
		NetworkId: self.check.networkId.Bytes(), DeletionId: testId("deletion").Bytes(),
	}
}

// The bodies of what the holds' folder of the repo's removal keeps, by name in it.
func (self *evacuateFixture) heldBodies(repoId sidecar.Id, removalId sidecar.Id) map[string][]byte {
	self.t.Helper()
	return heldBodies(self.t, self.host.Blobs, repoId, removalId)
}

// A committed record of a held repo is moved while the repo's history stands whole. Once a removal has taken the history
// or may have, nothing tells what committed, and nothing is fenced or taken for dead: a moved repo's record goes to the
// hold's folder with the bytes its batch held, and the batch, which holds other repos' records too, waits for no hold. A
// deleted repo's stays in its batch, unless the setting sends it the same way. A moved repo whose removal has not begun
// waits for that alone.
func TestEvacuationSetsAsideWhatAHoldKeepsOfARemovedRepo(t *testing.T) {
	const (
		moves = iota
		setsAside
		waits
	)
	for _, row := range []struct {
		name     string
		state    protocol.EvsRepoState
		frees    protocol.EvsMovedFrees
		headGone bool
		// EvacuatorSettings.SetAsideDeletedRepos
		deletedToo bool
		want       int
	}{
		{name: "moved", state: protocol.EvsRepoState_EVS_REPO_MOVED, want: waits},
		{name: "moved, removal begun", state: protocol.EvsRepoState_EVS_REPO_MOVED, frees: protocol.EvsMovedFrees_EVS_MOVED_FREES_BEGUN, want: setsAside},
		{name: "moved, removal begun, head gone", state: protocol.EvsRepoState_EVS_REPO_MOVED, frees: protocol.EvsMovedFrees_EVS_MOVED_FREES_BEGUN, headGone: true, want: setsAside},
		{name: "moved, removal done", state: protocol.EvsRepoState_EVS_REPO_MOVED, frees: protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE, headGone: true, want: setsAside},
		{name: "shredding", state: protocol.EvsRepoState_EVS_REPO_SHREDDING, want: moves},
		{name: "shredding, head gone", state: protocol.EvsRepoState_EVS_REPO_SHREDDING, headGone: true, want: waits},
		{name: "shredded", state: protocol.EvsRepoState_EVS_REPO_SHREDDED, headGone: true, want: waits},
		{name: "shredding, deleted repos too", state: protocol.EvsRepoState_EVS_REPO_SHREDDING, deletedToo: true, want: moves},
		{name: "shredding, head gone, deleted repos too", state: protocol.EvsRepoState_EVS_REPO_SHREDDING, headGone: true, deletedToo: true, want: setsAside},
		{name: "shredded, deleted repos too", state: protocol.EvsRepoState_EVS_REPO_SHREDDED, headGone: true, deletedToo: true, want: setsAside},
	} {
		t.Log(row.name)
		fixture := newEvacuateFixture(t, nil)
		fixture.settings.SetAsideDeletedRepos = row.deletedToo
		place, recordBytes := fixture.commit("a")
		headKey := HeadKey(fixture.check.repoId, fixture.check.refId)
		removalId := testId("deletion")
		if row.state == protocol.EvsRepoState_EVS_REPO_MOVED {
			removalId = testId("migration")
			fixture.putMigratedRepo(fixture.check.repoId, row.state, row.frees)
		} else {
			fixture.replaceRepo(fixture.check.repoId, fixture.shredRepo(fixture.check.repoId, row.state))
		}
		if row.headGone {
			if err := fixture.cluster.Delete(fixture.ctx, headKey); err != nil {
				t.Fatal(err)
			}
		}
		fixture.age()
		fixture.placeNetworkHold()

		// one that waits a second time, since a fence the first run raised would answer the second
		for runCount := 1; runCount == 1 || runCount == 2 && row.want == waits; runCount += 1 {
			result := fixture.mustRun()
			if result.FenceCount != 0 || result.DeadCount != 0 || result.ShreddedCount != 0 ||
				(result.KeptCount == 1) != (row.want == moves) || (result.SetAsideCount == 1) != (row.want == setsAside) ||
				(result.WaitingCount == 1) != (row.want == waits) || result.HasBatches != (row.want == waits) {
				t.Fatalf("run %d: result %+v", runCount, result)
			}
			if _, err := fixture.cluster.Head(fixture.ctx, headKey); row.headGone != errors.Is(err, sidecar.ErrBlobNotFound) {
				t.Fatalf("run %d: the ref's head: %v", runCount, err)
			}
			fixture.clock.Advance(time.Hour)
		}
		held := fixture.heldBodies(fixture.check.repoId, removalId)
		switch row.want {
		case moves:
			fixture.requireRecord(place, recordBytes)
		case setsAside:
			if got := held["record/"+placeKey(place)]; len(held) != 1 || !bytes.Equal(got, recordBytes) {
				t.Fatalf("set aside %d objects, the record %d of %d bytes", len(held), len(got), len(recordBytes))
			}
			held = nil
		}
		if len(held) != 0 {
			t.Fatalf("set aside %v", held)
		}
	}
}

// A run that dies between the copy into the hold's folder and the batch's delete is run again over the same record.
func TestEvacuationSetsARecordAsideTwiceAlike(t *testing.T) {
	fixture := newEvacuateFixture(t, nil)
	place, recordBytes := fixture.commit("a")
	fixture.putMigratedRepo(fixture.check.repoId, protocol.EvsRepoState_EVS_REPO_MOVED, protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE)
	fixture.age()
	fixture.placeNetworkHold()
	segmentCluster, err := fixture.host.Blobs.SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	key := heldFolder(fixture.check.repoId, testId("migration")) + "record/" + placeKey(place)
	if err := setAsideBytes(fixture.ctx, fixture.clock, segmentCluster, key, recordBytes, nil); err != nil {
		t.Fatal(err)
	}
	if result := fixture.mustRun(); result.SetAsideCount != 1 || result.WaitingCount != 0 || result.HasBatches {
		t.Fatalf("result %+v", result)
	}
	if held := fixture.heldBodies(fixture.check.repoId, testId("migration")); len(held) != 1 {
		t.Fatalf("%d objects set aside", len(held))
	}
}

// Minutes that hold a held, removed repo's records never stop a run at its bound of waiting minutes, however many they
// are, so the minute after them is settled: a moved repo's are settled themselves, and a deleted repo's stand without
// counting toward the bound or filling the spool. A minute that waits for anything else stops it.
func TestEvacuationLooksPastTheMinutesAHoldKeeps(t *testing.T) {
	const (
		movedUnheld = "moved, no hold"
		movedHeld   = "moved, held"
		deletedHeld = "deleted, held"
	)
	for _, name := range []string{movedUnheld, movedHeld, deletedHeld} {
		t.Log(name)
		func() {
			fixture := newEvacuateFixture(t, nil)
			fixture.settings.RunWaitingMinuteCount = 1
			if name == deletedHeld {
				fixture.settings.SpoolByteCount = 1
			}
			removedId := testId("removed repo")
			for i := range 3 {
				fixture.commit(fmt.Sprintf("minute %d", i))
				// the removed repo's record beside it in its minute
				pending := fixture.plan()
				pending.RepoId = removedId
				fixture.create(pending, "b")
				fixture.putBatch(1, fixture.unposted(pending))
				fixture.clock.Advance(time.Minute)
			}
			heldBatches := fixture.keys("meta-1", batchKeyPrefix)
			place, recordBytes := fixture.commit("last")
			batches := fixture.keys("meta-1", batchKeyPrefix)
			switch name {
			case movedUnheld:
				fixture.putMigratedRepo(removedId, protocol.EvsRepoState_EVS_REPO_MOVED, protocol.EvsMovedFrees_EVS_MOVED_FREES_UNSPECIFIED)
			case movedHeld:
				fixture.putMigratedRepo(removedId, protocol.EvsRepoState_EVS_REPO_MOVED, protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE)
			case deletedHeld:
				fixture.replaceRepo(removedId, fixture.shredRepo(removedId, protocol.EvsRepoState_EVS_REPO_SHREDDED))
			}
			fixture.age()
			if name != movedUnheld {
				fixture.placeNetworkHold()
			}

			result := fixture.mustRun()
			left := fixture.keys("meta-1", batchKeyPrefix)
			switch name {
			case movedUnheld:
				if result.MinuteCount != 1 || result.MinuteWaitingCount != 1 || !slices.Equal(left, batches) {
					t.Fatalf("result %+v", result)
				}
				return
			case movedHeld:
				if result.MinuteWaitingCount != 0 || result.MinuteDeletedCount != 4 || result.SetAsideCount != 3 || len(left) != 0 {
					t.Fatalf("result %+v, batches %v", result, left)
				}
				if held := fixture.heldBodies(removedId, testId("migration")); len(held) != 3 {
					t.Fatalf("%d records set aside", len(held))
				}
			case deletedHeld:
				if result.MinuteWaitingCount != 3 || result.MinuteDeletedCount != 1 || result.SetAsideCount != 0 || !slices.Equal(left, heldBatches) {
					t.Fatalf("result %+v, batches %v, want %v", result, left, heldBatches)
				}
				if held := fixture.heldBodies(removedId, testId("deletion")); len(held) != 0 {
					t.Fatalf("%d records set aside", len(held))
				}
			}
			fixture.requireRecord(place, recordBytes)
		}()
	}
}

// A repo that is moving, arriving or sealed keeps no minute waiting, however long its move takes: a committed record is
// moved and an attempt that never committed is fenced and dropped, as an active repo's.
func TestEvacuationMovesTheRecordsOfARepoInTheMiddleOfAMove(t *testing.T) {
	for _, state := range []protocol.EvsRepoState{
		protocol.EvsRepoState_EVS_REPO_MOVING, protocol.EvsRepoState_EVS_REPO_ARRIVING,
		protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING, protocol.EvsRepoState_EVS_REPO_MERGE_SEALED,
		protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING, protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED,
	} {
		t.Log(state.String())
		fixture := newEvacuateFixture(t, nil)
		place, recordBytes := fixture.commit("a")
		pending := fixture.plan()
		fixture.create(pending, "b")
		fixture.putBatch(1, fixture.unposted(pending))
		fixture.putMigratedRepo(fixture.check.repoId, state, protocol.EvsMovedFrees_EVS_MOVED_FREES_UNSPECIFIED)
		fixture.age()
		result := fixture.mustRun()
		if result.KeptCount != 1 || result.ParcelCount != 1 || result.FenceCount != 1 || result.DeadCount != 1 ||
			result.WaitingCount != 0 || result.BatchDeletedCount != 2 || result.HasBatches {
			t.Fatalf("result %+v", result)
		}
		fixture.requireRecord(place, recordBytes)
	}
}

// A repo that moved to another store keeps moved as its tombstone for this store's life, so its records go with their
// batches as a shredded repo's do once its frees have begun: waiting for it, the minute would stay for good, and with it
// every other repo's records in it and the horizon that orphan GC and the drop jobs wait for. Under a hold they go to the
// hold's folder (owner decision 1284), and whether the frees went before the hold or not, nothing is written for the repo.
func TestEvacuationDropsAMovedReposRecordsAndMovesAHeldOnes(t *testing.T) {
	written := func(fixture *evacuateFixture) []string {
		t.Helper()
		return append(fixture.keys("meta-1", parcelKeyPrefix), fixture.keys("meta-1", pidxKeyPrefix)...)
	}
	movedRepo := func(fixture *evacuateFixture, frees protocol.EvsMovedFrees) {
		t.Helper()
		fixture.putMigratedRepo(fixture.check.repoId, protocol.EvsRepoState_EVS_REPO_MOVED, frees)
	}

	moved := newEvacuateFixture(t, nil)
	moved.commit("a")
	movedRepo(moved, protocol.EvsMovedFrees_EVS_MOVED_FREES_BEGUN)
	moved.age()
	if result := moved.mustRun(); result.ShreddedCount != 1 || result.WaitingCount != 0 || result.BatchDeletedCount != 1 {
		t.Fatalf("moved: %+v", result)
	}
	if keys := written(moved); len(keys) != 0 {
		t.Fatalf("a moved repo had objects written: %v", keys)
	}

	held := newEvacuateFixture(t, nil)
	place, recordBytes := held.commit("a")
	held.age()
	held.placeNetworkHold()
	movedRepo(held, protocol.EvsMovedFrees_EVS_MOVED_FREES_BEGUN)
	if result := held.mustRun(); result.SetAsideCount != 1 || result.KeptCount != 0 || result.WaitingCount != 0 || result.BatchDeletedCount != 1 {
		t.Fatalf("moved and held: %+v", result)
	}
	if bodies := held.heldBodies(held.check.repoId, testId("migration")); len(bodies) != 1 || !bytes.Equal(bodies["record/"+placeKey(place)], recordBytes) {
		t.Fatalf("the hold's folder has %d objects without the record", len(bodies))
	}

	freed := newEvacuateFixture(t, nil)
	place, recordBytes = freed.commit("a")
	movedRepo(freed, protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE)
	for _, key := range freed.keys("meta-1", headKeyPrefix) {
		if err := freed.cluster.Delete(freed.ctx, key); err != nil {
			t.Fatal(err)
		}
	}
	freed.age()
	freed.placeNetworkHold()
	if result := freed.mustRun(); result.SetAsideCount != 1 || result.WaitingCount != 0 || result.FenceCount != 0 || result.BatchDeletedCount != 1 {
		t.Fatalf("freed, then held: %+v", result)
	}
	if bodies := freed.heldBodies(freed.check.repoId, testId("migration")); len(bodies) != 1 || !bytes.Equal(bodies["record/"+placeKey(place)], recordBytes) {
		t.Fatalf("the hold's folder has %d objects without the freed repo's record", len(bodies))
	}
	for _, fixture := range []*evacuateFixture{held, freed} {
		if keys := written(fixture); len(keys) != 0 {
			t.Fatalf("a moved repo had objects written under a hold: %v", keys)
		}
	}
	if keys := freed.keys("meta-1", headKeyPrefix); len(keys) != 0 {
		t.Fatalf("a freed repo got a head under a hold: %v", keys)
	}
}

// A held network's records, a shredding repo's included, are moved as usual and nothing of the repo is deleted
// while the hold stands: a dead push's slot stays, and a parcel a pack replaced stays with its entries.
func TestEvacuationMovesAHeldReposRecordsAndDeletesNothingOfIt(t *testing.T) {
	fixture := newEvacuateFixture(t, nil)
	first, firstBytes := fixture.commit("a")
	fixture.age()
	if result := fixture.mustRun(); result.ParcelCount != 1 {
		t.Fatalf("first run %+v", result)
	}
	parcels := fixture.keys("meta-1", parcelKeyPrefix)

	second, secondBytes := fixture.commit("b")
	slotId, slotObject, slotBody := checkTestSlot(t, "held dead push")
	pending := fixture.plan()
	pending.Changes = append(pending.Changes, &sidecar.EvsPlannedChange{
		TokenPath: checkTestPath("c"), EntryVersion: fixture.check.fileEntry(pending, 3, nil, slotId),
	})
	pending.NewObjects = append(pending.NewObjects, slotObject)
	pending.SlotBodies = append(pending.SlotBodies, slotBody)
	fixture.putBatch(1, fixture.unposted(pending))
	if _, err := fixture.cluster.PutIfNoneMatch(fixture.ctx, SlotKey(fixture.check.repoId, slotId), slotBody, nil); err != nil {
		t.Fatal(err)
	}
	// the fence a pending record needs is raised while the repo is still active
	fixture.age()
	if err := sidecartest.PlaceHold(fixture.ctx, fixture.host.Blobs, &sidecar.HoldRecord{
		NetworkId: fixture.check.networkId, CaseId: testId("hold case"), Kind: sidecar.HoldKindPreserve2703f,
		Scope: sidecar.HoldScopeNetwork(), PlaceTime: fixture.clock.Now(), ExpireTime: fixture.clock.Now().Add(90 * 24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	fixture.putRepo(protocol.RepoKind_REPO_KIND_GENERAL, protocol.EvsRepoState_EVS_REPO_SHREDDING)
	// a pack is due by size, so the first run's parcel would be replaced
	fixture.settings.PackByteCount = 1
	result := fixture.mustRun()
	if result.KeptCount != 1 || result.PackCount != 1 || result.DeadCount != 1 || result.SlotDeletedCount != 0 || result.SlotKeptCount != 1 ||
		result.ReplacedParcelCount != 0 || result.BatchDeletedCount != 2 {
		t.Fatalf("held run %+v", result)
	}
	if _, err := fixture.cluster.Head(fixture.ctx, SlotKey(fixture.check.repoId, slotId)); err != nil {
		t.Fatalf("a held repo's slot was deleted: %v", err)
	}
	if kept := fixture.keys("meta-1", parcelKeyPrefix); !slices.Equal(kept, parcels) {
		t.Fatalf("a held repo's parcel was deleted: %v", kept)
	}
	if packs := fixture.keys("seg-1", packKeyPrefix); len(packs) != 1 {
		t.Fatalf("packs %v", packs)
	}
	fixture.requireRecord(first, firstBytes)
	fixture.requireRecord(second, secondBytes)
	// the next run finds the pack holding everything and writes nothing more
	fixture.clock.Advance(time.Hour)
	if again := fixture.mustRun(); again.PackCount != 0 || again.ParcelCount != 0 {
		t.Fatalf("a second held run wrote %+v", again)
	}
}

// A repo/ with no network reads as held with unknown terms: its records are moved and its dead push's slot stays.
func TestEvacuationKeepsEverythingOfARepoWithNoNetwork(t *testing.T) {
	fixture := newEvacuateFixture(t, nil)
	fixture.commit("a")
	slotId, slotObject, slotBody := checkTestSlot(t, "no network dead push")
	pending := fixture.plan()
	pending.Changes = append(pending.Changes, &sidecar.EvsPlannedChange{
		TokenPath: checkTestPath("b"), EntryVersion: fixture.check.fileEntry(pending, 2, nil, slotId),
	})
	pending.NewObjects = append(pending.NewObjects, slotObject)
	pending.SlotBodies = append(pending.SlotBodies, slotBody)
	fixture.putBatch(1, fixture.unposted(pending))
	if _, err := fixture.cluster.PutIfNoneMatch(fixture.ctx, SlotKey(fixture.check.repoId, slotId), slotBody, nil); err != nil {
		t.Fatal(err)
	}
	repoBytes, err := proto.Marshal(&protocol.EvsRepoObject{
		RepoId: fixture.check.repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, State: protocol.EvsRepoState_EVS_REPO_ACTIVE, Format: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	info, err := fixture.cluster.Head(fixture.ctx, RepoKey(fixture.check.repoId))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.cluster.PutIfMatch(fixture.ctx, RepoKey(fixture.check.repoId), info.Etag, repoBytes, nil); err != nil {
		t.Fatal(err)
	}
	fixture.age()
	result := fixture.mustRun()
	if result.KeptCount != 1 || result.DeadCount != 1 || result.SlotDeletedCount != 0 || result.SlotKeptCount != 1 || result.BatchDeletedCount != 2 {
		t.Fatalf("result %+v", result)
	}
	if _, err := fixture.cluster.Head(fixture.ctx, SlotKey(fixture.check.repoId, slotId)); err != nil {
		t.Fatalf("the slot of a repo with no network was deleted: %v", err)
	}
}

// Commits through the first page-out and returns the records that produced it.
func (self *evacuateFixture) commitToFirstLogPage() ([]*protocol.EvsPlace, [][]byte) {
	self.t.Helper()
	places := []*protocol.EvsPlace{}
	recordBytes := [][]byte{}
	for i := 0; len(self.keys("meta-1", logKeyPrefix)) == 0; i += 1 {
		if 200 < i {
			self.t.Fatal("no log page after 200 commits")
		}
		place, record := self.commit(fmt.Sprintf("more-%03d", i))
		places = append(places, place)
		recordBytes = append(recordBytes, record)
	}
	return places, recordBytes
}

// Aged material at the pack's size goes to one pack on the segment cluster, with the parcel an earlier run wrote and
// the log page that has turned 24 h old; then the parcel, its entry and the log page are deleted, and a reader finds
// every record and the page through the pack.
func TestEvacuationPacksAtItsSizeAndDeletesWhatThePackReplaced(t *testing.T) {
	fixture := newEvacuateFixture(t, nil)
	first, firstBytes := fixture.commit("first")
	fixture.age()
	if result := fixture.mustRun(); result.ParcelCount != 1 {
		t.Fatalf("first run %+v", result)
	}
	parcelEntries := fixture.keys("meta-1", pidxKeyPrefix)

	places, recordBytes := fixture.commitToFirstLogPage()
	logKeys := fixture.keys("meta-1", logKeyPrefix)
	fixture.settings.PackByteCount = 1
	fixture.age()
	result := fixture.mustRun()
	if result.PackCount != 1 || result.ParcelCount != 0 || result.ReplacedParcelCount != 1 || result.PackedLogPageCount != len(logKeys) || result.KeptCount != len(places) {
		t.Fatalf("pack run %+v", result)
	}
	if left := append(fixture.keys("meta-1", parcelKeyPrefix), fixture.keys("meta-1", logKeyPrefix)...); len(left) != 0 {
		t.Fatalf("replaced objects left: %v", left)
	}
	for _, key := range parcelEntries {
		if slices.Contains(fixture.keys("meta-1", pidxKeyPrefix), key) {
			t.Fatalf("the replaced parcel's entry %s stands", key)
		}
	}
	if packs := fixture.keys("seg-1", packKeyPrefix); len(packs) != 1 {
		t.Fatalf("packs %v", packs)
	}
	fixture.requireRecord(first, firstBytes)
	for i, place := range places {
		fixture.requireRecord(place, recordBytes[i])
	}
	page, err := NewRecordLocator(fixture.host.Blobs, nil).ReadLogPage(fixture.ctx, fixture.cluster, fixture.check.repoId, fixture.check.refId, 0)
	if err != nil {
		t.Fatalf("the packed log page: %v", err)
	}
	if _, err := ParseLogPage(fixture.check.repoId, fixture.check.refId, 0, page); err != nil {
		t.Fatalf("the packed log page does not parse: %v", err)
	}
	if !slices.Contains(fixture.steps, BarrierEvacuateParcelDeleteBefore) || !slices.Contains(fixture.steps, BarrierEvacuateParcelDeleteAfter) {
		t.Fatalf("steps %v", fixture.steps)
	}
}

// A packed copy beyond the record resume window must still verify before evacuation spends or removes a direct copy.
func TestEvacuationKeepsDirectLogPageUntilItsPackedCopyVerifies(t *testing.T) {
	fixture := newEvacuateFixture(t, nil)
	fixture.commit("earlier parcel")
	fixture.age()
	if result := fixture.mustRun(); result.ParcelCount != 1 {
		t.Fatalf("preparing the earlier parcel: %+v", result)
	}
	parcels := fixture.keys("meta-1", parcelKeyPrefix)
	if len(parcels) != 1 {
		t.Fatalf("expected one earlier parcel, got %v", parcels)
	}

	fixture.settings.PackByteCount = 1
	fixture.settings.ResumeEntryCount = 1
	fixture.commitToFirstLogPage()
	fixture.age()
	repoId, refId := fixture.check.repoId, fixture.check.refId
	refPrefix := PidxRefPrefix(repoId, refId)
	entries := fixture.keys("meta-1", refPrefix)
	if len(entries) != 1 {
		t.Fatalf("expected only the parcel's index before writing packs, got %v", entries)
	}
	parcelFirst, _, ok := parsePidxKey(refPrefix, entries[0])
	if !ok || parcelFirst == 0 || EvsLogPageVersionCount <= parcelFirst {
		t.Fatalf("the parcel's index must sort ahead of the page within the resume scan, got version %d", parcelFirst)
	}
	settings := fixture.settings2()
	maxByteCount := settings.logPageMaxByteCount()
	direct, err := readStoredLogPage(fixture.ctx, fixture.cluster, repoId, refId, 0, maxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	spentBefore := fixture.host.Budget.P2ByteCount("meta-1", false)
	requireDirectPage := func() {
		t.Helper()
		page, err := readStoredLogPage(fixture.ctx, fixture.cluster, repoId, refId, 0, maxByteCount)
		if err != nil || !bytes.Equal(page.Bytes, direct.Bytes) {
			t.Fatalf("the direct page was changed or lost: %v", err)
		}
		if spent := fixture.host.Budget.P2ByteCount("meta-1", false); spent != spentBefore {
			t.Fatalf("an unusable page spent %d bytes of pack work", spent-spentBefore)
		}
		if got := fixture.keys("meta-1", parcelKeyPrefix); !slices.Equal(got, parcels) {
			t.Fatalf("an unusable page changed the earlier parcels: %v", got)
		}
	}
	packIdle := func() (*EvacuationResult, error) {
		return fixture.evacuator().PackIdleRepo(fixture.ctx, "meta-1", repoId, time.Hour)
	}

	settings.LogPageMaxByteCount = int64(len(direct.Bytes) - 1)
	result, err := packIdle()
	if !errors.Is(err, ErrEvsLogPageInvalid) || result == nil || result.PackedLogPageCount != 0 {
		t.Fatalf("an oversized direct page: %+v, %v", result, err)
	}
	requireDirectPage()

	writePack := func(pageBytes []byte) *Container {
		t.Helper()
		container, err := BuildContainer(protocol.EvsContainerKind_EVS_CONTAINER_PACK, nil, []*ContainerLogPage{
			{RefId: refId, Page: 0, Bytes: pageBytes},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := WriteContainer(fixture.ctx, fixture.host.Blobs, fixture.cluster, repoId, container); err != nil {
			t.Fatal(err)
		}
		return container
	}

	oversized := protowire.AppendTag(bytes.Clone(direct.Bytes), 90, protowire.VarintType)
	oversized = protowire.AppendVarint(oversized, 1)
	if _, err := parseLogPage(repoId, refId, 0, oversized, maxByteCount); err != nil {
		t.Fatalf("the oversized fixture must pass the larger bound: %v", err)
	}
	malformed := bytes.Clone(direct.Bytes)
	malformed[0] = 0
	for _, test := range []struct {
		name         string
		page         []byte
		maxByteCount int64
	}{
		{name: "oversized", page: oversized, maxByteCount: int64(len(direct.Bytes))},
		{name: "malformed", page: malformed, maxByteCount: int64(len(direct.Bytes))},
		{name: "different valid bytes", page: oversized, maxByteCount: int64(len(oversized))},
	} {
		settings.LogPageMaxByteCount = test.maxByteCount
		container := writePack(test.page)
		entry := container.RefEntries[refId]
		if parcelFirst <= entry.GetFirstVersion() {
			t.Fatal("the packed page's index must be beyond the one-entry resume window")
		}
		result, err := packIdle()
		if !errors.Is(err, ErrEvsLogPageInvalid) || result == nil || result.PackCount != 0 || result.ReplacedParcelCount != 0 {
			t.Fatalf("the resumed pack with %s: %+v, %v", test.name, result, err)
		}
		requireDirectPage()
		if err := fixture.cluster.Delete(fixture.ctx, PidxKey(repoId, refId, entry.GetFirstVersion(), container.Id)); err != nil {
			t.Fatal(err)
		}
	}

	settings.LogPageMaxByteCount = int64(len(direct.Bytes))
	writePack(direct.Bytes)
	if _, err := packIdle(); err != nil {
		t.Fatalf("a replacement containing the exact direct page: %v", err)
	}
	if _, err := readStoredLogPage(fixture.ctx, fixture.cluster, repoId, refId, 0, maxByteCount); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("the direct copy was not deleted after finding an exact replacement: %v", err)
	}
}

// A small repo's parcel packs once its oldest record would pass 7 d before the next run, in the run that evacuates
// the repo, however little it holds.
func TestEvacuationPacksASmallReposParcelAtSevenDays(t *testing.T) {
	fixture := newEvacuateFixture(t, nil)
	first, firstBytes := fixture.commit("a")
	fixture.age()
	if result := fixture.mustRun(); result.ParcelCount != 1 {
		t.Fatalf("first run %+v", result)
	}
	// a second record four days on: both stay parcels
	fixture.clock.Advance(3 * 24 * time.Hour)
	second, secondBytes := fixture.commit("b")
	fixture.age()
	if result := fixture.mustRun(); result.ParcelCount != 1 || result.PackCount != 0 {
		t.Fatalf("second run %+v", result)
	}
	// a third as the first nears 7 d
	fixture.clock.Advance(7*24*time.Hour - fixture.clock.Now().Sub(batchMinuteTime(first.GetMinute())) - 26*time.Hour)
	third, thirdBytes := fixture.commit("c")
	fixture.age()
	result := fixture.mustRun()
	if result.PackCount != 1 || result.ReplacedParcelCount != 2 || result.ParcelCount != 0 {
		t.Fatalf("7 d run %+v", result)
	}
	if left := fixture.keys("meta-1", parcelKeyPrefix); len(left) != 0 {
		t.Fatalf("parcels left: %v", left)
	}
	fixture.requireRecord(first, firstBytes)
	fixture.requireRecord(second, secondBytes)
	fixture.requireRecord(third, thirdBytes)
}

// A run stopped at each barrier, as a kill there would leave it: a reader finds the record at every stop, and the
// next run finishes with one container holding it and no batch left.
func TestEvacuationResumesAfterAStopAtEachBarrier(t *testing.T) {
	stops := []string{
		BarrierEvacuateContainerPutBefore, BarrierEvacuateContainerPutAfter,
		BarrierEvacuatePidxPutBefore, BarrierEvacuatePidxPutAfter,
		BarrierEvacuateBatchDeleteBefore, BarrierEvacuateBatchDeleteAfter,
	}
	for _, stop := range stops {
		fixture := newEvacuateFixture(t, nil)
		place, recordBytes := fixture.commit("a")
		fixture.age()
		fixture.stopAt = stop
		if _, err := fixture.run(); !errors.Is(err, errEvacuateStopped) {
			t.Fatalf("%s: the stopped run ended %v", stop, err)
		}
		fixture.requireRecord(place, recordBytes)
		result := fixture.mustRun()
		fixture.requireRecord(place, recordBytes)
		if result.HasBatches || len(fixture.keys("meta-1", batchKeyPrefix)) != 0 {
			t.Errorf("%s: a batch is left after the rerun: %+v", stop, result)
		}
		if parcels := fixture.keys("meta-1", parcelKeyPrefix); len(parcels) != 1 {
			t.Errorf("%s: %d parcels after the rerun", stop, len(parcels))
		}
		if entries := fixture.keys("meta-1", pidxKeyPrefix); len(entries) != 1 {
			t.Errorf("%s: %d entries after the rerun", stop, len(entries))
		}
	}
}

// A run stopped around the fence and around a replaced parcel's delete resumes clean too: the fence already raised is
// read, not raised twice by the same record's dead answer, and the pack's deletes are made by the next run.
func TestEvacuationResumesAfterAStopAtTheFenceAndTheParcelDelete(t *testing.T) {
	for _, stop := range []string{BarrierEvacuateFenceBefore, BarrierEvacuateFenceAfter} {
		fixture := newEvacuateFixture(t, nil)
		place, recordBytes := fixture.commit("a")
		pending := fixture.plan()
		fixture.create(pending, "b")
		fixture.putBatch(1, fixture.unposted(pending))
		fixture.age()
		fixture.stopAt = stop
		if _, err := fixture.run(); !errors.Is(err, errEvacuateStopped) {
			t.Fatalf("%s: the stopped run ended %v", stop, err)
		}
		fixture.requireRecord(place, recordBytes)
		result := fixture.mustRun()
		wantFences := 1
		if stop == BarrierEvacuateFenceAfter {
			// the fence landed before the stop, so the record now resolves dead with no second fence
			wantFences = 0
		}
		if result.FenceCount != wantFences || result.DeadCount != 1 || result.KeptCount != 1 || result.HasBatches {
			t.Errorf("%s: rerun %+v", stop, result)
		}
		fixture.requireRecord(place, recordBytes)
	}

	for _, stop := range []string{BarrierEvacuateParcelDeleteBefore, BarrierEvacuateParcelDeleteAfter} {
		fixture := newEvacuateFixture(t, nil)
		first, firstBytes := fixture.commit("a")
		fixture.age()
		fixture.mustRun()
		second, secondBytes := fixture.commit("b")
		fixture.settings.PackByteCount = 1
		fixture.age()
		fixture.stopAt = stop
		if _, err := fixture.run(); !errors.Is(err, errEvacuateStopped) {
			t.Fatalf("%s: the stopped run ended %v", stop, err)
		}
		// readers take the pack's entry over the parcel's, whichever still stands
		fixture.requireRecord(first, firstBytes)
		fixture.requireRecord(second, secondBytes)
		result := fixture.mustRun()
		if result.PackCount != 0 || result.HasBatches {
			t.Errorf("%s: the rerun packed again or left a batch: %+v", stop, result)
		}
		if left := fixture.keys("meta-1", parcelKeyPrefix); len(left) != 0 {
			t.Errorf("%s: parcels left after the rerun: %v", stop, left)
		}
		if packs := fixture.keys("seg-1", packKeyPrefix); len(packs) != 1 {
			t.Errorf("%s: %d packs", stop, len(packs))
		}
		fixture.requireRecord(first, firstBytes)
		fixture.requireRecord(second, secondBytes)
	}
}

// The resume row: a run killed after its container and entries, restarted once more minutes are due, moves only what
// no container holds.
func TestEvacuationMovesOnlyWhatNoContainerHolds(t *testing.T) {
	fixture := newEvacuateFixture(t, nil)
	first, firstBytes := fixture.commit("a")
	fixture.clock.Advance(30 * time.Minute)
	second, secondBytes := fixture.commit("b")
	// the first run takes only the first record's minute, and dies before its batch delete
	fixture.clock.Advance(24*time.Hour + 32*time.Minute)
	fixture.stopAt = BarrierEvacuateBatchDeleteBefore
	if _, err := fixture.run(); !errors.Is(err, errEvacuateStopped) {
		t.Fatalf("the stopped run ended %v", err)
	}
	firstParcels := fixture.keys("meta-1", parcelKeyPrefix)
	if len(firstParcels) != 1 {
		t.Fatalf("parcels %v", firstParcels)
	}
	// the restart takes both minutes: the first record is held, so its parcel holds the second alone
	fixture.clock.Advance(time.Hour)
	result := fixture.mustRun()
	if result.KeptCount != 2 || result.ParcelCount != 1 || result.BatchDeletedCount != 2 {
		t.Fatalf("restart %+v", result)
	}
	parcels := fixture.keys("meta-1", parcelKeyPrefix)
	if len(parcels) != 2 || !slices.Contains(parcels, firstParcels[0]) {
		t.Fatalf("parcels after the restart %v", parcels)
	}
	for _, key := range parcels {
		object, err := fixture.cluster.Get(fixture.ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		parcelBytes, _ := readAllLimited(object, 1024*1024)
		object.Body.Close()
		_, items, err := ParseContainer(parcelBytes)
		if err != nil || len(items) != 1 {
			t.Fatalf("parcel %s holds %d records: %v", key, len(items), err)
		}
	}
	fixture.requireRecord(first, firstBytes)
	fixture.requireRecord(second, secondBytes)
}

// A push in parts: its parts follow their seal, each kept at the seal's version when the seal's record names its
// place, a part posted twice leaving one copy dropped. The seal is evacuated a run after its parts, each container
// holding its own entry, and a reader finds the seal and every part.
func TestEvacuationOfPartsFollowsTheirSeal(t *testing.T) {
	fixture := newEvacuateFixture(t, nil)
	token := fixture.token(fixture.check.signerId)
	built := fixture.built(fixture.partsPlan(protocol.EvsRefMode_EVS_REF_FILE, 1100))
	places := fixture.postParts(token, built)
	// part 1 again, as a re-sent POST leaves it: a second copy the seal does not name
	extra := fixture.requirePlace(fixture.postPart(token, built, 0))
	if placesEqual(extra, places[0]) {
		t.Fatal("the second copy of a part took the first's place")
	}
	fixture.clock.Advance(10 * time.Minute)
	fixture.requireCommitted(fixture.seal(fixture.token(fixture.check.signerId), built, places), 1)
	fixture.awaitStepEights()
	window, err := EvsHeadWindow(fixture.head().Head)
	if err != nil || len(window) != 1 {
		t.Fatalf("window %v", err)
	}
	sealPlace := window[0].Place
	partBytes := make([][]byte, len(places))
	for i, place := range places {
		if partBytes[i], err = fixture.readRecord(fixture.check.refId, place); err != nil {
			t.Fatal(err)
		}
	}
	sealBytes, err := fixture.readRecord(fixture.check.refId, sealPlace)
	if err != nil {
		t.Fatal(err)
	}

	// the parts' minute is due and the seal's is not
	fixture.clock.Advance(24*time.Hour + 52*time.Minute)
	result := fixture.mustRun()
	if result.KeptCount != len(places) || result.DuplicateCount != 1 || result.MinuteDeletedCount != 1 || !result.HasBatches {
		t.Fatalf("the parts' run %+v", result)
	}
	firstEntries := fixture.keys("meta-1", pidxKeyPrefix)
	if len(firstEntries) != 1 {
		t.Fatalf("entries after the parts' run %v", firstEntries)
	}
	entryBytes, err := fixture.cluster.Get(fixture.ctx, firstEntries[0])
	if err != nil {
		t.Fatal(err)
	}
	stored, _ := readAllLimited(entryBytes, EvsPidxEntryMaxByteCount)
	entryBytes.Body.Close()
	entry, err := DecodeEvsPidxEntry(stored)
	if err != nil || len(entry.GetRecords()) != len(places) {
		t.Fatalf("the parts' entry: %v", err)
	}
	for _, record := range entry.GetRecords() {
		if record.GetVersion() != 1 || record.GetType() != protocol.EvsBatchRecordType_EVS_BATCH_PART {
			t.Fatalf("a part indexed at version %d as type %d", record.GetVersion(), record.GetType())
		}
	}

	fixture.clock.Advance(time.Hour)
	result = fixture.mustRun()
	if result.KeptCount != 1 || result.HasBatches {
		t.Fatalf("the seal's run %+v", result)
	}
	if entries := fixture.keys("meta-1", pidxKeyPrefix); len(entries) != 2 {
		t.Fatalf("entries after the seal's run %v", entries)
	}
	fixture.requireRecord(sealPlace, sealBytes)
	for i, place := range places {
		fixture.requireRecord(place, partBytes[i])
	}
	if _, err := fixture.readRecord(fixture.check.refId, extra); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("the part's second copy still reads: %v", err)
	}
}

// A batch of a format this evacuator does not know stays, alarmed, with every batch of its minute; so does one whose
// bytes fail their trailer. Other minutes are evacuated.
func TestEvacuationLeavesABatchItCannotRead(t *testing.T) {
	for _, damage := range []string{"format", "trailer"} {
		fixture := newEvacuateFixture(t, nil)
		place, recordBytes := fixture.commit("a")
		fixture.clock.Advance(2 * time.Minute)
		plan := fixture.plan()
		fixture.create(plan, "b")
		now := fixture.clock.Now()
		writer := sidecar.NewEvsBatchWriter(0x7e57, BatchMinute(now), 9, now.UnixMilli())
		if _, err := writer.Add(fixture.unposted(plan)); err != nil {
			t.Fatal(err)
		}
		batchBytes, err := writer.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		if damage == "format" {
			batchBytes[4] = 2
		} else {
			batchBytes[len(batchBytes)-1] ^= 1
		}
		key := BatchKey(BatchMinute(now), 0x7e57, 9)
		if _, err := fixture.cluster.PutIfNoneMatch(fixture.ctx, key, batchBytes, nil); err != nil {
			t.Fatal(err)
		}
		fixture.age()
		result := fixture.mustRun()
		if result.MinuteWaitingCount != 1 || result.MinuteDeletedCount != 1 || result.KeptCount != 1 {
			t.Fatalf("%s: %+v", damage, result)
		}
		if keys := fixture.keys("meta-1", batchKeyPrefix); !slices.Equal(keys, []string{key}) {
			t.Fatalf("%s: batches %v", damage, keys)
		}
		fixture.requireRecord(place, recordBytes)
	}
}

// A disk with no room for the parcel or for the entry that finds it, as a full browser store's: the batches stand, their
// records are read as before, and the next run with room moves and frees them.
func TestEvacuationWithNoRoomFreesNothingUnmoved(t *testing.T) {
	for _, prefix := range []string{parcelKeyPrefix, pidxKeyPrefix} {
		fixture := newEvacuateFixture(t, nil)
		place, recordBytes := fixture.commit("a")
		batches := fixture.keys("meta-1", batchKeyPrefix)
		fixture.age()
		// a write that failed is sent once more (sidecar.PutImmutable): a full disk refuses both
		fixture.host.Blobs.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpPut, KeyPrefix: prefix, Repeat: 1, Result: sidecartest.FailBeforeApply})
		result, err := fixture.run()
		if err == nil || result.BatchDeletedCount != 0 || result.MinuteWaitingCount != 1 {
			t.Fatalf("%s: the run with no room: %v %+v", prefix, err, result)
		}
		if left := fixture.keys("meta-1", batchKeyPrefix); len(batches) == 0 || !slices.Equal(left, batches) {
			t.Fatalf("%s: batches %v of %v", prefix, left, batches)
		}
		fixture.requireRecord(place, recordBytes)
		result = fixture.mustRun()
		if result.BatchDeletedCount != 1 || result.HasBatches {
			t.Fatalf("%s: the run with room: %+v", prefix, result)
		}
		fixture.requireRecord(place, recordBytes)
	}
}

// A store that does not answer a batch's DELETE leaves the batch for the next run, which finds its record held and
// deletes it: nothing is moved twice.
func TestEvacuationRetriesABatchDeleteThatFailed(t *testing.T) {
	fixture := newEvacuateFixture(t, nil)
	place, recordBytes := fixture.commit("a")
	fixture.age()
	fixture.host.Blobs.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpDelete, KeyPrefix: batchKeyPrefix, Result: sidecartest.FailBeforeApply})
	result, err := fixture.run()
	if err == nil || result.BatchDeletedCount != 0 || result.MinuteWaitingCount != 1 {
		t.Fatalf("the failed delete: %v %+v", err, result)
	}
	fixture.requireRecord(place, recordBytes)
	result = fixture.mustRun()
	if result.BatchDeletedCount != 1 || result.ParcelCount != 0 || result.HasBatches {
		t.Fatalf("the rerun %+v", result)
	}
	if parcels := fixture.keys("meta-1", parcelKeyPrefix); len(parcels) != 1 {
		t.Fatalf("parcels %v", parcels)
	}
	fixture.requireRecord(place, recordBytes)
}

// A place/ the store does not answer for says nothing of where the repo is placed: the run fails and the record stays,
// with no evacuate_repo_place, which the monitor warns of from its first line, and the next run moves it. A place/ that
// is gone, is no placement or names another cluster raises it, and the record stays too.
func TestEvacuationAlarmsARepoPlaceOnlyOnWhatPlaceSays(t *testing.T) {
	alarmCount := func(lines []string) int {
		count := 0
		for _, line := range lines {
			if strings.Contains(line, "[evs] alarm evacuate_repo_place: ") {
				count += 1
			}
		}
		return count
	}

	fixture := newEvacuateFixture(t, nil)
	place, recordBytes := fixture.commit("a")
	fixture.age()
	fired, err := fixture.host.Blobs.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpGet, KeyPrefix: sidecar.EvsPlaceKeyPrefix, Result: sidecartest.FailBeforeApply})
	if err != nil {
		t.Fatal(err)
	}
	lines := []string{}
	evacuator := fixture.evacuator()
	evacuator.log = &capturingLogger{lines: &lines}
	result, err := evacuator.Run(fixture.ctx, "meta-1")
	select {
	case <-fired:
	default:
		t.Fatal("the run read no place/")
	}
	if err == nil || result.WaitingCount != 1 || result.MinuteWaitingCount != 1 || result.BatchDeletedCount != 0 {
		t.Fatalf("the unanswered place/: %v %+v", err, result)
	}
	if count := alarmCount(lines); count != 0 {
		t.Errorf("an unanswered place/ raised %d alarms: %q", count, lines)
	}
	fixture.requireRecord(place, recordBytes)
	if result := fixture.mustRun(); result.KeptCount != 1 || result.BatchDeletedCount != 1 {
		t.Fatalf("the next run %+v", result)
	}
	fixture.requireRecord(place, recordBytes)

	otherBytes, err := (&sidecar.EvsRepoPlace{ClusterId: "meta-2", CreatorSidecarId: fixture.check.signerId}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		// what place/ holds, nil for no object
		placeBytes []byte
		// what the run fails with, nil for a run that ends clean
		wantErr error
	}{
		{name: "gone", wantErr: sidecar.ErrEvsRepoNotPlaced},
		{name: "no placement", placeBytes: []byte("no placement"), wantErr: sidecar.ErrEvsRepoPlaceInvalid},
		{name: "another cluster", placeBytes: otherBytes},
	} {
		fixture := newEvacuateFixture(t, nil)
		place, recordBytes := fixture.commit("a")
		fixture.age()
		objectKey := sidecar.EvsPlaceKey(fixture.check.repoId)
		if err := fixture.cluster.Delete(fixture.ctx, objectKey); err != nil {
			t.Fatal(err)
		}
		if test.placeBytes != nil {
			if _, err := fixture.cluster.PutIfNoneMatch(fixture.ctx, objectKey, test.placeBytes, nil); err != nil {
				t.Fatal(err)
			}
		}
		lines := []string{}
		evacuator := fixture.evacuator()
		evacuator.log = &capturingLogger{lines: &lines}
		result, err := evacuator.Run(fixture.ctx, "meta-1")
		if !errors.Is(err, test.wantErr) || result.WaitingCount != 1 || result.BatchDeletedCount != 0 {
			t.Errorf("%s: %v %+v", test.name, err, result)
		}
		if count := alarmCount(lines); count != 1 {
			t.Errorf("%s raised %d alarms: %q", test.name, count, lines)
		}
		fixture.requireRecord(place, recordBytes)
	}
}

// A run past its minute bound settles the oldest minutes and says more wait, and the job queues its next run at
// once; the hourly start queues itself an interval on and each metadata cluster's run.
func TestEvacuationJobChainsHourlyAndAtOnceWhileMinutesWait(t *testing.T) {
	fixture := newEvacuateFixture(t, func(settings *EvacuatorSettings) { settings.RunMinuteCount = 1 })
	first, firstBytes := fixture.commit("a")
	fixture.clock.Advance(2 * time.Minute)
	second, secondBytes := fixture.commit("b")
	fixture.age()
	host := fixture.host.ServiceHost()
	deps := &EvacuatorDeps{Settings: fixture.settings, EvsSettings: fixture.settings2()}

	if result, err := RunEvacuation(fixture.ctx, host, deps, nil); err != nil || result != nil {
		t.Fatalf("the start: %+v %v", result, err)
	}
	pending := fixture.host.Tasks.Pending()
	if len(pending) != 2 {
		t.Fatalf("%d requests after the start", len(pending))
	}
	var start, cluster *sidecar.TaskRequest
	for _, request := range pending {
		if len(request.Args) == 0 {
			start = request
		} else {
			cluster = request
		}
	}
	if start == nil || cluster == nil || start.Name != EvsEvacuateTaskName || cluster.Name != EvsEvacuateTaskName {
		t.Fatalf("requests %+v %+v", start, cluster)
	}
	if !start.RunAt.Equal(fixture.clock.Now().Add(time.Hour)) || start.OnceKey == cluster.OnceKey || string(cluster.Args) != "meta-1" || cluster.RunAt.After(fixture.clock.Now()) {
		t.Fatalf("start at %s key %s; cluster args %s at %s key %s", start.RunAt, start.OnceKey, cluster.Args, cluster.RunAt, cluster.OnceKey)
	}

	result, err := RunEvacuation(fixture.ctx, host, deps, cluster.Args)
	if err != nil || !result.More || result.MinuteDeletedCount != 1 || !result.HasBatches {
		t.Fatalf("the bounded run: %v %+v", err, result)
	}
	fixture.requireRecord(first, firstBytes)
	result, err = RunEvacuation(fixture.ctx, host, deps, cluster.Args)
	if err != nil || result.More || result.MinuteDeletedCount != 1 || result.HasBatches {
		t.Fatalf("the next run: %v %+v", err, result)
	}
	fixture.requireRecord(second, secondBytes)

	if _, err := RunEvacuation(fixture.ctx, host, deps, []byte("meta-9")); !errors.Is(err, sidecar.ErrBlobClusterUnknown) {
		t.Fatalf("a cluster this process does not hold: %v", err)
	}
}

// §11.13's floors: a minute under 25 h, a log page under 24 h and a pack age past 7 d are refused.
func TestEvacuatorSettingsHoldTheFloors(t *testing.T) {
	cases := []func(settings *EvacuatorSettings){
		func(settings *EvacuatorSettings) { settings.MinuteAge = 25*time.Hour - time.Second },
		func(settings *EvacuatorSettings) { settings.LogPageAge = 24*time.Hour - time.Second },
		func(settings *EvacuatorSettings) { settings.PackAge = 7*24*time.Hour + time.Second },
		func(settings *EvacuatorSettings) { settings.RunMinuteCount = 0 },
		func(settings *EvacuatorSettings) { settings.PackPutTimeout = 0 },
	}
	for i, change := range cases {
		settings := DefaultEvacuatorSettings()
		change(settings)
		if err := settings.Validate(); !errors.Is(err, ErrEvacuatorSettings) {
			t.Errorf("case %d: %v", i, err)
		}
	}
	if err := DefaultEvacuatorSettings().Validate(); err != nil {
		t.Fatal(err)
	}
}

// HoldCache: a repo's cover by the network its repo/ carries, read at most 5 s old; a repo/ with no network and a
// hold/ that cannot be read both cover with unknown terms.
func TestHoldCacheCoversByTheReposNetwork(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	blobs := sidecartest.NewFakeBlobs(clock, nil, nil, nil)
	// a reread interval past §11.13's 5 s is held to it
	cache := NewHoldCache(blobs, clock, &HoldCacheSettings{
		HoldSet:           &sidecar.HoldSetSettings{RereadInterval: time.Minute, ListPageCount: 10, CacheNetworkCount: 10},
		MaxRereadInterval: 5 * time.Second,
	})
	networkId, repoId, otherRepoId := testId("hold network"), testId("hold repo"), testId("hold other repo")
	object := &protocol.EvsRepoObject{RepoId: repoId.Bytes(), NetworkId: networkId.Bytes()}

	cover, err := cache.CoveringRepo(ctx, repoId, object)
	if err != nil || cover.Covered() {
		t.Fatalf("no hold: %+v %v", cover, err)
	}
	if err := sidecartest.PlaceHold(ctx, blobs, &sidecar.HoldRecord{
		NetworkId: networkId, CaseId: testId("hold case"), Kind: sidecar.HoldKindPreserve2703f,
		Scope: sidecar.HoldScopeRepos(repoId), PlaceTime: clock.Now(), ExpireTime: clock.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	// within 5 s the cached read still answers
	clock.Advance(4 * time.Second)
	if cover, _ := cache.CoveringRepo(ctx, repoId, object); cover.Covered() {
		t.Fatal("a hold seen before the cached read aged")
	}
	clock.Advance(2 * time.Second)
	cover, err = cache.CoveringRepo(ctx, repoId, object)
	if err != nil || !cover.Covered() || cover.Unknown || len(cover.Holds) != 1 {
		t.Fatalf("5 s on: %+v %v", cover, err)
	}
	if other, _ := cache.Covering(ctx, networkId, otherRepoId); other.Covered() {
		t.Fatal("a repo outside the hold's scope is covered")
	}
	// a repo/ with no network keeps everything
	if cover, _ := cache.CoveringRepo(ctx, repoId, &protocol.EvsRepoObject{RepoId: repoId.Bytes()}); !cover.Unknown {
		t.Fatal("a repo with no network is not covered")
	}
	// a hold/ that cannot be listed covers, with the error
	clock.Advance(6 * time.Second)
	blobs.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpList, KeyPrefix: "hold/", Result: sidecartest.FailBeforeApply})
	cover, err = cache.CoveringRepo(ctx, repoId, object)
	if err == nil || !cover.Unknown {
		t.Fatalf("an unread hold/: %+v %v", cover, err)
	}
}

// A parcel that came in raw and lacks the entry of one of its refs stays: no batch has that ref's records, and a pack takes only
// those that an entry names. Elsewhere such a ref's records are in their batches still, and the parcel is packed.
func TestEvacuationPacksNoRawParcelThatLacksAnEntry(t *testing.T) {
	fixture := newEvacuateFixture(t, nil)
	repoId := fixture.check.repoId
	refIds := []sidecar.Id{fixture.check.refId, testId("another ref")}
	records := []*ContainerRecord{}
	for i, refId := range refIds {
		recordBytes := append([]byte{byte(protocol.EvsBatchRecordType_EVS_BATCH_PUSH)}, "a small push"...)
		records = append(records, &ContainerRecord{RefId: refId, Version: 1, Bytes: recordBytes, Place: &protocol.EvsPlace{
			Minute: 29_000_000, Instance: 7, Seq: uint32(i), Offset: sidecar.EvsBatchHeaderByteCount, Length: uint32(len(recordBytes)),
		}})
	}
	parcel, err := BuildContainer(protocol.EvsContainerKind_EVS_CONTAINER_PARCEL, records, nil)
	if err != nil {
		t.Fatal(err)
	}
	entryBytes, err := encodeEvsPidxEntry(parcel.RefEntries[refIds[0]])
	if err != nil {
		t.Fatal(err)
	}
	for key, body := range map[string][]byte{ParcelKey(repoId, parcel.Id): parcel.Bytes, PidxKey(repoId, refIds[0], 1, parcel.Id): entryBytes} {
		if _, err := fixture.cluster.PutIfNoneMatch(fixture.ctx, key, body, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range []bool{false, true} {
		if raw {
			fixture.host.Blobs.SetRawUntil(fixture.clock.Now())
		}
		parcels, err := fixture.format2Run(nil, nil, nil).readParcels(repoId)
		if err != nil || len(parcels) != 1 || parcels[0].usable == raw {
			t.Fatalf("raw %t: %+v, %v", raw, parcels, err)
		}
	}
}

// A copy that kept an earlier head of a ref beside the batches of a newer one: the records past the head stay while the
// store is raw with no end, and count toward no stuck run; one that stands below the head is dropped as ever. Once the
// mark has its end, both go.
func TestEvacuationKeepsRecordsPastTheirHeadWhileTheStoreIsRaw(t *testing.T) {
	fixture := newEvacuateFixture(t, nil)
	below := fixture.plan()
	fixture.create(below, "never committed")
	fixture.commit("a")
	past := fixture.plan()
	fixture.create(past, "b")
	if past.BaseVersion != 1 || below.BaseVersion != 0 {
		t.Fatalf("bases %d and %d", past.BaseVersion, below.BaseVersion)
	}
	belowKey, _ := fixture.putBatch(1, fixture.unposted(below))
	fixture.clock.Advance(2 * time.Minute)
	pastKey, places := fixture.putBatch(1, fixture.unposted(past))
	recordBytes, err := fixture.readRecord(past.RefId, places[0])
	if err != nil {
		t.Fatal(err)
	}
	fixture.host.Blobs.SetRawUntil(time.UnixMilli(math.MaxInt64))
	for night := range 3 {
		fixture.age()
		result := fixture.mustRun()
		keys := fixture.keys("meta-1", batchKeyPrefix)
		if slices.Contains(keys, belowKey) || !slices.Contains(keys, pastKey) || result.WaitingCount != 1 {
			t.Fatalf("night %d: %v, %+v", night, keys, result)
		}
		fixture.requireRecord(places[0], recordBytes)
	}
	fixture.host.Blobs.SetRawUntil(fixture.clock.Now())
	if result := fixture.mustRun(); result.DeadCount != 1 || result.WaitingCount != 0 || slices.Contains(fixture.keys("meta-1", batchKeyPrefix), pastKey) {
		t.Fatalf("after its end: %+v", result)
	}
}
