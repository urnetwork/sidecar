// §11.13.1's epochs row on T2: a repo that a move brings copies a replayed path epoch while it arrives, on the exact open
// arrival alone, and a version that can be judged only after that copy waits for it, 429 WAIT, refusing nothing. A copy
// that ends early leaves the sources listed, the next run takes it up, and a removal of the arrival takes what it copied.

package evsservice

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// An arrival whose replay has come to a path epoch, epoch 1 still its source: a and late stand in it. The commitment is
// generation 2's.
func newMigrateEpochFixture(t *testing.T) (*migrateFixture, []byte) {
	fixture := newMigrateFixture(t)
	commitment := fixture.committedEpochTwo()
	fixture.awaitStepEights()
	fixture.arriving()
	return fixture, commitment
}

// One run of the copy into epoch 2.
func (self *migrateFixture) runCopy(deps *EvsEpochCopyDeps) (*EvsEpochCopyResult, error) {
	return RunPathEpochCopy(self.ctx, self.host.ServiceHost(), deps, self.copyArgs(2))
}

// The sources that the ref's head lists.
func (self *migrateFixture) sourceCount() int {
	return len(self.head().Head.GetPathEpoch().GetSources())
}

// A version whose writer's head listed no source waits until the copy here has ended, also while it is under way; one that
// names its older path, and one that changes no path, wait for nothing.
func TestMigrateHoldsAVersionUntilItsEpochsCopyEnded(t *testing.T) {
	fixture, commitment := newMigrateEpochFixture(t)
	later := fixture.planAtTwo(commitment)
	later.PathEpoch = 2
	fixture.write(later, 2, "epoch 2", "a")
	body := fixture.reseedBody(later)
	waits := func(when string) {
		t.Helper()
		reply := fixture.migrate(body)
		requireRefusal(t, reply, http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_WAIT)
		refusal := refusalOf(t, reply)
		if refusal.GetRecorded() || int64(refusal.GetRetryAfterMs()) != fixture.settings.ReseedCopyRetryAfter.Milliseconds() {
			t.Fatalf("%s: %v", when, refusal)
		}
	}
	waits("before the copy")
	hooked := 0
	result, err := fixture.runCopy(&EvsEpochCopyDeps{beforeWrite: func(key string) {
		hooked += 1
		waits("while the copy runs")
	}})
	if err != nil || !result.SourcesDropped || result.MovedCount != 2 || hooked == 0 {
		t.Fatalf("the copy: %+v, %v, %d writes", result, err, hooked)
	}
	fixture.requireCommitted(fixture.migrate(body), 5)

	named, commitment := newMigrateEpochFixture(t)
	plan := named.planAtTwo(commitment)
	plan.PathEpoch, plan.SourcesStand = 2, true
	named.write(plan, 2, "epoch 2", "a")
	plan.Changes[0].SourcePaths = [][]byte{epochSourcePath(t, 1, "a")}
	named.requireCommitted(named.migrate(named.reseedBody(plan)), 5)
	if named.sourceCount() != 1 {
		t.Fatalf("%d sources", named.sourceCount())
	}
}

// The copy writes for the arrival it began on and for no other state of repo/: whatever it becomes between two writes, the
// next one is refused and epoch 1 keeps what has not moved. A run after that goes on where the repo takes one.
func TestEpochCopyRequiresItsExactOpenArrival(t *testing.T) {
	arriving := func(migrationId sidecar.Id) *protocol.EvsRepoObject {
		return &protocol.EvsRepoObject{State: protocol.EvsRepoState_EVS_REPO_ARRIVING, MigrationId: migrationId.Bytes()}
	}
	for _, c := range []struct {
		name string
		// repo/ as it becomes, nil for a close that has begun
		becomes *protocol.EvsRepoObject
		// whether the next run goes on
		goesOn bool
	}{
		{name: "another arrival", becomes: arriving(testId("another migration")), goesOn: true},
		{name: "closing"},
		{name: "opened", becomes: &protocol.EvsRepoObject{State: protocol.EvsRepoState_EVS_REPO_ACTIVE}, goesOn: true},
		{name: "given up", becomes: takeBackArrival(arriving(testId("migration")), protocol.EvsStoreMode_EVS_STORE_ISLAND, sidecartest.DefaultClockStart())},
	} {
		fixture, _ := newMigrateEpochFixture(t)
		writes := 0
		result, err := fixture.runCopy(&EvsEpochCopyDeps{beforeWrite: func(key string) {
			writes += 1
			if c.becomes != nil {
				fixture.putRepoObject(c.becomes)
				return
			}
			if _, err := fixture.cluster.PutIfNoneMatch(fixture.ctx, migrationPathMapClosedKey(fixture.check.repoId, fixture.repoObject()), []byte{1}, nil); err != nil {
				t.Fatal(err)
			}
		}})
		if !errors.Is(err, ErrEvsFoldRepoState) || writes != 1 || result.DeletedCount != 0 || result.SourcesDropped {
			t.Fatalf("%s: %+v, %v after %d writes", c.name, result, err, writes)
		}
		if kept := fixture.epochKeys(1); len(kept) != 2 || fixture.sourceCount() != 1 {
			t.Fatalf("%s: epoch 1 keeps %q, %d sources", c.name, kept, fixture.sourceCount())
		}
		result, err = fixture.runCopy(nil)
		if c.goesOn != (err == nil) || c.goesOn != result.SourcesDropped || !c.goesOn && !errors.Is(err, ErrEvsFoldRepoState) {
			t.Fatalf("%s: the next run: %+v, %v", c.name, result, err)
		}
		if kept := fixture.epochKeys(1); c.goesOn != (len(kept) == 0) {
			t.Fatalf("%s: after the next run epoch 1 keeps %q", c.name, kept)
		}
	}
}

// A given-up arrival's removal takes both epochs' entries, those that a copy cut off half way had written among them, and a
// copy that runs meanwhile writes nothing.
func TestEpochCopyOfAGivenUpArrivalLeavesNothing(t *testing.T) {
	fixture, _ := newMigrateEpochFixture(t)
	if _, err := fixture.host.Blobs.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpDelete, KeyPrefix: "idx/", Nth: 1, Result: sidecartest.FailBeforeApply}); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.runCopy(nil); err == nil || len(fixture.epochKeys(1)) != 2 || len(fixture.epochKeys(2)) != 1 {
		t.Fatalf("a copy cut off half way: %v, epoch 1 %q, epoch 2 %q", err, fixture.epochKeys(1), fixture.epochKeys(2))
	}
	fixture.putRepoObject(takeBackArrival(fixture.repoObject(), protocol.EvsStoreMode_EVS_STORE_ISLAND, fixture.clock.Now()))
	host := fixture.host.ServiceHost()
	fixture.clock.Advance(evsShredSettleWait)
	for _, final := range []bool{false, true} {
		if result, err := fixture.runCopy(nil); err == nil && 0 < result.MovedCount+result.DeletedCount {
			t.Fatalf("final %t: a copy into a given-up arrival: %+v", final, result)
		}
		if _, err := RunShred(fixture.ctx, host, removalDeps(host), EvsShredArgs(fixture.check.repoId, fixture.migrationId, final)); err != nil {
			t.Fatal(err)
		}
		fixture.clock.Advance(evsShredStragglerWait)
	}
	if first, second := fixture.epochKeys(1), fixture.epochKeys(2); len(first) != 0 || len(second) != 0 {
		t.Fatalf("epoch 1 keeps %q, epoch 2 %q", first, second)
	}
}

// The copy is queued once its map stands, also by the answer to a PATH_EPOCH that an earlier call committed without
// getting its map there.
func TestMigrateQueuesACopyOnceItsMapStands(t *testing.T) {
	fixture := newMigrateFixture(t)
	commitment := fixture.crossRemove(false)
	fixture.awaitStepEights()
	head := fixture.head()
	parts, mapHash := fixture.mapPartsAt(2, head.Version(), head.Head.GetChain(), []*protocol.EvsPathMove{migrationTestRootMove(), pathEpochTestMove("a")})
	body := fixture.reseedBody(fixture.pathEpochPlan(commitment, mapHash, head.Version(), head.Head.GetChain()))
	fixture.arriving()
	stage := testId("map stage")
	if reply := postMigrationMapPart(fixture, fixture.migrationId, stage, body.GetStatement(), 1, sha256.Sum256(parts[0]), parts[0]); reply.Code != http.StatusOK {
		t.Fatalf("the map's part: %d %s", reply.Code, refusalOf(t, reply).GetCode())
	}
	key := PathMapKey(fixture.check.repoId, fixture.check.refId, 2, mapHash, 1)
	if _, err := fixture.host.Blobs.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpPut, KeyPrefix: key, Result: sidecartest.FailBeforeApply}); err != nil {
		t.Fatal(err)
	}
	if reply := postMigrationMapPush(fixture, stage, body); reply.Code == http.StatusOK || fixture.head().Version() != head.Version()+1 {
		t.Fatalf("the commit whose map did not get there: %d at %d", reply.Code, fixture.head().Version())
	}
	fixture.awaitStepEights()
	queued := func() int {
		count := 0
		for _, request := range fixture.host.Tasks.AllRequests() {
			if request.Name == EvsEpochCopyTaskName && bytes.Equal(request.Args, fixture.copyArgs(2)) {
				count += 1
			}
		}
		return count
	}
	before := queued()
	if result, err := fixture.runCopy(nil); err == nil {
		t.Fatalf("a copy with no map: %+v", result)
	}
	fixture.requireCommitted(postMigrationMapPush(fixture, stage, body), head.Version()+1)
	if after := queued(); after != before+1 {
		t.Fatalf("%d copies queued, %d before the map stood", after, before)
	}
	if result, err := fixture.runCopy(nil); err != nil || !result.SourcesDropped {
		t.Fatalf("the copy: %+v, %v", result, err)
	}
}
