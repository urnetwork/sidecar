// §11.13.1's epochs row on T2: what waits for a path epoch's copy in an arriving repo doesn't wait in vain. A version that
// waits has the copy queued, whatever became of an earlier request, and a version that reuses another ref's waits for that
// ref's copy.

package evsservice

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// How many copies into epoch 2 of the fixture's ref were ever asked for.
func (self *migrateFixture) copiesQueued() int {
	count := 0
	for _, request := range self.host.Tasks.AllRequests() {
		if request.Name == EvsEpochCopyTaskName && bytes.Equal(request.Args, self.copyArgs(2)) {
			count += 1
		}
	}
	return count
}

// The first version of another ref, which creates b in epoch 2 out of what version of a in the fixture's ref holds.
func (self *migrateFixture) reusingBody(commitment []byte, epoch uint64, version uint64) *protocol.EvsReseedRequest {
	plan := self.planAtTwo(commitment)
	plan.RefId, plan.PathEpoch = testId("branch"), 2
	plan.BaseVersion, plan.BaseChain = 0, sidecar.EvsChainStart(self.check.repoId, plan.RefId)
	plan.Changes = append(plan.Changes, self.check.change(plan, epochPath(2, "b"), 0, 1))
	plan.ReuseList = []*sidecar.EvsReuse{{RefId: self.check.refId, EntryVersion: version, TokenPath: epochPath(epoch, "a")}}
	return self.reseedBody(plan)
}

// The request that a commit makes can be lost, and an arrival may have come to its path epoch before this store ran copies
// for one. Nothing sends that PATH_EPOCH again, so the version that waits asks for the copy.
func TestMigrateQueuesTheCopyThatAVersionWaitsFor(t *testing.T) {
	fixture, commitment := newMigrateEpochFixture(t)
	later := fixture.planAtTwo(commitment)
	later.PathEpoch = 2
	fixture.write(later, 2, "epoch 2", "a")
	body := fixture.reseedBody(later)
	before := fixture.copiesQueued()
	requireRefusal(t, fixture.migrate(body), http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_WAIT)
	if queued := fixture.copiesQueued() - before; queued != 1 {
		t.Fatalf("%d copies queued by a version that waits for one", queued)
	}
	if result, err := fixture.runCopy(nil); err != nil || !result.SourcesDropped {
		t.Fatalf("the copy: %+v, %v", result, err)
	}
	before = fixture.copiesQueued()
	fixture.requireCommitted(fixture.migrate(body), 5)
	if queued := fixture.copiesQueued() - before; queued != 0 {
		t.Fatalf("%d copies queued by a version that waits for none", queued)
	}
}

// A version of another ref that reuses a path's content names it in that ref's epoch alone. Until the copy there has moved
// the path, the version waits, refusing nothing; a source that no copy brings is refused as ever.
func TestMigrateHoldsAReuseUntilItsSourcesCopyEnded(t *testing.T) {
	fixture, commitment := newMigrateEpochFixture(t)
	body := fixture.reusingBody(commitment, 2, 2)
	before := fixture.copiesQueued()
	reply := fixture.migrate(body)
	requireRefusal(t, reply, http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_WAIT)
	if refusal := refusalOf(t, reply); refusal.GetRecorded() || refusal.GetRetryAfterMs() == 0 {
		t.Fatalf("the refusal %v", refusal)
	}
	if queued := fixture.copiesQueued() - before; queued != 1 {
		t.Fatalf("%d copies of the source's ref queued", queued)
	}
	if result, err := fixture.runCopy(nil); err != nil || !result.SourcesDropped {
		t.Fatalf("the copy: %+v, %v", result, err)
	}
	fixture.requireCommitted(fixture.migrate(body), 1)

	// one that the window still shows in its own epoch waits for nothing
	shown, commitment := newMigrateEpochFixture(t)
	shown.requireCommitted(shown.migrate(shown.reusingBody(commitment, 1, 2)), 1)

	unknown, commitment := newMigrateEpochFixture(t)
	if result, err := unknown.runCopy(nil); err != nil || !result.SourcesDropped {
		t.Fatalf("the copy: %+v, %v", result, err)
	}
	requireRefusal(t, unknown.migrate(unknown.reusingBody(commitment, 2, 3)), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_SEGMENT_GONE)
}

// The cache can still show that a copy is to come after it has ended. A re-seed into a repo at rest reads its sources' heads there
// first, and waits for no copy that the store's own head no longer needs.
func TestReseedOfAReuseWaitsForNoCopyThatTheCacheAloneShows(t *testing.T) {
	fixture, commitment := newMigrateEpochFixture(t)
	if result, err := fixture.runCopy(nil); err != nil || !result.SourcesDropped {
		t.Fatalf("the copy: %+v, %v", result, err)
	}
	fixture.putRepoObject(&protocol.EvsRepoObject{State: protocol.EvsRepoState_EVS_REPO_ACTIVE})
	fixture.gate(true)
	cached, ok := fixture.engine.heads.cache.Read(fixture.ctx, fixture.check.repoId, fixture.check.refId, 0)
	if !ok || len(cached.Head.GetPathEpoch().GetSources()) == 0 {
		t.Fatalf("the cached head lists no source: %t, %v", ok, cached)
	}
	requireRefusal(t, fixture.reseed(fixture.reusingBody(commitment, 2, 3)), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_SEGMENT_GONE)
}

// An ordinary push that reuses a path whose copy is under way gets the answer that its writer plans again on.
func TestPushOfAReuseWhoseCopyRunsIsNoWait(t *testing.T) {
	fixture := newMigrateFixture(t)
	commitment := fixture.committedEpochTwo()
	fixture.awaitStepEights()
	requireRefusal(t, fixture.pushed(fixture.reusingBody(commitment, 2, 2)), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_SEGMENT_GONE)
	later := fixture.planAtTwo(commitment)
	later.PathEpoch = 2
	fixture.write(later, 2, "epoch 2", "a")
	if reply := fixture.pushed(fixture.reseedBody(later)); reply.Code == http.StatusTooManyRequests {
		t.Fatalf("an ordinary push waits: %v", refusalOf(t, reply))
	}
}

// The source's copy moves its paths one after another. A version written meanwhile names those that it had moved in the new
// epoch alone, beside others that it names in both. It waits like one that names no older path: judged at once, a path that
// it writes would read as absent here, and one that it removes would leave its old row in the directory.
func TestMigrateHoldsAVersionThatNamesSomeOlderPaths(t *testing.T) {
	for _, isRemoval := range []bool{false, true} {
		fixture, commitment := newMigrateEpochFixture(t)
		plan := fixture.planAtTwo(commitment)
		plan.PathEpoch, plan.SourcesStand = 2, true
		fixture.write(plan, 3, "epoch 2", "late")
		plan.Changes[0].SourcePaths = [][]byte{epochSourcePath(t, 1, "late")}
		if isRemoval {
			plan.Changes = append(plan.Changes, &sidecar.EvsPlannedChange{TokenPath: epochPath(2, "a"), BaseEntryVersion: 2})
		} else {
			fixture.write(plan, 2, "epoch 2", "a")
		}
		body := fixture.reseedBody(plan)
		requireRefusal(t, fixture.migrate(body), http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_WAIT)
		if result, err := fixture.runCopy(nil); err != nil || !result.SourcesDropped {
			t.Fatalf("the copy: %+v, %v", result, err)
		}
		fixture.requireCommitted(fixture.migrate(body), 5)
	}

	// a path that the version creates has no older one
	fixture, commitment := newMigrateEpochFixture(t)
	plan := fixture.planAtTwo(commitment)
	plan.PathEpoch, plan.SourcesStand = 2, true
	fixture.write(plan, 3, "epoch 2", "late")
	plan.Changes[0].SourcePaths = [][]byte{epochSourcePath(t, 1, "late")}
	plan.Changes = append(plan.Changes, fixture.check.change(plan, epochPath(2, "new"), 0, 5))
	fixture.requireCommitted(fixture.migrate(fixture.reseedBody(plan)), 5)
}
