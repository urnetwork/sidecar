// §11.13.1's epochs row on T2: what waits for a path epoch's copy in an arriving repo doesn't wait in vain. A version that
// waits has the copy queued, whatever became of an earlier request.

package evsservice

import (
	"bytes"
	"net/http"
	"testing"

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
