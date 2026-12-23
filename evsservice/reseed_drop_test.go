// A history drop that came with its repo from another store.

package evsservice

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A repo whose newest versions hold a DROP is re-seeded into another store, as a whole move does (§11.13.1). The next
// push there reads the DROP from its re-seeded record, as each push reads those of its ref's window: it commits, a
// reuse of a dropped version stays refused, and the drop stands pending in this store's table, to run as asked.
func TestReseededDropGoesOnInTheStoreItsRepoWentTo(t *testing.T) {
	drops := newDropTestFixture(t, 3)
	fixture := reseedFixtureOf(drops.pushFixture)
	fixture.gateFormat2(true)
	plan, history := drops.dropPlan(false, drops.listedBelow(4))
	body := drops.bodyFormat2(plan)
	fixture.requireCommitted(fixture.reseed(&protocol.EvsReseedRequest{Statement: body.GetStatement(), Payload: body.GetPayload()}), 4)
	fixture.awaitStepEights()
	if !fixture.windowEntryAt(4).Drop() {
		t.Fatal("a re-seeded DROP's window entry lacks bit 5")
	}

	next := drops.plan()
	drops.create(next, "y")
	fixture.requireCommitted(fixture.push(next), 5)
	fixture.awaitStepEights()
	entry := drops.table().Drop(sidecar.Id(history.GetDropId()))
	if entry == nil || entry.State != DropStatePending || entry.Version != 4 || entry.NotBeforeMs != history.GetNotBeforeMs() {
		t.Fatalf("the table holds %+v, want the re-seeded drop pending at version 4", entry)
	}
	listed := drops.citingPlan("z", 2)
	requireRefusal(t, fixture.post(fixture.token(fixture.check.signerId), fixture.bodyFormat2(listed)), 409, protocol.EvsRefusalCode_EVS_REFUSAL_DROPPED)
}
