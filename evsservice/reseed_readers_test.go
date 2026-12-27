// What this service's own readers take from a record its repo was re-seeded with, beside the devices' readers.

package evsservice

import (
	"bytes"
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
	writers := []sidecar.Id{fixture.check.signerId, fixture.adminId}
	state := fixture.appendState(fixture.check.signingKey, writers, writers...)
	plan, history := drops.dropPlan(false, drops.listedBelow(4))
	plan.Auth = state.Pin()
	body := drops.bodyFormat2(plan)
	fixture.requireCommitted(fixture.reseed(&protocol.EvsReseedRequest{Statement: body.GetStatement(), Payload: body.GetPayload()}), 4)
	fixture.awaitStepEights()
	if !fixture.windowEntryAt(4).Drop() {
		t.Fatal("a re-seeded DROP's window entry lacks bit 5")
	}

	next := drops.plan()
	next.Auth = state.Pin()
	drops.create(next, "y")
	fixture.requireCommitted(fixture.push(next), 5)
	fixture.awaitStepEights()
	entry := drops.table().Drop(sidecar.Id(history.GetDropId()))
	if entry == nil || entry.State != DropStatePending || entry.Version != 4 || entry.NotBeforeMs != history.GetNotBeforeMs() {
		t.Fatalf("the table holds %+v, want the re-seeded drop pending at version 4", entry)
	}
	listed := drops.citingPlan("z", 2)
	listed.Auth = state.Pin()
	requireRefusal(t, fixture.post(fixture.token(fixture.check.signerId), fixture.bodyFormat2(listed)), 409, protocol.EvsRefusalCode_EVS_REFUSAL_DROPPED)
}

// The purge's check reads what a re-seeded version names as it reads a pushed one's, so a list that would delete a
// segment that version still names is caught.
func TestPurgeObserveReadsAReseededVersion(t *testing.T) {
	fixture := reseedFixtureOf(newPushFixture(t, nil))
	writers := []sidecar.Id{fixture.check.signerId, fixture.adminId}
	state := fixture.appendState(fixture.check.signingKey, writers, writers...)
	plan := fixture.kept()
	plan.Auth = state.Pin()
	fixture.create(plan, "x")
	fixture.requireCommitted(fixture.reseed(fixture.reseedBody(plan)), 1)
	fixture.awaitStepEights()
	check, _ := fixture.observeCheck()
	entries, err := check.entryVersionsAt(fixture.ctx, fixture.cluster, fixture.check.repoId, fixture.check.refId, fixture.windowEntryAt(1))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(plan.Changes) || !bytes.Equal(entries[0], plan.Changes[0].EntryVersion) {
		t.Fatalf("the check read %d entries of the re-seeded version, not %d", len(entries), len(plan.Changes))
	}
}
