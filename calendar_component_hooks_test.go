//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The calendar component's barriers (DESIGN-COMPUTE §23.9; MAILCAL-M13-07): a first request that applies late, between
// the read that settles its lost answer and what that read sends again, held there by calendar.dispatch.request.before:
// the event is read once more and settled by what it holds, never called a conflict in which nothing was written, and
// no event is written or removed twice.

package sidecar_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// Runs a dispatch of use, late run once as its first request leaves.
func (self *testCalendarDispatch) dispatchWithLate(use *testCalendarUse, late func()) (*sidecar.SidecarOutcome, error) {
	self.t.Helper()
	once := sync.Once{}
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		if name == "calendar.dispatch.request.before" {
			once.Do(late)
		}
	}})
	defer sidecar.SetTestHooks(nil)
	return self.dispatch(context.Background(), use)
}

// A use of stored left sending, its first request answered 503 and never seen to apply, its read now due.
func (self *testCalendarDispatch) lost(stored *sidecar.StoredCanonicalAction, method string) *testCalendarUse {
	self.t.Helper()
	use := self.use(stored, []uint32{0}, self.stand.clock.Now().Add(time.Hour))
	self.stand.fake.FailNext(&computetest.FakeCalendarFailure{Method: method, Status: 503})
	if _, err := self.dispatch(context.Background(), use); err != nil {
		self.t.Fatal(err)
	}
	if receipt := self.receipts(use)[0]; receipt == nil || receipt.State != sidecar.CalendarReceiptSending {
		self.t.Fatalf("the receipt after the lost answer: %+v", receipt)
	}
	self.stand.clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	return use
}

// An addition whose first request applies late is done, not a conflict; a change whose first request applies late is
// done, and one another hand moved meanwhile is uncertain; a removal whose first request applies late is uncertain,
// with nothing left to send.
func TestCalendarSettleLateFirstRequest(t *testing.T) {
	world := newTestCalendarDispatch(t)
	ctx := context.Background()

	addition := testCalendarAddition(world.stand, "llllllllllllllll1111111111111111@uid.calendar.example", "Lunch", 12)
	use := world.lost(world.action(addition), "PUT")
	outcome, err := world.dispatchWithLate(use, func() {
		if _, err := world.client.Add(ctx, addition.Event, nil); err != nil {
			t.Error(err)
		}
	})
	if err != nil || outcome.State != sidecar.ApprovalOutcomeDone || world.receipts(use)[0].State != sidecar.CalendarReceiptDone ||
		world.applied()[addition.Event.Uid] != 1 {
		t.Fatalf("an addition applied late: %+v, %v, %+v", outcome, err, world.receipts(use)[0])
	}

	standing, written := world.standing("llllllllllllllll2222222222222222@uid.calendar.example", "Review", 14)
	change := world.change(standing, written, "Review, moved")
	use = world.lost(world.action(change), "PUT")
	outcome, err = world.dispatchWithLate(use, func() {
		if _, err := world.client.Update(ctx, change.Event, change.Expected, nil); err != nil {
			t.Error(err)
		}
	})
	if err != nil || outcome.State != sidecar.ApprovalOutcomeDone || world.receipts(use)[0].State != sidecar.CalendarReceiptDone {
		t.Fatalf("a change applied late: %+v, %v, %+v", outcome, err, world.receipts(use)[0])
	}

	standing, written = world.standing("llllllllllllllll3333333333333333@uid.calendar.example", "Demo", 15)
	change = world.change(standing, written, "Demo, moved")
	use = world.lost(world.action(change), "PUT")
	outcome, err = world.dispatchWithLate(use, func() {
		other := *change.Event
		other.Title = "Another hand's title"
		if _, err := world.client.Update(ctx, &other, change.Expected, nil); err != nil {
			t.Error(err)
		}
	})
	if err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain || world.receipts(use)[0].State != sidecar.CalendarReceiptUncertain {
		t.Fatalf("a change another hand moved: %+v, %v, %+v", outcome, err, world.receipts(use)[0])
	}

	standing, written = world.standing("llllllllllllllll4444444444444444@uid.calendar.example", "Retro", 16)
	read, err := world.client.Get(ctx, standing.Uid)
	if err != nil {
		t.Fatal(err)
	}
	use = world.lost(world.action(&sidecar.CalendarActionEvent{Operation: 3, Event: read, Expected: written.Revision}), "DELETE")
	outcome, err = world.dispatchWithLate(use, func() {
		if err := world.client.Delete(ctx, read, written.Revision, nil); err != nil {
			t.Error(err)
		}
	})
	if err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain || world.receipts(use)[0].State != sidecar.CalendarReceiptUncertain {
		t.Fatalf("a removal applied late: %+v, %v, %+v", outcome, err, world.receipts(use)[0])
	}
	deletes := 0
	for _, write := range world.stand.fake.Writes() {
		if write.Method == "DELETE" && write.Applied {
			deletes += 1
		}
	}
	if deletes != 1 {
		t.Errorf("%d removals applied", deletes)
	}
}
