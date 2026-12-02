//go:build !ios_extension && !sidecar_http

// The person's answer to an uncertain calendar write (DESIGN-COMPUTE §23.9; MAILCAL-M13-07), on the component's stand
// (calendar_component_test.go): until they answer, a calendar tool's write to that event, or an addition with its
// title and start, answers reconcile_required; Applied records it done; Not applied sends it once more under the same
// precondition, once; an answer not confirmed, or to an event that is not uncertain, is refused. Synthetic values only.

package sidecar_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// An addition with attendees whose answer was lost and whose read found nothing: uncertain.
func testCalendarUncertainAddition(t *testing.T, world *testCalendarDispatch, uid string) (*testCalendarUse, *sidecar.CalendarActionEvent) {
	t.Helper()
	addition := testCalendarAddition(world.stand, uid, "Planning", 15, "bo@calendar.example")
	use := world.use(world.action(addition), []uint32{0}, world.stand.clock.Now().Add(time.Hour))
	// the provider takes nothing, and the answer is lost: a request that never applied, read later as absent
	world.stand.fake.FailNext(&computetest.FakeCalendarFailure{Method: "PUT", Status: 503})
	if _, err := world.dispatch(context.Background(), use); err != nil {
		t.Fatal(err)
	}
	world.stand.clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	if _, err := world.dispatch(context.Background(), use); err != nil {
		t.Fatal(err)
	}
	if receipt := world.receipts(use)[0]; receipt.State != sidecar.CalendarReceiptUncertain {
		t.Fatalf("the receipt: %+v", receipt)
	}
	return use, addition
}

// An uncertain event holds back a write to it, and an addition with its title and start on that calendar, until the
// person answers.
func TestCalendarReconcileRequiredUntilAnswered(t *testing.T) {
	world := newTestCalendarDispatch(t)
	use, addition := testCalendarUncertainAddition(t, world, "ffffffffffffffff1111111111111111@ur.io")
	required, err := world.component.ReconcileRequired(context.Background(), world.entry.RepoId, addition.Event.Uid, "", time.Time{})
	if err != nil || !required {
		t.Fatalf("a write to the uncertain event: %v, %v", required, err)
	}
	if required, _ := world.component.ReconcileRequired(context.Background(), world.entry.RepoId, "", "planning", addition.Event.Start); !required {
		t.Error("an addition with its title and start")
	}
	if required, _ := world.component.ReconcileRequired(context.Background(), world.entry.RepoId, "", "Another", addition.Event.Start); required {
		t.Error("an addition of another title")
	}
	if _, err := world.component.Reconcile(context.Background(), &sidecar.CalendarReconcileArgs{ApprovalId: use.approvalId, Index: 0,
		Applied: true, Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	if required, _ := world.component.ReconcileRequired(context.Background(), world.entry.RepoId, addition.Event.Uid, "", time.Time{}); required {
		t.Error("still required after the answer")
	}
}

// Applied records the event done, its answer kept, nothing sent; the use then reads done.
func TestCalendarReconcileApplied(t *testing.T) {
	world := newTestCalendarDispatch(t)
	use, _ := testCalendarUncertainAddition(t, world, "ffffffffffffffff2222222222222222@ur.io")
	writes := len(world.stand.fake.Writes())
	answer, err := world.component.Reconcile(context.Background(), &sidecar.CalendarReconcileArgs{ApprovalId: use.approvalId, Index: 0,
		Applied: true, Confirmed: true})
	if err != nil || answer.State != string(sidecar.CalendarReceiptDone) {
		t.Fatalf("the answer: %+v, %v", answer, err)
	}
	receipt := world.receipts(use)[0]
	if receipt.State != sidecar.CalendarReceiptDone || receipt.Answer != sidecar.CalendarReceiptAnswerApplied || len(world.stand.fake.Writes()) != writes {
		t.Fatalf("the receipt %+v, %d writes", receipt, len(world.stand.fake.Writes())-writes)
	}
	if outcome, err := world.dispatch(context.Background(), use); err != nil || outcome.State != sidecar.ApprovalOutcomeDone {
		t.Errorf("the use after: %+v, %v", outcome, err)
	}
}

// Not applied sends the event once more, under If-None-Match: *, after the recheck; a second answer finds nothing
// uncertain; an unconfirmed answer is refused.
func TestCalendarReconcileNotAppliedSendsOnce(t *testing.T) {
	world := newTestCalendarDispatch(t)
	use, addition := testCalendarUncertainAddition(t, world, "ffffffffffffffff3333333333333333@ur.io")
	if _, err := world.component.Reconcile(context.Background(), &sidecar.CalendarReconcileArgs{ApprovalId: use.approvalId, Index: 0}); !errors.Is(err, sidecar.ErrCalendarReconcileUnconfirmed) {
		t.Fatalf("an unconfirmed answer: %v", err)
	}
	answer, err := world.component.Reconcile(context.Background(), &sidecar.CalendarReconcileArgs{ApprovalId: use.approvalId, Index: 0,
		Confirmed: true})
	if err != nil || answer.State != string(sidecar.CalendarReceiptDone) {
		t.Fatalf("the answer: %+v, %v", answer, err)
	}
	if world.applied()[addition.Event.Uid] != 1 {
		t.Errorf("applied %v", world.applied())
	}
	for _, write := range world.stand.fake.Writes() {
		if write.Uid == addition.Event.Uid && write.Applied && write.IfNoneMatch != "*" {
			t.Errorf("the send went without If-None-Match: %+v", write)
		}
	}
	if _, err := world.component.Reconcile(context.Background(), &sidecar.CalendarReconcileArgs{ApprovalId: use.approvalId, Index: 0,
		Confirmed: true}); !errors.Is(err, sidecar.ErrCalendarReconcileNotUncertain) {
		t.Errorf("a second answer: %v", err)
	}
}

// A retry of a done use runs its dispatch again and writes nothing twice.
func TestCalendarRetryWritesNothingTwice(t *testing.T) {
	world := newTestCalendarDispatch(t)
	stored := world.action(testCalendarAddition(world.stand, "ffffffffffffffff4444444444444444@ur.io", "Lunch", 12),
		testCalendarAddition(world.stand, "ffffffffffffffff5555555555555555@ur.io", "Dinner", 19))
	use := world.use(stored, []uint32{0, 1}, world.stand.clock.Now().Add(time.Hour))
	for range 3 {
		if outcome, err := world.dispatch(context.Background(), use); err != nil || outcome.State != sidecar.ApprovalOutcomeDone {
			t.Fatalf("a dispatch: %+v, %v", outcome, err)
		}
	}
	applied := world.applied()
	if applied["ffffffffffffffff4444444444444444@ur.io"] != 1 || applied["ffffffffffffffff5555555555555555@ur.io"] != 1 {
		t.Errorf("applied %v", applied)
	}
}
