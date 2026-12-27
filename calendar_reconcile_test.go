//go:build !ios_extension && !sidecar_http

// The person's answer to an uncertain calendar write (DESIGN-COMPUTE §23.9; MAILCAL-M13-07), on the component's stand
// (calendar_component_test.go): until they answer, a calendar tool's write to that event, or an addition with its
// title and start, answers reconcile_required; Applied records it done; Not applied sends it once more under the same
// precondition, once; an answer not confirmed, or to an event that is not uncertain, is refused; and what the tools
// answer of each event a use wrote, declined, refused or left uncertain. Synthetic values only.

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
	use, addition := testCalendarUncertainAddition(t, world, "ffffffffffffffff1111111111111111@uid.calendar.example")
	waits := func(uid string, title string, start time.Time) bool {
		t.Helper()
		required, err := world.component.ReconcileWaits(world.entry.RepoId).Required(&sidecar.CalendarReconcileWaiting{
			Uid: uid, Title: title, Start: start})
		if err != nil {
			t.Fatal(err)
		}
		return required
	}
	if !waits(addition.Event.Uid, "", time.Time{}) {
		t.Fatal("a write to the uncertain event")
	}
	if !waits("another@uid.calendar.example", "planning", addition.Event.Start) {
		t.Error("an addition with its title and start")
	}
	if !waits(addition.Event.Uid, addition.Event.Title, addition.Event.Start) {
		t.Error("the very addition again, before the person answered")
	}
	if waits("another@uid.calendar.example", "Another", addition.Event.Start) || waits("another@uid.calendar.example", "Planning", addition.Event.Start.Add(time.Hour)) {
		t.Error("an addition of another title, or at another start")
	}
	if _, err := world.component.Reconcile(context.Background(), &sidecar.CalendarReconcileArgs{ApprovalId: use.approvalId, Index: 0,
		Applied: true, Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	if waits(addition.Event.Uid, "", time.Time{}) {
		t.Error("still required after the answer")
	}
	// a write on another link, and one where no component reads, wait on nothing
	if required, err := world.component.ReconcileWaits(sidecar.NewId()).Required(&sidecar.CalendarReconcileWaiting{Uid: addition.Event.Uid}); err != nil || required {
		t.Errorf("another link's write: %v, %v", required, err)
	}
	var none *sidecar.CalendarReconcileWaits
	if required, err := none.Required(&sidecar.CalendarReconcileWaiting{Uid: addition.Event.Uid}); err != nil || required {
		t.Errorf("no component: %v, %v", required, err)
	}
}

// An event left sending holds back another write to it, and another addition with its title and start, but not the very
// addition that left it, whose retry settles it through the gate; and the person's answer to one whose read is due
// reads it first, taking the answer only where that leaves it uncertain.
func TestCalendarReconcileSending(t *testing.T) {
	world := newTestCalendarDispatch(t)
	addition := testCalendarAddition(world.stand, "ffffffffffffffff6666666666666666@uid.calendar.example", "Planning", 15, "bo@calendar.example")
	use := world.use(world.action(addition), []uint32{0}, world.stand.clock.Now().Add(time.Hour))
	world.stand.fake.FailNext(&computetest.FakeCalendarFailure{Method: "PUT", Status: 503})
	if _, err := world.dispatch(context.Background(), use); err != nil {
		t.Fatal(err)
	}
	waits := func(uid string, title string) bool {
		t.Helper()
		required, err := world.component.ReconcileWaits(world.entry.RepoId).Required(&sidecar.CalendarReconcileWaiting{
			Uid: uid, Title: title, Start: addition.Event.Start})
		if err != nil {
			t.Fatal(err)
		}
		return required
	}
	if !waits(addition.Event.Uid, "") || !waits("another@uid.calendar.example", "Planning") || waits(addition.Event.Uid, "Planning") {
		t.Error("what a sending event holds back")
	}
	answer := func() error {
		_, err := world.component.Reconcile(context.Background(), &sidecar.CalendarReconcileArgs{ApprovalId: use.approvalId, Index: 0,
			Applied: true, Confirmed: true})
		return err
	}
	if err := answer(); !errors.Is(err, sidecar.ErrCalendarReconcileNotUncertain) || world.receipts(use)[0].State != sidecar.CalendarReceiptSending {
		t.Fatalf("an answer before its read is due: %v", err)
	}
	world.stand.clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	if err := answer(); err != nil || world.receipts(use)[0].State != sidecar.CalendarReceiptDone ||
		world.receipts(use)[0].Answer != sidecar.CalendarReceiptAnswerApplied {
		t.Fatalf("an answer once due: %v, %+v", err, world.receipts(use)[0])
	}

	// one a read settles takes no answer
	settled := testCalendarAddition(world.stand, "ffffffffffffffff7777777777777777@uid.calendar.example", "Review", 16)
	use = world.use(world.action(settled), []uint32{0}, world.stand.clock.Now().Add(time.Hour))
	stop := world.stand.fake.StopAfterApplying(&computetest.FakeCalendarStopMatch{Uid: settled.Event.Uid})
	stop.Drop()
	if _, err := world.dispatch(context.Background(), use); err != nil {
		t.Fatal(err)
	}
	world.stand.clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	if err := answer(); !errors.Is(err, sidecar.ErrCalendarReconcileNotUncertain) || world.receipts(use)[0].State != sidecar.CalendarReceiptDone ||
		world.receipts(use)[0].Answer != "" {
		t.Errorf("an answer to one a read settles: %v, %+v", err, world.receipts(use)[0])
	}
}

// Applied records the event done, its answer kept, nothing sent; the use then reads done.
func TestCalendarReconcileApplied(t *testing.T) {
	world := newTestCalendarDispatch(t)
	use, _ := testCalendarUncertainAddition(t, world, "ffffffffffffffff2222222222222222@uid.calendar.example")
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
	use, addition := testCalendarUncertainAddition(t, world, "ffffffffffffffff3333333333333333@uid.calendar.example")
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
	stored := world.action(testCalendarAddition(world.stand, "ffffffffffffffff4444444444444444@uid.calendar.example", "Lunch", 12),
		testCalendarAddition(world.stand, "ffffffffffffffff5555555555555555@uid.calendar.example", "Dinner", 19))
	use := world.use(stored, []uint32{0, 1}, world.stand.clock.Now().Add(time.Hour))
	for range 3 {
		if outcome, err := world.dispatch(context.Background(), use); err != nil || outcome.State != sidecar.ApprovalOutcomeDone {
			t.Fatalf("a dispatch: %+v, %v", outcome, err)
		}
	}
	applied := world.applied()
	if applied["ffffffffffffffff4444444444444444@uid.calendar.example"] != 1 || applied["ffffffffffffffff5555555555555555@uid.calendar.example"] != 1 {
		t.Errorf("applied %v", applied)
	}
}

// The calendar tools over the world's links and component, each action's gate a use of it that selects selected, the
// effect run under its spend as the real gate runs an approved one; before runs as the gate reserves the use.
func (self *testCalendarDispatch) write(tool string, args string, selected []uint32, before func()) *sidecar.CalendarWriteResult {
	self.t.Helper()
	tools, err := sidecar.NewCalendarTools(&sidecar.CalendarToolsArgs{
		Links:     func() (sidecar.CalendarToolLinks, error) { return self.links, nil },
		Transport: func() (*sidecar.CalendarTransport, error) { return self.stand.transport, nil },
		Policy:    func(context.Context) (*sidecar.ComputeRoutePolicy, error) { return self.stand.policy, nil },
		Clock:     self.stand.clock,
		Component: func() (*sidecar.CalendarComponent, error) { return self.component, nil },
	})
	if err != nil {
		self.t.Fatal(err)
	}
	env := self.stand.env(&testCalendarRun{}, true)
	env.Authorize = func(ctx context.Context, request *sidecar.HarnessAuthorizeRequest) (*sidecar.SidecarOutcome, error) {
		use := self.use(request.Action, selected, self.stand.clock.Now().Add(time.Hour))
		if before != nil {
			before()
		}
		ref, err := request.Effect.Run(sidecar.WithApprovalSpendForTest(ctx, use.spend), use.key)
		switch {
		case err == nil:
			return &sidecar.SidecarOutcome{State: sidecar.ApprovalOutcomeDone, EffectRef: ref}, nil
		case errors.Is(err, sidecar.ErrSidecarEffectNotDone):
			return &sidecar.SidecarOutcome{State: sidecar.ApprovalOutcomeNotDone, Err: err}, nil
		}
		return &sidecar.SidecarOutcome{State: sidecar.ApprovalOutcomeUncertain, Err: err}, nil
	}
	// past the device's calls a second
	self.stand.clock.Advance(sidecar.DefaultCalendarSettings().DeviceCallWindow)
	result, err := tools.Write(context.Background(), env, tool, []byte(args))
	if err != nil {
		self.t.Fatal(err)
	}
	return testCalendarAnswers(self.t, result)
}

// What calendar_add's, calendar_update's and calendar_delete's answers say of each event: written where the use wrote
// it, declined where the decision left it out, destination_changed for every one where the link was repointed as it
// was spent, and reconcile_required for an addition with an uncertain one's title and start.
func TestCalendarToolAnswersPerEvent(t *testing.T) {
	world := newTestCalendarDispatch(t)
	at := func(hour int) string {
		return testCalendarEvent(world.stand, "", "", hour).Start.Format("2006-01-02T15:04:05-07:00")
	}
	result := world.write(sidecar.CalendarToolAdd, `{"events":[{"title":"Lunch","start":"`+at(12)+`"},{"title":"Dinner","start":"`+at(19)+`"}]}`, []uint32{1}, nil)
	if result.Events[0].State != sidecar.CalendarStateDeclined || result.Events[0].Code != sidecar.CalendarCodeDeclined ||
		result.Events[1].State != sidecar.CalendarStateAdded || world.applied()[result.Events[1].Uid] != 1 || world.applied()[result.Events[0].Uid] != 0 {
		t.Fatalf("an addition of two, one selected: %+v, %+v", result.Events[0], result.Events[1])
	}
	dinner := result.Events[1].Uid
	result = world.write(sidecar.CalendarToolUpdate, `{"changes":[{"uid":"`+dinner+`","fields":{"title":"Late dinner"}}]}`, []uint32{0}, nil)
	if result.Events[0].State != sidecar.CalendarStateUpdated {
		t.Fatalf("a change: %+v", result.Events[0])
	}
	if read, err := world.client.Get(context.Background(), dinner); err != nil || read.Title != "Late dinner" {
		t.Errorf("the event after: %+v, %v", read, err)
	}

	// the link repointed as the use is spent: nothing written, each event told so
	linked := world.links.entries[0].Link
	applied := len(world.applied())
	result = world.write(sidecar.CalendarToolAdd, `{"events":[{"title":"Gym","start":"`+at(7)+`"},{"title":"Yoga","start":"`+at(8)+`"}]}`, []uint32{0, 1}, func() {
		moved := world.stand.caldavLink("shared")
		moved.Writable = true
		world.links.entries[0].Link = moved
	})
	for _, event := range result.Events {
		if event.State != sidecar.CalendarStateFailed || event.Code != sidecar.CalendarCodeDestinationChanged {
			t.Errorf("a repointed link: %+v", event)
		}
	}
	if len(world.applied()) != applied {
		t.Errorf("a write to a repointed link's calendar")
	}
	world.links.entries[0].Link = linked

	result = world.write(sidecar.CalendarToolDelete, `{"items":[{"uid":"`+dinner+`"}]}`, []uint32{0}, nil)
	if result.Events[0].State != sidecar.CalendarStateDeleted {
		t.Fatalf("a removal: %+v", result.Events[0])
	}

	// an event a read cannot settle, then the same addition from another call
	use, addition := testCalendarUncertainAddition(t, world, "mmmmmmmmmmmmmmmm1111111111111111@uid.calendar.example")
	again := `{"events":[{"title":"planning","start":"` + addition.Event.Start.Format("2006-01-02T15:04:05-07:00") + `"}]}`
	result = world.write(sidecar.CalendarToolAdd, again, []uint32{0}, nil)
	if result.Events[0].State != sidecar.CalendarStateFailed || result.Events[0].Code != sidecar.CalendarCodeReconcileRequired {
		t.Fatalf("an addition before the person answered: %+v", result.Events[0])
	}
	if _, err := world.component.Reconcile(context.Background(), &sidecar.CalendarReconcileArgs{ApprovalId: use.approvalId, Index: 0,
		Applied: true, Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	if result = world.write(sidecar.CalendarToolAdd, again, []uint32{0}, nil); result.Events[0].State != sidecar.CalendarStateAdded {
		t.Errorf("an addition after the person answered: %+v", result.Events[0])
	}
}
