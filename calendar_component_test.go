//go:build !ios_extension && !sidecar_http

// The calendar component (DESIGN-COMPUTE §23.9; MAILCAL-M13-07), on computetest.FakeCalendarServer through the
// transport's stand (calendar_http_test.go), an approval ledger on a fake store and a use's spend as the gate passes
// one: the recheck writing nothing where the link was repointed or the calendar shared after approval (R2-03's
// acceptance); each receipt fsynced before its request; a recovery after a lost answer settling the event by a read,
// sending the selected rest once and never an event the decision left out; an organizer's removal with attendees left
// uncertain, nothing sent again; an unsent event sent within the use's expiry and not after; and a retry writing
// nothing twice. Synthetic values only.

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A component on the stand, alice's personal calendar linked, and the ledger its receipts are rows of.
type testCalendarDispatch struct {
	t         *testing.T
	stand     *testCalendarStand
	links     *testCalendarToolLinks
	entry     *sidecar.CalendarLinkEntry
	ledger    *sidecar.ApprovalLedger
	component *sidecar.CalendarComponent
	// a client of the calendar, for the test's own reads and setup writes
	client sidecar.CalendarClient
}

// The stand, alice's personal calendar linked, a ledger on a fake store and the component over them.
func newTestCalendarDispatch(t *testing.T) *testCalendarDispatch {
	t.Helper()
	stand := newTestCalendarStand(t)
	links := &testCalendarToolLinks{secrets: map[sidecar.Id]string{}}
	links.add(stand.caldavLink("personal"), testCalendarPassword)
	ledger, err := sidecar.NewApprovalLedger(sidecartest.NewFakeStore().Root(), sidecar.DefaultSidecarSettings().Mcp, stand.clock)
	if err != nil {
		t.Fatal(err)
	}
	component, err := sidecar.NewCalendarComponent(&sidecar.CalendarComponentArgs{
		Links:     func() (sidecar.CalendarToolLinks, error) { return links, nil },
		Transport: func() (*sidecar.CalendarTransport, error) { return stand.transport, nil },
		Ledger:    func() (*sidecar.ApprovalLedger, error) { return ledger, nil },
		Clock:     stand.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, client := stand.client(stand.newTransport(), stand.open(stand.caldavLink("personal"), testCalendarPassword))
	return &testCalendarDispatch{t: t, stand: stand, links: links, entry: links.entries[0], ledger: ledger, component: component,
		client: client}
}

// The calendar's audience as the provider reports it now.
func (self *testCalendarDispatch) audience() *sidecar.CalendarAudience {
	self.t.Helper()
	audience, err := self.client.Audience(context.Background())
	if err != nil {
		self.t.Fatal(err)
	}
	return audience
}

// Kind 25's action for events on the stand's link, as the tools build it.
func (self *testCalendarDispatch) action(events ...*sidecar.CalendarActionEvent) *sidecar.StoredCanonicalAction {
	self.t.Helper()
	stored, err := sidecar.CalendarWriteAction(&sidecar.CalendarWriteActionArgs{Link: self.entry.Link, RepoId: self.entry.RepoId,
		Calendar: "Personal", Audience: self.audience(), Events: events})
	if err != nil {
		self.t.Fatal(err)
	}
	return stored
}

// One use of stored's approval: its id, its key, and the spend a decision selecting selected gives it, which expires
// at notAfter.
type testCalendarUse struct {
	approvalId sidecar.Id
	key        []byte
	spend      *sidecar.ApprovalSpend
	stored     *sidecar.StoredCanonicalAction
}

// A use of stored, its decision selecting selected and expiring at notAfter, kept and reserved in the ledger.
func (self *testCalendarDispatch) use(stored *sidecar.StoredCanonicalAction, selected []uint32, notAfter time.Time) *testCalendarUse {
	self.t.Helper()
	approvalId := sidecar.NewId()
	actionId := stored.ActionId(approvalId)
	key := sidecar.ApprovalEffectKey(approvalId, actionId)
	payload := stored.PayloadSha256()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.ApprovalDecision{
		ApprovalId: approvalId.Bytes(), RequestSha256: bytes.Repeat([]byte{0x11}, 32), PayloadSha256: payload[:],
		Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), Uses: 1, NotAfterMillis: notAfter.UnixMilli(),
		ApproverMemberId: sidecar.NewId().Bytes(), Channel: uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE),
		RequesterSidecarId: sidecar.NewId().Bytes(), AuthPin: &bridge.AuthPin{Version: 1, Chain: bytes.Repeat([]byte{0x12}, 32)},
		Version: 2, Selected: selected,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	signed, err := proto.Marshal(&bridge.Signed{Body: body, KeyId: []byte("key"), Signature: []byte("signature"),
		Type: uint32(bridge.SignedType_SIGNED_APPROVAL_DECISION)})
	if err != nil {
		self.t.Fatal(err)
	}
	// the ledger as the gate leaves it before the effect: the decision kept and the use reserved
	if err := self.ledger.Append(approvalId, &sidecar.ApprovalDecisionRow{Decision: signed}); err != nil {
		self.t.Fatal(err)
	}
	hold := self.ledger.Hold(approvalId)
	defer hold.Release()
	if _, _, err := hold.ReserveUse(stored.Bytes, actionId[:], payload[:], key[:], 1); err != nil {
		self.t.Fatal(err)
	}
	return &testCalendarUse{approvalId: approvalId, key: key[:], stored: stored,
		spend: &sidecar.ApprovalSpend{ApprovalId: approvalId, Decisions: [][]byte{signed}, Action: stored.Bytes}}
}

// The use's dispatch, as the gate's Lookup runs it, under ctx.
func (self *testCalendarDispatch) dispatch(ctx context.Context, use *testCalendarUse) (*sidecar.SidecarOutcome, error) {
	return self.component.Lookup(sidecar.WithApprovalSpendForTest(ctx, use.spend), use.stored.Bytes, use.key)
}

// The use's latest receipts.
func (self *testCalendarDispatch) receipts(use *testCalendarUse) map[uint32]*sidecar.CalendarReceipt {
	self.t.Helper()
	state, err := self.ledger.State(use.approvalId)
	if err != nil {
		self.t.Fatal(err)
	}
	actionId := use.stored.ActionId(use.approvalId)
	receipts, err := sidecar.CalendarReceiptsOf(state, actionId[:])
	if err != nil {
		self.t.Fatal(err)
	}
	return receipts
}

// The writes the fake took that changed the calendar, per uid.
func (self *testCalendarDispatch) applied() map[string]int {
	applied := map[string]int{}
	for _, write := range self.stand.fake.Writes() {
		if write.Applied {
			applied[write.Uid] += 1
		}
	}
	return applied
}

// An addition of title at hour, with attendees.
func testCalendarAddition(stand *testCalendarStand, uid string, title string, hour int, attendees ...string) *sidecar.CalendarActionEvent {
	event := testCalendarEvent(stand, uid, title, hour)
	for _, attendee := range attendees {
		event.Attendees = append(event.Attendees, &sidecar.CalendarAttendee{Address: attendee})
	}
	return &sidecar.CalendarActionEvent{Operation: 1, Event: event}
}

// A change of standing's title to title, at the revision written.
func (self *testCalendarDispatch) change(standing *sidecar.CalendarEvent, written *sidecar.CalendarWritten, title string) *sidecar.CalendarActionEvent {
	self.t.Helper()
	read, err := self.client.Get(context.Background(), standing.Uid)
	if err != nil {
		self.t.Fatal(err)
	}
	after := *read
	after.Title = title
	return &sidecar.CalendarActionEvent{Operation: 2, Event: &after, Before: read, Expected: read.Revision}
}

// An event added to the calendar ahead of a test, and what the add left.
func (self *testCalendarDispatch) standing(uid string, title string, hour int, attendees ...string) (*sidecar.CalendarEvent, *sidecar.CalendarWritten) {
	self.t.Helper()
	event := testCalendarAddition(self.stand, uid, title, hour, attendees...).Event
	written, err := self.client.Add(context.Background(), event, nil)
	if err != nil {
		self.t.Fatal(err)
	}
	return event, written
}

// R2-03: the link repointed at a second calendar with the same host and label after approval: the dispatch writes
// nothing, each event not_done with destination_changed, and the use is not done.
func TestCalendarDispatchDestinationChanged(t *testing.T) {
	world := newTestCalendarDispatch(t)
	stored := world.action(testCalendarAddition(world.stand, "aaaaaaaaaaaaaaaa1111111111111111@ur.io", "Lunch", 12))
	use := world.use(stored, []uint32{0}, world.stand.clock.Now().Add(time.Hour))
	// the same label and host, another calendar: the link's target moves
	moved := world.stand.caldavLink("shared")
	moved.Writable = true
	world.links.entries[0].Link = moved
	outcome, err := world.dispatch(context.Background(), use)
	if err != nil {
		t.Fatal(err)
	}
	receipt := world.receipts(use)[0]
	if outcome.State != sidecar.ApprovalOutcomeNotDone || receipt == nil || receipt.State != sidecar.CalendarReceiptNotDone ||
		receipt.Code != sidecar.CalendarCodeDestinationChanged {
		t.Fatalf("outcome %+v, receipt %+v", outcome, receipt)
	}
	if len(world.stand.fake.Writes()) != 0 {
		t.Errorf("%d writes reached the provider", len(world.stand.fake.Writes()))
	}
}

// The calendar shared after approval: its audience is not field 52's, so nothing is written.
func TestCalendarDispatchAudienceChanged(t *testing.T) {
	world := newTestCalendarDispatch(t)
	stored := world.action(testCalendarAddition(world.stand, "aaaaaaaaaaaaaaaa2222222222222222@ur.io", "Lunch", 12))
	use := world.use(stored, []uint32{0}, world.stand.clock.Now().Add(time.Hour))
	if err := world.stand.fake.SetSharing(testCalendarUser, "personal", &computetest.FakeCalendarSharing{
		Dialect: computetest.FakeCalendarSharingNextcloud,
		Sharees: []*computetest.FakeCalendarSharee{{Href: "mailto:bo@calendar.example", Accepted: true}}}); err != nil {
		t.Fatal(err)
	}
	outcome, err := world.dispatch(context.Background(), use)
	if err != nil {
		t.Fatal(err)
	}
	if outcome.State != sidecar.ApprovalOutcomeNotDone || world.receipts(use)[0].Code != sidecar.CalendarCodeDestinationChanged ||
		len(world.stand.fake.Writes()) != 0 {
		t.Fatalf("outcome %+v, %d writes", outcome, len(world.stand.fake.Writes()))
	}
}

// Each event's receipt is in the ledger, sending, before its request reaches the provider, and its result after.
func TestCalendarReceiptBeforeRequest(t *testing.T) {
	world := newTestCalendarDispatch(t)
	uid := "aaaaaaaaaaaaaaaa3333333333333333@ur.io"
	stored := world.action(testCalendarAddition(world.stand, uid, "Lunch", 12))
	use := world.use(stored, []uint32{0}, world.stand.clock.Now().Add(time.Hour))
	stop := world.stand.fake.StopAfterApplying(&computetest.FakeCalendarStopMatch{Uid: uid})
	done := make(chan error, 1)
	go func() {
		_, err := world.dispatch(context.Background(), use)
		done <- err
	}()
	<-stop.Reached()
	if receipt := world.receipts(use)[0]; receipt == nil || receipt.State != sidecar.CalendarReceiptSending || receipt.Uid != uid {
		t.Errorf("the receipt as the request arrived: %+v", receipt)
	}
	stop.Release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if receipt := world.receipts(use)[0]; receipt.State != sidecar.CalendarReceiptDone || receipt.Revision == "" || receipt.Ref == "" {
		t.Errorf("the receipt after: %+v", receipt)
	}
}

// R2-03's recovery: a three-event update with events 0 and 2 selected, the provider applying event 0 and its answer
// lost: the dispatch leaves 0 sending and stops; after the request's time a recovery reads 0 as applied, sends 2 once,
// and never touches 1; a retry then writes nothing twice.
func TestCalendarRecoverSelectedIndexes(t *testing.T) {
	world := newTestCalendarDispatch(t)
	events := []*sidecar.CalendarActionEvent{}
	uids := []string{}
	for i, title := range []string{"One", "Two", "Three"} {
		uid := "bbbbbbbbbbbbbbbb000000000000000" + string(rune('0'+i)) + "@uid.calendar.example"
		standing, written := world.standing(uid, title, 9+i)
		events = append(events, world.change(standing, written, title+" moved"))
		uids = append(uids, uid)
	}
	stored := world.action(events...)
	use := world.use(stored, []uint32{0, 2}, world.stand.clock.Now().Add(time.Hour))
	before := world.applied()
	stop := world.stand.fake.StopAfterApplying(&computetest.FakeCalendarStopMatch{Uid: uids[0]})
	stop.Drop()
	outcome, err := world.dispatch(context.Background(), use)
	if err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain {
		t.Fatalf("the first dispatch: %+v, %v", outcome, err)
	}
	receipts := world.receipts(use)
	if receipts[0].State != sidecar.CalendarReceiptSending || receipts[1] != nil || receipts[2] != nil {
		t.Fatalf("the receipts after the lost answer: %+v", receipts)
	}
	// too soon to read it as lost: nothing more happens
	if outcome, err := world.dispatch(context.Background(), use); err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain ||
		world.receipts(use)[0].State != sidecar.CalendarReceiptSending {
		t.Fatalf("an early recovery: %+v, %v", outcome, err)
	}
	world.stand.clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	outcome, err = world.dispatch(context.Background(), use)
	if err != nil || outcome.State != sidecar.ApprovalOutcomeDone {
		t.Fatalf("the recovery: %+v, %v", outcome, err)
	}
	receipts = world.receipts(use)
	if receipts[0].State != sidecar.CalendarReceiptDone || receipts[2].State != sidecar.CalendarReceiptDone || receipts[1] != nil {
		t.Fatalf("the receipts after recovery: %+v", receipts)
	}
	applied := world.applied()
	if applied[uids[0]]-before[uids[0]] != 1 || applied[uids[2]]-before[uids[2]] != 1 || applied[uids[1]] != before[uids[1]] {
		t.Errorf("applied %v, before %v", applied, before)
	}
	answers := &sidecar.CalendarWriteAnswers{}
	if err := json.Unmarshal(outcome.EffectRef, answers); err != nil || answers.Events[1].State != "declined" ||
		answers.Events[0].State != "done" || answers.Events[2].State != "done" {
		t.Errorf("the answers %s: %v", outcome.EffectRef, err)
	}
	// a retry finds every event final and writes nothing
	writes := len(world.stand.fake.Writes())
	if outcome, err := world.dispatch(context.Background(), use); err != nil || outcome.State != sidecar.ApprovalOutcomeDone ||
		len(world.stand.fake.Writes()) != writes {
		t.Errorf("a retry: %+v, %v, %d writes", outcome, err, len(world.stand.fake.Writes())-writes)
	}
}

// An organizer's removal of an event with attendees whose answer was lost: the read finds it gone, so it is uncertain,
// nothing is sent again and no attendee is mailed twice.
func TestCalendarRecoverOrganizerRemovalWithAttendees(t *testing.T) {
	world := newTestCalendarDispatch(t)
	uid := "cccccccccccccccc4444444444444444@uid.calendar.example"
	standing, written := world.standing(uid, "Review", 10, "bo@calendar.example")
	read, err := world.client.Get(context.Background(), standing.Uid)
	if err != nil {
		t.Fatal(err)
	}
	stored := world.action(&sidecar.CalendarActionEvent{Operation: 3, Event: read, Expected: written.Revision,
		OwnAddresses: []string{testCalendarUser + "@calendar.example"}})
	use := world.use(stored, []uint32{0}, world.stand.clock.Now().Add(time.Hour))
	stop := world.stand.fake.StopAfterApplying(&computetest.FakeCalendarStopMatch{Uid: uid, Method: "DELETE"})
	stop.Drop()
	if outcome, err := world.dispatch(context.Background(), use); err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain {
		t.Fatalf("the dispatch: %+v, %v", outcome, err)
	}
	world.stand.clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	outcome, err := world.dispatch(context.Background(), use)
	if err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain || world.receipts(use)[0].State != sidecar.CalendarReceiptUncertain {
		t.Fatalf("the recovery: %+v, %v", outcome, err)
	}
	deletes := 0
	for _, write := range world.stand.fake.Writes() {
		if write.Method == "DELETE" {
			deletes += 1
		}
	}
	cancellations := 0
	for _, notice := range world.stand.fake.Notices() {
		if notice.To == "bo@calendar.example" && notice.Method == computetest.FakeCalendarNoticeCancel {
			cancellations += 1
		}
	}
	if deletes != 1 || 1 < cancellations {
		t.Errorf("%d deletes, %d cancellations", deletes, cancellations)
	}
	// another dispatch sends nothing more
	if _, err := world.dispatch(context.Background(), use); err != nil || len(world.stand.fake.Writes()) != deletes+1 {
		t.Errorf("a later dispatch: %v", err)
	}
}

// An event with no receipt goes on a recovery within the use's expiry; past it, it is never sent.
func TestCalendarLookupUnsentIndexWithinExpiry(t *testing.T) {
	world := newTestCalendarDispatch(t)
	first := testCalendarAddition(world.stand, "dddddddddddddddd5555555555555555@ur.io", "One", 9)
	second := testCalendarAddition(world.stand, "dddddddddddddddd6666666666666666@ur.io", "Two", 10)
	stored := world.action(first, second)
	notAfter := world.stand.clock.Now().Add(time.Minute)
	use := world.use(stored, []uint32{0, 1}, notAfter)
	stop := world.stand.fake.StopAfterApplying(&computetest.FakeCalendarStopMatch{Uid: first.Event.Uid})
	stop.Drop()
	if _, err := world.dispatch(context.Background(), use); err != nil {
		t.Fatal(err)
	}
	world.stand.clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	if outcome, err := world.dispatch(context.Background(), use); err != nil || outcome.State != sidecar.ApprovalOutcomeDone {
		t.Fatalf("a recovery within the expiry: %+v, %v", outcome, err)
	}
	if world.receipts(use)[1].State != sidecar.CalendarReceiptDone {
		t.Errorf("the unsent event: %+v", world.receipts(use)[1])
	}

	// past the expiry an event never sent is not sent
	third := testCalendarAddition(world.stand, "dddddddddddddddd7777777777777777@ur.io", "Three", 11)
	fourth := testCalendarAddition(world.stand, "dddddddddddddddd8888888888888888@ur.io", "Four", 12)
	late := world.use(world.action(third, fourth), []uint32{0, 1}, world.stand.clock.Now().Add(time.Minute))
	lost := world.stand.fake.StopAfterApplying(&computetest.FakeCalendarStopMatch{Uid: third.Event.Uid})
	lost.Drop()
	if _, err := world.dispatch(context.Background(), late); err != nil {
		t.Fatal(err)
	}
	world.stand.clock.Advance(2 * time.Minute)
	if _, err := world.dispatch(context.Background(), late); err != nil {
		t.Fatal(err)
	}
	if receipt := world.receipts(late)[1]; receipt == nil || receipt.State != sidecar.CalendarReceiptNotDone {
		t.Errorf("an unsent event past the expiry: %+v", receipt)
	}
	if world.applied()[fourth.Event.Uid] != 0 {
		t.Error("an event was sent past its use's expiry")
	}
}

// A dispatch with no spend, a spend of another action, or a key that is not the use's sends nothing.
func TestCalendarDispatchRefusesWithoutItsSpend(t *testing.T) {
	world := newTestCalendarDispatch(t)
	stored := world.action(testCalendarAddition(world.stand, "eeeeeeeeeeeeeeee9999999999999999@ur.io", "Lunch", 12))
	use := world.use(stored, []uint32{0}, world.stand.clock.Now().Add(time.Hour))
	if _, err := world.component.Lookup(context.Background(), stored.Bytes, use.key); !errors.Is(err, sidecar.ErrCalendarComponentSpend) {
		t.Errorf("no spend: %v", err)
	}
	other := world.use(stored, []uint32{0}, world.stand.clock.Now().Add(time.Hour))
	if _, err := world.component.Lookup(sidecar.WithApprovalSpendForTest(context.Background(), use.spend), stored.Bytes, other.key); !errors.Is(err, sidecar.ErrCalendarComponentSpend) {
		t.Errorf("another use's key: %v", err)
	}
	if 0 < len(world.stand.fake.Writes()) {
		t.Errorf("%d writes", len(world.stand.fake.Writes()))
	}
}
