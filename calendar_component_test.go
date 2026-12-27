//go:build !ios_extension && !sidecar_http

// The calendar component (DESIGN-COMPUTE §23.9; MAILCAL-M13-07), on computetest.FakeCalendarServer through the
// transport's stand (calendar_http_test.go), an approval ledger on a fake store and a use's spend as the gate passes
// one: the recheck writing nothing where the link was repointed or the calendar shared after approval (R2-03's
// acceptance); each receipt fsynced before its request; a recovery after a lost answer settling the event by a read,
// sending the selected rest once and never an event the decision left out, in the effect's own run, a later write's
// or a Lookup's; an organizer's removal with attendees left uncertain, nothing sent again; an occurrence written as
// the override or the EXDATE approved; a refusal the provider answered not done, and what is sent again and finds the
// event moved read once more; an unsent event sent within the use's expiry and not after; what was sent of an event a
// later decision leaves out settled, never sent again; and a retry writing nothing twice. Synthetic values only.

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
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
	t          *testing.T
	stand      *testCalendarStand
	links      *testCalendarToolLinks
	entry      *sidecar.CalendarLinkEntry
	ledger     *sidecar.ApprovalLedger
	component  *sidecar.CalendarComponent
	supportLog sidecar.SupportLogWriter
	// a client of the calendar, for the test's own reads and setup writes
	client sidecar.CalendarClient
	// an OAuth front's connections, whose account its actions bind; nil for the stand's caldav link
	oauth *testCalendarOauthConnections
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
	_, client := stand.client(stand.newTransport(), stand.open(stand.caldavLink("personal"), testCalendarPassword))
	world := &testCalendarDispatch{t: t, stand: stand, links: links, entry: links.entries[0], ledger: ledger, client: client}
	world.open(nil)
	return world
}

// The component built afresh over the stand, its links and the ledger, as a daemon's restart does; settings nil for the
// defaults.
func (self *testCalendarDispatch) open(settings *sidecar.CalendarSettings) {
	self.t.Helper()
	component, err := sidecar.NewCalendarComponent(&sidecar.CalendarComponentArgs{
		Settings:   settings,
		Links:      func() (sidecar.CalendarToolLinks, error) { return self.links, nil },
		Transport:  func() (*sidecar.CalendarTransport, error) { return self.stand.transport, nil },
		Ledger:     func() (*sidecar.ApprovalLedger, error) { return self.ledger, nil },
		Clock:      self.stand.clock,
		SupportLog: self.supportLog,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.component = component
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

// An approver's decision on approvalId's stored, selecting selected and expiring at notAfter, kept in the ledger.
func (self *testCalendarDispatch) decide(approvalId sidecar.Id, stored *sidecar.StoredCanonicalAction, selected []uint32, notAfter time.Time) []byte {
	self.t.Helper()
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
	if err := self.ledger.Append(approvalId, &sidecar.ApprovalDecisionRow{Decision: signed}); err != nil {
		self.t.Fatal(err)
	}
	return signed
}

// A use of stored, its decision selecting selected and expiring at notAfter, kept and reserved in the ledger.
func (self *testCalendarDispatch) use(stored *sidecar.StoredCanonicalAction, selected []uint32, notAfter time.Time) *testCalendarUse {
	self.t.Helper()
	approvalId := sidecar.NewId()
	actionId := stored.ActionId(approvalId)
	key := sidecar.ApprovalEffectKey(approvalId, actionId)
	payload := stored.PayloadSha256()
	// the ledger as the gate leaves it before the effect: the decision kept and the use reserved
	signed := self.decide(approvalId, stored, selected, notAfter)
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

// The use's dispatch, as the gate runs the effect first, under ctx: its reference, its answers and its error.
func (self *testCalendarDispatch) run(ctx context.Context, use *testCalendarUse) ([]byte, *sidecar.CalendarWriteAnswers, error) {
	effect := self.component.Effect()
	ref, err := effect.Run(sidecar.WithApprovalSpendForTest(ctx, use.spend), use.key)
	return ref, effect.Answers(), err
}

// The use's latest receipts.
func (self *testCalendarDispatch) receipts(use *testCalendarUse) map[uint32]*sidecar.CalendarReceipt {
	self.t.Helper()
	state, err := self.ledger.State(use.approvalId)
	if err != nil {
		self.t.Fatal(err)
	}
	actionId := use.stored.ActionId(use.approvalId)
	receipts, err := sidecar.CalendarReceiptsOf(state, actionId[:], len(use.stored.Action.GetCalendarEvents()))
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
	stored := world.action(testCalendarAddition(world.stand, "aaaaaaaaaaaaaaaa1111111111111111@uid.calendar.example", "Lunch", 12))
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
	stored := world.action(testCalendarAddition(world.stand, "aaaaaaaaaaaaaaaa2222222222222222@uid.calendar.example", "Lunch", 12))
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

// The link's password changed at the provider after approval: nothing is written and every event is not_done with
// link_rejected, asked of the provider once; one whose answer was already lost stays unsettled, since a link set again
// can still read it, and what was to follow it stays unsent.
func TestCalendarDispatchLinkRejected(t *testing.T) {
	world := newTestCalendarDispatch(t)
	stored := world.action(testCalendarAddition(world.stand, "aaaaaaaaaaaaaaaa4444444444444444@uid.calendar.example", "Lunch", 12),
		testCalendarAddition(world.stand, "aaaaaaaaaaaaaaaa5555555555555555@uid.calendar.example", "Dinner", 19))
	use := world.use(stored, []uint32{0, 1}, world.stand.clock.Now().Add(time.Hour))
	lostAdditions := world.action(testCalendarAddition(world.stand, "aaaaaaaaaaaaaaaa6666666666666666@uid.calendar.example", "Breakfast", 8),
		testCalendarAddition(world.stand, "aaaaaaaaaaaaaaaa7777777777777777@uid.calendar.example", "Tea", 16))
	lost := world.use(lostAdditions, []uint32{0, 1}, world.stand.clock.Now().Add(time.Hour))
	world.stand.fake.FailNext(&computetest.FakeCalendarFailure{Method: "PUT", Status: 503})
	if outcome, err := world.dispatch(context.Background(), lost); err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain {
		t.Fatalf("a lost answer: %+v, %v", outcome, err)
	}
	sent := len(world.stand.fake.Writes())
	if err := world.stand.fake.SetPassword(testCalendarUser, "a-new-password"); err != nil {
		t.Fatal(err)
	}
	_, answers, err := world.run(context.Background(), use)
	if !errors.Is(err, sidecar.ErrSidecarEffectNotDone) || answers == nil || len(answers.Events) != 2 {
		t.Fatalf("a refused link's use: %+v, %v", answers, err)
	}
	for index, answer := range answers.Events {
		if answer.State != string(sidecar.CalendarReceiptNotDone) || answer.Code != sidecar.CalendarCodeLinkRejected {
			t.Errorf("event %d answers %+v", index, answer)
		}
	}
	world.stand.clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	if _, err := world.dispatch(context.Background(), lost); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeLinkRejected {
		t.Fatalf("a lost answer behind a refused link: %v", err)
	}
	if receipts := world.receipts(lost); receipts[0] == nil || receipts[0].State != sidecar.CalendarReceiptSending || receipts[1] != nil {
		t.Errorf("a refused link settled what was sent: %+v", receipts)
	}
	if len(world.stand.fake.Writes()) != sent {
		t.Errorf("%d writes went on a refused link", len(world.stand.fake.Writes())-sent)
	}
}

// Each event's receipt is in the ledger, sending, before its request reaches the provider, and its result after.
func TestCalendarReceiptBeforeRequest(t *testing.T) {
	world := newTestCalendarDispatch(t)
	uid := "aaaaaaaaaaaaaaaa3333333333333333@uid.calendar.example"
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
	// the daemon stops and starts again; too soon to read it as lost, nothing more happens
	world.open(nil)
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
	first := testCalendarAddition(world.stand, "dddddddddddddddd5555555555555555@uid.calendar.example", "One", 9)
	second := testCalendarAddition(world.stand, "dddddddddddddddd6666666666666666@uid.calendar.example", "Two", 10)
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
	third := testCalendarAddition(world.stand, "dddddddddddddddd7777777777777777@uid.calendar.example", "Three", 11)
	fourth := testCalendarAddition(world.stand, "dddddddddddddddd8888888888888888@uid.calendar.example", "Four", 12)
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

// Another approver's decision that comes once the use was reserved and leaves an event out: what was sent of it is
// settled by its receipt and answered by it, never declined and never sent again, what a read does not settle waiting
// for the person, whose Not applied sends nothing more of it; and decisions that select no event alike write nothing.
func TestCalendarDispatchLaterDecision(t *testing.T) {
	world := newTestCalendarDispatch(t)
	notAfter := world.stand.clock.Now().Add(time.Hour)
	later := func(use *testCalendarUse, selected []uint32) {
		use.spend.Decisions = append(use.spend.Decisions, world.decide(use.approvalId, use.stored, selected, notAfter))
	}
	answersOf := func(outcome *sidecar.SidecarOutcome) string {
		answers := &sidecar.CalendarWriteAnswers{}
		if err := json.Unmarshal(outcome.EffectRef, answers); err != nil {
			t.Fatal(err)
		}
		return answers.Events[0].State + " " + answers.Events[1].State
	}

	// applied, its answer lost, then left out: the read settles it done
	first := testCalendarAddition(world.stand, "iiiiiiiiiiiiiiii1111111111111111@uid.calendar.example", "One", 9)
	second := testCalendarAddition(world.stand, "iiiiiiiiiiiiiiii2222222222222222@uid.calendar.example", "Two", 10)
	use := world.use(world.action(first, second), []uint32{0, 1}, notAfter)
	stop := world.stand.fake.StopAfterApplying(&computetest.FakeCalendarStopMatch{Uid: second.Event.Uid})
	stop.Drop()
	if outcome, err := world.dispatch(context.Background(), use); err != nil || answersOf(outcome) != "done sending" {
		t.Fatalf("the first dispatch: %+v, %v", outcome, err)
	}
	later(use, []uint32{0})
	world.stand.clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	if outcome, err := world.dispatch(context.Background(), use); err != nil || outcome.State != sidecar.ApprovalOutcomeDone ||
		answersOf(outcome) != "done done" {
		t.Fatalf("settled after the later decision: %+v, %v", outcome, err)
	}

	// never applied, then left out: uncertain, and nothing of it sent again; the event left on goes
	third := testCalendarAddition(world.stand, "iiiiiiiiiiiiiiii3333333333333333@uid.calendar.example", "Three", 11)
	fourth := testCalendarAddition(world.stand, "iiiiiiiiiiiiiiii4444444444444444@uid.calendar.example", "Four", 12)
	use = world.use(world.action(third, fourth), []uint32{0, 1}, notAfter)
	world.stand.fake.FailNext(&computetest.FakeCalendarFailure{Method: "PUT", Status: 503})
	if outcome, err := world.dispatch(context.Background(), use); err != nil || answersOf(outcome) != "sending unsent" {
		t.Fatalf("the first dispatch: %+v, %v", outcome, err)
	}
	later(use, []uint32{1})
	world.stand.clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	if outcome, err := world.dispatch(context.Background(), use); err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain ||
		answersOf(outcome) != "uncertain done" {
		t.Fatalf("unsettled after the later decision: %+v, %v", outcome, err)
	}
	answer, err := world.component.Reconcile(context.Background(), &sidecar.CalendarReconcileArgs{ApprovalId: use.approvalId, Index: 0, Confirmed: true})
	if err != nil || answer.State != string(sidecar.CalendarReceiptNotDone) || answer.Code != sidecar.CalendarCodeDeclined {
		t.Fatalf("Not applied: %+v, %v", answer, err)
	}
	if outcome, err := world.dispatch(context.Background(), use); err != nil || outcome.State != sidecar.ApprovalOutcomeDone ||
		answersOf(outcome) != "not_done done" {
		t.Errorf("the use after: %+v, %v", outcome, err)
	}
	if applied := world.applied(); applied[third.Event.Uid] != 0 || applied[fourth.Event.Uid] != 1 {
		t.Errorf("applied %v", applied)
	}

	// decisions that select no event alike
	fifth := testCalendarAddition(world.stand, "iiiiiiiiiiiiiiii5555555555555555@uid.calendar.example", "Five", 13)
	sixth := testCalendarAddition(world.stand, "iiiiiiiiiiiiiiii6666666666666666@uid.calendar.example", "Six", 14)
	use = world.use(world.action(fifth, sixth), []uint32{0}, notAfter)
	later(use, []uint32{1})
	writes := len(world.stand.fake.Writes())
	if outcome, err := world.dispatch(context.Background(), use); err != nil || outcome.State != sidecar.ApprovalOutcomeNotDone ||
		answersOf(outcome) != "declined declined" || len(world.stand.fake.Writes()) != writes || len(world.receipts(use)) != 0 {
		t.Errorf("no event selected alike: %+v, %v, %d writes", outcome, err, len(world.stand.fake.Writes())-writes)
	}
}

// A dispatch with no spend, a spend of another action, or a key that is not the use's sends nothing.
func TestCalendarDispatchRefusesWithoutItsSpend(t *testing.T) {
	world := newTestCalendarDispatch(t)
	stored := world.action(testCalendarAddition(world.stand, "eeeeeeeeeeeeeeee9999999999999999@uid.calendar.example", "Lunch", 12))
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

// A lost answer in the effect's own run is settled by a read once its request's time has passed, and the rest sent
// after it, so the call answers done with nothing left uncertain.
func TestCalendarRunSettlesLostAnswer(t *testing.T) {
	world := newTestCalendarDispatch(t)
	// a wait no request's own timer shares
	settings := sidecar.DefaultCalendarSettings()
	settings.SendingReceiptReadAfter = 2 * settings.RequestTimeout
	world.open(settings)
	first := testCalendarAddition(world.stand, "gggggggggggggggg1111111111111111@uid.calendar.example", "One", 9)
	second := testCalendarAddition(world.stand, "gggggggggggggggg2222222222222222@uid.calendar.example", "Two", 10)
	use := world.use(world.action(first, second), []uint32{0, 1}, world.stand.clock.Now().Add(time.Hour))
	stop := world.stand.fake.StopAfterApplying(&computetest.FakeCalendarStopMatch{Uid: first.Event.Uid})
	stop.Drop()
	type ranAnswer struct {
		ref     []byte
		answers *sidecar.CalendarWriteAnswers
		err     error
	}
	ran := make(chan *ranAnswer, 1)
	go func() {
		ref, answers, err := world.run(context.Background(), use)
		ran <- &ranAnswer{ref: ref, answers: answers, err: err}
	}()
	<-stop.Reached()
	readAt := time.UnixMilli(world.receipts(use)[0].Millis).Add(settings.SendingReceiptReadAfter)
	for waiting := false; !waiting; {
		pending, added := world.stand.clock.WatchTimers()
		waiting = slices.ContainsFunc(pending, func(at time.Time) bool { return at.Equal(readAt) })
		if !waiting {
			<-added
		}
	}
	if receipts := world.receipts(use); receipts[0].State != sidecar.CalendarReceiptSending || receipts[1] != nil {
		t.Fatalf("the receipts as the call waits: %+v", receipts)
	}
	world.stand.clock.AdvanceTo(readAt)
	answer := <-ran
	if answer.err != nil || answer.answers == nil || answer.answers.Events[0].State != string(sidecar.CalendarReceiptDone) ||
		answer.answers.Events[1].State != string(sidecar.CalendarReceiptDone) || len(answer.ref) == 0 {
		t.Fatalf("the run: %+v, %v", answer.answers, answer.err)
	}
	if applied := world.applied(); applied[first.Event.Uid] != 1 || applied[second.Event.Uid] != 1 {
		t.Errorf("applied %v", applied)
	}
}

// A run whose context ends as it waits out a lost answer answers uncertain, the event left sending and the rest unsent;
// a later write on the link settles them (SettleDue).
func TestCalendarSettleDue(t *testing.T) {
	world := newTestCalendarDispatch(t)
	first := testCalendarAddition(world.stand, "gggggggggggggggg3333333333333333@uid.calendar.example", "One", 9)
	second := testCalendarAddition(world.stand, "gggggggggggggggg4444444444444444@uid.calendar.example", "Two", 10)
	use := world.use(world.action(first, second), []uint32{0, 1}, world.stand.clock.Now().Add(time.Hour))
	stop := world.stand.fake.StopAfterApplying(&computetest.FakeCalendarStopMatch{Uid: first.Event.Uid})
	stop.Drop()
	outcome, err := world.dispatch(context.Background(), use)
	if err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain {
		t.Fatalf("the dispatch: %+v, %v", outcome, err)
	}
	answers := &sidecar.CalendarWriteAnswers{}
	if err := json.Unmarshal(outcome.EffectRef, answers); err != nil || answers.Events[0].State != string(sidecar.CalendarReceiptSending) ||
		answers.Events[1].State != "unsent" {
		t.Fatalf("the answers %s: %v", outcome.EffectRef, err)
	}
	// not yet due
	world.component.SettleDue(context.Background(), world.entry.RepoId)
	if world.receipts(use)[0].State != sidecar.CalendarReceiptSending {
		t.Fatal("settled before its request's time")
	}
	world.stand.clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	world.component.SettleDue(context.Background(), sidecar.NewId())
	if world.receipts(use)[0].State != sidecar.CalendarReceiptSending {
		t.Fatal("settled by a write on another link")
	}
	world.component.SettleDue(context.Background(), world.entry.RepoId)
	receipts := world.receipts(use)
	if receipts[0].State != sidecar.CalendarReceiptDone || receipts[1] == nil || receipts[1].State != sidecar.CalendarReceiptDone {
		t.Fatalf("the receipts after: %+v", receipts)
	}
	if applied := world.applied(); applied[first.Event.Uid] != 1 || applied[second.Event.Uid] != 1 {
		t.Errorf("applied %v", applied)
	}
}

// A refusal the provider answered proves nothing was written: not_done, never left sending; an answer it never gave
// leaves the event sending.
func TestCalendarRefusalIsNotDone(t *testing.T) {
	world := newTestCalendarDispatch(t)
	refused := testCalendarAddition(world.stand, "hhhhhhhhhhhhhhhh1111111111111111@uid.calendar.example", "Refused", 9)
	use := world.use(world.action(refused), []uint32{0}, world.stand.clock.Now().Add(time.Hour))
	world.stand.fake.FailNext(&computetest.FakeCalendarFailure{Method: "PUT", Status: 423})
	outcome, err := world.dispatch(context.Background(), use)
	if err != nil || outcome.State != sidecar.ApprovalOutcomeNotDone {
		t.Fatalf("a 423: %+v, %v", outcome, err)
	}
	if receipt := world.receipts(use)[0]; receipt.State != sidecar.CalendarReceiptNotDone || receipt.Code != sidecar.CalendarCodeUnreachable {
		t.Errorf("a 423's receipt: %+v", receipt)
	}
	for _, status := range []int{503, 408} {
		lost := testCalendarAddition(world.stand, "hhhhhhhhhhhhhhhh222222222222"+string(rune('0'+status/100))+"222@uid.calendar.example", "Lost", 10+status/100)
		use := world.use(world.action(lost), []uint32{0}, world.stand.clock.Now().Add(time.Hour))
		world.stand.fake.FailNext(&computetest.FakeCalendarFailure{Method: "PUT", Status: status})
		if outcome, err := world.dispatch(context.Background(), use); err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain ||
			world.receipts(use)[0].State != sidecar.CalendarReceiptSending {
			t.Errorf("a %d: %+v, %v", status, outcome, err)
		}
	}
}

// Approved writes report their saved outcomes once, without event details. A lost reply waits for a read, and
// replaying the ledger after a component restart leaves the support log and the provider alone.
func TestCalendarWriteSupportLogOutcomes(t *testing.T) {
	world := newTestCalendarDispatch(t)
	log, err := sidecar.OpenSupportLog(&sidecar.SupportLogArgs{
		Directory: t.TempDir(),
		Settings:  sidecar.DefaultSupportSettings(),
		Clock:     world.stand.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(log.Close)
	world.supportLog = log
	world.open(nil)

	ctx := context.Background()
	const (
		uidPrefix = "kkkkkkkkkkkkkkkk"
		title     = "Private schedule marker"
		attendee  = "private-participant@calendar.example"
	)
	newUse := func(suffix string, attendees ...string) *testCalendarUse {
		uid := uidPrefix + suffix + "@uid.calendar.example"
		action := world.action(testCalendarAddition(world.stand, uid, title, 9, attendees...))
		return world.use(action, []uint32{0}, world.stand.clock.Now().Add(time.Hour))
	}
	requireEvents := func(want ...string) {
		t.Helper()
		bundle, err := log.Bundle(nil)
		if err != nil {
			t.Fatal(err)
		}
		var codes []string
		for _, event := range bundle.Document.Events {
			if event.Component == "calendar" {
				codes = append(codes, event.Code)
				if len(event.Fields) != 0 {
					t.Errorf("%s recorded fields", event.Code)
				}
			}
		}
		if !slices.Equal(codes, want) {
			t.Errorf("calendar support events %v, want %v", codes, want)
		}
		document, err := json.Marshal(bundle.Document)
		if err != nil {
			t.Fatal(err)
		}
		for _, private := range []string{uidPrefix, title, attendee, testCalendarPassword} {
			if bytes.Contains(document, []byte(private)) {
				t.Error("support bundle holds calendar content or a credential")
			}
		}
	}
	replay := func(use *testCalendarUse) {
		t.Helper()
		writes := len(world.stand.fake.Writes())
		world.open(nil)
		if _, err := world.dispatch(ctx, use); err != nil || len(world.stand.fake.Writes()) != writes {
			t.Fatalf("saved receipt replay sent a write or failed: %v", err)
		}
	}

	for _, c := range []struct {
		suffix string
		status int
		state  sidecar.CalendarReceiptState
		err    error
	}{
		{suffix: "1111111111111111", state: sidecar.CalendarReceiptDone},
		{suffix: "2222222222222222", status: 423, state: sidecar.CalendarReceiptNotDone, err: sidecar.ErrSidecarEffectNotDone},
		{suffix: "3333333333333333", status: 412, state: sidecar.CalendarReceiptConflict, err: sidecar.ErrSidecarEffectNotDone},
	} {
		use := newUse(c.suffix)
		if c.status != 0 {
			world.stand.fake.FailNext(&computetest.FakeCalendarFailure{Method: "PUT", Status: c.status})
		}
		if _, _, err := world.run(ctx, use); !errors.Is(err, c.err) {
			t.Fatalf("write with provider status %d: %v, want %v", c.status, err, c.err)
		}
		if receipt := world.receipts(use)[0]; receipt == nil || receipt.State != c.state {
			t.Fatalf("write with provider status %d did not save %s", c.status, c.state)
		}
		replay(use)
	}

	use := newUse("4444444444444444", attendee)
	world.stand.fake.FailNext(&computetest.FakeCalendarFailure{Method: "PUT", Status: 503})
	if outcome, err := world.dispatch(ctx, use); err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain {
		t.Fatalf("write without a reply: %+v, %v", outcome, err)
	}
	if receipt := world.receipts(use)[0]; receipt == nil || receipt.State != sidecar.CalendarReceiptSending {
		t.Fatal("write without a reply did not stay pending")
	}
	requireEvents("write_done", "write_not_done", "write_conflict")

	world.stand.clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	if outcome, err := world.dispatch(ctx, use); err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain {
		t.Fatalf("write the read could not settle: %+v, %v", outcome, err)
	}
	if receipt := world.receipts(use)[0]; receipt == nil || receipt.State != sidecar.CalendarReceiptUncertain {
		t.Fatal("write the read could not settle did not save an uncertain outcome")
	}
	replay(use)
	requireEvents("write_done", "write_not_done", "write_conflict", "write_uncertain")
}

// What a settle sends again and finds moved is read once more: an addition whose PUT then answers 412 while nothing
// stands stays sending for a later read, never a conflict the model would read as nothing written.
func TestCalendarSettleSentAgainNeverConflicts(t *testing.T) {
	world := newTestCalendarDispatch(t)
	addition := testCalendarAddition(world.stand, "iiiiiiiiiiiiiiii1111111111111111@uid.calendar.example", "Lunch", 12)
	use := world.use(world.action(addition), []uint32{0}, world.stand.clock.Now().Add(time.Hour))
	world.stand.fake.FailNext(&computetest.FakeCalendarFailure{Method: "PUT", Status: 503})
	if _, err := world.dispatch(context.Background(), use); err != nil {
		t.Fatal(err)
	}
	world.stand.clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	world.stand.fake.FailNext(&computetest.FakeCalendarFailure{Method: "PUT", Status: 412})
	if outcome, err := world.dispatch(context.Background(), use); err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain ||
		world.receipts(use)[0].State != sidecar.CalendarReceiptSending {
		t.Fatalf("a 412 on what was sent again: %+v, %v, %+v", outcome, err, world.receipts(use)[0])
	}
	world.stand.clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	if outcome, err := world.dispatch(context.Background(), use); err != nil || outcome.State != sidecar.ApprovalOutcomeDone {
		t.Fatalf("a later read: %+v, %v", outcome, err)
	}
	if world.applied()[addition.Event.Uid] != 1 {
		t.Errorf("applied %v", world.applied())
	}
}

// A standing daily series of ten at 9, with attendees.
func (self *testCalendarDispatch) series(uid string, attendees ...string) *sidecar.CalendarEvent {
	self.t.Helper()
	event := testCalendarAddition(self.stand, uid, "Standup", 9, attendees...).Event
	event.Recurrence = "FREQ=DAILY;COUNT=10"
	if _, err := self.client.Add(context.Background(), event, nil); err != nil {
		self.t.Fatal(err)
	}
	read, err := self.client.Get(context.Background(), uid)
	if err != nil {
		self.t.Fatal(err)
	}
	return read
}

// One occurrence changed is written as the override approved, in its series at the series' revision, the rest of the
// series as it stood, and a recovery after a lost answer reads it as applied; one removed is an EXDATE, its override
// gone with it.
func TestCalendarDispatchOccurrence(t *testing.T) {
	world := newTestCalendarDispatch(t)
	series := world.series("jjjjjjjjjjjjjjjj1111111111111111@uid.calendar.example")
	second := series.Start.AddDate(0, 0, 1)
	before := *series
	before.Start, before.End, before.Recurrence, before.RecurrenceId = second, second.Add(time.Hour), "", second
	after := before
	after.Title, after.Start, after.End = "Standup, late", second.Add(time.Hour), second.Add(2*time.Hour)
	stored := world.action(&sidecar.CalendarActionEvent{Operation: 2, Event: &after, Before: &before, Occurrence: second,
		Expected: series.Revision})
	use := world.use(stored, []uint32{0}, world.stand.clock.Now().Add(time.Hour))
	stop := world.stand.fake.StopAfterApplying(&computetest.FakeCalendarStopMatch{Uid: series.Uid})
	stop.Drop()
	if outcome, err := world.dispatch(context.Background(), use); err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain {
		t.Fatalf("the change: %+v, %v", outcome, err)
	}
	world.stand.clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	if outcome, err := world.dispatch(context.Background(), use); err != nil || outcome.State != sidecar.ApprovalOutcomeDone {
		t.Fatalf("the change's recovery: %+v, %v, %+v", outcome, err, world.receipts(use)[0])
	}
	read, err := world.client.Get(context.Background(), series.Uid)
	if err != nil {
		t.Fatal(err)
	}
	if read.Title != "Standup" || !read.Start.Equal(series.Start) || read.Recurrence != series.Recurrence || len(read.Overrides) != 1 {
		t.Fatalf("the series after: %+v", read)
	}
	override := read.Overrides[0]
	if override.Title != "Standup, late" || !override.Start.Equal(after.Start) || !override.End.Equal(after.End) || !override.RecurrenceId.Equal(second) {
		t.Errorf("the override: %+v", override)
	}

	removed := *override
	stored = world.action(&sidecar.CalendarActionEvent{Operation: 3, Event: &removed, Occurrence: second, Expected: read.Revision})
	use = world.use(stored, []uint32{0}, world.stand.clock.Now().Add(time.Hour))
	if outcome, err := world.dispatch(context.Background(), use); err != nil || outcome.State != sidecar.ApprovalOutcomeDone {
		t.Fatalf("the removal: %+v, %v", outcome, err)
	}
	read, err = world.client.Get(context.Background(), series.Uid)
	if err != nil || len(read.Overrides) != 0 || len(read.ExceptionDates) != 1 || !read.ExceptionDates[0].Equal(second) {
		t.Fatalf("the series after the removal: %+v, %v", read, err)
	}
}

// An approved change of a series' start takes the series' removed and changed occurrences with it, so that the day the person
// took out stays out and the day with a title of its own keeps it.
func TestCalendarDispatchSeriesMovesItsExceptions(t *testing.T) {
	world := newTestCalendarDispatch(t)
	series := world.series("kkkkkkkkkkkkkkkk1111111111111111@uid.calendar.example")
	second, third := series.Start.AddDate(0, 0, 1), series.Start.AddDate(0, 0, 2)
	carry := func(event *sidecar.CalendarActionEvent) *sidecar.CalendarEvent {
		t.Helper()
		use := world.use(world.action(event), []uint32{0}, world.stand.clock.Now().Add(time.Hour))
		if outcome, err := world.dispatch(context.Background(), use); err != nil || outcome.State != sidecar.ApprovalOutcomeDone {
			t.Fatalf("operation %d: %+v, %v", event.Operation, outcome, err)
		}
		read, err := world.client.Get(context.Background(), series.Uid)
		if err != nil {
			t.Fatal(err)
		}
		return read
	}
	occurrence := func(start time.Time) *sidecar.CalendarEvent {
		event := *series
		event.Start, event.End, event.Recurrence, event.RecurrenceId = start, start.Add(series.End.Sub(series.Start)), "", start
		return &event
	}
	read := carry(&sidecar.CalendarActionEvent{Operation: 3, Event: occurrence(second), Occurrence: second, Expected: series.Revision})
	before, named := occurrence(third), occurrence(third)
	named.Title = "Standup with Bo"
	read = carry(&sidecar.CalendarActionEvent{Operation: 2, Event: named, Before: before, Occurrence: third, Expected: read.Revision})
	if len(read.ExceptionDates) != 1 || len(read.Overrides) != 1 {
		t.Fatalf("the series before its move: %+v", read)
	}

	later := *read
	later.Start, later.End = read.Start.Add(time.Hour), read.End.Add(time.Hour)
	read = carry(&sidecar.CalendarActionEvent{Operation: 2, Event: &later, Before: read, Expected: read.Revision})
	if !read.Start.Equal(series.Start.Add(time.Hour)) || len(read.ExceptionDates) != 1 || !read.ExceptionDates[0].Equal(second.Add(time.Hour)) {
		t.Errorf("the series starts %s, without %v", read.Start, read.ExceptionDates)
	}
	if len(read.Overrides) != 1 || read.Overrides[0].Title != "Standup with Bo" || !read.Overrides[0].RecurrenceId.Equal(third.Add(time.Hour)) ||
		!read.Overrides[0].Start.Equal(third.Add(time.Hour)) {
		t.Errorf("the occurrence with a title of its own: %+v", read.Overrides)
	}
}

// An all-day series' occurrence is named by its date: changed, it is written as that day's override, one day long; removed,
// as that day's EXDATE.
func TestCalendarDispatchAllDayOccurrence(t *testing.T) {
	world := newTestCalendarDispatch(t)
	uid := "jjjjjjjjjjjjjjjj2222222222222222@uid.calendar.example"
	event := testCalendarAddition(world.stand, uid, "Away", 0).Event
	event.AllDay, event.End, event.Recurrence = true, event.Start.AddDate(0, 0, 1), "FREQ=DAILY;COUNT=5"
	if _, err := world.client.Add(context.Background(), event, nil); err != nil {
		t.Fatal(err)
	}
	series, err := world.client.Get(context.Background(), uid)
	if err != nil || !series.AllDay {
		t.Fatalf("the series: %+v, %v", series, err)
	}
	second := series.Start.AddDate(0, 0, 1)
	before := *series
	before.Start, before.End, before.Recurrence, before.RecurrenceId = second, second.AddDate(0, 0, 1), "", second
	after := before
	after.Title = "Away, at home"
	stored := world.action(&sidecar.CalendarActionEvent{Operation: 2, Event: &after, Before: &before, Occurrence: second,
		SeriesAllDay: true, Expected: series.Revision})
	if named := stored.Action.GetCalendarEvents()[0].GetOccurrence(); named != second.Format("2006-01-02") {
		t.Fatalf("the occurrence named: %s", named)
	}
	use := world.use(stored, []uint32{0}, world.stand.clock.Now().Add(time.Hour))
	if outcome, err := world.dispatch(context.Background(), use); err != nil || outcome.State != sidecar.ApprovalOutcomeDone {
		t.Fatalf("the change: %+v, %v, %+v", outcome, err, world.receipts(use)[0])
	}
	read, err := world.client.Get(context.Background(), uid)
	if err != nil || len(read.Overrides) != 1 || !read.Overrides[0].AllDay || !read.Overrides[0].RecurrenceId.Equal(second) ||
		!read.Overrides[0].Start.Equal(second) || !read.Overrides[0].End.Equal(second.AddDate(0, 0, 1)) || read.Overrides[0].Title != "Away, at home" {
		t.Fatalf("the series after the change: %+v, %v", read, err)
	}

	removed := *read.Overrides[0]
	stored = world.action(&sidecar.CalendarActionEvent{Operation: 3, Event: &removed, Occurrence: second, SeriesAllDay: true, Expected: read.Revision})
	use = world.use(stored, []uint32{0}, world.stand.clock.Now().Add(time.Hour))
	if outcome, err := world.dispatch(context.Background(), use); err != nil || outcome.State != sidecar.ApprovalOutcomeDone {
		t.Fatalf("the removal: %+v, %v", outcome, err)
	}
	if read, err = world.client.Get(context.Background(), uid); err != nil || len(read.Overrides) != 0 || len(read.ExceptionDates) != 1 ||
		!read.ExceptionDates[0].Equal(second) {
		t.Fatalf("the series after the removal: %+v, %v", read, err)
	}
}

// A receipt of an event past the action's fails the read: nothing is sent or settled on it.
func TestCalendarReceiptPastEvents(t *testing.T) {
	world := newTestCalendarDispatch(t)
	stored := world.action(testCalendarAddition(world.stand, "kkkkkkkkkkkkkkkk1111111111111111@uid.calendar.example", "Lunch", 12))
	use := world.use(stored, []uint32{0}, world.stand.clock.Now().Add(time.Hour))
	actionId := stored.ActionId(use.approvalId)
	if err := world.ledger.Append(use.approvalId, &sidecar.CalendarReceipt{ActionId: actionId[:], Index: 1, Operation: 1,
		Uid: "x@uid.calendar.example", State: sidecar.CalendarReceiptUncertain, Millis: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := world.dispatch(context.Background(), use); err == nil || len(world.stand.fake.Writes()) != 0 {
		t.Errorf("a receipt past the events: %v, %d writes", err, len(world.stand.fake.Writes()))
	}
	if _, err := world.component.Reconcile(context.Background(), &sidecar.CalendarReconcileArgs{ApprovalId: use.approvalId, Index: 1,
		Applied: true, Confirmed: true}); err == nil {
		t.Error("the person's answer to a receipt past the events")
	}
}

// Reads back the exact approval ledger rows for a receipt fixture.
func (self *testCalendarDispatch) recordState(use *testCalendarUse) *sidecar.ApprovalLedgerState {
	self.t.Helper()
	state, err := self.ledger.State(use.approvalId)
	if err != nil {
		self.t.Fatal("could not read the recorded-response fixture ledger")
	}
	return state
}

// Seeds an event under a provider-assigned name so CalDAV finds it through the collection REPORT.
func (self *testCalendarDispatch) seedRecordedUpdate(account string, resource string, uid string) *sidecar.CalendarActionEvent {
	self.t.Helper()
	event := testCalendarEvent(self.stand, uid, "Standing appointment", 10)
	ics, err := sidecar.CalendarWriteIcs(event, &sidecar.CalendarWriteArgs{
		Now: self.stand.clock.Now(), Settings: sidecar.DefaultCalendarSettings(),
	})
	if err != nil {
		self.t.Fatal("could not encode the synthetic standing event")
	}
	if _, err := self.stand.fake.PutCaldavObject(account, "personal", resource, string(ics)); err != nil {
		self.t.Fatal("could not seed the synthetic provider resource")
	}
	requestCount := len(self.stand.fake.Requests())
	standing, err := self.client.Get(self.t.Context(), uid)
	if err != nil || standing == nil || standing.Ref != url.PathEscape(resource) || standing.Revision == "" {
		self.t.Fatal("the provider did not return the assigned resource and revision")
	}
	requests := self.stand.fake.Requests()[requestCount:]
	if !slices.ContainsFunc(requests, func(request *computetest.FakeCalendarRequest) bool {
		return request.Method == "REPORT"
	}) {
		self.t.Fatal("the assigned resource did not come through REPORT")
	}
	updated := *standing
	updated.Title = "Recorded appointment"
	return &sidecar.CalendarActionEvent{Operation: 2, Event: &updated, Before: standing, Expected: standing.Revision}
}

// Verifies the exact provider effect, sending and final ledger bodies, and outcome of a selected update.
func (self *testCalendarDispatch) requireRecordedUpdate(use *testCalendarUse, before *sidecar.ApprovalLedgerState,
	writesBefore int, resource string, wantRef string, outcome *sidecar.SidecarOutcome, canaries ...string) {
	self.t.Helper()
	event := use.stored.Action.GetCalendarEvents()[0]
	writes := self.stand.fake.Writes()
	if len(writes) != writesBefore+1 {
		self.t.Fatal("the approved update should have one provider write")
	}
	write := writes[writesBefore]
	if write.Method != "PUT" || write.Resource != resource || write.Uid != event.GetUid() || !write.Applied ||
		write.IfMatch != `"`+event.GetExpected()+`"` {
		self.t.Fatal("the selected update lost its provider resource or approved If-Match")
	}
	revision := strings.Trim(write.RevisionAfter, `"`)
	if revision == "" || revision == event.GetExpected() || outcome == nil || outcome.State != sidecar.ApprovalOutcomeDone {
		self.t.Fatal("the approved update did not return a new revision and done")
	}

	state := self.recordState(use)
	if len(state.Rows) != len(before.Rows)+2 || len(state.Decisions) != 1 || len(state.Reserves) != 1 ||
		!bytes.Equal(state.Decisions[0], use.spend.Decisions[0]) {
		self.t.Fatal("the decision and reserve should stand before exactly two receipt rows")
	}
	actionId := use.stored.ActionId(use.approvalId)
	payloadSha256 := use.stored.PayloadSha256()
	reserve := state.Reserves[0]
	if !bytes.Equal(reserve.ActionId, actionId[:]) || !bytes.Equal(reserve.Canonical, use.stored.Bytes) ||
		!bytes.Equal(reserve.PayloadSha256, payloadSha256[:]) || !bytes.Equal(reserve.EffectKey, use.key) {
		self.t.Fatal("the approval reserve changed")
	}
	for index, row := range before.Rows {
		if state.Rows[index].Kind != row.Kind || !bytes.Equal(state.Rows[index].Body, row.Body) {
			self.t.Fatal("an existing approval row changed")
		}
	}

	for _, canary := range canaries {
		if bytes.Contains(outcome.EffectRef, []byte(canary)) {
			self.t.Fatal("an outcome carried private provider metadata")
		}
		for _, row := range state.Rows[len(before.Rows):] {
			if bytes.Contains(row.Body, []byte(canary)) {
				self.t.Fatal("a raw ledger row carried private provider metadata")
			}
		}
	}
	for index, row := range state.Rows[len(before.Rows):] {
		receipt := &sidecar.CalendarReceipt{}
		if row.Kind != sidecar.ApprovalLedgerCalendarReceipt || json.Unmarshal(row.Body, receipt) != nil ||
			!bytes.Equal(receipt.ActionId, actionId[:]) || receipt.Index != 0 || receipt.Operation != event.GetOperation() ||
			receipt.Uid != event.GetUid() || receipt.Expected != event.GetExpected() {
			self.t.Fatal("the recorded result lost the approved event binding")
		}
		hasRef := bytes.Contains(row.Body, []byte(`"ref":`))
		if index == 0 {
			if receipt.State != sidecar.CalendarReceiptSending || receipt.Revision != "" || hasRef {
				self.t.Fatal("the sending receipt carried response metadata")
			}
		} else if receipt.State != sidecar.CalendarReceiptDone || receipt.Revision != revision || receipt.Ref != wantRef ||
			hasRef != (wantRef != "") {
			self.t.Fatal("the completed receipt did not keep exactly the permitted response fields")
		}
	}
	answers := &sidecar.CalendarWriteAnswers{}
	if json.Unmarshal(outcome.EffectRef, answers) != nil || len(answers.Events) != len(use.stored.Action.GetCalendarEvents()) {
		self.t.Fatal("the recorded outcome lost its event order")
	}
	if answer := answers.Events[0]; answer == nil || answer.Index != 0 || answer.Uid != event.GetUid() ||
		answer.State != string(sidecar.CalendarReceiptDone) || answer.Ref != wantRef || answer.Revision != revision {
		self.t.Fatal("the approved event's outcome did not match its settled receipt")
	}
	for index, answer := range answers.Events[1:] {
		if answer == nil || answer.Index != uint32(index+1) || answer.State != "declined" ||
			answer.Ref != "" || answer.Revision != "" {
			self.t.Fatal("a switched-off event received provider metadata")
		}
	}
}

// Records the provider's one segment and exact new revision while preserving an older signed use's ledger view.
func TestCalendarRecordHrefRelative(t *testing.T) {
	world := newTestCalendarDispatch(t)
	const resource = "provider+alternate@uid.calendar.example.ics"
	updated := world.seedRecordedUpdate(testCalendarUser, resource, "e1111111111111112222222222222222@uid.calendar.example")
	declined := testCalendarAddition(world.stand, "e3333333333333334444444444444444@uid.calendar.example", "Off", 11)
	stored := world.action(updated, declined)
	use := world.use(stored, []uint32{0}, world.stand.clock.Now().Add(time.Hour))
	before := world.recordState(use)
	writesBefore := len(world.stand.fake.Writes())
	outcome, err := world.dispatch(t.Context(), use)
	if err != nil {
		t.Fatal("the synthetic relative-reference write failed")
	}
	world.requireRecordedUpdate(use, before, writesBefore, resource, resource, outcome, world.entry.Link.Url, world.entry.Link.Account,
		testCalendarUser, testCalendarPassword)

	legacyUse := world.use(world.action(updated), []uint32{0}, world.stand.clock.Now().Add(time.Hour))
	actionId := legacyUse.stored.ActionId(legacyUse.approvalId)
	legacy := &sidecar.CalendarReceipt{
		ActionId: actionId[:], Index: 0, Operation: 2, Uid: updated.Event.Uid,
		Expected: updated.Expected, State: sidecar.CalendarReceiptDone,
		Revision: "legacy-revision", Ref: "older/nested-resource.ics", Millis: world.stand.clock.Now().UnixMilli(),
	}
	legacyBody, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal("could not encode the synthetic legacy receipt")
	}
	if err := world.ledger.Append(legacyUse.approvalId, legacy); err != nil {
		t.Fatal("could not store the synthetic legacy receipt")
	}
	legacyBefore := world.recordState(legacyUse)
	world.open(nil)
	requestsBefore := len(world.stand.fake.Requests())
	replayed, err := world.dispatch(t.Context(), legacyUse)
	if err != nil || replayed == nil || replayed.State != sidecar.ApprovalOutcomeDone ||
		len(world.stand.fake.Requests()) != requestsBefore {
		t.Fatal("legacy receipt replay needed a provider operation")
	}
	wantReplay, err := json.Marshal(&sidecar.CalendarWriteAnswers{Events: []*sidecar.CalendarWriteAnswer{{
		Index: 0, State: string(sidecar.CalendarReceiptDone), Uid: legacy.Uid, Revision: legacy.Revision, Ref: legacy.Ref,
	}}})
	if err != nil || !bytes.Equal(replayed.EffectRef, wantReplay) {
		t.Fatal("legacy receipt replay lost the original response metadata")
	}
	legacyAfter := world.recordState(legacyUse)
	if len(legacyAfter.Rows) != len(legacyBefore.Rows) || !bytes.Equal(legacyAfter.Rows[len(legacyAfter.Rows)-1].Body, legacyBody) {
		t.Fatal("reading the legacy receipt rewrote it")
	}
}

// A credential returned as the resource name stays out of fresh receipts, including one settled after a lost reply.
func TestCalendarRecordNoCredential(t *testing.T) {
	world := newTestCalendarDispatch(t)
	const (
		username = "receipt-user-qa7"
		password = "marble-entry-fixture-84"
	)
	if err := world.stand.fake.AddAccount(&computetest.FakeCalendarAccountArgs{
		Protocol: computetest.FakeCalendarCaldav, Name: username, Password: password,
	}); err != nil {
		t.Fatal("could not set up the synthetic calendar account")
	}
	if _, err := world.stand.fake.AddCalendar(username,
		&computetest.FakeCalendarArgs{Id: "personal", Name: "Personal", TimeZone: "Europe/Berlin"}); err != nil {
		t.Fatal("could not set up the synthetic calendar collection")
	}
	link := world.stand.caldavLink("personal")
	link.Url = strings.Replace(link.Url, "/"+testCalendarUser+"/", "/"+username+"/", 1)
	link.Account = strings.Replace(link.Account, "/"+testCalendarUser+"/", "/"+username+"/", 1)
	link.Username = username
	world.links = &testCalendarToolLinks{secrets: map[sidecar.Id]string{}}
	world.links.add(link, password)
	world.entry = world.links.entries[0]
	_, world.client = world.stand.client(world.stand.newTransport(), world.stand.open(link, password))

	basic := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
	standaloneUser := base64.RawStdEncoding.EncodeToString([]byte(username))
	standalonePassword := base64.RawStdEncoding.EncodeToString([]byte(password))
	if strings.Contains(password, username) || strings.Contains(basic, username) || strings.Contains(basic, password) ||
		strings.Contains(basic, standaloneUser) || strings.Contains(basic, standalonePassword) || strings.ContainsAny(basic, "/?#") {
		t.Fatal("the synthetic credential controls overlap or are not one segment")
	}
	for _, test := range []struct {
		resource  string
		uid       string
		lostReply bool
	}{
		{resource: password + ".ics", uid: "e5555555555555556666666666666666@uid.calendar.example"},
		{resource: basic + ".ics", uid: "e7777777777777778888888888888888@uid.calendar.example", lostReply: true},
	} {
		updated := world.seedRecordedUpdate(username, test.resource, test.uid)
		use := world.use(world.action(updated), []uint32{0}, world.stand.clock.Now().Add(time.Hour))
		before := world.recordState(use)
		writesBefore := len(world.stand.fake.Writes())
		if test.lostReply {
			stop := world.stand.fake.StopAfterApplying(&computetest.FakeCalendarStopMatch{Uid: test.uid})
			stop.Drop()
		}
		outcome, err := world.dispatch(t.Context(), use)
		if err != nil || outcome == nil {
			t.Fatal("could not dispatch the synthetic recorded update")
		}
		if test.lostReply {
			receipt := world.receipts(use)[0]
			if outcome.State != sidecar.ApprovalOutcomeUncertain || receipt == nil || receipt.State != sidecar.CalendarReceiptSending {
				t.Fatal("the lost reply should be awaiting a settling read")
			}
			world.open(nil)
			world.stand.clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
			outcome, err = world.dispatch(t.Context(), use)
			if err != nil {
				t.Fatal("could not settle the synthetic lost response")
			}
		}
		world.requireRecordedUpdate(use, before, writesBefore, test.resource, "", outcome,
			url.PathEscape(test.resource), link.Url, link.Account, username, password, basic)
		requestsBefore := len(world.stand.fake.Requests())
		replayed, err := world.dispatch(t.Context(), use)
		if err != nil || replayed == nil || replayed.State != sidecar.ApprovalOutcomeDone ||
			!bytes.Equal(replayed.EffectRef, outcome.EffectRef) || len(world.stand.fake.Requests()) != requestsBefore {
			t.Fatal("replaying the finished write changed its outcome or reached the provider")
		}
	}
}
