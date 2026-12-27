//go:build !ios_extension && !sidecar_http

// §23.9's Google and Microsoft rows (calendar_component.go's settle, calendar_google.go's and calendar_graph.go's
// settleRead; MAILCAL-M13-12) on computetest.FakeCalendarServer's two fronts, each write's answer lost after the
// provider applied it, or before: Google finds an addition at its client-chosen id, a cancelled one too, as applied,
// and an organizer's removal with attendees whose event is gone settles uncertain, nothing sent twice; Graph finds an
// addition with attendees by its transactionId in its time range as applied, and sends one whose first request never
// applied again under the same transactionId; no attendee is mailed twice. One occurrence of a Google series is
// written, and settled, as Google's own instance of it. Synthetic values only.

package sidecar_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A dispatch world on one OAuth front of fake, the link writable on calendarId.
func newTestCalendarOauthDispatch(t *testing.T, fake *computetest.FakeCalendarServer, clock *sidecartest.FakeClock, token string,
	microsoft bool, calendarId string) *testCalendarDispatch {
	t.Helper()
	connections := &testCalendarOauthConnections{fake: fake, token: token, microsoft: microsoft,
		account: &sidecar.CalendarConnectionAccount{Issuer: "https://accounts.calendar.example", Subject: "subject-1"}}
	transport, err := sidecar.NewCalendarTransport(&sidecar.CalendarTransportArgs{
		Egress: func() (*sidecar.ServiceEgress, error) { return nil, context.Canceled },
		Policy: func(context.Context) (*sidecar.ComputeRoutePolicy, error) {
			return &sidecar.ComputeRoutePolicy{Enabled: true}, nil
		},
		Connections: func() (sidecar.CalendarOauthConnections, error) { return connections, nil },
		Clock:       clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	connection := sidecar.NewId()
	link := &sidecar.CalendarLink{Format: 1, Label: "work", Form: sidecar.CalendarLinkFormGoogle, Connection: &connection,
		Calendar: &sidecar.CalendarLinkCalendar{Id: calendarId, Name: "Work", Account: "ada@calendar.example"}, Salt: make([]byte, 16), Writable: true}
	if microsoft {
		link.Form, link.Calendar.Account = sidecar.CalendarLinkFormMicrosoft, ""
	}
	links := &testCalendarToolLinks{secrets: map[sidecar.Id]string{}}
	links.add(link, "")
	ledger, err := sidecar.NewApprovalLedger(sidecartest.NewFakeStore().Root(), sidecar.DefaultSidecarSettings().Mcp, clock)
	if err != nil {
		t.Fatal(err)
	}
	component, err := sidecar.NewCalendarComponent(&sidecar.CalendarComponentArgs{
		Links:     func() (sidecar.CalendarToolLinks, error) { return links, nil },
		Transport: func() (*sidecar.CalendarTransport, error) { return transport, nil },
		Ledger:    func() (*sidecar.ApprovalLedger, error) { return ledger, nil },
		Clock:     clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	world := &testCalendarDispatch{t: t, links: links, entry: links.entries[0], ledger: ledger, component: component}
	world.oauth = connections
	return world
}

// A use of one event's write on the world's link, its action bound to the connection.
func (self *testCalendarDispatch) oauthUse(event *sidecar.CalendarActionEvent, host string, clock *sidecartest.FakeClock) *testCalendarUse {
	self.t.Helper()
	account := *self.oauth.account
	stored, err := sidecar.CalendarWriteAction(&sidecar.CalendarWriteActionArgs{Link: self.entry.Link, RepoId: self.entry.RepoId,
		Calendar: "Work", Audience: &sidecar.CalendarAudience{}, Connection: &account, Host: host,
		Events: []*sidecar.CalendarActionEvent{event}})
	if err != nil {
		self.t.Fatal(err)
	}
	return self.use(stored, []uint32{0}, clock.Now().Add(time.Hour))
}

// The use's one receipt's state.
func (self *testCalendarDispatch) receiptState(use *testCalendarUse) sidecar.CalendarReceiptState {
	self.t.Helper()
	receipt := self.receipts(use)[0]
	if receipt == nil {
		return ""
	}
	return receipt.State
}

// The applied writes and the notices the fake sent, by its log.
func testCalendarOauthApplied(fake *computetest.FakeCalendarServer) (int, int) {
	applied, notices := 0, 0
	for _, write := range fake.Writes() {
		if write.Applied {
			applied += 1
			notices += len(write.Notices)
		}
	}
	return applied, notices
}

// Google's row: an addition whose answer was lost settles done, its event found at its id, and one the person removed
// meanwhile, cancelled, too; an organizer's removal with an attendee whose answer was lost finds the event gone and
// settles uncertain; each request sent once, each attendee mailed once.
func TestCalendarRecoverGoogle(t *testing.T) {
	fake, client, clock := newTestCalendarGoogle(t)
	world := newTestCalendarOauthDispatch(t, fake, clock, testCalendarGoogleToken, false, "work@calendar.example")
	ctx := context.Background()
	host := computetest.FakeCalendarGoogleHost
	lost := func(event *sidecar.CalendarEvent, method string) *computetest.FakeCalendarStop {
		digits, _ := sidecar.CalendarEventUidDigits(event.Uid)
		resource := digits
		if method == "POST" {
			resource = ""
		}
		stop := fake.StopAfterApplying(&computetest.FakeCalendarStopMatch{Protocol: computetest.FakeCalendarGoogle, Method: method, Resource: resource})
		stop.Drop()
		return stop
	}

	added := testCalendarGoogleEvent(t, clock, 0)
	use := world.oauthUse(&sidecar.CalendarActionEvent{Operation: 1, Event: added}, host, clock)
	lost(added, "POST")
	if outcome, err := world.dispatch(ctx, use); err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain ||
		world.receiptState(use) != sidecar.CalendarReceiptSending {
		t.Fatalf("an addition whose answer was lost: %+v %v", outcome, err)
	}
	clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	if outcome, err := world.dispatch(ctx, use); err != nil || outcome.State != sidecar.ApprovalOutcomeDone ||
		world.receiptState(use) != sidecar.CalendarReceiptDone {
		t.Fatalf("the addition's settle: %+v %v", outcome, err)
	}

	invited := testCalendarGoogleEvent(t, clock, 1, "bo@outside.example")
	use = world.oauthUse(&sidecar.CalendarActionEvent{Operation: 1, Event: invited}, host, clock)
	lost(invited, "POST")
	world.dispatch(ctx, use)
	// the person removes it in their calendar meanwhile: Google keeps it cancelled
	standing, err := client.Get(ctx, invited.Uid)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Delete(ctx, standing, standing.Revision, nil); err != nil {
		t.Fatal(err)
	}
	clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	if outcome, err := world.dispatch(ctx, use); err != nil || outcome.State != sidecar.ApprovalOutcomeDone ||
		world.receiptState(use) != sidecar.CalendarReceiptDone {
		t.Fatalf("a cancelled addition's settle: %+v %v", outcome, err)
	}

	organized := testCalendarGoogleEvent(t, clock, 2, "cy@outside.example")
	written, err := client.Add(ctx, organized, nil)
	if err != nil {
		t.Fatal(err)
	}
	removal := *organized
	removal.Ref = written.Ref
	use = world.oauthUse(&sidecar.CalendarActionEvent{Operation: 3, Event: &removal, Expected: written.Revision}, host, clock)
	lost(organized, "DELETE")
	world.dispatch(ctx, use)
	clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	if outcome, err := world.dispatch(ctx, use); err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain ||
		world.receiptState(use) != sidecar.CalendarReceiptUncertain {
		t.Fatalf("a removal whose event is gone: %+v %v", outcome, err)
	}
	// five applied writes: the two additions, the person's removal, the setup's addition and the one removal; each
	// attendee mailed once for each write that names them
	if applied, notices := testCalendarOauthApplied(fake); applied != 5 || notices != 4 {
		t.Fatalf("applied %d writes, %d notices", applied, notices)
	}
}

// Microsoft's row: an addition with an attendee whose answer was lost after Graph applied it is found by its
// transactionId in its time range, done, never created again; one whose first request Graph refused before applying it
// goes again under the same transactionId, done once.
func TestCalendarRecoverGraph(t *testing.T) {
	fake, _, clock, calendarId := newTestCalendarGraph(t)
	world := newTestCalendarOauthDispatch(t, fake, clock, testCalendarGraphToken, true, calendarId)
	ctx := context.Background()
	host := computetest.FakeCalendarGraphHost

	invited := testCalendarGoogleEvent(t, clock, 0, "bo@outside.example")
	use := world.oauthUse(&sidecar.CalendarActionEvent{Operation: 1, Event: invited}, host, clock)
	stop := fake.StopAfterApplying(&computetest.FakeCalendarStopMatch{Protocol: computetest.FakeCalendarMicrosoft, Method: "POST"})
	stop.Drop()
	if outcome, err := world.dispatch(ctx, use); err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain {
		t.Fatalf("an addition whose answer was lost: %+v %v", outcome, err)
	}
	clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	if outcome, err := world.dispatch(ctx, use); err != nil || outcome.State != sidecar.ApprovalOutcomeDone ||
		world.receiptState(use) != sidecar.CalendarReceiptDone {
		t.Fatalf("the addition's settle: %+v %v", outcome, err)
	}
	if count := fake.GraphEventCount(testCalendarGraphAccount, calendarId); count != 1 {
		t.Fatalf("%d events stand", count)
	}

	plain := testCalendarGoogleEvent(t, clock, 1)
	use = world.oauthUse(&sidecar.CalendarActionEvent{Operation: 1, Event: plain}, host, clock)
	fake.FailNext(&computetest.FakeCalendarFailure{Protocol: computetest.FakeCalendarMicrosoft, Method: "POST", Status: 503})
	if outcome, err := world.dispatch(ctx, use); err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain {
		t.Fatalf("an addition answered 503: %+v %v", outcome, err)
	}
	clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	if outcome, err := world.dispatch(ctx, use); err != nil || outcome.State != sidecar.ApprovalOutcomeDone ||
		world.receiptState(use) != sidecar.CalendarReceiptDone {
		t.Fatalf("the refused addition's settle: %+v %v", outcome, err)
	}
	if count := fake.GraphEventCount(testCalendarGraphAccount, calendarId); count != 2 {
		t.Fatalf("%d events stand", count)
	}
	if applied, notices := testCalendarOauthApplied(fake); applied != 2 || notices != 1 {
		t.Fatalf("applied %d writes, %d notices", applied, notices)
	}
}

// One occurrence of a weekly series of three under id, its answers lost: its change is written to Google's instance of
// it alone and settled by a read of that instance; a change at the revision the person saw before is a conflict, though
// the series' own etag never moved; and its removal takes the moved instance alone.
func testCalendarGoogleOccurrence(t *testing.T, id string, allDay bool) {
	t.Helper()
	fake, client, clock := newTestCalendarGoogle(t)
	world := newTestCalendarOauthDispatch(t, fake, clock, testCalendarGoogleToken, false, "work@calendar.example")
	world.entry.Link.TimeZone = "Europe/Berlin"
	ctx, host := context.Background(), computetest.FakeCalendarGoogleHost
	zone, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	day := clock.Now().In(zone).AddDate(0, 0, 1)
	start, length := time.Date(day.Year(), day.Month(), day.Day(), 9, 30, 0, 0, zone), 30*time.Minute
	written := func(at time.Time) string {
		return `{"dateTime":"` + at.Format(time.RFC3339) + `","timeZone":"Europe/Berlin"}`
	}
	if allDay {
		start, length = time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, zone), 24*time.Hour
		written = func(at time.Time) string { return `{"date":"` + at.Format(time.DateOnly) + `"}` }
	}
	if _, _, err := fake.PutGoogleEvent(testCalendarGoogleAccount, "work@calendar.example", []byte(`{"id":"`+id+`","summary":"Stand-up","start":`+
		written(start)+`,"end":`+written(start.Add(length))+`,"recurrence":["RRULE:FREQ=WEEKLY;COUNT=3"],"iCalUID":"standup@studio.example"}`)); err != nil {
		t.Fatal(err)
	}
	// the client reads the calendar's zone, which its all-day dates take
	if _, err := client.Calendar(ctx); err != nil {
		t.Fatal(err)
	}
	held := func() ([]*sidecar.CalendarEvent, []string) {
		t.Helper()
		listing, err := client.List(ctx, &sidecar.CalendarListArgs{Start: start.AddDate(0, 0, -1), End: start.AddDate(0, 0, 21)})
		if err != nil {
			t.Fatal(err)
		}
		shown := []string{}
		for _, event := range listing.Events {
			shown = append(shown, event.Title+" "+event.Start.Format(time.DateTime))
		}
		return listing.Events, shown
	}
	send := func(event *sidecar.CalendarActionEvent, method string) (*sidecar.SidecarOutcome, *testCalendarUse) {
		t.Helper()
		use := world.oauthUse(event, host, clock)
		if method != "" {
			stop := fake.StopAfterApplying(&computetest.FakeCalendarStopMatch{Protocol: computetest.FakeCalendarGoogle, Method: method})
			stop.Drop()
			if _, err := world.dispatch(ctx, use); err != nil || world.receiptState(use) != sidecar.CalendarReceiptSending {
				t.Fatalf("a %s whose answer was lost: %s %v", method, world.receiptState(use), err)
			}
			clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
		}
		outcome, err := world.dispatch(ctx, use)
		if err != nil {
			t.Fatal(err)
		}
		return outcome, use
	}

	events, shown := held()
	if len(events) != 3 {
		t.Fatalf("the series reads as %v", shown)
	}
	second := *events[1]
	moved := second
	moved.Title, moved.Start, moved.End = "Stand-up, late", second.Start.AddDate(0, 0, 1), second.End.AddDate(0, 0, 1)
	change := &sidecar.CalendarActionEvent{Operation: 2, Event: &moved, Before: &second, Occurrence: second.RecurrenceId, SeriesAllDay: allDay, Expected: second.Revision}
	if outcome, use := send(change, "PATCH"); outcome.State != sidecar.ApprovalOutcomeDone || world.receiptState(use) != sidecar.CalendarReceiptDone {
		t.Fatalf("the change's settle: %+v %s", outcome, world.receiptState(use))
	}
	want := []string{shown[0], "Stand-up, late " + moved.Start.Format(time.DateTime), shown[2]}
	events, got := held()
	if !slices.Equal(got, want) {
		t.Fatalf("after the change the calendar holds %v, want %v", got, want)
	}

	if _, use := send(change, ""); world.receiptState(use) != sidecar.CalendarReceiptConflict {
		t.Fatalf("a change of an occurrence moved since: %s", world.receiptState(use))
	}

	removal := &sidecar.CalendarActionEvent{Operation: 3, Event: events[1], Occurrence: second.RecurrenceId, SeriesAllDay: allDay, Expected: events[1].Revision}
	if outcome, use := send(removal, "DELETE"); outcome.State != sidecar.ApprovalOutcomeDone || world.receiptState(use) != sidecar.CalendarReceiptDone {
		t.Fatalf("the removal's settle: %+v %s", outcome, world.receiptState(use))
	}
	if _, got = held(); !slices.Equal(got, []string{shown[0], shown[2]}) {
		t.Fatalf("after the removal the calendar holds %v", got)
	}
	if applied, _ := testCalendarOauthApplied(fake); applied != 2 {
		t.Fatalf("%d writes applied for one change and one removal", applied)
	}
	for _, write := range fake.Writes() {
		if strings.Contains(string(write.Body), `"recurrence"`) {
			t.Fatalf("a write of one occurrence names a rule: %s", write.Body)
		}
	}
}

// One occurrence of a series on Google, by the id the series has there.
func TestCalendarGoogleOccurrence(t *testing.T) {
	testCalendarGoogleOccurrence(t, "standup00001", false)
}

// An event Google imported has an id that begins with an underscore.
func TestCalendarGoogleOccurrenceOfAnImportedSeries(t *testing.T) {
	testCalendarGoogleOccurrence(t, "_standup00001", false)
}

// An all-day occurrence is named by its date in the calendar's zone, which in UTC is the day before.
func TestCalendarGoogleOccurrenceOfAnAllDaySeries(t *testing.T) {
	testCalendarGoogleOccurrence(t, "standup00001", true)
}
