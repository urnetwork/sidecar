//go:build !ios_extension && !sidecar_http

// CalendarGraphClient (calendar_graph.go; MAILCAL-M13-12; DESIGN-COMPUTE §23.7's and §23.9's Microsoft rows) against
// computetest.FakeCalendarServer's Microsoft front: every request carrying Prefer: IdType="ImmutableId"; a create
// carrying the uid's digits as transactionId, sent again making nothing and answering the same event, which reads
// back under the daemon's uid; a change or removal at a changeKey that moved answering conflict with nothing written,
// and at the current one written; a recurring event refused with nothing sent. Synthetic values only.

package sidecar_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

const (
	testCalendarGraphAccount = "bo"
	testCalendarGraphToken   = "graph-access-token-canary"
)

// A Microsoft account with a writable calendar on the fake, and a client of it.
func newTestCalendarGraph(t *testing.T) (*computetest.FakeCalendarServer, *sidecar.CalendarGraphClient, *sidecartest.FakeClock, string) {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	fake, err := computetest.NewFakeCalendarServer(&computetest.FakeCalendarServerArgs{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fake.Close)
	if err := fake.AddAccount(&computetest.FakeCalendarAccountArgs{Protocol: computetest.FakeCalendarMicrosoft, Name: testCalendarGraphAccount,
		Address: "bo@calendar.example"}); err != nil {
		t.Fatal(err)
	}
	calendarId, err := fake.AddCalendar(testCalendarGraphAccount, &computetest.FakeCalendarArgs{Name: "Calendar", Default: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := fake.AddToken(testCalendarGraphAccount, testCalendarGraphToken, nil); err != nil {
		t.Fatal(err)
	}
	connection := sidecar.NewId()
	client, err := sidecar.NewCalendarGraphClient(&sidecar.CalendarGraphClientArgs{
		Base: fake.GraphApiBase(),
		Doer: &testCalendarOauthDoer{client: fake.HttpClient(), token: testCalendarGraphToken},
		Link: &sidecar.CalendarLink{Label: "outlook", Form: sidecar.CalendarLinkFormMicrosoft, Connection: &connection,
			Calendar: &sidecar.CalendarLinkCalendar{Id: calendarId, Name: "Calendar"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return fake, client, clock, calendarId
}

// Every request to Graph asks for immutable ids, reads, writes and removals alike.
func TestCalendarGraphImmutableIdHeader(t *testing.T) {
	fake, client, clock, _ := newTestCalendarGraph(t)
	ctx := context.Background()
	event := testCalendarGoogleEvent(t, clock, 0)
	written, err := client.Add(ctx, event, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.List(ctx, &sidecar.CalendarListArgs{Start: event.Start.Add(-time.Hour), End: event.End.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Calendar(ctx); err != nil {
		t.Fatal(err)
	}
	removed := *event
	removed.Ref = written.Ref
	if err := client.Delete(ctx, &removed, written.Revision, nil); err != nil {
		t.Fatal(err)
	}
	requests := fake.Requests()
	if len(requests) < 5 {
		t.Fatalf("%d requests", len(requests))
	}
	for _, request := range requests {
		if !strings.Contains(request.Header.Get("Prefer"), `IdType="ImmutableId"`) {
			t.Errorf("%s %s asked without immutable ids: %q", request.Method, request.Path, request.Header.Get("Prefer"))
		}
	}
}

// A change or removal reads the event first and goes only at the changeKey the action names: a moved one answers
// conflict and writes nothing; the current one writes.
func TestCalendarGraphChangeKeyChecked(t *testing.T) {
	fake, client, clock, calendarId := newTestCalendarGraph(t)
	ctx := context.Background()
	event := testCalendarGoogleEvent(t, clock, 0)
	written, err := client.Add(ctx, event, nil)
	if err != nil {
		t.Fatal(err)
	}
	changed := *event
	changed.Title, changed.Ref = "Review, moved", written.Ref
	updated, err := client.Update(ctx, &changed, written.Revision, nil)
	if err != nil || updated.Revision == written.Revision {
		t.Fatalf("the change: %+v %v", updated, err)
	}
	writes := len(fake.Writes())
	if _, err := client.Update(ctx, &changed, written.Revision, nil); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeConflict {
		t.Fatalf("a change at a moved changeKey: %v", err)
	}
	if err := client.Delete(ctx, &changed, written.Revision, nil); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeConflict {
		t.Fatalf("a removal at a moved changeKey: %v", err)
	}
	if len(fake.Writes()) != writes {
		t.Fatal("a write at a moved changeKey reached Graph")
	}
	if err := client.Delete(ctx, &changed, updated.Revision, nil); err != nil {
		t.Fatal(err)
	}
	if count := fake.GraphEventCount(testCalendarGraphAccount, calendarId); count != 0 {
		t.Fatalf("%d events stand after the removal", count)
	}
	series := testCalendarGoogleEvent(t, clock, 1)
	series.Recurrence = "FREQ=DAILY;COUNT=3"
	if _, err := client.Add(ctx, series, nil); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeInvalidEvent || len(fake.Writes()) != writes+1 {
		t.Fatalf("a recurring event: %v", err)
	}
}

// A create carries the uid's digits as transactionId: sent again it makes nothing and answers the same event, which a
// listing reads under the daemon's uid.
func TestCalendarGraphTransactionId(t *testing.T) {
	fake, client, clock, calendarId := newTestCalendarGraph(t)
	ctx := context.Background()
	event := testCalendarGoogleEvent(t, clock, 0)
	first, err := client.Add(ctx, event, nil)
	if err != nil {
		t.Fatal(err)
	}
	again, err := client.Add(ctx, event, nil)
	if err != nil || again.Ref != first.Ref || fake.GraphEventCount(testCalendarGraphAccount, calendarId) != 1 {
		t.Fatalf("a create sent again: %+v %v, %d events", again, err, fake.GraphEventCount(testCalendarGraphAccount, calendarId))
	}
	digits, _ := sidecar.CalendarEventUidDigits(event.Uid)
	if writes := fake.Writes(); len(writes) == 0 || writes[0].TransactionId != digits {
		t.Fatalf("the writes: %+v", writes)
	}
	listing, err := client.List(ctx, &sidecar.CalendarListArgs{Start: event.Start.Add(-time.Hour), End: event.End.Add(time.Hour)})
	if err != nil || len(listing.Events) != 1 || listing.Events[0].Uid != event.Uid || listing.Events[0].Ref != first.Ref ||
		!listing.Events[0].Start.Equal(event.Start) || listing.Events[0].Title != "Review" {
		t.Fatalf("the listing: %+v %v", listing, err)
	}
}

// Graph keeps one reminder an event: the one the person approved is written and reads back, an addition that names none
// takes the calendar's, and one that names two is refused with nothing sent, so none is left out unsaid.
func TestCalendarGraphReminder(t *testing.T) {
	fake, client, clock, _ := newTestCalendarGraph(t)
	ctx := context.Background()
	reminderOf := func(event *sidecar.CalendarEvent) []int {
		t.Helper()
		listing, err := client.List(ctx, &sidecar.CalendarListArgs{Start: event.Start.Add(-time.Minute), End: event.End.Add(time.Minute)})
		if err != nil || len(listing.Events) != 1 {
			t.Fatalf("listed %+v, %v", listing, err)
		}
		return listing.Events[0].Reminders
	}
	reminded, plain := testCalendarGoogleEvent(t, clock, 0), testCalendarGoogleEvent(t, clock, 2)
	reminded.Reminders = []int{45}
	for _, event := range []*sidecar.CalendarEvent{reminded, plain} {
		if _, err := client.Add(ctx, event, nil); err != nil {
			t.Fatal(err)
		}
	}
	if own := reminderOf(reminded); !slices.Equal(own, []int{45}) {
		t.Errorf("the approved reminder reads back as %v", own)
	}
	writes := fake.Writes()
	if body := string(writes[len(writes)-1].Body); strings.Contains(body, "eminder") {
		t.Errorf("an addition that names no reminder sent one: %s", body)
	}
	two := testCalendarGoogleEvent(t, clock, 4)
	two.Reminders = []int{10, 60}
	if _, err := client.Add(ctx, two, nil); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeInvalidEvent || len(fake.Writes()) != len(writes) {
		t.Errorf("two reminders: %v, %d writes", err, len(fake.Writes())-len(writes))
	}
}

// Each guest goes to Microsoft as what they are: one who need not come stays optional, a room stays a room, and only a
// guest nobody marked is required.
func TestCalendarGraphGuestsKeepTheirKinds(t *testing.T) {
	fake, client, clock, _ := newTestCalendarGraph(t)
	event := testCalendarGoogleEvent(t, clock, 0)
	event.Attendees = []*sidecar.CalendarAttendee{{Address: "bo@calendar.example"}, {Address: "cy@calendar.example", Role: "OPT-PARTICIPANT"},
		{Address: "harbour@calendar.example", Kind: "resource"}}
	if _, err := client.Add(t.Context(), event, nil); err != nil {
		t.Fatal(err)
	}
	writes := fake.Writes()
	sent := struct {
		Attendees []struct {
			Type string `json:"type"`
		} `json:"attendees"`
	}{}
	if err := json.Unmarshal(writes[len(writes)-1].Body, &sent); err != nil {
		t.Fatal(err)
	}
	if len(sent.Attendees) != 3 || sent.Attendees[0].Type != "required" || sent.Attendees[1].Type != "optional" || sent.Attendees[2].Type != "resource" {
		t.Fatalf("the guests sent: %+v", sent.Attendees)
	}
}
