//go:build !ios_extension && !sidecar_http

// CalendarGoogleClient (calendar_google.go; MAILCAL-M13-12; DESIGN-COMPUTE §23.7's and §23.9's Google rows) against
// computetest.FakeCalendarServer's Google front, through a doer that carries a bearer token the fake accepts: an
// addition at the client-chosen id read back under the daemon's uid, a second insert a conflict; a patch and a removal
// at the etag, a stale one a conflict and a removed event deleted; sendUpdates all only for an event with attendees;
// a usage limit rate_limited with its wait and never link_rejected; a shared field of someone else's event
// not_organizer; a series' dates taken out and added kept through a change of it. Synthetic values only.

package sidecar_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The token and account the Google tests use.
const (
	testCalendarGoogleAccount = "ada"
	testCalendarGoogleToken   = "google-access-token-canary"
)

// A doer that adds a bearer token to each request and sends it to the fake.
type testCalendarOauthDoer struct {
	client *http.Client
	token  string
}

func (self *testCalendarOauthDoer) Do(request *http.Request) (*http.Response, error) {
	request.Header.Set("Authorization", "Bearer "+self.token)
	return self.client.Do(request)
}

// A Google account with a writable calendar on the fake, and a client of it.
func newTestCalendarGoogle(t *testing.T) (*computetest.FakeCalendarServer, *sidecar.CalendarGoogleClient, *sidecartest.FakeClock) {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	fake, err := computetest.NewFakeCalendarServer(&computetest.FakeCalendarServerArgs{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fake.Close)
	if err := fake.AddAccount(&computetest.FakeCalendarAccountArgs{Protocol: computetest.FakeCalendarGoogle, Name: testCalendarGoogleAccount,
		Address: "ada@calendar.example"}); err != nil {
		t.Fatal(err)
	}
	if _, err := fake.AddCalendar(testCalendarGoogleAccount, &computetest.FakeCalendarArgs{Id: "work@calendar.example", Name: "Work",
		TimeZone: "Europe/Berlin"}); err != nil {
		t.Fatal(err)
	}
	if err := fake.AddToken(testCalendarGoogleAccount, testCalendarGoogleToken, nil); err != nil {
		t.Fatal(err)
	}
	connection := sidecar.NewId()
	client, err := sidecar.NewCalendarGoogleClient(&sidecar.CalendarGoogleClientArgs{
		Base: fake.GoogleApiBase(),
		Doer: &testCalendarOauthDoer{client: fake.HttpClient(), token: testCalendarGoogleToken},
		Link: &sidecar.CalendarLink{Label: "work", Form: sidecar.CalendarLinkFormGoogle, Connection: &connection,
			Calendar: &sidecar.CalendarLinkCalendar{Id: "work@calendar.example", Name: "Work", Account: "ada@calendar.example"}},
		Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return fake, client, clock
}

// An event the daemon would add: a uid it made, an hour at nine on the fake clock's next day.
func testCalendarGoogleEvent(t *testing.T, clock *sidecartest.FakeClock, index int, attendees ...string) *sidecar.CalendarEvent {
	t.Helper()
	uid, err := sidecar.NewCalendarEventUid([]byte("google-write-key"), index)
	if err != nil {
		t.Fatal(err)
	}
	day := clock.Now().UTC().AddDate(0, 0, 1)
	start := time.Date(day.Year(), day.Month(), day.Day(), 9+index, 0, 0, 0, time.UTC)
	event := &sidecar.CalendarEvent{Uid: uid.Uid(), Title: "Review", Start: start, End: start.Add(time.Hour), Zone: "UTC",
		Location: "Room 2", Description: "Quarterly review"}
	for _, attendee := range attendees {
		event.Attendees = append(event.Attendees, &sidecar.CalendarAttendee{Address: attendee})
	}
	return event
}

// An addition goes in at the uid's digits and reads back, by Get and in a listing, under the daemon's uid; inserting it
// again answers conflict, writing nothing.
func TestCalendarGoogleInsertClientChosenId(t *testing.T) {
	fake, client, clock := newTestCalendarGoogle(t)
	ctx := context.Background()
	event := testCalendarGoogleEvent(t, clock, 0)
	written, err := client.Add(ctx, event, nil)
	digits, _ := sidecar.CalendarEventUidDigits(event.Uid)
	if err != nil || written.Ref != digits || written.Revision == "" || written.Uid != event.Uid {
		t.Fatalf("the insert: %+v %v", written, err)
	}
	if _, ok := fake.GoogleEvent(testCalendarGoogleAccount, "work@calendar.example", digits); !ok {
		t.Fatal("no event at the client-chosen id")
	}
	read, err := client.Get(ctx, event.Uid)
	if err != nil || read.Uid != event.Uid || read.Title != "Review" || read.Revision != written.Revision || !read.Start.Equal(event.Start) {
		t.Fatalf("the read: %+v %v", read, err)
	}
	listing, err := client.List(ctx, &sidecar.CalendarListArgs{Start: event.Start.Add(-time.Hour), End: event.End.Add(time.Hour)})
	if err != nil || len(listing.Events) != 1 || listing.Events[0].Uid != event.Uid {
		t.Fatalf("the listing: %+v %v", listing, err)
	}
	if _, err := client.Add(ctx, event, nil); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeConflict {
		t.Fatalf("a second insert: %v", err)
	}
	info, err := client.Calendar(ctx)
	if err != nil || info.Name != "Work" || !info.Writable || info.TimeZone != "Europe/Berlin" {
		t.Fatalf("the calendar: %+v %v", info, err)
	}
}

// A patch goes at the etag read; one at a stale etag answers conflict; a removal at the etag, and a removal of what is
// gone answers deleted.
func TestCalendarGooglePatchIfMatch412(t *testing.T) {
	_, client, clock := newTestCalendarGoogle(t)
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
		t.Fatalf("the patch: %+v %v", updated, err)
	}
	if _, err := client.Update(ctx, &changed, written.Revision, nil); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeConflict {
		t.Fatalf("a stale patch: %v", err)
	}
	if err := client.Delete(ctx, &changed, written.Revision, nil); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeConflict {
		t.Fatalf("a stale removal: %v", err)
	}
	if err := client.Delete(ctx, &changed, updated.Revision, nil); err != nil {
		t.Fatal(err)
	}
	if err := client.Delete(ctx, &changed, updated.Revision, nil); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeDeleted {
		t.Fatalf("a removal of what is gone: %v", err)
	}
	if _, err := client.Get(ctx, event.Uid); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeNotFound {
		t.Fatalf("a removed event read: %v", err)
	}
}

// An event with attendees is written with sendUpdates=all, so Google mails them; one without, none.
func TestCalendarGoogleSendUpdatesWithAttendees(t *testing.T) {
	fake, client, clock := newTestCalendarGoogle(t)
	ctx := context.Background()
	if _, err := client.Add(ctx, testCalendarGoogleEvent(t, clock, 0, "bo@outside.example"), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Add(ctx, testCalendarGoogleEvent(t, clock, 1), nil); err != nil {
		t.Fatal(err)
	}
	writes := fake.Writes()
	if len(writes) != 2 || writes[0].SendUpdates != "all" || writes[1].SendUpdates != "none" {
		t.Fatalf("the writes: %+v", writes)
	}
	if notices := fake.Notices(); len(notices) != 1 || notices[0].To != "bo@outside.example" {
		t.Fatalf("the notices: %+v", notices)
	}
}

// Google's usage limits, by 403 or 429, answer rate_limited with the wait it names, never link_rejected, and write
// nothing.
func TestCalendarGoogleRateLimitNotRejected(t *testing.T) {
	fake, client, clock := newTestCalendarGoogle(t)
	ctx := context.Background()
	for _, failure := range []*computetest.FakeCalendarFailure{
		{Protocol: computetest.FakeCalendarGoogle, Method: "POST", Status: http.StatusForbidden, Reason: "rateLimitExceeded", RetryAfter: 30 * time.Second},
		{Protocol: computetest.FakeCalendarGoogle, Method: "POST", Status: http.StatusTooManyRequests, Reason: "userRateLimitExceeded"},
	} {
		fake.FailNext(failure)
		_, err := client.Add(ctx, testCalendarGoogleEvent(t, clock, 0), nil)
		calendarErr := &sidecar.CalendarError{}
		if !errors.As(err, &calendarErr) || calendarErr.Code != sidecar.CalendarCodeRateLimited {
			t.Fatalf("a %d %s: %v", failure.Status, failure.Reason, err)
		}
		if failure.RetryAfter != 0 && calendarErr.RetryAfter != failure.RetryAfter {
			t.Errorf("the wait: %s", calendarErr.RetryAfter)
		}
	}
	if writes := fake.Writes(); len(writes) != 0 {
		t.Fatalf("a refused insert wrote: %+v", writes)
	}
}

// A change to a shared field of an event someone else organizes answers not_organizer.
func TestCalendarGoogleNotOrganizer(t *testing.T) {
	fake, client, _ := newTestCalendarGoogle(t)
	ctx := context.Background()
	id, etag, err := fake.PutGoogleEvent(testCalendarGoogleAccount, "work@calendar.example", []byte(`{"summary":"Their meeting",`+
		`"start":{"dateTime":"2026-12-15T10:00:00Z"},"end":{"dateTime":"2026-12-15T11:00:00Z"},"iCalUID":"their-meeting@outside.example",`+
		`"organizer":{"email":"cy@outside.example"},"attendees":[{"email":"ada@calendar.example","responseStatus":"needsAction"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	read, err := client.Get(ctx, "their-meeting@outside.example")
	if err != nil || read.Ref != id || read.Organizer == nil || read.Organizer.Address != "cy@outside.example" ||
		read.OwnAnswer != "needs-action" {
		t.Fatalf("the invitation read: %+v %v", read, err)
	}
	changed := *read
	changed.Title = "Our meeting"
	if _, err := client.Update(ctx, &changed, etag, nil); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeNotOrganizer {
		t.Fatalf("a change to someone else's event: %v", err)
	}
}

// An event read by its uid is that event, whatever series stands before it on
// the calendar.
func TestCalendarGoogleGetBesideASeries(t *testing.T) {
	fake, client, _ := newTestCalendarGoogle(t)
	ctx := context.Background()
	for _, event := range []string{
		`{"id":"standup00001","summary":"Stand-up","start":{"dateTime":"2026-12-14T09:30:00Z","timeZone":"UTC"},` +
			`"end":{"dateTime":"2026-12-14T10:00:00Z","timeZone":"UTC"},"recurrence":["RRULE:FREQ=WEEKLY;COUNT=3"],"iCalUID":"standup@studio.example"}`,
		`{"id":"fitting00001","summary":"Fitting","start":{"dateTime":"2026-12-15T11:00:00Z"},"end":{"dateTime":"2026-12-15T12:00:00Z"},` +
			`"iCalUID":"fitting@studio.example"}`,
	} {
		if _, _, err := fake.PutGoogleEvent(testCalendarGoogleAccount, "work@calendar.example", []byte(event)); err != nil {
			t.Fatal(err)
		}
	}
	fitting, err := client.Get(ctx, "fitting@studio.example")
	if err != nil || fitting.Ref != "fitting00001" || fitting.Recurrence != "" {
		t.Fatalf("the fitting read: %+v %v", fitting, err)
	}
	standup, err := client.Get(ctx, "standup@studio.example")
	if err != nil || standup.Ref != "standup00001" || standup.Recurrence != "FREQ=WEEKLY;COUNT=3" {
		t.Fatalf("the series read: %+v %v", standup, err)
	}
}

// A series keeps every date its lines took out or added, in whatever zone and form Google gave them, through a change of
// the whole series, whose write sets the recurrence whole: an imported series names its dates in its own zone, and an
// all-day one by date.
func TestCalendarGoogleSeriesKeepsItsDates(t *testing.T) {
	fake, client, _ := newTestCalendarGoogle(t)
	ctx := context.Background()
	// each occurrence's start as a listing gives it
	starts := func() []string {
		t.Helper()
		listing, err := client.List(ctx, &sidecar.CalendarListArgs{Start: time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2027, time.February, 1, 0, 0, 0, 0, time.UTC)})
		if err != nil {
			t.Fatal(err)
		}
		starts := []string{}
		for _, event := range listing.Events {
			starts = append(starts, event.Title+" "+event.Start.UTC().Format(time.RFC3339))
		}
		return starts
	}
	for _, event := range []string{
		`{"id":"standup00001","summary":"Stand-up","start":{"dateTime":"2026-12-14T09:30:00+01:00","timeZone":"Europe/Berlin"},` +
			`"end":{"dateTime":"2026-12-14T10:00:00+01:00","timeZone":"Europe/Berlin"},"iCalUID":"standup@studio.example",` +
			`"recurrence":["RRULE:FREQ=WEEKLY;COUNT=4","EXDATE;TZID=Europe/Berlin:20261221T093000","EXDATE:20261228T083000Z",` +
			`"RDATE;TZID=Europe/Berlin:20261223T093000"]}`,
		`{"id":"market000001","summary":"Market","start":{"date":"2026-12-15"},"end":{"date":"2026-12-16"},"iCalUID":"market@studio.example",` +
			`"recurrence":["RRULE:FREQ=WEEKLY;COUNT=3","EXDATE;VALUE=DATE:20261222","RDATE;VALUE=DATE:20261224"]}`,
	} {
		if _, _, err := fake.PutGoogleEvent(testCalendarGoogleAccount, "work@calendar.example", []byte(event)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := client.Calendar(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{"Stand-up 2026-12-14T08:30:00Z", "Market 2026-12-14T23:00:00Z", "Stand-up 2026-12-23T08:30:00Z", "Market 2026-12-23T23:00:00Z",
		"Market 2026-12-28T23:00:00Z", "Stand-up 2027-01-04T08:30:00Z"}
	if stand := starts(); !slices.Equal(stand, want) {
		t.Fatalf("the calendar starts as %q", stand)
	}
	for _, uid := range []string{"standup@studio.example", "market@studio.example"} {
		series, err := client.Get(ctx, uid)
		if err != nil || series.Recurrence == "" || len(series.RecurrenceDates) != 1 || len(series.ExceptionDates) == 0 {
			t.Fatalf("%s reads as %+v, %v", uid, series, err)
		}
		changed := *series
		changed.Location = "Room 2"
		if _, err := client.Update(ctx, &changed, series.Revision, nil); err != nil {
			t.Fatalf("change %s: %v", uid, err)
		}
		if read, err := client.Get(ctx, uid); err != nil || read.Location != "Room 2" || !slices.EqualFunc(read.ExceptionDates, series.ExceptionDates, time.Time.Equal) ||
			!slices.EqualFunc(read.RecurrenceDates, series.RecurrenceDates, time.Time.Equal) {
			t.Fatalf("%s after the change: %+v, %v", uid, read, err)
		}
	}
	if stand := starts(); !slices.Equal(stand, want) {
		t.Fatalf("a change of each series left %q", stand)
	}
}
