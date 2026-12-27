//go:build !ios_extension && !sidecar_http

// CalendarGoogleClient (calendar_google.go; MAILCAL-M13-12; DESIGN-COMPUTE §23.7's and §23.9's Google rows) against
// computetest.FakeCalendarServer's Google front, through a doer that carries a bearer token the fake accepts: an
// addition at the client-chosen id read back under the daemon's uid, a second insert a conflict; a patch and a removal
// at the etag, a stale one a conflict and a removed event deleted; sendUpdates all only for an event with attendees;
// a usage limit rate_limited with its wait and never link_rejected; a shared field of someone else's event
// not_organizer; a series' dates taken out and added kept through a change of it; reminders written, read and left
// alone; an event at an hour made a whole day's; and guests keeping their marks. Synthetic values only.

package sidecar_test

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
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

// A series with a date line that does not read is no series of the tools': one read without that date would be written
// back without it.
func TestCalendarGoogleSeriesWithAnUnreadDate(t *testing.T) {
	fake, client, _ := newTestCalendarGoogle(t)
	ctx := t.Context()
	put := func(line string) {
		t.Helper()
		event := `{"id":"standup00001","summary":"Stand-up","start":{"dateTime":"2026-12-14T09:30:00Z","timeZone":"UTC"},` +
			`"end":{"dateTime":"2026-12-14T10:00:00Z","timeZone":"UTC"},"iCalUID":"standup@studio.example",` +
			`"recurrence":["RRULE:FREQ=WEEKLY;COUNT=3","` + line + `"]}`
		if _, _, err := fake.PutGoogleEvent(testCalendarGoogleAccount, "work@calendar.example", []byte(event)); err != nil {
			t.Fatal(err)
		}
	}
	put("EXDATE:20261221T093000Z")
	if series, err := client.Get(ctx, "standup@studio.example"); err != nil || len(series.ExceptionDates) != 1 {
		t.Fatalf("a date that reads: %+v, %v", series, err)
	}
	// the provider takes a fraction of a second, which no iCalendar time has
	put("EXDATE;VALUE=DATE-TIME:20261221T093000.5")
	if series, err := client.Get(ctx, "standup@studio.example"); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeNotFound {
		t.Fatalf("a date that does not read: %+v, %v", series, err)
	}
}

// An event as the fake Google holds it, in the fields a change must leave alone or set.
type testCalendarGoogleHeld struct {
	Start     map[string]string `json:"start"`
	End       map[string]string `json:"end"`
	Reminders *struct {
		UseDefault bool `json:"useDefault"`
		Overrides  []struct {
			Method  string `json:"method"`
			Minutes int    `json:"minutes"`
		} `json:"overrides"`
	} `json:"reminders"`
	Attendees []struct {
		Email            string `json:"email"`
		Optional         bool   `json:"optional"`
		ResponseStatus   string `json:"responseStatus"`
		Comment          string `json:"comment"`
		AdditionalGuests int    `json:"additionalGuests"`
	} `json:"attendees"`
}

// The event at id on the fake's work calendar.
func testCalendarGoogleHeldAt(t *testing.T, fake *computetest.FakeCalendarServer, id string) *testCalendarGoogleHeld {
	t.Helper()
	content, ok := fake.GoogleEvent(testCalendarGoogleAccount, "work@calendar.example", id)
	held := &testCalendarGoogleHeld{}
	if !ok {
		t.Fatalf("no event %s", id)
	}
	if err := json.Unmarshal(content, held); err != nil {
		t.Fatal(err)
	}
	return held
}

// The reminders held writes, each as its method and minutes, and whether it takes the calendar's.
func (self *testCalendarGoogleHeld) reminders() (bool, []string) {
	reminders := []string{}
	if self.Reminders == nil {
		return true, reminders
	}
	for _, reminder := range self.Reminders.Overrides {
		reminders = append(reminders, reminder.Method+" "+strconv.Itoa(reminder.Minutes))
	}
	return self.Reminders.UseDefault, reminders
}

// The reminders the person approved reach Google and read back; an addition that names none takes the calendar's; a
// change of a title leaves the event's own as they stand, its mailed one too, and one that names others writes those.
func TestCalendarGoogleReminders(t *testing.T) {
	fake, client, clock := newTestCalendarGoogle(t)
	ctx := context.Background()
	plain := testCalendarGoogleEvent(t, clock, 0)
	written, err := client.Add(ctx, plain, nil)
	if err != nil {
		t.Fatal(err)
	}
	if calendars, own := testCalendarGoogleHeldAt(t, fake, written.Ref).reminders(); !calendars || len(own) != 0 {
		t.Errorf("an addition that names no reminder: the calendar's %v, its own %q", calendars, own)
	}
	reminded := testCalendarGoogleEvent(t, clock, 1)
	reminded.Reminders = []int{60, 10}
	if written, err = client.Add(ctx, reminded, nil); err != nil {
		t.Fatal(err)
	}
	if calendars, own := testCalendarGoogleHeldAt(t, fake, written.Ref).reminders(); calendars || !slices.Equal(own, []string{"popup 10", "popup 60"}) {
		t.Errorf("an addition's reminders: the calendar's %v, its own %q", calendars, own)
	}
	if read, err := client.Get(ctx, reminded.Uid); err != nil || !slices.Equal(read.Reminders, []int{10, 60}) {
		t.Fatalf("read back %+v, %v", read, err)
	}

	if _, _, err := fake.PutGoogleEvent(testCalendarGoogleAccount, "work@calendar.example", []byte(`{"id":"mailed000001","summary":"Dentist",`+
		`"start":{"dateTime":"2026-12-15T10:00:00Z"},"end":{"dateTime":"2026-12-15T11:00:00Z"},"iCalUID":"dentist@studio.example",`+
		`"reminders":{"useDefault":false,"overrides":[{"method":"email","minutes":1440},{"method":"popup","minutes":30}]}}`)); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		title     string
		reminders []int
		want      []string
	}{
		{title: "Dentist, moved", reminders: []int{30, 1440}, want: []string{"email 1440", "popup 30"}},
		{title: "Dentist, sooner", reminders: []int{15, 1440}, want: []string{"email 1440", "popup 15"}},
		{title: "Dentist, quietly", reminders: []int{}, want: []string{}},
	} {
		read, err := client.Get(ctx, "dentist@studio.example")
		if err != nil {
			t.Fatal(err)
		}
		changed := *read
		changed.Title, changed.Reminders = step.title, step.reminders
		if _, err := client.Update(ctx, &changed, read.Revision, nil); err != nil {
			t.Fatalf("%s: %v", step.title, err)
		}
		if calendars, own := testCalendarGoogleHeldAt(t, fake, "mailed000001").reminders(); calendars || !slices.Equal(own, step.want) {
			t.Errorf("%s: the calendar's %v, its own %q", step.title, calendars, own)
		}
	}
}

// An event at an hour made a whole day's, and one made an hour's again: Google joins a patch's times to those standing,
// so the form it no longer takes is cleared rather than left beside the new one, which Google refuses.
func TestCalendarGoogleTimedAndAllDay(t *testing.T) {
	fake, client, clock := newTestCalendarGoogle(t)
	ctx := context.Background()
	event := testCalendarGoogleEvent(t, clock, 0)
	written, err := client.Add(ctx, event, nil)
	if err != nil {
		t.Fatal(err)
	}
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	day := time.Date(2026, time.December, 15, 0, 0, 0, 0, berlin)
	for _, allDay := range []bool{true, false} {
		read, err := client.Get(ctx, event.Uid)
		if err != nil {
			t.Fatal(err)
		}
		changed := *read
		changed.AllDay, changed.Start, changed.End, changed.Zone = allDay, day, day.AddDate(0, 0, 1), "Europe/Berlin"
		want := map[string]string{"date": "2026-12-15"}
		if !allDay {
			changed.Start, changed.End = day.Add(9*time.Hour), day.Add(10*time.Hour)
			want = map[string]string{"dateTime": "2026-12-15T09:00:00+01:00", "timeZone": "Europe/Berlin"}
		}
		if _, err := client.Update(ctx, &changed, read.Revision, nil); err != nil {
			t.Fatalf("all day %v: %v", allDay, err)
		}
		if held := testCalendarGoogleHeldAt(t, fake, written.Ref); !maps.Equal(held.Start, want) {
			t.Errorf("all day %v: starts at %v", allDay, held.Start)
		}
		starts := changed.Start
		if allDay {
			// Google holds the date alone, which reads as that day in the client's zone: UTC, as this link names none
			starts = time.Date(2026, time.December, 15, 0, 0, 0, 0, time.UTC)
		}
		if after, err := client.Get(ctx, event.Uid); err != nil || after.AllDay != allDay || !after.Start.Equal(starts) {
			t.Errorf("all day %v: read back %+v, %v", allDay, after, err)
		}
	}
}

// A change of an event with guests writes the list whole, so each keeps what Google holds of them: that their coming is
// optional, what they said, and whom they bring; a guest added beside them has none of it.
func TestCalendarGoogleGuestsKeepTheirMarks(t *testing.T) {
	fake, client, _ := newTestCalendarGoogle(t)
	ctx := context.Background()
	if _, _, err := fake.PutGoogleEvent(testCalendarGoogleAccount, "work@calendar.example", []byte(`{"id":"dinner000001","summary":"Dinner",`+
		`"start":{"dateTime":"2026-12-15T18:00:00Z"},"end":{"dateTime":"2026-12-15T20:00:00Z"},"iCalUID":"dinner@studio.example","attendees":[`+
		`{"email":"bo@calendar.example","responseStatus":"accepted","comment":"No fish","additionalGuests":2},`+
		`{"email":"cy@calendar.example","responseStatus":"needsAction","optional":true}]}`)); err != nil {
		t.Fatal(err)
	}
	read, err := client.Get(ctx, "dinner@studio.example")
	if err != nil {
		t.Fatal(err)
	}
	changed := *read
	changed.Location = "The harbour"
	changed.Attendees = append(slices.Clone(read.Attendees), &sidecar.CalendarAttendee{Address: "di@calendar.example"})
	if _, err := client.Update(ctx, &changed, read.Revision, nil); err != nil {
		t.Fatal(err)
	}
	guests := testCalendarGoogleHeldAt(t, fake, "dinner000001").Attendees
	if len(guests) != 3 || guests[0].Comment != "No fish" || guests[0].AdditionalGuests != 2 || guests[0].ResponseStatus != "accepted" || guests[0].Optional ||
		!guests[1].Optional || guests[1].Comment != "" || guests[2].Email != "di@calendar.example" || guests[2].Optional || guests[2].Comment != "" ||
		guests[2].AdditionalGuests != 0 {
		t.Fatalf("the guests after a change of the place: %+v", guests)
	}
}
