//go:build !ios_extension && !sidecar_http

// The OAuth clients' listings against a provider whose pages never end (calendar_google.go, calendar_graph.go;
// MAILCAL-M13-12): each read stops at OauthListPageMaxCount pages and answers what it has, truncated, whatever the
// provider's next-page token or link says. Synthetic values only.

package sidecar_test

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A provider whose every answer names a next page: body gives the nth answer's JSON.
type testCalendarEndlessDoer struct {
	requests int
	body     func(page int) string
}

func (self *testCalendarEndlessDoer) Do(request *http.Request) (*http.Response, error) {
	self.requests += 1
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(self.body(self.requests))), Request: request}, nil
}

// Google's events and calendars and Graph's calendarView stop at the page cap, truncated.
func TestCalendarOauthListPagesBounded(t *testing.T) {
	settings := sidecar.DefaultCalendarSettings()
	connection := sidecar.NewId()
	window := &sidecar.CalendarListArgs{Start: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)}
	ctx := context.Background()

	events := &testCalendarEndlessDoer{body: func(page int) string {
		id := "e" + strconv.Itoa(page)
		return `{"items":[{"id":"` + id + `","etag":"\"1\"","status":"confirmed","summary":"Standup","start":{"dateTime":"2026-12-15T12:00:00Z"},` +
			`"end":{"dateTime":"2026-12-15T13:00:00Z"},"iCalUID":"` + id + `@google.example"}],"nextPageToken":"more"}`
	}}
	google, err := sidecar.NewCalendarGoogleClient(&sidecar.CalendarGoogleClientArgs{Base: "https://calendar-api.google.example/calendar/v3",
		Doer: events, Settings: settings, Link: &sidecar.CalendarLink{Form: sidecar.CalendarLinkFormGoogle, Connection: &connection,
			Calendar: &sidecar.CalendarLinkCalendar{Id: "work", Account: "ada@calendar.example"}}})
	if err != nil {
		t.Fatal(err)
	}
	listing, err := google.List(ctx, window)
	if err != nil || !listing.Truncated || events.requests != settings.OauthListPageMaxCount || len(listing.Events) != settings.OauthListPageMaxCount {
		t.Fatalf("google's endless events: %v, %d requests, truncated %v", err, events.requests, listing != nil && listing.Truncated)
	}

	calendars := &testCalendarEndlessDoer{body: func(page int) string {
		return `{"items":[{"id":"c` + strconv.Itoa(page) + `","summary":"Work","accessRole":"owner"}],"nextPageToken":"more"}`
	}}
	google, err = sidecar.NewCalendarGoogleClient(&sidecar.CalendarGoogleClientArgs{Base: "https://calendar-api.google.example/calendar/v3",
		Doer: calendars, Settings: settings, Link: &sidecar.CalendarLink{Form: sidecar.CalendarLinkFormGoogle, Connection: &connection,
			Calendar: &sidecar.CalendarLinkCalendar{Id: "work", Account: "ada@calendar.example"}}})
	if err != nil {
		t.Fatal(err)
	}
	listed, err := google.Calendars(ctx)
	if err != nil || calendars.requests != settings.OauthListPageMaxCount || len(listed) != settings.OauthListPageMaxCount {
		t.Fatalf("google's endless calendars: %v, %d requests", err, calendars.requests)
	}
	if _, err := google.Calendar(ctx); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeNotFound ||
		calendars.requests != 2*settings.OauthListPageMaxCount {
		t.Fatalf("google's endless calendars, the link's not among them: %v, %d requests", err, calendars.requests)
	}

	view := &testCalendarEndlessDoer{body: func(page int) string {
		id := "g" + strconv.Itoa(page)
		return `{"value":[{"id":"` + id + `","changeKey":"k","iCalUId":"` + id + `@graph.example","subject":"Standup",` +
			`"start":{"dateTime":"2026-12-15T12:00:00.0000000","timeZone":"UTC"},"end":{"dateTime":"2026-12-15T13:00:00.0000000","timeZone":"UTC"},` +
			`"type":"singleInstance"}],"@odata.nextLink":"https://graph.microsoft.example/v1.0/me/calendars/work/calendarView?$skip=` + strconv.Itoa(page) + `"}`
	}}
	graph, err := sidecar.NewCalendarGraphClient(&sidecar.CalendarGraphClientArgs{Base: "https://graph.microsoft.example/v1.0", Doer: view,
		Settings: settings, Link: &sidecar.CalendarLink{Form: sidecar.CalendarLinkFormMicrosoft, Connection: &connection,
			Calendar: &sidecar.CalendarLinkCalendar{Id: "work"}}})
	if err != nil {
		t.Fatal(err)
	}
	listing, err = graph.List(ctx, window)
	if err != nil || !listing.Truncated || view.requests != settings.OauthListPageMaxCount || len(listing.Events) != settings.OauthListPageMaxCount {
		t.Fatalf("graph's endless view: %v, %d requests", err, view.requests)
	}
}
