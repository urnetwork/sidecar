//go:build !ios_extension && !sidecar_http

// The ICS client (DESIGN-COMPUTE §23.7's ics row; MAILCAL-M13-03), on computetest.FakeCalendarServer's feeds through the
// transport's stand (calendar_http_test.go): the file kept in memory for its 15 minutes, then asked for again
// conditionally, a 304 keeping it, a change read afresh, a reset address refused, and every write read_only_link.

package sidecar_test

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A feed of alice's personal calendar and the link that reads it.
func testCalendarIcsLink(t *testing.T, stand *testCalendarStand) (*computetest.FakeIcsFeed, *sidecar.CalendarLink) {
	t.Helper()
	feed, err := stand.fake.AddIcsFeed(&computetest.FakeIcsFeedArgs{Account: testCalendarUser, Calendar: "personal"})
	if err != nil {
		t.Fatal(err)
	}
	link := &sidecar.CalendarLink{Format: 1, Label: "feed", Form: sidecar.CalendarLinkFormIcs,
		Url: "https://" + computetest.FakeCalendarIcsHost, Calendar: &sidecar.CalendarLinkCalendar{Name: "Personal"},
		Salt: make([]byte, 16), TimeZone: "Europe/Berlin", Egress: sidecar.AclComputeEgressAuto}
	return feed, link
}

// The GETs the feed's host received.
func testCalendarIcsGets(stand *testCalendarStand) []*computetest.FakeCalendarRequest {
	return stand.requestsTo(computetest.FakeCalendarIcsHost)
}

// Within 15 minutes a second read sends nothing; after them the GET names the ETag and Last-Modified kept, and the
// 304 keeps the file another 15 minutes; a change of the calendar is read afresh; a reset address answers not_found.
func TestCalendarIcsConditionalGetAndCache(t *testing.T) {
	stand := newTestCalendarStand(t)
	_, writer := stand.client(stand.transport, stand.open(stand.caldavLink("personal"), testCalendarPassword))
	if _, err := writer.Add(context.Background(), testCalendarEvent(stand, "6666666666666666ffffffffffffffff@uid.calendar.example", "Dentist", 15), nil); err != nil {
		t.Fatal(err)
	}
	feed, link := testCalendarIcsLink(t, stand)
	opened := stand.open(link, feed.Url())
	read := func() *sidecar.CalendarListing {
		t.Helper()
		_, client := stand.client(stand.transport, opened)
		listing, err := client.List(context.Background(), testCalendarDays(stand))
		if err != nil {
			t.Fatal(err)
		}
		return listing
	}
	if listing := read(); len(listing.Events) != 1 || listing.Events[0].Title != "Dentist" {
		t.Fatalf("the first read: %+v", listing)
	}
	stand.clock.Advance(14 * time.Minute)
	read()
	if gets := testCalendarIcsGets(stand); len(gets) != 1 {
		t.Fatalf("%d GETs within the 15 minutes", len(gets))
	}
	stand.clock.Advance(2 * time.Minute)
	read()
	gets := testCalendarIcsGets(stand)
	if len(gets) != 2 || gets[1].Header.Get("If-None-Match") == "" || gets[1].Header.Get("If-Modified-Since") == "" || gets[1].Status != 304 {
		t.Fatalf("the conditional GET: %+v", gets)
	}
	stand.clock.Advance(14 * time.Minute)
	read()
	if gets := testCalendarIcsGets(stand); len(gets) != 2 {
		t.Errorf("the 304 did not keep the file: %d GETs", len(gets))
	}
	stand.clock.Advance(2 * time.Minute)
	if _, err := writer.Add(context.Background(), testCalendarEvent(stand, "7777777777777777aaaaaaaaaaaaaaaa@uid.calendar.example", "Gym", 18), nil); err != nil {
		t.Fatal(err)
	}
	if listing := read(); len(listing.Events) != 2 {
		t.Errorf("after a change: %+v", listing.Events)
	}
	if gets := testCalendarIcsGets(stand); gets[len(gets)-1].Status != 200 {
		t.Errorf("a changed feed's GET answered %d", gets[len(gets)-1].Status)
	}
	feed.Reset()
	stand.clock.Advance(16 * time.Minute)
	_, client := stand.client(stand.transport, opened)
	if _, err := client.List(context.Background(), testCalendarDays(stand)); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeNotFound {
		t.Errorf("a reset address: %v", err)
	}
	for _, request := range testCalendarIcsGets(stand) {
		if request.Header.Get("Authorization") != "" || request.Header.Get("User-Agent") != "ur-calendar/2026.11.30-test" {
			t.Errorf("a feed's GET carried %q as %q", request.Header.Get("Authorization"), request.Header.Get("User-Agent"))
		}
	}
}

// Calls that need a link's file at once wait for one GET, which outlasts the call that sent it: one that gives up and
// ends its path leaves the others theirs. The window is the link's own to keep. What each is answered is its own: a
// change to it reaches no other call.
func TestCalendarIcsOneGetForWaitingCalls(t *testing.T) {
	stand := newTestCalendarStand(t)
	_, writer := stand.client(stand.transport, stand.open(stand.caldavLink("personal"), testCalendarPassword))
	if _, err := writer.Add(t.Context(), testCalendarEvent(stand, "9999999999999999cccccccccccccccc@uid.calendar.example", "Dentist", 15), nil); err != nil {
		t.Fatal(err)
	}
	feed, link := testCalendarIcsLink(t, stand)
	opened := stand.open(link, feed.Url())
	stand.dialer.held = make(chan struct{})
	type answer struct {
		listing *sidecar.CalendarListing
		err     error
	}
	list := func(ctx context.Context, answers chan *answer) {
		path, client := stand.client(stand.transport, opened)
		go func() {
			defer path.Close()
			listing, err := client.List(ctx, testCalendarDays(stand))
			answers <- &answer{listing: listing, err: err}
		}()
	}
	firstCtx, leave := context.WithCancel(t.Context())
	defer leave()
	firstAnswers, answers := make(chan *answer, 1), make(chan *answer, 4)
	list(firstCtx, firstAnswers)
	sidecar.AwaitCalendarFeedCallsForTest(t, stand.transport, 1)
	for range cap(answers) {
		list(t.Context(), answers)
	}
	sidecar.AwaitCalendarFeedCallsForTest(t, stand.transport, 1+cap(answers))
	leave()
	if answer := <-firstAnswers; answer.err == nil {
		t.Fatal("a call that gave up was answered")
	}
	close(stand.dialer.held)
	for range cap(answers) {
		answer := <-answers
		if answer.err != nil {
			t.Fatal(answer.err)
		}
		if events := answer.listing.Events; len(events) != 1 || events[0].Title != "Dentist" {
			t.Fatalf("a call was answered %+v", events)
		}
		answer.listing.Events[0].Title = "changed by one call"
	}
	if gets := testCalendarIcsGets(stand); len(gets) != 1 {
		t.Fatalf("%d GETs for calls at once", len(gets))
	}
	windows := stand.dialer.opened()
	if last := windows[len(windows)-1]; last.args.Keep == nil || *last.args.Keep != opened.RepoId {
		t.Errorf("the feed's window is kept for %v, not its link", last.args.Keep)
	}
	_, client := stand.client(stand.transport, opened)
	event, err := client.Get(t.Context(), "9999999999999999cccccccccccccccc@uid.calendar.example")
	if err != nil || event.Title != "Dentist" {
		t.Errorf("the next call reads %+v, %v", event, err)
	}
}

// A file that does not read is kept as one that does: it refuses each call for 15 minutes and is not fetched again.
func TestCalendarIcsBrokenFileFetchedOnce(t *testing.T) {
	stand := newTestCalendarStand(t)
	settings := stand.transport.Settings()
	settings.IcsComponentMaxCount = 0
	_, writer := stand.client(stand.transport, stand.open(stand.caldavLink("personal"), testCalendarPassword))
	if _, err := writer.Add(t.Context(), testCalendarEvent(stand, "aaaaaaaaaaaaaaaaeeeeeeeeeeeeeeee@uid.calendar.example", "Gym", 15), nil); err != nil {
		t.Fatal(err)
	}
	feed, link := testCalendarIcsLink(t, stand)
	opened := stand.open(link, feed.Url())
	for range 3 {
		_, client := stand.client(stand.transport, opened)
		if _, err := client.List(t.Context(), testCalendarDays(stand)); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeTooLarge {
			t.Fatalf("a file past the reader's bounds: %v", err)
		}
	}
	if gets := testCalendarIcsGets(stand); len(gets) != 1 {
		t.Errorf("%d GETs of a file that does not read", len(gets))
	}
}

// An ics link only reads: every write answers read_only_link and nothing reaches the provider.
func TestCalendarIcsReadsOnly(t *testing.T) {
	stand := newTestCalendarStand(t)
	feed, link := testCalendarIcsLink(t, stand)
	_, client := stand.client(stand.transport, stand.open(link, feed.Url()))
	event := testCalendarEvent(stand, "8888888888888888bbbbbbbbbbbbbbbb@uid.calendar.example", "x", 8)
	if _, err := client.Add(context.Background(), event, nil); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeReadOnlyLink {
		t.Errorf("add: %v", err)
	}
	if _, err := client.Update(context.Background(), event, "etag", nil); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeReadOnlyLink {
		t.Errorf("update: %v", err)
	}
	if err := client.Delete(context.Background(), event, "etag", nil); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeReadOnlyLink {
		t.Errorf("delete: %v", err)
	}
	if audience, err := client.Audience(context.Background()); err != nil || audience.Reported {
		t.Errorf("a feed's audience: %+v, %v", audience, err)
	}
	if writes := stand.fake.Writes(); len(writes) != 0 {
		t.Errorf("%d writes reached the provider", len(writes))
	}
}
