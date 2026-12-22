//go:build !ios_extension && !sidecar_http

// The CalDAV client and its discovery (DESIGN-COMPUTE §23.7's caldav row; MAILCAL-M13-03), on
// computetest.FakeCalendarServer through the transport's stand (calendar_http_test.go): discovery by the well-known,
// the principal, the home set and the privileges, a partition host within the registrable domain passing; creates
// that write no second copy; changes and removals held to the ETag read; recurrences expanded by the server or on the
// device alike; RFC 6638's organizer and Schedule-Reply; and the provider's answers as §23.11's codes.

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// An event of alice's, at an hour of the stand's clock's next day in Berlin.
func testCalendarEvent(stand *testCalendarStand, uid string, title string, hour int) *sidecar.CalendarEvent {
	berlin, _ := time.LoadLocation("Europe/Berlin")
	day := stand.clock.Now().In(berlin).AddDate(0, 0, 1)
	start := time.Date(day.Year(), day.Month(), day.Day(), hour, 0, 0, 0, berlin)
	return &sidecar.CalendarEvent{Uid: uid, Title: title, Start: start, End: start.Add(time.Hour), Zone: "Europe/Berlin"}
}

// The window of the stand's next three days.
func testCalendarDays(stand *testCalendarStand) *sidecar.CalendarListArgs {
	return &sidecar.CalendarListArgs{Start: stand.clock.Now(), End: stand.clock.Now().AddDate(0, 0, 3)}
}

// Discovery from the host alone follows the well-known to the principal and its home set, and reads each calendar's
// name, zone and privileges; an iCloud-shaped account's home set on its partition host passes and is listed with the
// credential; a home set on another registrable domain is refused.
func TestCalendarCaldavDiscovery(t *testing.T) {
	stand := newTestCalendarStand(t)
	discovered, err := stand.discover(testCalendarHost, testCalendarUser, testCalendarPassword)
	if err != nil {
		t.Fatal(err)
	}
	if discovered.Principal != "https://"+testCalendarHost+"/dav/"+testCalendarUser+"/" ||
		discovered.HomeSet != "https://"+testCalendarHost+"/dav/"+testCalendarUser+"/calendars/" ||
		!slices.Equal(discovered.Addresses, []string{testCalendarUser + "@calendar.example"}) || len(discovered.Collections) != 2 {
		t.Fatalf("discovered %+v", discovered)
	}
	byName := map[string]*sidecar.CalendarCaldavCollection{}
	for _, collection := range discovered.Collections {
		byName[collection.Info.Name] = collection
	}
	personal, shared := byName["Personal"], byName["Shared"]
	if personal == nil || !personal.Info.Writable || personal.Info.TimeZone != "Europe/Berlin" ||
		personal.Url != "https://"+testCalendarHost+"/dav/"+testCalendarUser+"/calendars/personal/" {
		t.Errorf("personal: %+v", personal)
	}
	if shared == nil || shared.Info.Writable {
		t.Errorf("shared: %+v", shared)
	}
	if !slices.Equal(discovered.Hosts, []string{testCalendarHost}) || discovered.Exit == nil {
		t.Errorf("hosts %v, exit %+v", discovered.Hosts, discovered.Exit)
	}

	// iCloud's shape: the home set on a partition host of the same registrable domain
	if err := stand.fake.AddAccount(&computetest.FakeCalendarAccountArgs{Protocol: computetest.FakeCalendarCaldav,
		Name: testCalendarIcloudUser, Password: testCalendarPassword, Host: testCalendarIcloudHost,
		PartitionHost: testCalendarPartitionHost, WellKnownStatus: 308}); err != nil {
		t.Fatal(err)
	}
	if _, err := stand.fake.AddCalendar(testCalendarIcloudUser, &computetest.FakeCalendarArgs{Id: "home", Name: "Home",
		TimeZone: "America/Los_Angeles", Sharing: &computetest.FakeCalendarSharing{Dialect: computetest.FakeCalendarSharingIcloud,
			Sharees: []*computetest.FakeCalendarSharee{{Href: "mailto:friend@calendar.example", Accepted: true}}}}); err != nil {
		t.Fatal(err)
	}
	icloud, err := stand.discover(testCalendarIcloudHost, testCalendarIcloudUser, testCalendarPassword)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(icloud.Hosts, []string{testCalendarIcloudHost, testCalendarPartitionHost}) || len(icloud.Collections) != 1 ||
		!strings.HasPrefix(icloud.Collections[0].Url, "https://"+testCalendarPartitionHost+"/") {
		t.Fatalf("icloud: hosts %v, collections %+v", icloud.Hosts, icloud.Collections)
	}
	if audience := icloud.Collections[0].Audience; audience.Text() != "shared with 1 person" {
		t.Errorf("the reported audience: %q", audience.Text())
	}
	for _, request := range stand.requestsTo(testCalendarPartitionHost) {
		if !strings.HasPrefix(request.Header.Get("Authorization"), "Basic ") {
			t.Errorf("a request to the partition host without the credential: %s", request.Path)
		}
	}

	// a principal whose home set names another registrable domain
	if err := stand.fake.AddAccount(&computetest.FakeCalendarAccountArgs{Protocol: computetest.FakeCalendarCaldav,
		Name: "otto", Password: testCalendarPassword, Host: "caldav.first.example", PartitionHost: "p1-caldav.second.example"}); err != nil {
		t.Fatal(err)
	}
	if _, err := stand.fake.AddCalendar("otto", &computetest.FakeCalendarArgs{Id: "home", Name: "Home"}); err != nil {
		t.Fatal(err)
	}
	if _, err := stand.discover("caldav.first.example", "otto", testCalendarPassword); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeAddressRefused {
		t.Errorf("a home set off the registrable domain: %v", err)
	}
	if requests := stand.requestsTo("p1-caldav.second.example"); len(requests) != 0 {
		t.Errorf("%d requests reached the other domain", len(requests))
	}
}

// A create is a PUT to <uid>.ics under If-None-Match: *: a second one, a retry, writes no second copy and answers
// conflict, and the event reads back with its ETag and href.
func TestCalendarCaldavCreateOnly(t *testing.T) {
	stand := newTestCalendarStand(t)
	_, client := stand.client(stand.transport, stand.open(stand.caldavLink("personal"), testCalendarPassword))
	event := testCalendarEvent(stand, "0123456789abcdef0123456789abcdef@uid.calendar.example", "Lunch with Bo", 12)
	written, err := client.Add(context.Background(), event, nil)
	if err != nil {
		t.Fatal(err)
	}
	if written.Ref != "0123456789abcdef0123456789abcdef@uid.calendar.example.ics" || written.Revision == "" {
		t.Fatalf("written %+v", written)
	}
	if _, err := client.Add(context.Background(), event, nil); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeConflict {
		t.Errorf("a second create: %v", err)
	}
	objects, err := stand.fake.CaldavObjects(testCalendarUser, "personal")
	if err != nil || len(objects) != 1 {
		t.Fatalf("%d objects, %v", len(objects), err)
	}
	writes := stand.fake.Writes()
	if len(writes) != 2 || writes[0].IfNoneMatch != "*" || !writes[0].Applied || writes[1].Applied {
		t.Errorf("writes %+v", writes)
	}
	read, err := client.Get(context.Background(), event.Uid)
	if err != nil || read.Title != "Lunch with Bo" || read.Revision != written.Revision || read.Ref != written.Ref {
		t.Fatalf("read back %+v, %v", read, err)
	}
	listing, err := client.List(context.Background(), testCalendarDays(stand))
	if err != nil || len(listing.Events) != 1 || listing.Events[0].Uid != event.Uid {
		t.Fatalf("listed %+v, %v", listing, err)
	}
}

// A change or removal is held to the ETag read: where the event changed meanwhile, conflict, and nothing is written.
func TestCalendarCaldavIfMatchConflict(t *testing.T) {
	stand := newTestCalendarStand(t)
	_, client := stand.client(stand.transport, stand.open(stand.caldavLink("personal"), testCalendarPassword))
	event := testCalendarEvent(stand, "1111111111111111aaaaaaaaaaaaaaaa@uid.calendar.example", "Standup", 9)
	if _, err := client.Add(context.Background(), event, nil); err != nil {
		t.Fatal(err)
	}
	read, err := client.Get(context.Background(), event.Uid)
	if err != nil {
		t.Fatal(err)
	}
	// someone else changes it after the read
	other := *read
	other.Title = "Standup, moved"
	if _, err := client.Update(context.Background(), &other, read.Revision, nil); err != nil {
		t.Fatal(err)
	}
	changed := *read
	changed.Title = "Standup, renamed by the agent"
	if _, err := client.Update(context.Background(), &changed, read.Revision, nil); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeConflict {
		t.Errorf("a change at a stale ETag: %v", err)
	}
	if err := client.Delete(context.Background(), read, read.Revision, nil); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeConflict {
		t.Errorf("a removal at a stale ETag: %v", err)
	}
	now, err := client.Get(context.Background(), event.Uid)
	if err != nil || now.Title != "Standup, moved" {
		t.Fatalf("after the refusals: %+v, %v", now, err)
	}
	if err := client.Delete(context.Background(), now, now.Revision, nil); err != nil {
		t.Errorf("a removal at the ETag read: %v", err)
	}
	if _, err := client.Get(context.Background(), event.Uid); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeNotFound {
		t.Errorf("after the removal: %v", err)
	}
}

// A weekly series reads as the same instances whether the server expands it or, where it does not, the device does.
func TestCalendarCaldavExpandServerAndDevice(t *testing.T) {
	stand := newTestCalendarStand(t)
	if _, err := stand.fake.AddCalendar(testCalendarUser, &computetest.FakeCalendarArgs{Id: "plain", Name: "Plain",
		TimeZone: "Europe/Berlin", NoExpand: true}); err != nil {
		t.Fatal(err)
	}
	series := testCalendarEvent(stand, "2222222222222222bbbbbbbbbbbbbbbb@uid.calendar.example", "Daily review", 17)
	series.Recurrence = "FREQ=DAILY;COUNT=5"
	instancesOf := func(calendarId string) []time.Time {
		link := stand.caldavLink(calendarId)
		link.Writable = true
		_, client := stand.client(stand.transport, stand.open(link, testCalendarPassword))
		if _, err := client.Add(context.Background(), series, nil); err != nil {
			t.Fatal(err)
		}
		listing, err := client.List(context.Background(), testCalendarDays(stand))
		if err != nil {
			t.Fatal(err)
		}
		starts := []time.Time{}
		for _, event := range listing.Events {
			// an occurrence is named by the start the listing shows, in the same zone
			if event.Uid != series.Uid || event.RecurrenceId.Format(time.RFC3339) != event.Start.Format(time.RFC3339) {
				t.Errorf("%s: an instance %+v", calendarId, event)
			}
			starts = append(starts, event.Start.UTC())
		}
		return starts
	}
	expanded, device := instancesOf("personal"), instancesOf("plain")
	if len(expanded) < 2 || !slices.EqualFunc(expanded, device, time.Time.Equal) {
		t.Fatalf("the server's %v, the device's %v", expanded, device)
	}
}

// An event with attendees carries the principal's address as ORGANIZER with SCHEDULE-AGENT=SERVER, so the server
// invites them; a removal with Schedule-Reply: F sends an invitation's organizer no decline.
func TestCalendarCaldavScheduling(t *testing.T) {
	stand := newTestCalendarStand(t)
	_, client := stand.client(stand.transport, stand.open(stand.caldavLink("personal"), testCalendarPassword))
	event := testCalendarEvent(stand, "3333333333333333cccccccccccccccc@uid.calendar.example", "Planning", 10)
	event.Attendees = []*sidecar.CalendarAttendee{{Address: "bo@calendar.example"}}
	if _, err := client.Add(context.Background(), event, nil); err != nil {
		t.Fatal(err)
	}
	writes := stand.fake.Writes()
	body := string(writes[len(writes)-1].Body)
	if !strings.Contains(body, "ORGANIZER;SCHEDULE-AGENT=SERVER:mailto:"+testCalendarUser+"@calendar.example") {
		t.Errorf("the written organizer:\n%s", body)
	}
	if notices := stand.fake.Notices(); len(notices) != 1 || notices[0].Method != computetest.FakeCalendarNoticeRequest || notices[0].To != "bo@calendar.example" {
		t.Errorf("notices %+v", notices)
	}

	// an invitation the person received, removed without a decline
	invitation := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\nUID:invite-1@calendar.example\r\n" +
		"DTSTAMP:20261201T090000Z\r\nDTSTART:20261202T090000Z\r\nDTEND:20261202T100000Z\r\nSUMMARY:Their meeting\r\n" +
		"ORGANIZER:mailto:host@calendar.example\r\nATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:" + testCalendarUser + "@calendar.example\r\n" +
		"END:VEVENT\r\nEND:VCALENDAR\r\n"
	if _, err := stand.fake.PutCaldavObject(testCalendarUser, "personal", "invite-1.ics", invitation); err != nil {
		t.Fatal(err)
	}
	received, err := client.Get(context.Background(), "invite-1@calendar.example")
	if err != nil || received.OwnAnswer != "needs-action" {
		t.Fatalf("the invitation %+v, %v", received, err)
	}
	before := len(stand.fake.Notices())
	if err := client.Delete(context.Background(), received, received.Revision, &sidecar.CalendarWriteOptions{ScheduleReplyFalse: true}); err != nil {
		t.Fatal(err)
	}
	writes = stand.fake.Writes()
	if last := writes[len(writes)-1]; last.Method != "DELETE" || last.ScheduleReply != "F" || !last.Applied {
		t.Errorf("the removal %+v", last)
	}
	if notices := stand.fake.Notices(); len(notices) != before {
		t.Errorf("a decline was sent: %+v", notices[before:])
	}
}

// The provider's answers as §23.11's codes: a wrong password 401 link_rejected, a read-only calendar's 403
// need-privileges read_only_link, a missing event 404 not_found, a stale ETag 412 conflict.
func TestCalendarCaldavErrorCodes(t *testing.T) {
	stand := newTestCalendarStand(t)
	_, rejected := stand.client(stand.transport, stand.open(stand.caldavLink("personal"), "wrong-password"))
	if _, err := rejected.Calendar(context.Background()); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeLinkRejected {
		t.Errorf("401: %v", err)
	}
	shared := stand.caldavLink("shared")
	// a record that claims it writes: the server still refuses
	shared.Writable = true
	_, readOnly := stand.client(stand.transport, stand.open(shared, testCalendarPassword))
	if _, err := readOnly.Add(context.Background(), testCalendarEvent(stand, "4444444444444444dddddddddddddddd@uid.calendar.example", "x", 8), nil); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeReadOnlyLink {
		t.Errorf("403 need-privileges: %v", err)
	}
	_, client := stand.client(stand.transport, stand.open(stand.caldavLink("personal"), testCalendarPassword))
	if _, err := client.Get(context.Background(), "nothing-here@uid.calendar.example"); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeNotFound {
		t.Errorf("404: %v", err)
	}
	event := testCalendarEvent(stand, "5555555555555555eeeeeeeeeeeeeeee@uid.calendar.example", "Review", 14)
	written, err := client.Add(context.Background(), event, nil)
	if err != nil {
		t.Fatal(err)
	}
	event.Ref = written.Ref
	if _, err := client.Update(context.Background(), event, "not-the-etag", nil); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeConflict {
		t.Errorf("412: %v", err)
	}
	stand.fake.FailNext(&computetest.FakeCalendarFailure{Protocol: computetest.FakeCalendarCaldav, Status: 429, RetryAfter: 30 * time.Second})
	_, err = client.Calendar(context.Background())
	var refusal *sidecar.CalendarError
	if !errors.As(err, &refusal) || refusal.Code != sidecar.CalendarCodeRateLimited || refusal.RetryAfter != 30*time.Second {
		t.Errorf("429: %v", err)
	}
	stand.fake.FailNext(&computetest.FakeCalendarFailure{Protocol: computetest.FakeCalendarCaldav, Status: 503})
	if _, err := client.Calendar(context.Background()); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeUnreachable {
		t.Errorf("503: %v", err)
	}
}
