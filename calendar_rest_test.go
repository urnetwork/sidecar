//go:build !ios_extension && !sidecar_http

// What a change of an event leaves as it stands (DESIGN-COMPUTE §23.8, §23.9): iCalendar replaces an object whole, so a
// change of a title must write back the meeting's link, its attachment, a private event's CLASS, its alarms, its
// people's own parameters and a sender's own zone; an object with a part this build does not read is not written over;
// and a series moved in time takes with it the occurrences somebody took out or changed. On computetest's CalDAV
// front, through the client and the tools, the object compared as the server keeps it. Synthetic values only.

package sidecar_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A calendar object holding what the event model does not: written by another client, in the stand's next days.
const testCalendarRestIcs = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//another client//EN\r\nBEGIN:VEVENT\r\n" +
	"UID:clinic@calendar.example\r\nDTSTAMP:20261201T090000Z\r\nDTSTART;TZID=Europe/Berlin:20261203T090000\r\n" +
	"DTEND;TZID=Europe/Berlin:20261203T100000\r\nSUMMARY;LANGUAGE=en:Clinic\r\nLOCATION:Room 4\r\n" +
	"DESCRIPTION:Bring the letter\r\nX-ALT-DESC;FMTTYPE=text/html:<b>Bring the letter</b>\r\nGEO:52.52;13.40\r\n" +
	"URL:https://clinic.example/visit\r\nCLASS:PRIVATE\r\nTRANSP:TRANSPARENT\r\nCATEGORIES:Health\r\nPRIORITY:3\r\n" +
	"ATTACH;FMTTYPE=application/pdf:https://clinic.example/letter.pdf\r\nX-CLINIC-ROOM:4b\r\n" +
	"ORGANIZER;CN=Clinic;SENT-BY=\"mailto:desk@clinic.example\":mailto:alice@calendar.example\r\n" +
	"ATTENDEE;CN=Bo;CUTYPE=INDIVIDUAL;PARTSTAT=ACCEPTED;ROLE=REQ-PARTICIPANT;RSVP=TRUE;SCHEDULE-STATUS=\"2.0\":mailto:bo@calendar.example\r\n" +
	"BEGIN:VALARM\r\nACTION:EMAIL\r\nATTENDEE:mailto:alice@calendar.example\r\nDESCRIPTION:The clinic tomorrow\r\n" +
	"SUMMARY:Clinic\r\nTRIGGER:-PT60M\r\nEND:VALARM\r\n" +
	"BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:Ask for the bill\r\nTRIGGER;RELATED=END:-PT5M\r\nEND:VALARM\r\n" +
	"END:VEVENT\r\nEND:VCALENDAR\r\n"

// The one object of alice's calendar as the server keeps it, its folded lines joined.
func testCalendarObject(t *testing.T, stand *testCalendarStand) string {
	t.Helper()
	objects, err := stand.fake.CaldavObjects(testCalendarUser, "personal")
	if err != nil || len(objects) != 1 {
		t.Fatalf("%d objects, %v", len(objects), err)
	}
	return strings.ReplaceAll(strings.ReplaceAll(objects[0].Ics, "\r\n ", ""), "\r\n", "\n")
}

// The lines of object that want names and it does not hold.
func testCalendarMissing(object string, want ...string) []string {
	lines := strings.Split(object, "\n")
	return slices.DeleteFunc(want, func(line string) bool { return slices.Contains(lines, line) })
}

// A change of an event's title writes back everything else its object held; a change of its place, its text and its
// start takes away what said the old ones again; a reminder kept keeps its alarm, and one taken away goes.
func TestCalendarCaldavChangeKeepsTheRest(t *testing.T) {
	ctx := context.Background()
	stand := newTestCalendarStand(t)
	_, client := stand.client(stand.transport, stand.open(stand.caldavLink("personal"), testCalendarPassword))
	if _, err := stand.fake.PutCaldavObject(testCalendarUser, "personal", "clinic.ics", testCalendarRestIcs); err != nil {
		t.Fatal(err)
	}
	read, err := client.Get(ctx, "clinic@calendar.example")
	if err != nil || !slices.Equal(read.Reminders, []int{60}) {
		t.Fatalf("read %+v, %v", read, err)
	}
	changed := *read
	changed.Title = "Clinic, second visit"
	if _, err := client.Update(ctx, &changed, read.Revision, nil); err != nil {
		t.Fatal(err)
	}
	object := testCalendarObject(t, stand)
	always := []string{"URL:https://clinic.example/visit", "CLASS:PRIVATE", "TRANSP:TRANSPARENT", "CATEGORIES:Health", "PRIORITY:3",
		"ATTACH;FMTTYPE=application/pdf:https://clinic.example/letter.pdf", "X-CLINIC-ROOM:4b", "TRIGGER;RELATED=END:-PT5M",
		"DESCRIPTION:Ask for the bill"}
	if missing := testCalendarMissing(object, append([]string{"SUMMARY:Clinic\\, second visit", "DESCRIPTION:Bring the letter",
		"X-ALT-DESC;FMTTYPE=text/html:<b>Bring the letter</b>", "GEO:52.52;13.40", "ACTION:EMAIL", "TRIGGER:-PT60M",
		"SUMMARY:Clinic"}, always...)...); 0 < len(missing) {
		t.Errorf("a change of the title lost %q:\n%s", missing, object)
	}
	for _, line := range strings.Split(object, "\n") {
		switch {
		case strings.HasPrefix(line, "ATTENDEE;") && strings.Contains(line, "bo@"):
			if !strings.Contains(line, "RSVP=TRUE") || !strings.Contains(line, "CUTYPE=INDIVIDUAL") || !strings.Contains(line, "PARTSTAT=ACCEPTED") ||
				strings.Contains(line, "SCHEDULE-STATUS") {
				t.Errorf("the attendee: %s", line)
			}
		case strings.HasPrefix(line, "ORGANIZER"):
			if !strings.Contains(line, "desk@clinic.example") || !strings.Contains(line, "CN=Clinic") {
				t.Errorf("the organizer: %s", line)
			}
		}
	}

	// its place, its text and its reminders changed, and its start moved by an hour
	if read, err = client.Get(ctx, "clinic@calendar.example"); err != nil {
		t.Fatal(err)
	}
	changed = *read
	changed.Location, changed.Description, changed.Reminders = "Room 9", "Bring nothing", []int{15}
	changed.Start, changed.End = read.Start.Add(time.Hour), read.End.Add(time.Hour)
	if _, err := client.Update(ctx, &changed, read.Revision, nil); err != nil {
		t.Fatal(err)
	}
	object = testCalendarObject(t, stand)
	if missing := testCalendarMissing(object, append([]string{"LOCATION:Room 9", "DESCRIPTION:Bring nothing", "TRIGGER:-PT15M",
		"DTSTART;TZID=Europe/Berlin:20261203T100000"}, always...)...); 0 < len(missing) {
		t.Errorf("the second change lost %q:\n%s", missing, object)
	}
	for _, gone := range []string{"X-ALT-DESC", "GEO:", "ACTION:EMAIL", "-PT60M"} {
		if strings.Contains(object, gone) {
			t.Errorf("the second change kept %q:\n%s", gone, object)
		}
	}
}

// An alarm set at a time of its own goes off as long before the event's new start; an event that did not move keeps it
// as it was.
func TestCalendarCaldavAlarmFollowsTheStart(t *testing.T) {
	ctx := context.Background()
	stand := newTestCalendarStand(t)
	_, client := stand.client(stand.transport, stand.open(stand.caldavLink("personal"), testCalendarPassword))
	ics := strings.Replace(testCalendarRestIcs, "TRIGGER:-PT60M", "TRIGGER;VALUE=DATE-TIME:20261203T070000Z", 1)
	if _, err := stand.fake.PutCaldavObject(testCalendarUser, "personal", "clinic.ics", ics); err != nil {
		t.Fatal(err)
	}
	for _, moved := range []time.Duration{0, 2 * time.Hour} {
		read, err := client.Get(ctx, "clinic@calendar.example")
		if err != nil || !slices.Equal(read.Reminders, []int{60}) {
			t.Fatalf("read %+v, %v", read, err)
		}
		changed := *read
		changed.Title = "Clinic, again"
		changed.Start, changed.End = read.Start.Add(moved), read.End.Add(moved)
		if _, err := client.Update(ctx, &changed, read.Revision, nil); err != nil {
			t.Fatal(err)
		}
		want := "TRIGGER;VALUE=DATE-TIME:20261203T070000Z"
		if moved != 0 {
			want = "TRIGGER:-PT60M"
		}
		if missing := testCalendarMissing(testCalendarObject(t, stand), want, "ACTION:EMAIL"); 0 < len(missing) {
			t.Errorf("moved by %v, the object lacks %q", moved, missing)
		}
	}
}

// One occurrence of a series taken out rewrites the series: its other occurrences keep what they held, the one changed
// alone among them.
func TestCalendarCaldavOccurrenceKeepsTheSeries(t *testing.T) {
	ctx := context.Background()
	stand := newTestCalendarStand(t)
	tools, _ := stand.tools(nil)
	series := strings.Replace(testCalendarRestIcs, "SUMMARY;LANGUAGE=en:Clinic\r\n", "SUMMARY;LANGUAGE=en:Clinic\r\nRRULE:FREQ=DAILY;COUNT=5\r\n", 1)
	for _, line := range []string{"ORGANIZER;", "ATTENDEE;"} {
		// nobody is on it, so its removal asks no approval
		start := strings.Index(series, line)
		series = series[:start] + series[start+strings.Index(series[start:], "\r\n")+2:]
	}
	override := "BEGIN:VEVENT\r\nUID:clinic@calendar.example\r\nDTSTAMP:20261201T090000Z\r\n" +
		"RECURRENCE-ID;TZID=Europe/Berlin:20261205T090000\r\nDTSTART;TZID=Europe/Berlin:20261205T110000\r\n" +
		"DTEND;TZID=Europe/Berlin:20261205T120000\r\nSUMMARY:Clinic\\, later\r\nURL:https://clinic.example/later\r\nEND:VEVENT\r\n"
	series = strings.Replace(series, "END:VCALENDAR", override+"END:VCALENDAR", 1)
	if _, err := stand.fake.PutCaldavObject(testCalendarUser, "personal", "clinic.ics", series); err != nil {
		t.Fatal(err)
	}
	result, err := tools.Write(ctx, stand.env(&testCalendarRun{}, false), sidecar.CalendarToolDelete,
		[]byte(`{"items":[{"uid":"clinic@calendar.example","occurrence":"2026-12-04T09:00:00+01:00"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if answer := testCalendarAnswers(t, result).Events[0]; answer.State != sidecar.CalendarStateDeleted {
		t.Fatalf("the removal: %+v", answer)
	}
	object := testCalendarObject(t, stand)
	if missing := testCalendarMissing(object, "EXDATE;TZID=Europe/Berlin:20261204T090000", "URL:https://clinic.example/visit", "CLASS:PRIVATE",
		"ATTACH;FMTTYPE=application/pdf:https://clinic.example/letter.pdf", "ACTION:EMAIL", "SUMMARY:Clinic\\, later",
		"URL:https://clinic.example/later", "RECURRENCE-ID;TZID=Europe/Berlin:20261205T090000"); 0 < len(missing) {
		t.Errorf("the removal of one occurrence lost %q:\n%s", missing, object)
	}
}

// An object with an occurrence that does not read, or whose occurrences stand without their series, is not written over:
// a change is refused before anybody is asked, and the object stands as it was; its removal, which loses nothing it did
// not name, still goes.
func TestCalendarCaldavLeavesWhatItCannotWrite(t *testing.T) {
	ctx := context.Background()
	for name, ics := range map[string]string{
		"an occurrence that does not read": strings.Replace(testCalendarRestIcs, "END:VCALENDAR", "BEGIN:VEVENT\r\nUID:clinic@calendar.example\r\n"+
			"DTSTAMP:20261201T090000Z\r\nRECURRENCE-ID:20261204T080000Z\r\nDTSTART:some day\r\nSUMMARY:Unread\r\nEND:VEVENT\r\nEND:VCALENDAR", 1),
		"occurrences without their series": "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//another client//EN\r\n" +
			"BEGIN:VEVENT\r\nUID:clinic@calendar.example\r\nDTSTAMP:20261201T090000Z\r\nRECURRENCE-ID:20261203T080000Z\r\n" +
			"DTSTART:20261203T080000Z\r\nDTEND:20261203T090000Z\r\nSUMMARY:First\r\nEND:VEVENT\r\n" +
			"BEGIN:VEVENT\r\nUID:clinic@calendar.example\r\nDTSTAMP:20261201T090000Z\r\nRECURRENCE-ID:20261204T080000Z\r\n" +
			"DTSTART:20261204T080000Z\r\nDTEND:20261204T090000Z\r\nSUMMARY:Second\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
	} {
		stand := newTestCalendarStand(t)
		tools, _ := stand.tools(nil)
		if _, err := stand.fake.PutCaldavObject(testCalendarUser, "personal", "clinic.ics", ics); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		before := testCalendarObject(t, stand)
		// in a tainted run, whose change would ask the person
		run := &testCalendarRun{answer: sidecar.ErrApprovalNoLookup}
		result, err := tools.Write(ctx, stand.env(run, true), sidecar.CalendarToolUpdate,
			[]byte(`{"changes":[{"uid":"clinic@calendar.example","fields":{"title":"Clinic, moved"}}]}`))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if answer := testCalendarAnswers(t, result).Events[0]; answer.State != sidecar.CalendarStateFailed || answer.Code != sidecar.CalendarCodeInvalidEvent || len(run.requests) != 0 {
			t.Errorf("%s: the change answered %+v after %d requests", name, answer, len(run.requests))
		}
		_, client := stand.client(stand.transport, stand.open(stand.caldavLink("personal"), testCalendarPassword))
		read, err := client.Get(ctx, "clinic@calendar.example")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		changed := *read
		changed.Title = "Clinic, moved"
		if _, err := client.Update(ctx, &changed, read.Revision, nil); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeInvalidEvent {
			t.Errorf("%s: the client's change: %v", name, err)
		}
		if after := testCalendarObject(t, stand); after != before || testCalendarApplied(stand) != 0 {
			t.Errorf("%s: the object was written over:\n%s", name, after)
		}
		if err := client.Delete(ctx, read, read.Revision, nil); err != nil {
			t.Errorf("%s: its removal: %v", name, err)
		}
	}
}

// A sender's own zone, as Exchange names one, with Berlin's rules.
const testCalendarSenderZone = "BEGIN:VTIMEZONE\r\nTZID:W. Europe Standard Time\r\n" +
	"BEGIN:STANDARD\r\nDTSTART:16010101T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nRRULE:FREQ=YEARLY;INTERVAL=1;BYDAY=-1SU;BYMONTH=10\r\nEND:STANDARD\r\n" +
	"BEGIN:DAYLIGHT\r\nDTSTART:16010101T020000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\nRRULE:FREQ=YEARLY;INTERVAL=1;BYDAY=-1SU;BYMONTH=3\r\nEND:DAYLIGHT\r\nEND:VTIMEZONE\r\n"

// A series in a zone only its sender defines keeps that zone through a change, so its occurrences past the clock change
// stay at the sender's hour, though the person's calendar is in a zone that changes its clocks on another day.
func TestCalendarCaldavKeepsASendersZone(t *testing.T) {
	ctx := context.Background()
	stand := newTestCalendarStand(t)
	link := stand.caldavLink("personal")
	link.TimeZone = "America/New_York"
	_, client := stand.client(stand.transport, stand.open(link, testCalendarPassword))
	ics := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//another client//EN\r\n" + testCalendarSenderZone +
		"BEGIN:VEVENT\r\nUID:board@calendar.example\r\nDTSTAMP:20261201T090000Z\r\nDTSTART;TZID=W. Europe Standard Time:20261203T090000\r\n" +
		"DTEND;TZID=W. Europe Standard Time:20261203T100000\r\nRRULE:FREQ=WEEKLY;COUNT=30\r\n" +
		"EXDATE;TZID=W. Europe Standard Time:20270401T090000\r\nSUMMARY:Board\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	if _, err := stand.fake.PutCaldavObject(testCalendarUser, "personal", "board.ics", ics); err != nil {
		t.Fatal(err)
	}
	read, err := client.Get(ctx, "board@calendar.example")
	if err != nil {
		t.Fatal(err)
	}
	changed := *read
	changed.Title = "Board, monthly report"
	// as the write rebuilt from an approved action leaves the times: instants in the calendar's own zone
	newYork, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	changed.Start, changed.End = read.Start.In(newYork), read.End.In(newYork)
	if _, err := client.Update(ctx, &changed, read.Revision, nil); err != nil {
		t.Fatal(err)
	}
	object := testCalendarObject(t, stand)
	if missing := testCalendarMissing(object, "DTSTART;TZID=W. Europe Standard Time:20261203T090000", "DTEND;TZID=W. Europe Standard Time:20261203T100000",
		"EXDATE;TZID=W. Europe Standard Time:20270401T090000", "TZID:W. Europe Standard Time", "TZOFFSETTO:+0200"); 0 < len(missing) {
		t.Errorf("the change lost %q:\n%s", missing, object)
	}
	// and through the tools, whose change names no zone
	links := &testCalendarToolLinks{secrets: map[sidecar.Id]string{}}
	link.Default = true
	links.add(link, testCalendarPassword)
	tools, err := sidecar.NewCalendarTools(&sidecar.CalendarToolsArgs{
		Links:     func() (sidecar.CalendarToolLinks, error) { return links, nil },
		Transport: func() (*sidecar.CalendarTransport, error) { return stand.transport, nil },
		Policy:    func(context.Context) (*sidecar.ComputeRoutePolicy, error) { return stand.policy, nil },
		Clock:     stand.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := tools.Write(ctx, stand.env(&testCalendarRun{}, false), sidecar.CalendarToolUpdate,
		[]byte(`{"changes":[{"uid":"board@calendar.example","series":true,"fields":{"location":"Room 1"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if answer := testCalendarAnswers(t, result).Events[0]; answer.State != sidecar.CalendarStateUpdated {
		t.Fatalf("the tools' change: %+v", answer)
	}
	object = testCalendarObject(t, stand)
	if missing := testCalendarMissing(object, "DTSTART;TZID=W. Europe Standard Time:20261203T090000", "LOCATION:Room 1",
		"EXDATE;TZID=W. Europe Standard Time:20270401T090000"); 0 < len(missing) {
		t.Errorf("the tools' change lost %q:\n%s", missing, object)
	}
	// 9:00 at the sender's on both sides of the last Sunday of March
	again, err := client.Get(ctx, "board@calendar.example")
	if err != nil || !again.Start.Equal(time.Date(2026, time.December, 3, 8, 0, 0, 0, time.UTC)) || len(again.ExceptionDates) != 1 ||
		!again.ExceptionDates[0].Equal(time.Date(2027, time.April, 1, 7, 0, 0, 0, time.UTC)) {
		t.Fatalf("read back %+v, %v", again, err)
	}
}

// A daily series moved to another hour keeps the occurrence somebody took out taken out and the one changed alone in
// its day's place; a weekly one moved to another day takes them along; and one changed in its title alone keeps them
// where they are.
func TestCalendarSeriesMoveTakesItsExceptions(t *testing.T) {
	ctx := context.Background()
	for name, move := range map[string]struct {
		rule   string
		start  string
		exdate string
		// the changed occurrence's RECURRENCE-ID and start, and that of the one with a time of its own
		renamed string
		moved   string
	}{
		"an hour later":  {rule: "FREQ=DAILY;COUNT=6", start: "2026-12-03T10:00:00+01:00", exdate: "20261204T100000", renamed: "20261205T100000", moved: "20261206T100000"},
		"its title only": {rule: "FREQ=DAILY;COUNT=6", exdate: "20261204T090000", renamed: "20261205T090000", moved: "20261206T090000"},
		"a day's rule": {rule: "FREQ=DAILY;COUNT=6", start: "2026-12-02T08:00:00+01:00", exdate: "20261204T080000", renamed: "20261205T080000",
			moved: "20261206T080000"},
	} {
		stand := newTestCalendarStand(t)
		tools, _ := stand.tools(nil)
		vevent := func(lines ...string) string {
			return "BEGIN:VEVENT\r\nUID:standup@calendar.example\r\nDTSTAMP:20261201T090000Z\r\n" + strings.Join(lines, "\r\n") + "\r\nEND:VEVENT\r\n"
		}
		at := func(name string, value string) string { return name + ";TZID=Europe/Berlin:" + value }
		ics := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//another client//EN\r\n" +
			vevent(at("DTSTART", "20261203T090000"), at("DTEND", "20261203T093000"), "RRULE:"+move.rule, at("EXDATE", "20261204T090000"), "SUMMARY:Standup") +
			vevent(at("RECURRENCE-ID", "20261205T090000"), at("DTSTART", "20261205T090000"), at("DTEND", "20261205T093000"), "SUMMARY:Standup with Bo") +
			vevent(at("RECURRENCE-ID", "20261206T090000"), at("DTSTART", "20261206T150000"), at("DTEND", "20261206T153000"), "SUMMARY:Standup in the afternoon") +
			"END:VCALENDAR\r\n"
		if _, err := stand.fake.PutCaldavObject(testCalendarUser, "personal", "standup.ics", ics); err != nil {
			t.Fatal(err)
		}
		fields := `"title":"Standup, all"`
		if move.start != "" {
			fields += `,"start":"` + move.start + `"`
		}
		result, err := tools.Write(ctx, stand.env(&testCalendarRun{}, false), sidecar.CalendarToolUpdate,
			[]byte(`{"changes":[{"uid":"standup@calendar.example","series":true,"fields":{`+fields+`}}]}`))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if answer := testCalendarAnswers(t, result).Events[0]; answer.State != sidecar.CalendarStateUpdated {
			t.Fatalf("%s: %+v", name, answer)
		}
		object := testCalendarObject(t, stand)
		if missing := testCalendarMissing(object, at("EXDATE", move.exdate), at("RECURRENCE-ID", move.renamed), at("DTSTART", move.renamed),
			at("RECURRENCE-ID", move.moved), at("DTSTART", "20261206T150000"), "SUMMARY:Standup with Bo", "SUMMARY:Standup\\, all"); 0 < len(missing) {
			t.Errorf("%s: the series lacks %q:\n%s", name, missing, object)
		}
	}
}
