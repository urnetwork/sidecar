//go:build !ios_extension && !sidecar_http

// iCalendar for every calendar form (DESIGN-COMPUTE §23.7; MAILCAL-M13-02): what testdata/calendar/ics/ reads as, its
// zones, DST, all-day events, recurrence exceptions and overrides, against goldens beside each file; the writer's
// round trip and its VTIMEZONEs from the release's tzdata; and the reader's caps.

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var updateCalendarIcsGoldens = flag.Bool("update-calendar-ics-goldens", false, "rewrite testdata/calendar/ics/*.json")

// The calendar's zone and the person's address every golden reads with, and the window instances are listed in.
var (
	testCalendarIcsZoneName     = "Europe/Berlin"
	testCalendarIcsOwnAddress   = "person@mail.example"
	testCalendarIcsWindowStart  = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	testCalendarIcsWindowEnd    = time.Date(2029, time.January, 1, 0, 0, 0, 0, time.UTC)
	testCalendarIcsDirectory    = filepath.Join("testdata", "calendar", "ics")
	testCalendarIcsGoldenSuffix = ".json"
)

// The caps every test reads with: the defaults, a provider's answer's bytes and events.
func testCalendarIcsCaps() *CalendarIcsCaps {
	settings := DefaultCalendarSettings()
	return NewCalendarIcsCaps(settings, settings.ResponseMaxByteCount, settings.ReadEventMaxCount)
}

// The calendar's zone.
func testCalendarIcsZone(t testing.TB) *time.Location {
	location, err := time.LoadLocation(testCalendarIcsZoneName)
	if err != nil {
		t.Fatal(err)
	}
	return location
}

// One event as a golden records it.
type testCalendarIcsGoldenEvent struct {
	Uid             string                        `json:"uid"`
	Title           string                        `json:"title,omitempty"`
	Start           string                        `json:"start"`
	End             string                        `json:"end"`
	Zone            string                        `json:"zone,omitempty"`
	AllDay          bool                          `json:"all_day,omitempty"`
	Location        string                        `json:"location,omitempty"`
	Description     string                        `json:"description,omitempty"`
	Status          string                        `json:"status,omitempty"`
	Recurrence      string                        `json:"recurrence,omitempty"`
	RecurrenceWords string                        `json:"recurrence_words,omitempty"`
	ExceptionDates  []string                      `json:"exception_dates,omitempty"`
	RecurrenceDates []string                      `json:"recurrence_dates,omitempty"`
	RecurrenceId    string                        `json:"recurrence_id,omitempty"`
	Reminders       []int                         `json:"reminders,omitempty"`
	Organizer       string                        `json:"organizer,omitempty"`
	Attendees       []string                      `json:"attendees,omitempty"`
	OwnAnswer       string                        `json:"own_answer,omitempty"`
	Sequence        int                           `json:"sequence,omitempty"`
	Overrides       []*testCalendarIcsGoldenEvent `json:"overrides,omitempty"`
	Instances       []string                      `json:"instances,omitempty"`
	Capped          bool                          `json:"capped,omitempty"`
	ExpandError     string                        `json:"expand_error,omitempty"`
}

// One file as its golden records it.
type testCalendarIcsGolden struct {
	Method  string                        `json:"method,omitempty"`
	Skipped int                           `json:"skipped,omitempty"`
	Events  []*testCalendarIcsGoldenEvent `json:"events"`
}

// A time as goldens write it: RFC 3339 with its offset.
func testCalendarIcsTime(at time.Time) string {
	return at.Format(time.RFC3339)
}

// An event as its golden records it, its instances in the window where it is a series.
func testCalendarIcsGoldenOf(t testing.TB, event *CalendarEvent, expand bool) *testCalendarIcsGoldenEvent {
	golden := &testCalendarIcsGoldenEvent{
		Uid: event.Uid, Title: event.Title, Start: testCalendarIcsTime(event.Start), End: testCalendarIcsTime(event.End),
		Zone: event.Zone, AllDay: event.AllDay, Location: event.Location, Description: event.Description, Status: event.Status,
		Recurrence: event.Recurrence, Reminders: event.Reminders, OwnAnswer: event.OwnAnswer, Sequence: event.Sequence,
	}
	for _, date := range event.ExceptionDates {
		golden.ExceptionDates = append(golden.ExceptionDates, testCalendarIcsTime(date))
	}
	for _, date := range event.RecurrenceDates {
		golden.RecurrenceDates = append(golden.RecurrenceDates, testCalendarIcsTime(date))
	}
	if !event.RecurrenceId.IsZero() {
		golden.RecurrenceId = testCalendarIcsTime(event.RecurrenceId)
	}
	if event.Organizer != nil {
		golden.Organizer = event.Organizer.Name + " <" + event.Organizer.Address + ">"
	}
	for _, attendee := range event.Attendees {
		golden.Attendees = append(golden.Attendees, attendee.Address+" "+attendee.Answer)
	}
	if event.Recurrence != "" {
		words, err := CalendarRecurrenceWords(event.Recurrence, event.Start, testCalendarIcsCaps())
		if err != nil {
			words = "error: " + err.Error()
		}
		golden.RecurrenceWords = words
	}
	for _, override := range event.Overrides {
		golden.Overrides = append(golden.Overrides, testCalendarIcsGoldenOf(t, override, false))
	}
	if expand && (event.Recurrence != "" || 0 < len(event.RecurrenceDates) || 0 < len(event.Overrides)) {
		expansion, err := CalendarExpand(event, &CalendarExpandArgs{Start: testCalendarIcsWindowStart, End: testCalendarIcsWindowEnd, Caps: testCalendarIcsCaps()})
		if err != nil {
			golden.ExpandError = err.Error()
		} else {
			golden.Capped = expansion.Capped
			for _, instance := range expansion.Instances {
				line := testCalendarIcsTime(instance.Start) + "/" + testCalendarIcsTime(instance.End)
				if instance.Override != nil {
					line += " overrides " + testCalendarIcsTime(instance.RecurrenceId)
				}
				golden.Instances = append(golden.Instances, line)
			}
		}
	}
	return golden
}

// Each test file read in the calendar's zone, as the person, is its golden: the zones (an IANA TZID by tzdata, a
// sender's VTIMEZONE for it ignored, a Windows name by its own VTIMEZONE's offsets, an unknown one in the calendar's
// zone, UTC, floating), DST (a weekly series keeping its wall time across the change, a daily time the gap skips read
// at the offset before it, an overlap's first occurrence, an UNTIL in UTC on a Tokyo series), all-day events (a day, a
// span, a leap-day yearly, the last day of each month) and a series' EXDATE, RDATE and overrides, moved and cancelled.
func TestCalendarIcsGoldens(t *testing.T) {
	names, err := filepath.Glob(filepath.Join(testCalendarIcsDirectory, "*.ics"))
	if err != nil || len(names) < 6 {
		t.Fatalf("%d test files: %v", len(names), err)
	}
	zone := testCalendarIcsZone(t)
	for _, name := range names {
		content, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		ics, err := CalendarParseIcs(content, &CalendarParseArgs{Caps: testCalendarIcsCaps(), Zone: zone, OwnAddresses: []string{testCalendarIcsOwnAddress}})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		golden := &testCalendarIcsGolden{Method: ics.Method, Skipped: ics.Skipped, Events: []*testCalendarIcsGoldenEvent{}}
		for _, event := range ics.Events {
			golden.Events = append(golden.Events, testCalendarIcsGoldenOf(t, event, true))
		}
		got, err := json.MarshalIndent(golden, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, '\n')
		path := strings.TrimSuffix(name, ".ics") + testCalendarIcsGoldenSuffix
		if *updateCalendarIcsGoldens {
			if err := os.WriteFile(path, got, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v (run with -update-calendar-ics-goldens)", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s reads otherwise than its golden:\n%s", name, got)
		}
	}
}

// The facts the goldens hold, spelled out, so a golden rewritten wrong fails here too.
func TestCalendarIcsZonesAndDst(t *testing.T) {
	zone := testCalendarIcsZone(t)
	read := func(name string) map[string]*CalendarEvent {
		t.Helper()
		content, err := os.ReadFile(filepath.Join(testCalendarIcsDirectory, name))
		if err != nil {
			t.Fatal(err)
		}
		ics, err := CalendarParseIcs(content, &CalendarParseArgs{Caps: testCalendarIcsCaps(), Zone: zone})
		if err != nil || ics.Skipped != 0 {
			t.Fatalf("%s: %v, %d skipped", name, err, ics.Skipped)
		}
		events := map[string]*CalendarEvent{}
		for _, event := range ics.Events {
			events[event.Uid] = event
		}
		return events
	}
	utc := func(value string) time.Time {
		at, err := time.Parse(time.RFC3339, value)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	zones := read("zones.ics")
	cases := map[string]string{
		// tzdata's +02:00 in June, never the sender's +05:00
		"iana-zone@calendar.example": "2026-06-15T07:00:00Z",
		// the Windows zone's own VTIMEZONE: -07:00 in July, -08:00 in January
		"windows-zone-summer@calendar.example": "2026-07-15T21:00:00Z",
		"windows-zone-winter@calendar.example": "2026-01-15T22:00:00Z",
		// a TZID with neither a zone nor a VTIMEZONE: Berlin's +01:00 in March
		"unknown-zone@calendar.example": "2026-03-01T08:00:00Z",
		"utc@calendar.example":          "2026-03-01T12:00:00Z",
		"floating@calendar.example":     "2026-03-01T08:00:00Z",
	}
	for uid, want := range cases {
		if event := zones[uid]; event == nil || !event.Start.Equal(utc(want)) {
			t.Errorf("%s starts %v, want %s", uid, event, want)
		}
	}
	if zones["iana-zone@calendar.example"].Zone != "Europe/Amsterdam" || zones["windows-zone-summer@calendar.example"].Zone != "" {
		t.Error("the zones read are not the IANA name and no name for an offset")
	}
	floating := zones["floating@calendar.example"]
	if floating.Title != "Floating, in the calendar's zone" || floating.Location != "Café ; upstairs" || floating.Description != "Two lines\nof description" ||
		floating.End.Sub(floating.Start) != 30*time.Minute {
		t.Errorf("the floating event read %q, %q, %q, %v", floating.Title, floating.Location, floating.Description, floating.End.Sub(floating.Start))
	}

	dst := read("dst.ics")
	window := &CalendarExpandArgs{Start: testCalendarIcsWindowStart, End: testCalendarIcsWindowEnd, Caps: testCalendarIcsCaps()}
	weekly, err := CalendarExpand(dst["weekly-dst@calendar.example"], window)
	if err != nil {
		t.Fatal(err)
	}
	wantWeekly := []string{"2026-02-23T14:00:00Z", "2026-03-02T14:00:00Z", "2026-03-09T13:00:00Z", "2026-03-16T13:00:00Z"}
	if len(weekly.Instances) != len(wantWeekly) {
		t.Fatalf("%d weekly instances", len(weekly.Instances))
	}
	for index, instance := range weekly.Instances {
		if !instance.Start.Equal(utc(wantWeekly[index])) || instance.Start.Hour() != 9 {
			t.Errorf("weekly instance %d at %v", index, instance.Start)
		}
	}
	daily, err := CalendarExpand(dst["daily-gap@calendar.example"], window)
	if err != nil || len(daily.Instances) != 4 {
		t.Fatalf("daily: %v, %v", daily, err)
	}
	// 02:30 on the 8th is skipped: read at the offset before the gap, 07:30Z, which is 03:30 EDT
	if gap := daily.Instances[2]; !gap.Start.Equal(utc("2026-03-08T07:30:00Z")) || gap.Start.Hour() != 3 {
		t.Errorf("the gap's instance at %v", gap.Start)
	}
	// 01:30 on 1 November occurs twice: the first, EDT's
	if overlap := dst["overlap@calendar.example"]; !overlap.Start.Equal(utc("2026-11-01T05:30:00Z")) {
		t.Errorf("the overlap read %v", overlap.Start)
	}
	until, err := CalendarExpand(dst["until-other-zone@calendar.example"], window)
	if err != nil || len(until.Instances) != 3 || !until.Instances[2].Start.Equal(utc("2026-01-06T23:00:00Z")) {
		t.Fatalf("an UNTIL in UTC on a Tokyo series: %+v, %v", until, err)
	}

	allDay := read("allday.ics")
	trip := allDay["trip@calendar.example"]
	if !trip.AllDay || trip.Start.Hour() != 0 || trip.Start.Location().String() != testCalendarIcsZoneName || trip.End.Sub(trip.Start) != 72*time.Hour {
		t.Errorf("the trip read %v to %v, all-day %v", trip.Start, trip.End, trip.AllDay)
	}
	birthday, err := CalendarExpand(allDay["birthday@calendar.example"], window)
	if err != nil || len(birthday.Instances) != 1 || birthday.Instances[0].Start.Format("2006-01-02") != "2028-02-29" {
		t.Fatalf("the leap-day birthday: %+v, %v", birthday, err)
	}
	monthly, err := CalendarExpand(allDay["monthly-last@calendar.example"], window)
	if err != nil {
		t.Fatal(err)
	}
	days := []string{}
	for _, instance := range monthly.Instances {
		days = append(days, instance.Start.Format("2006-01-02"))
	}
	if !slices.Equal(days, []string{"2026-01-31", "2026-02-28", "2026-03-31", "2026-04-30"}) {
		t.Errorf("the last days read %v", days)
	}
}

// A written event reads back as written: its times and zone, all-day dates, text with commas, semicolons and line
// breaks, its recurrence, EXDATE and RDATE, an override, reminders, attendees and an organizer with SCHEDULE-AGENT; and
// every written line is folded to 75 octets.
func TestCalendarWriteIcsRoundTrip(t *testing.T) {
	settings := DefaultCalendarSettings()
	amsterdam, err := time.LoadLocation("Europe/Amsterdam")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	series := &CalendarEvent{
		Uid:             "0123456789abcdef0123456789abcdef@calendar.example",
		Title:           "Review, planning; and a long title that runs past seventy-five octets to be folded — twice over",
		Start:           time.Date(2026, time.March, 2, 9, 30, 0, 0, amsterdam),
		End:             time.Date(2026, time.March, 2, 10, 30, 0, 0, amsterdam),
		Zone:            "Europe/Amsterdam",
		Location:        "Room 4, Building B",
		Description:     "First line\r\nSecond line, with a comma; and a semicolon",
		Recurrence:      "FREQ=WEEKLY;BYDAY=MO;COUNT=6",
		ExceptionDates:  []time.Time{time.Date(2026, time.March, 9, 9, 30, 0, 0, amsterdam)},
		RecurrenceDates: []time.Time{time.Date(2026, time.March, 11, 15, 0, 0, 0, amsterdam)},
		Reminders:       []int{10, 60},
		Organizer:       &CalendarAttendee{Address: "person@mail.example", Name: "The \"Person\"", ScheduleAgent: "server"},
		Attendees: []*CalendarAttendee{
			{Address: "colleague@calendar.example", Name: "Colleague"},
			{Address: "person@mail.example", Answer: "ACCEPTED"},
		},
	}
	series.Overrides = []*CalendarEvent{{
		Uid:          series.Uid,
		Title:        "Review (moved)",
		Start:        time.Date(2026, time.March, 17, 14, 0, 0, 0, amsterdam),
		End:          time.Date(2026, time.March, 17, 15, 0, 0, 0, amsterdam),
		Zone:         "Europe/Amsterdam",
		RecurrenceId: time.Date(2026, time.March, 16, 9, 30, 0, 0, amsterdam),
	}}
	written, err := CalendarWriteIcs(series, &CalendarWriteArgs{Now: now, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(written), "\r\n") {
		if settings.IcsFoldOctetCount < len(line) {
			t.Errorf("a line of %d octets: %q", len(line), line)
		}
	}
	if !bytes.Contains(written, []byte("SCHEDULE-AGENT=SERVER")) || !bytes.Contains(written, []byte("DTSTAMP:20260102T030405Z")) {
		t.Errorf("the organizer's SCHEDULE-AGENT or the DTSTAMP is missing:\n%s", written)
	}
	ics, err := CalendarParseIcs(written, &CalendarParseArgs{Caps: testCalendarIcsCaps(), Zone: time.UTC, OwnAddresses: []string{"person@mail.example"}})
	if err != nil || len(ics.Events) != 1 || ics.Skipped != 0 {
		t.Fatalf("the written event reads as %+v: %v", ics, err)
	}
	read := ics.Events[0]
	switch {
	case read.Uid != series.Uid || read.Title != series.Title || read.Location != series.Location:
		t.Errorf("read %q, %q, %q", read.Uid, read.Title, read.Location)
	case read.Description != "First line\nSecond line, with a comma; and a semicolon":
		t.Errorf("the description read %q", read.Description)
	case !read.Start.Equal(series.Start) || !read.End.Equal(series.End) || read.Zone != "Europe/Amsterdam":
		t.Errorf("the times read %v to %v in %q", read.Start, read.End, read.Zone)
	case read.Recurrence != series.Recurrence || len(read.ExceptionDates) != 1 || !read.ExceptionDates[0].Equal(series.ExceptionDates[0]) ||
		len(read.RecurrenceDates) != 1 || !read.RecurrenceDates[0].Equal(series.RecurrenceDates[0]):
		t.Errorf("the recurrence read %q, %v, %v", read.Recurrence, read.ExceptionDates, read.RecurrenceDates)
	case !slices.Equal(read.Reminders, []int{10, 60}):
		t.Errorf("the reminders read %v", read.Reminders)
	case read.Organizer == nil || read.Organizer.Address != "person@mail.example" || read.Organizer.Name != "The Person":
		t.Errorf("the organizer read %+v", read.Organizer)
	case len(read.Attendees) != 2 || read.Attendees[0].Answer != "NEEDS-ACTION" || read.OwnAnswer != "accepted":
		t.Errorf("the attendees read %+v, own answer %q", read.Attendees, read.OwnAnswer)
	case len(read.Overrides) != 1 || !read.Overrides[0].RecurrenceId.Equal(series.Overrides[0].RecurrenceId) || !read.Overrides[0].Start.Equal(series.Overrides[0].Start):
		t.Errorf("the override read %+v", read.Overrides)
	}

	// an all-day event stays dates, and a UTC one ends in Z with no VTIMEZONE
	berlin := testCalendarIcsZone(t)
	day := &CalendarEvent{Uid: "day@calendar.example", Title: "A day", Start: time.Date(2026, time.May, 1, 0, 0, 0, 0, berlin), End: time.Date(2026, time.May, 3, 0, 0, 0, 0, berlin), AllDay: true}
	written, err = CalendarWriteIcs(day, &CalendarWriteArgs{Now: now, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(written, []byte("DTSTART;VALUE=DATE:20260501")) || !bytes.Contains(written, []byte("DTEND;VALUE=DATE:20260503")) || bytes.Contains(written, []byte("VTIMEZONE")) {
		t.Errorf("the all-day event wrote:\n%s", written)
	}
	ics, err = CalendarParseIcs(written, &CalendarParseArgs{Caps: testCalendarIcsCaps(), Zone: berlin})
	if err != nil || !ics.Events[0].AllDay || !ics.Events[0].Start.Equal(day.Start) || !ics.Events[0].End.Equal(day.End) {
		t.Fatalf("the all-day event read %+v: %v", ics.Events, err)
	}
	instant := &CalendarEvent{Uid: "utc@calendar.example", Start: time.Date(2026, time.May, 1, 12, 0, 0, 0, time.UTC), End: time.Date(2026, time.May, 1, 13, 0, 0, 0, time.UTC)}
	written, err = CalendarWriteIcs(instant, &CalendarWriteArgs{Now: now, Settings: settings, Method: "publish"})
	if err != nil || !bytes.Contains(written, []byte("DTSTART:20260501T120000Z")) || bytes.Contains(written, []byte("VTIMEZONE")) || !bytes.Contains(written, []byte("METHOD:PUBLISH")) {
		t.Fatalf("the UTC event wrote %s: %v", written, err)
	}

	// what no write takes: no uid, an end before the start, a zone that is no IANA zone, a rule that does not expand
	refused := map[string]*CalendarEvent{
		"no uid":            {Start: instant.Start, End: instant.End},
		"an end before":     {Uid: "x@calendar.example", Start: instant.End, End: instant.Start},
		"no IANA zone":      {Uid: "x@calendar.example", Start: instant.Start, End: instant.End, Zone: "Pacific Standard Time"},
		"a rule that hangs": {Uid: "x@calendar.example", Start: instant.Start, End: instant.End, Recurrence: "FREQ=HOURLY;INTERVAL=24;BYHOUR=1;COUNT=3"},
	}
	for name, event := range refused {
		if _, err := CalendarWriteIcs(event, &CalendarWriteArgs{Now: now, Settings: settings}); !errors.Is(err, ErrCalendarEventInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Every written TZID carries a VTIMEZONE from the release's tzdata: Amsterdam's last-Sunday rules, New York's second and
// first Sunday rules, Tokyo's one offset; a sender's VTIMEZONE for an IANA name is never written back; and the
// observances written, read back as a zone of their own, give tzdata's offsets inside the window and, by their yearly
// rules, past it.
func TestCalendarWriteIcsVtimezoneFromTzdata(t *testing.T) {
	settings := DefaultCalendarSettings()
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	write := func(zoneName string, recurrence string) string {
		t.Helper()
		location, err := time.LoadLocation(zoneName)
		if err != nil {
			t.Fatal(err)
		}
		event := &CalendarEvent{
			Uid: "zone@calendar.example", Start: time.Date(2026, time.June, 1, 9, 0, 0, 0, location), End: time.Date(2026, time.June, 1, 10, 0, 0, 0, location),
			Zone: zoneName, Recurrence: recurrence,
		}
		written, err := CalendarWriteIcs(event, &CalendarWriteArgs{Now: now, Settings: settings})
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(written), "\r\n ", "")
	}
	amsterdam := write("Europe/Amsterdam", "FREQ=WEEKLY")
	for _, want := range []string{
		"TZID:Europe/Amsterdam", "BEGIN:DAYLIGHT", "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU", "RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU",
		"TZOFFSETFROM:+0100", "TZOFFSETTO:+0200", "TZNAME:CEST", "TZNAME:CET", "DTSTART;TZID=Europe/Amsterdam:20260601T090000",
	} {
		if !strings.Contains(amsterdam, want) {
			t.Errorf("Amsterdam's VTIMEZONE lacks %s:\n%s", want, amsterdam)
		}
	}
	newYork := write("America/New_York", "")
	for _, want := range []string{"RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU", "RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU", "TZOFFSETTO:-0400", "TZOFFSETTO:-0500"} {
		if !strings.Contains(newYork, want) {
			t.Errorf("New York's VTIMEZONE lacks %s:\n%s", want, newYork)
		}
	}
	// a series from 1995: New York's 1987 rules end in 2006 by UNTIL, its 2007 rules carry on
	newYorkLocation, _ := time.LoadLocation("America/New_York")
	history := &CalendarEvent{
		Uid: "history@calendar.example", Start: time.Date(1995, time.June, 5, 9, 0, 0, 0, newYorkLocation), End: time.Date(1995, time.June, 5, 10, 0, 0, 0, newYorkLocation),
		Zone: "America/New_York", Recurrence: "FREQ=YEARLY;UNTIL=20300605T130000Z",
	}
	historic, err := CalendarWriteIcs(history, &CalendarWriteArgs{Now: now, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	historicText := strings.ReplaceAll(string(historic), "\r\n ", "")
	for _, want := range []string{
		"RRULE:FREQ=YEARLY;BYMONTH=4;BYDAY=1SU;UNTIL=20060402T070000Z", "RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU;UNTIL=20061029T060000Z",
		"RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\r\n", "RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\n",
	} {
		if !strings.Contains(historicText, want) {
			t.Errorf("New York's history lacks %q:\n%s", want, historicText)
		}
	}
	if observances := strings.Count(historicText, "BEGIN:STANDARD") + strings.Count(historicText, "BEGIN:DAYLIGHT"); observances != 5 {
		t.Errorf("New York's history in %d observances", observances)
	}
	// a series to the calendar's last year stays a handful of observances, and reads back
	forever := &CalendarEvent{
		Uid: "forever@calendar.example", Start: time.Date(2026, time.June, 1, 9, 0, 0, 0, newYorkLocation), End: time.Date(2026, time.June, 1, 10, 0, 0, 0, newYorkLocation),
		Zone: "America/New_York", Recurrence: "FREQ=YEARLY;UNTIL=99991231T000000Z",
	}
	lasting, err := CalendarWriteIcs(forever, &CalendarWriteArgs{Now: now, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	if observances := strings.Count(string(lasting), "BEGIN:STANDARD") + strings.Count(string(lasting), "BEGIN:DAYLIGHT"); 5 < observances {
		t.Errorf("a series to 9999 in %d observances", observances)
	}
	if read, err := CalendarParseIcs(lasting, &CalendarParseArgs{Caps: testCalendarIcsCaps(), Zone: time.UTC}); err != nil || len(read.Events) != 1 {
		t.Errorf("a series to 9999 read back as %+v: %v", read, err)
	}
	// a time whose year has no four digits is never written
	far := &CalendarEvent{Uid: "far@calendar.example", Start: time.Date(9999, time.December, 31, 23, 0, 0, 0, time.UTC), End: time.Date(10000, time.January, 1, 1, 0, 0, 0, time.UTC)}
	if _, err := CalendarWriteIcs(far, &CalendarWriteArgs{Now: now, Settings: settings}); !errors.Is(err, ErrCalendarEventInvalid) {
		t.Errorf("a time in the year 10000: %v", err)
	}

	tokyo := write("Asia/Tokyo", "")
	if !strings.Contains(tokyo, "TZOFFSETTO:+0900") || strings.Contains(tokyo, "BEGIN:DAYLIGHT") || strings.Count(tokyo, "BEGIN:STANDARD") != 1 {
		t.Errorf("Tokyo's VTIMEZONE:\n%s", tokyo)
	}

	// a sender's VTIMEZONE for Amsterdam, at +05:00, read and written back: tzdata's is what is written
	content, err := os.ReadFile(filepath.Join(testCalendarIcsDirectory, "zones.ics"))
	if err != nil {
		t.Fatal(err)
	}
	ics, err := CalendarParseIcs(content, &CalendarParseArgs{Caps: testCalendarIcsCaps(), Zone: testCalendarIcsZone(t)})
	if err != nil {
		t.Fatal(err)
	}
	var sent *CalendarEvent
	for _, event := range ics.Events {
		if event.Uid == "iana-zone@calendar.example" {
			sent = event
		}
	}
	rewritten, err := CalendarWriteIcs(sent, &CalendarWriteArgs{Now: now, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rewritten, []byte("+0500")) || bytes.Contains(rewritten, []byte("BOGUS")) || !bytes.Contains(rewritten, []byte("TZOFFSETTO:+0200")) {
		t.Errorf("a sender's VTIMEZONE was written back:\n%s", rewritten)
	}

	// the observances written, read back under a name that is no IANA zone, give tzdata's offsets, within the
	// window and years past it
	renamed := strings.ReplaceAll(amsterdam, "Europe/Amsterdam", "Written Standard Time")
	renamed = strings.Replace(renamed, "END:VCALENDAR", strings.Join([]string{
		"BEGIN:VEVENT", "UID:probe-summer@calendar.example", "DTSTAMP:20260101T000000Z", "DTSTART;TZID=Written Standard Time:20350710T120000", "END:VEVENT",
		"BEGIN:VEVENT", "UID:probe-winter@calendar.example", "DTSTAMP:20260101T000000Z", "DTSTART;TZID=Written Standard Time:20351210T120000", "END:VEVENT",
		"END:VCALENDAR",
	}, "\r\n"), 1)
	probed, err := CalendarParseIcs([]byte(renamed), &CalendarParseArgs{Caps: testCalendarIcsCaps(), Zone: time.UTC})
	if err != nil {
		t.Fatal(err)
	}
	location, _ := time.LoadLocation("Europe/Amsterdam")
	for _, event := range probed.Events {
		if !strings.HasPrefix(event.Uid, "probe-") {
			continue
		}
		wall := event.Start
		want := time.Date(wall.Year(), wall.Month(), wall.Day(), wall.Hour(), wall.Minute(), 0, 0, location)
		if !event.Start.Equal(want) {
			t.Errorf("%s read %v, tzdata's %v", event.Uid, event.Start, want)
		}
	}
}

// The reader's caps: past the bytes, the events, the nesting, a line or a parameter list, data is refused whole; data
// that is not iCalendar is refused; and none of it costs more than a bounded read.
func TestCalendarIcsCaps(t *testing.T) {
	caps := testCalendarIcsCaps()
	calendar := func(body ...string) []byte {
		return []byte(strings.Join(append(append([]string{"BEGIN:VCALENDAR", "VERSION:2.0"}, body...), "END:VCALENDAR"), "\r\n"))
	}
	event := []string{"BEGIN:VEVENT", "UID:a@calendar.example", "DTSTART:20260101T090000Z", "END:VEVENT"}
	manyEvents := []string{}
	for range caps.MaxEventCount + 1 {
		manyEvents = append(manyEvents, event...)
	}
	small := *caps
	small.MaxByteCount = 64
	tooLarge := map[string]struct {
		content []byte
		caps    *CalendarIcsCaps
	}{
		"past the bytes":      {content: calendar(event...), caps: &small},
		"past the events":     {content: calendar(manyEvents...), caps: caps},
		"nested past 3":       {content: calendar("BEGIN:VEVENT", "BEGIN:VALARM", "BEGIN:X-DEEP", "END:X-DEEP", "END:VALARM", "END:VEVENT"), caps: caps},
		"a line past its cap": {content: calendar("BEGIN:VEVENT", "DESCRIPTION:"+strings.Repeat("a", caps.MaxLineByteCount), "END:VEVENT"), caps: caps},
		"a folded line past":  {content: calendar("BEGIN:VEVENT", "DESCRIPTION:a", " "+strings.Repeat("a", caps.MaxLineByteCount), "END:VEVENT"), caps: caps},
		"parameters past":     {content: calendar("BEGIN:VEVENT", "ATTENDEE;CN=\""+strings.Repeat("a", caps.MaxParametersByteCount)+"\":mailto:a@calendar.example", "END:VEVENT"), caps: caps},
	}
	for name, input := range tooLarge {
		if _, err := CalendarParseIcs(input.content, &CalendarParseArgs{Caps: input.caps}); !errors.Is(err, ErrCalendarIcsTooLarge) {
			t.Errorf("%s: %v", name, err)
		}
	}
	invalid := map[string][]byte{
		"no calendar":                 []byte("BEGIN:VEVENT\r\nEND:VEVENT\r\n"),
		"left open":                   []byte("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\n"),
		"an END that closes nothing":  calendar("END:VEVENT"),
		"a mismatched END":            calendar("BEGIN:VEVENT", "END:VTODO"),
		"a property outside":          []byte("UID:a\r\nBEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n"),
		"a second calendar":           append(calendar(event...), []byte("\r\nBEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n")...),
		"an unterminated quote":       calendar("BEGIN:VEVENT", "ATTENDEE;CN=\"Open:mailto:a@calendar.example", "END:VEVENT"),
		"a name with a space":         calendar("BEGIN:VEVENT", "BAD NAME:x", "END:VEVENT"),
		"a line without a colon":      calendar("BEGIN:VEVENT", "SUMMARY", "END:VEVENT"),
		"a quote inside a bare value": calendar("BEGIN:VEVENT", "ATTENDEE;CN=a\"b:mailto:a@calendar.example", "END:VEVENT"),
	}
	for name, content := range invalid {
		if _, err := CalendarParseIcs(content, &CalendarParseArgs{Caps: caps}); !errors.Is(err, ErrCalendarIcsInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// an unreadable event is passed over and counted; invalid UTF-8 is replaced; a byte order mark is read past
	content := append([]byte(calendarIcsByteOrderMark), calendar(append(append([]string{}, event...),
		"BEGIN:VEVENT", "UID:b@calendar.example", "DTSTART:not-a-time", "END:VEVENT",
		"BEGIN:VEVENT", "UID:c@calendar.example", "DTSTART:20260101T090000Z", "SUMMARY:bad \xff byte", "END:VEVENT")...)...)
	ics, err := CalendarParseIcs(content, &CalendarParseArgs{Caps: caps})
	if err != nil || len(ics.Events) != 2 || ics.Skipped != 1 || ics.Events[1].Title != "bad \uFFFD byte" {
		t.Fatalf("read %+v: %v", ics, err)
	}
}

// A content line's parameters, quoted and not, several to a name, read as go-ical's Params; TEXT read leniently.
func TestCalendarIcsLineAndText(t *testing.T) {
	prop, err := calendarIcsParseLine(`attendee;cn="Doe, Jane";delegated-from="mailto:a@calendar.example","mailto:b@calendar.example";ROLE=CHAIR:MAILTO:jane@calendar.example`, testCalendarIcsCaps())
	if err != nil {
		t.Fatal(err)
	}
	if prop.Name != "ATTENDEE" || prop.Params.Get("CN") != "Doe, Jane" || len(prop.Params.Values("DELEGATED-FROM")) != 2 || prop.Params.Get("ROLE") != "CHAIR" ||
		prop.Value != "MAILTO:jane@calendar.example" || calendarIcsAddress(prop.Value) != "jane@calendar.example" {
		t.Errorf("read %+v", prop)
	}
	for value, want := range map[string]string{
		`a\, b\; c\\d\ne\Nf`: "a, b; c\\d\ne\nf",
		`unescaped, comma`:   "unescaped, comma",
		`odd \: escape`:      "odd : escape",
		`trailing \`:         `trailing \`,
	} {
		if got := calendarIcsText(value); got != want {
			t.Errorf("%q read %q, want %q", value, got, want)
		}
	}
	if folded := calendarIcsFold([]byte(strings.Repeat("é", 100)+"\r\n"), 75); bytes.Contains(folded, []byte("\xc3\r\n")) {
		t.Error("a fold cut a UTF-8 sequence")
	} else if unfolded := strings.ReplaceAll(string(folded), "\r\n ", ""); unfolded != strings.Repeat("é", 100)+"\r\n" {
		t.Errorf("folding changed the line: %q", unfolded)
	}
	if fmt.Sprint(calendarIcsOffsetText(-(3*3600+30*60))) != "-0330" || calendarIcsOffsetText(20*60+5) != "+002005" {
		t.Error("the offsets wrote otherwise")
	}
}

// A uid is TEXT (RFC 5545 §3.8.4.7): one with a comma, a semicolon or a backslash is written escaped and reads back
// whole. FuzzCalendarParseIcs found one that read back with its escape.
func TestCalendarIcsUidRoundTrip(t *testing.T) {
	settings := DefaultCalendarSettings()
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	for _, uid := range []string{",", "a;b", `back\slash`, "plain@calendar.example"} {
		event := &CalendarEvent{Uid: uid, Start: time.Date(2026, time.January, 10, 0, 0, 0, 0, time.UTC), End: time.Date(2026, time.January, 11, 0, 0, 0, 0, time.UTC), AllDay: true}
		written, err := CalendarWriteIcs(event, &CalendarWriteArgs{Now: now, Settings: settings})
		if err != nil {
			t.Fatal(err)
		}
		read, err := CalendarParseIcs(written, &CalendarParseArgs{Caps: testCalendarIcsCaps(), Zone: time.UTC})
		if err != nil || len(read.Events) != 1 || read.Events[0].Uid != uid {
			t.Errorf("%q read back as %+v: %v", uid, read, err)
		}
	}
}
