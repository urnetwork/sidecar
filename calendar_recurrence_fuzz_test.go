//go:build !ios_extension && !sidecar_http

// FuzzCalendarExpand (MAILCAL-M13-02; DESIGN-COMPUTE §23.7: rrule-go "vendored, fuzzed, and run under a cap"): any rule
// over any start and window expands within the cap, in order, inside the window, or is refused, and never panics or
// hangs. Seeded from testdata/calendar/ics's rules and the rules rrule-go fails on. Short runs here; long campaigns are
// the review phase's.

package sidecar

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"
)

// An RRULE line of a test file.
var testCalendarRulePattern = regexp.MustCompile(`(?m)^RRULE:([^\r\n]*)`)

// Any rule from any start, in any window of up to about three years, expands under a cap of 500: within the cap and
// the window, in order, or refused.
func FuzzCalendarExpand(f *testing.F) {
	names, err := filepath.Glob(filepath.Join(testCalendarIcsDirectory, "*.ics"))
	if err != nil {
		f.Fatal(err)
	}
	for _, name := range names {
		content, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		for _, match := range testCalendarRulePattern.FindAllSubmatch(content, -1) {
			f.Add(string(match[1]), int64(1767603600), false, uint16(400))
		}
	}
	for _, rule := range []string{
		"FREQ=HOURLY;INTERVAL=24;BYHOUR=1", "FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30", "FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=30",
		"FREQ=MONTHLY;BYDAY=5MO;BYSETPOS=-1", "FREQ=SECONDLY;BYSECOND=0,30", "FREQ=YEARLY;BYWEEKNO=53;BYDAY=TH",
		"FREQ=DAILY;INTERVAL=7;BYDAY=TU", "FREQ=MONTHLY;BYMONTHDAY=-31", "FREQ=WEEKLY;UNTIL=19000101",
	} {
		f.Add(rule, int64(1767603600), false, uint16(400))
		f.Add(rule, int64(-631152000), true, uint16(1100))
	}
	caps := testCalendarIcsCaps()
	caps.MaxInstanceCount = 500
	f.Fuzz(func(t *testing.T, rule string, startUnix int64, allDay bool, windowDays uint16) {
		// starts within the years Go and rrule-go both count: 1800 to 2200
		const low, high = -5364662400, 7258118400
		if startUnix < low || high < startUnix {
			startUnix = low + (startUnix%(high-low)+(high-low))%(high-low)
		}
		start := time.Unix(startUnix, 0).In(time.UTC)
		if allDay {
			start = time.Date(start.Year(), start.Month(), start.Day(), 0, 0, 0, 0, time.UTC)
		}
		event := &CalendarEvent{Uid: "fuzz@calendar.example", Start: start, End: start.Add(time.Hour), AllDay: allDay, Recurrence: rule}
		if allDay {
			event.End = start.AddDate(0, 0, 1)
		}
		window := &CalendarExpandArgs{Start: start.AddDate(0, 0, -7), End: start.AddDate(0, 0, int(windowDays%1100)+1), Caps: caps}
		expansion, err := CalendarExpand(event, window)
		if err != nil {
			return
		}
		if caps.MaxInstanceCount < len(expansion.Instances) {
			t.Fatalf("%d instances past the cap", len(expansion.Instances))
		}
		for index, instance := range expansion.Instances {
			if !instance.Start.Before(window.End) || (instance.End.Before(window.Start) && !instance.End.Equal(instance.Start)) {
				t.Fatalf("an instance at %v outside the window", instance.Start)
			}
			if 0 < index && instance.Start.Before(expansion.Instances[index-1].Start) {
				t.Fatalf("instances out of order at %d", index)
			}
		}
		if _, err := CalendarRecurrenceWords(rule, start, caps); err != nil && rule != "" {
			// a rule that expands is one the words can say
			t.Fatalf("expanded but not said: %v", err)
		}
	})
}
