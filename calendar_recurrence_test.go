//go:build !ios_extension && !sidecar_http

// Recurrences (DESIGN-COMPUTE §23.7, §23.8; MAILCAL-M13-02): the instance cap, EXDATEs, RDATEs and overrides, a long
// series reaching its window, the guards that keep rrule-go from rules it cannot end on, §23.8's write subset, and the
// rule said in English.

package sidecar

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A daily series without an end, over a window of a century, stops at the cap and says so: the settings' 10,000 and a
// caller's smaller one.
func TestCalendarExpandCap(t *testing.T) {
	event := &CalendarEvent{
		Uid: "daily@calendar.example", Start: time.Date(2026, time.January, 1, 9, 0, 0, 0, time.UTC),
		End: time.Date(2026, time.January, 1, 9, 30, 0, 0, time.UTC), Recurrence: "FREQ=DAILY",
	}
	window := &CalendarExpandArgs{Start: event.Start, End: event.Start.AddDate(100, 0, 0), Caps: testCalendarIcsCaps()}
	expansion, err := CalendarExpand(event, window)
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultCalendarSettings()
	if !expansion.Capped || len(expansion.Instances) != settings.SeriesInstanceMaxCount {
		t.Fatalf("%d instances, capped %v", len(expansion.Instances), expansion.Capped)
	}
	smaller := *window.Caps
	smaller.MaxInstanceCount = 25
	expansion, err = CalendarExpand(event, &CalendarExpandArgs{Start: window.Start, End: window.End, Caps: &smaller})
	if err != nil || !expansion.Capped || len(expansion.Instances) != 25 {
		t.Fatalf("%d instances at a cap of 25, capped %v: %v", len(expansion.Instances), expansion.Capped, err)
	}
	// a COUNT within the cap ends the series, uncapped
	event.Recurrence = "FREQ=DAILY;COUNT=7"
	expansion, err = CalendarExpand(event, window)
	if err != nil || expansion.Capped || len(expansion.Instances) != 7 {
		t.Fatalf("%d instances of a COUNT of 7, capped %v: %v", len(expansion.Instances), expansion.Capped, err)
	}
}

// A series with an EXDATE, an RDATE, an override that moves an instance and one that cancels another expands to its
// own instances less the excluded and the cancelled, the added one, and the moved one at its new time.
func TestCalendarExpandExdateOverride(t *testing.T) {
	content, err := os.ReadFile(filepath.Join(testCalendarIcsDirectory, "exceptions.ics"))
	if err != nil {
		t.Fatal(err)
	}
	ics, err := CalendarParseIcs(content, &CalendarParseArgs{Caps: testCalendarIcsCaps(), Zone: testCalendarIcsZone(t), OwnAddresses: []string{testCalendarIcsOwnAddress}})
	if err != nil || len(ics.Events) != 1 {
		t.Fatalf("read %+v: %v", ics, err)
	}
	series := ics.Events[0]
	if len(series.Overrides) != 2 || series.OwnAnswer != "accepted" || !slices.Equal(series.Reminders, []int{15}) {
		t.Fatalf("the series read with %d overrides, own answer %q, reminders %v", len(series.Overrides), series.OwnAnswer, series.Reminders)
	}
	expansion, err := CalendarExpand(series, &CalendarExpandArgs{Start: testCalendarIcsWindowStart, End: testCalendarIcsWindowEnd, Caps: testCalendarIcsCaps()})
	if err != nil {
		t.Fatal(err)
	}
	starts := []string{}
	moved := 0
	for _, instance := range expansion.Instances {
		starts = append(starts, instance.Start.UTC().Format(time.RFC3339))
		if instance.Override != nil {
			moved += 1
			if !instance.RecurrenceId.Equal(time.Date(2026, time.January, 19, 9, 0, 0, 0, time.UTC)) {
				t.Errorf("the moved instance names %v", instance.RecurrenceId)
			}
		}
	}
	want := []string{"2026-01-05T09:00:00Z", "2026-01-20T13:00:00Z", "2026-01-28T14:00:00Z", "2026-02-02T09:00:00Z"}
	if !slices.Equal(starts, want) || moved != 1 || expansion.Capped {
		t.Fatalf("expanded to %v, %d moved", starts, moved)
	}
	// a window that starts after the moved instance's own start still finds it at its new time, and only it
	late, err := CalendarExpand(series, &CalendarExpandArgs{Start: time.Date(2026, time.January, 20, 0, 0, 0, 0, time.UTC), End: time.Date(2026, time.January, 21, 0, 0, 0, 0, time.UTC), Caps: testCalendarIcsCaps()})
	if err != nil || len(late.Instances) != 1 || late.Instances[0].Override == nil {
		t.Fatalf("the moved instance in its own day: %+v, %v", late, err)
	}
}

// A weekly series begun in 1990 reaches a window in 2026 without spending the cap on the years before it, its
// instances still on its weekday and at its wall time; a monthly and a yearly one alike.
func TestCalendarExpandLongSeries(t *testing.T) {
	amsterdam, err := time.LoadLocation("Europe/Amsterdam")
	if err != nil {
		t.Fatal(err)
	}
	caps := testCalendarIcsCaps()
	caps.MaxInstanceCount = 200
	window := &CalendarExpandArgs{Start: time.Date(2026, time.March, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, time.May, 1, 0, 0, 0, 0, time.UTC), Caps: caps}
	cases := []struct {
		rule  string
		start time.Time
		count int
		check func(at time.Time) bool
	}{
		{rule: "FREQ=WEEKLY", start: time.Date(1990, time.January, 1, 9, 0, 0, 0, amsterdam), count: 9, check: func(at time.Time) bool { return at.Weekday() == time.Monday && at.Hour() == 9 }},
		{rule: "FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,TH", start: time.Date(1990, time.January, 2, 18, 30, 0, 0, amsterdam), count: 8, check: func(at time.Time) bool {
			return (at.Weekday() == time.Tuesday || at.Weekday() == time.Thursday) && at.Hour() == 18 && at.Minute() == 30
		}},
		{rule: "FREQ=MONTHLY", start: time.Date(1990, time.January, 15, 8, 0, 0, 0, amsterdam), count: 2, check: func(at time.Time) bool { return at.Day() == 15 && at.Hour() == 8 }},
		{rule: "FREQ=MONTHLY;BYDAY=-1FR", start: time.Date(1990, time.January, 26, 17, 0, 0, 0, amsterdam), count: 2, check: func(at time.Time) bool {
			return at.Weekday() == time.Friday && at.AddDate(0, 0, 7).Month() != at.Month()
		}},
		{rule: "FREQ=YEARLY", start: time.Date(1990, time.April, 10, 7, 0, 0, 0, amsterdam), count: 1, check: func(at time.Time) bool { return at.Month() == time.April && at.Day() == 10 }},
		{rule: "FREQ=DAILY;INTERVAL=3", start: time.Date(1990, time.January, 1, 6, 0, 0, 0, amsterdam), count: 20, check: func(at time.Time) bool { return at.Hour() == 6 }},
	}
	for _, c := range cases {
		event := &CalendarEvent{Uid: "long@calendar.example", Start: c.start, End: c.start.Add(time.Hour), Zone: "Europe/Amsterdam", Recurrence: c.rule}
		expansion, err := CalendarExpand(event, window)
		if err != nil {
			t.Fatalf("%s: %v", c.rule, err)
		}
		if expansion.Capped || len(expansion.Instances) < c.count {
			t.Errorf("%s: %d instances, capped %v", c.rule, len(expansion.Instances), expansion.Capped)
		}
		for _, instance := range expansion.Instances {
			if !c.check(instance.Start.In(amsterdam)) {
				t.Errorf("%s: an instance at %v", c.rule, instance.Start.In(amsterdam))
			}
		}
	}
	// the interval's phase is kept: every third day from 1 January 1990
	event := &CalendarEvent{Uid: "phase@calendar.example", Start: cases[5].start, End: cases[5].start.Add(time.Hour), Recurrence: "FREQ=DAILY;INTERVAL=3"}
	expansion, err := CalendarExpand(event, window)
	if err != nil {
		t.Fatal(err)
	}
	for _, instance := range expansion.Instances {
		days := time.Date(instance.Start.In(amsterdam).Year(), instance.Start.In(amsterdam).Month(), instance.Start.In(amsterdam).Day(), 12, 0, 0, 0, time.UTC).
			Sub(time.Date(1990, time.January, 1, 12, 0, 0, 0, time.UTC)).Hours() / 24
		if int(days)%3 != 0 {
			t.Errorf("an instance %v days from the start", days)
		}
	}
}

// What rrule-go cannot end on, or RFC 5545 does not take, is refused before it iterates, at once: sub-daily rules
// whose interval never reaches their BY times (v1.8.2 loops forever on them), day filters no day matches (it would
// iterate to 9999), BYEASTER, COUNT with UNTIL, a negative COUNT, an INTERVAL past the caps, a control character, a
// numbered BYDAY outside a monthly or yearly rule, BYWEEKNO outside a yearly one and BYSETPOS alone; while a sub-daily
// rule whose interval does reach its hours expands.
func TestCalendarExpandGuards(t *testing.T) {
	start := time.Date(2026, time.January, 5, 9, 0, 0, 0, time.UTC)
	window := &CalendarExpandArgs{Start: start, End: start.AddDate(0, 1, 0), Caps: testCalendarIcsCaps()}
	refused := []string{
		"FREQ=HOURLY;INTERVAL=24;BYHOUR=1",
		"FREQ=MINUTELY;INTERVAL=60;BYMINUTE=5",
		"FREQ=SECONDLY;INTERVAL=60;BYSECOND=5",
		"FREQ=HOURLY;INTERVAL=48;BYHOUR=10",
		"FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30",
		"FREQ=SECONDLY;BYMONTH=4;BYMONTHDAY=31",
		"FREQ=YEARLY;BYEASTER=0",
		"FREQ=DAILY;COUNT=3;UNTIL=20260201T000000Z",
		"FREQ=DAILY;COUNT=-1",
		"FREQ=DAILY;INTERVAL=100001",
		"FREQ=DAILY\nDTSTART:19000101T000000Z",
		"FREQ=WEEKLY;BYDAY=2MO",
		"FREQ=MONTHLY;BYWEEKNO=1",
		"FREQ=WEEKLY;BYMONTHDAY=1",
		"FREQ=DAILY;BYYEARDAY=1",
		"FREQ=DAILY;BYSETPOS=1",
		"FREQ=DAILY;FREQ=WEEKLY",
		"FREQ=FORTNIGHTLY",
		"BYDAY=MO",
		"FREQ=DAILY;X-UNKNOWN=1",
	}
	for _, rule := range refused {
		// one that reached rrule-go would never return, and the test with it
		event := &CalendarEvent{Uid: "guard@calendar.example", Start: start, End: start.Add(time.Hour), Recurrence: rule}
		if _, err := CalendarExpand(event, window); !errors.Is(err, ErrCalendarRecurrenceInvalid) {
			t.Errorf("%q: %v", rule, err)
		}
	}
	accepted := map[string]int{
		"FREQ=HOURLY;INTERVAL=5;BYHOUR=1":            1,
		"FREQ=HOURLY;INTERVAL=24;BYHOUR=9":           31,
		"rrule:freq=weekly;byday=mo":                 5,
		"FREQ=DAILY;BYMONTH=2;BYMONTHDAY=29;COUNT=1": 0,
	}
	for rule, atLeast := range accepted {
		event := &CalendarEvent{Uid: "guard@calendar.example", Start: start, End: start.Add(time.Hour), Recurrence: rule}
		expansion, err := CalendarExpand(event, window)
		if err != nil || len(expansion.Instances) < atLeast {
			t.Errorf("%q: %v, %v", rule, expansion, err)
		}
	}
}

// §23.8's subset is what an agent's write takes: FREQ daily to yearly, INTERVAL, COUNT or UNTIL, BYDAY and BYMONTHDAY;
// every other part, sub-daily frequencies, both COUNT and UNTIL, and what RFC 5545 refuses are invalid_event.
func TestCalendarRecurrenceSubsetRefused(t *testing.T) {
	settings := DefaultCalendarSettings()
	for _, rule := range []string{
		"FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,WE;COUNT=10",
		"FREQ=MONTHLY;BYMONTHDAY=15;UNTIL=20261231T000000Z",
		"FREQ=MONTHLY;BYDAY=-1FR",
		"FREQ=YEARLY",
		"FREQ=DAILY;COUNT=5",
		"RRULE:FREQ=WEEKLY;BYDAY=TU",
	} {
		if err := CalendarRecurrenceWriteCheck(rule, settings); err != nil {
			t.Errorf("%q refused: %v", rule, err)
		}
	}
	for _, rule := range []string{
		"FREQ=WEEKLY;BYSETPOS=1;BYDAY=MO",
		"FREQ=HOURLY",
		"FREQ=MINUTELY;COUNT=3",
		"FREQ=DAILY;BYHOUR=9",
		"FREQ=WEEKLY;WKST=SU",
		"FREQ=YEARLY;BYMONTH=3",
		"FREQ=DAILY;COUNT=2;UNTIL=20261231T000000Z",
		"FREQ=WEEKLY;BYMONTHDAY=1",
		"FREQ=WEEKLY;BYDAY=1MO",
		"FREQ=DAILY;COUNT=0",
		"FREQ=DAILY;INTERVAL=0",
		"FREQ=DAILY;X-FOO=1",
		"FREQ=MONTHLY;BYMONTHDAY=32",
		"",
	} {
		if err := CalendarRecurrenceWriteCheck(rule, settings); !errors.Is(err, ErrCalendarEventInvalid) {
			t.Errorf("%q: %v", rule, err)
		}
	}
}

// Rules said in English, as the model and the cards read them.
func TestCalendarRecurrenceWords(t *testing.T) {
	start := time.Date(2026, time.March, 2, 15, 0, 0, 0, time.UTC)
	caps := testCalendarIcsCaps()
	cases := map[string]string{
		"FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,WE;COUNT=10": "every 2 weeks on Monday and Wednesday, 10 times",
		"FREQ=DAILY":                                      "every day",
		"FREQ=DAILY;COUNT=1":                              "every day, once",
		"FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR":                "every week on weekdays",
		"FREQ=WEEKLY;BYDAY=MO,TU,WE":                      "every week on Monday, Tuesday and Wednesday",
		"FREQ=MONTHLY;BYMONTHDAY=1,15":                    "every month on the 1st and the 15th",
		"FREQ=MONTHLY;BYMONTHDAY=-1":                      "every month on the last day",
		"FREQ=MONTHLY;BYDAY=2TU":                          "every month on the second Tuesday",
		"FREQ=MONTHLY;BYDAY=-1FR;UNTIL=20261231T235959Z":  "every month on the last Friday, until 31 December 2026",
		"FREQ=YEARLY;BYMONTH=3,10;BYDAY=-1SU":             "every year on the last Sunday in March and October",
		"FREQ=YEARLY;INTERVAL=4":                          "every 4 years",
		"FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1":   "every month on weekdays, with further rules",
		"FREQ=MONTHLY;BYMONTHDAY=22,21,23;UNTIL=20270101": "every month on the 22nd, the 21st and the 23rd, until 1 January 2027",
	}
	for rule, want := range cases {
		got, err := CalendarRecurrenceWords(rule, start, caps)
		if err != nil || got != want {
			t.Errorf("%q said %q, want %q: %v", rule, got, want, err)
		}
	}
	if _, err := CalendarRecurrenceWords("FREQ=HOURLY;INTERVAL=24;BYHOUR=1", start, caps); !errors.Is(err, ErrCalendarRecurrenceInvalid) {
		t.Errorf("a refused rule was said: %v", err)
	}
	if words, _ := CalendarRecurrenceWords("FREQ=WEEKLY;BYDAY=MO", start, caps); strings.Contains(words, "MO") {
		t.Errorf("a weekday code reached the words: %q", words)
	}
}

// A daily series begun four centuries before its window, past the span a Duration holds, still reaches the window
// without spending the cap on the years before it.
func TestCalendarExpandCenturiesBefore(t *testing.T) {
	start := time.Date(1650, time.March, 3, 7, 0, 0, 0, time.UTC)
	event := &CalendarEvent{Uid: "old@calendar.example", Start: start, End: start.Add(time.Hour), Recurrence: "FREQ=DAILY;INTERVAL=2"}
	window := &CalendarExpandArgs{Start: time.Date(2026, time.March, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, time.March, 31, 0, 0, 0, 0, time.UTC), Caps: testCalendarIcsCaps()}
	expansion, err := CalendarExpand(event, window)
	if err != nil || expansion.Capped || len(expansion.Instances) < 14 {
		t.Fatalf("%v instances, capped %v: %v", expansion, expansion != nil && expansion.Capped, err)
	}
	for _, instance := range expansion.Instances {
		days := (instance.Start.Unix() - start.Unix()) / (24 * 3600)
		if days%2 != 0 || instance.Start.Hour() != 7 {
			t.Errorf("an instance at %v, %d days from the start", instance.Start, days)
		}
	}
}
