//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The deadline a person gives in their own words, and the times in a request
// that are not its deadline.
package sidecar

import (
	"testing"
	"time"
)

// Wednesday 2 December 2026, 3 pm in Pacific Standard Time.
func testDeadlineWordsNow() (time.Time, *time.Location) {
	zone := time.FixedZone("PST", -8*60*60)
	return time.Date(2026, time.December, 2, 15, 0, 0, 0, zone), zone
}

// DUE-1. An interval bounds the run however the person writes it out.
func TestHarnessDeadlineWordsOfAnInterval(t *testing.T) {
	now, zone := testDeadlineWordsNow()
	for text, span := range map[string]time.Duration{
		"in 20 minutes":                      20 * time.Minute,
		"Please finish in 20min":             20 * time.Minute,
		"In an hour.":                        time.Hour,
		"in half an hour":                    30 * time.Minute,
		"in a half hour":                     30 * time.Minute,
		"in an hour and a half":              90 * time.Minute,
		"in one and a half hours":            90 * time.Minute,
		"in 1.5 hours":                       90 * time.Minute,
		"in two hours":                       2 * time.Hour,
		"in 2 hours and 15 minutes":          135 * time.Minute,
		"in 1 hour 30 minutes":               90 * time.Minute,
		"Finish this in 1h 30m":              90 * time.Minute,
		"in 2 h and 15 m":                    135 * time.Minute,
		"Fix these 3 bugs in 20 minutes":     20 * time.Minute,
		"within the next forty-five minutes": 45 * time.Minute,
		"within about 10 minutes":            10 * time.Minute,
		"in the next hour":                   time.Hour,
		"within the hour":                    time.Hour,
		"have this done in 1 day":            24 * time.Hour,
		"in two weeks":                       14 * 24 * time.Hour,
		"in 20 minutes from now":             20 * time.Minute,
		"Sessions expire in 5 minutes. Fix that in an hour.": time.Hour,
		"Fix the \"expires in 5 minutes\" banner in 2 hours": 2 * time.Hour,
		"Write up the meeting's minutes, within 42 minutes.": 42 * time.Minute,
	} {
		if due := harnessRequestDeadline(text, now.UTC(), zone); !due.Equal(now.Add(span)) {
			t.Errorf("%q is due %v, not in %v", text, due.In(zone), span)
		}
	}
}

// DUE-1. A clock time is due on the day and in the zone the person names with it. "By 5 pm tomorrow" ended the run
// today, a day before the person needed it.
func TestHarnessDeadlineWordsOfATime(t *testing.T) {
	now, zone := testDeadlineWordsNow()
	at := func(day, hour, minute int) time.Time {
		return time.Date(2026, time.December, day, hour, minute, 0, 0, zone)
	}
	for text, want := range map[string]time.Time{
		"by 5 pm":                           at(2, 17, 0),
		"by 5pm, please":                    at(2, 17, 0),
		"by 5 p.m.":                         at(2, 17, 0),
		"by 5.30 pm":                        at(2, 17, 30),
		"by 17:30":                          at(2, 17, 30),
		"by 2 pm":                           at(3, 14, 0),
		"by 09:00":                          at(3, 9, 0),
		"by 9 am":                           at(3, 9, 0),
		"by 3:40":                           at(2, 15, 40),
		"by 3:40 pm.":                       at(2, 15, 40),
		"by noon":                           at(3, 12, 0),
		"by midnight":                       at(3, 0, 0),
		"by 5 pm today":                     at(2, 17, 0),
		"by 5 pm tomorrow":                  at(3, 17, 0),
		"Tomorrow by 5 pm":                  at(3, 17, 0),
		"tomorrow, by 5 pm":                 at(3, 17, 0),
		"by tomorrow at 5 pm":               at(3, 17, 0),
		"by tomorrow morning 9:30":          at(3, 9, 30),
		"by noon tomorrow":                  at(3, 12, 0),
		"by midnight tomorrow":              at(4, 0, 0),
		"by 5 pm on Friday":                 at(4, 17, 0),
		"by Friday 5 pm":                    at(4, 17, 0),
		"by 5 pm this Fri":                  at(4, 17, 0),
		"on Friday by 5 pm":                 at(4, 17, 0),
		"by 5 pm Wednesday":                 at(2, 17, 0),
		"by 2 pm Wednesday":                 at(9, 14, 0),
		"by 9:30 tonight":                   at(2, 21, 30),
		"by 1 am tonight":                   at(3, 1, 0),
		"by 5 pm PST":                       at(2, 17, 0),
		"by 5 pm PT tomorrow":               at(3, 17, 0),
		"by 5 pm tomorrow (Pacific time)":   at(3, 17, 0),
		"by 23:30 UTC":                      at(2, 15, 30),
		"by 8 pm UTC+2":                     at(3, 10, 0),
		"by 5 pm on the staging server":     at(2, 17, 0),
		"by 5 pm in the evening":            at(2, 17, 0),
		"by 5 pm mark 3 of them done":       at(2, 17, 0),
		"Rows by 10, columns by 4, by 5 pm": at(2, 17, 0),
		"They ship every day by 9 am. By 5 pm fix": at(2, 17, 0),
	} {
		if due := harnessRequestDeadline(text, now.UTC(), zone); !due.Equal(want) {
			t.Errorf("%q is due %v, not %v", text, due.In(zone), want)
		}
	}
}

// DUE-1. A time the work is about, one the person quotes and one the Harness cannot place set no deadline: the agent
// proposes one, marked as its own, and the run does not stop at a time nobody gave it.
func TestHarnessDeadlineWordsOfTheWork(t *testing.T) {
	now, zone := testDeadlineWordsNow()
	for _, text := range []string{
		"Sessions expire in 5 minutes, which is too soon",
		"The request times out in 2 minutes",
		"Make the tests run in 5 minutes",
		"Lock the account after 5 failures within 10 minutes",
		"Lock an account with 5 failed logins within 10 minutes",
		"Limit each key to 100 requests in 1 minute",
		"Allow 1,000 API calls in 1 hour",
		"Warn when a wrong code is entered three times in 5 minutes",
		"Refunds are given within 30 days of purchase",
		"Plan the day in 30 minute blocks",
		"Split the day in 1 hour slots",
		"Put it in the minutes",
		"I'll be back in a minute",
		"in the next few hours",
		"Show `in 5 minutes` as the hint",
		"Change the text “back in 5 minutes”",
		"Answer this letter:\n> I need it in 20 minutes\n> or by 5 pm",
		"Why does this fail?\n```\nretry in 5 minutes\n```\n",
		"Scale it by 5",
		"Grow it by 1.15",
		"Raise it by 12:5",
		"The shop sends its report every day by 9 am",
		"The report goes out by 9 am every day",
		"Orders arrive by 5 pm on Fridays",
		"Mail that came by 5 pm yesterday",
		"by 5 pm on March 3",
		"on March 3 by 5 pm",
		"by 5 pm on the 14th",
		"by 5 pm next Friday",
		"next Friday by 5 pm",
		"by 5 pm the day after tomorrow",
		"by 5 pm CET",
		"by 5 pm Tokyo time",
		"by 5 pm in London",
		"by 2 pm today",
		"by tomorrow",
		"by 25:00",
		"by 13 pm",
	} {
		if due := harnessRequestDeadline(text, now.UTC(), zone); !due.IsZero() {
			t.Errorf("%q is due %v", text, due.In(zone))
		}
	}
}

// DUE-1. The person's zone has its own names, summer's and winter's.
func TestHarnessDeadlineWordsOfAZone(t *testing.T) {
	now, zone := testDeadlineWordsNow()
	for _, name := range []string{"PST", "PT", "pst", "Pacific"} {
		if got := harnessNamedZone(name, now); got != zone {
			t.Errorf("%s names the zone %v", name, got)
		}
	}
	for _, name := range []string{"ET", "EST", "CET", "UTC+15"} {
		if got := harnessNamedZone(name, now); got != nil {
			t.Errorf("%s names the zone %v", name, got)
		}
	}
	if got := harnessNamedZone("utc-3:30", now); got == nil || !time.Date(2026, time.December, 2, 12, 0, 0, 0, got).Equal(time.Date(2026, time.December, 2, 15, 30, 0, 0, time.UTC)) {
		t.Errorf("UTC-3:30 is %v", got)
	}
}
