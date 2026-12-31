//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"strings"
	"testing"
	"time"
)

// HSTR-3. An answer that only counted to a day left the sum to its person, and that the day was past was said nowhere.
func TestADayThatAnAnswerCountsToIsReckoned(t *testing.T) {
	const today = "2026-12-30"
	for answer, want := range map[string]string{
		"The boat can be fetched within 30 days from 12 November 2026.":    "30 days from 12 November 2026: that is 2026-12-12, 18 days before today, 2026-12-30",
		"You have two weeks after 2026-12-20 to say no.":                   "two weeks after 2026-12-20: that is 2027-01-03, 4 days after today, 2026-12-30",
		"It ends one month from 31 January 2027.":                          "one month from 31 January 2027: that is 2027-02-28, 60 days after today, 2026-12-30",
		"It ends a month from January 31, 2028.":                           "a month from January 31, 2028: that is 2028-02-29, 426 days after today, 2026-12-30",
		"The paint is dry 1 year after 29 February 2024.":                  "1 year after 29 February 2024: that is 2025-02-28, 670 days before today, 2026-12-30",
		"That is 10 days from 20 December 2026, by the letter.":            "10 days from 20 December 2026: that is 2026-12-30, today",
		"There are 3 months' notice from the letter of 5 October 2026.":    "3 months from 5 October 2026: that is 2027-01-05, 6 days after today, 2026-12-30",
		"The last day is 2026-12-12, 30 days from 12 November 2026.":       "",
		"30 days from 12 November 2026, so until 12 December.":             "",
		"30 days from 12 November 2026, so until December 11, 2026.":       "",
		"30 days from 12 November 2026, which is 12/12/2026.":              "",
		"Paint it every 3 months from 1 March 2026.":                       "",
		"It takes 30 working days from 12 November 2026.":                  "",
		"It takes 30 days. The letter is from 12 November 2026.":           "",
		"The 30 days began on 12 November 2026.":                           "",
		"30 days from the day that the boat came.":                         "",
		"30 days from the 2 letters of 12 November 2026.":                  "",
		"The rope of 12 November 2026 is good for 5 years, and no longer.": "",
	} {
		got := strings.Join(harnessFactsSaid(harnessCountedDayFacts(answer, today)), "\n")
		if want != "" {
			want = "your answer counts " + want + ". Say that day"
		}
		if got != want {
			t.Errorf("%s\ngot  %q\nwant %q", answer, got, want)
		}
	}
	// it is told as the run ends, once, by the day of the network's clock
	world := newTestNoteWorld(t)
	now := world.agent.harness.clock.Now()
	const answer = "You can say no within 30 days from 12 November 2001."
	looks := testLastLooksAt(t, world, "Can I still say no?", []*harnessScriptedCall{harnessTextCall(answer), harnessTextCall(answer)})
	day := harnessTimeZoneOf(world.network).DayText(now.UnixMilli())
	passed, err := time.Parse(time.DateOnly, day)
	if err != nil {
		t.Fatal(err)
	}
	count := int(passed.Sub(time.Date(2001, 12, 12, 0, 0, 0, 0, time.UTC)) / (24 * time.Hour))
	if want := "- your answer counts 30 days from 12 November 2001: that is 2001-12-12, " + harnessCounted(count, "day", "days") + " before today, " + day + ". Say that day"; strings.Join(looks, "\n") != want {
		t.Errorf("the end says %q, want %q", looks, want)
	}
}
