//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"slices"
	"testing"
)

// The amounts of a person's words have their unit from the others in the sentence. A day, a time and the number of a name are
// none.
func TestTheAmountsInAPersonsWords(t *testing.T) {
	for asked, want := range map[string][]string{
		"Keep the backups for 3 days now, not 2.":                              {"3 days", "2 days"},
		"Keep them three days instead of two. There are 4 of them.":            {"3 days", "2 days"},
		"Uploads may have 20 MB from now on, it was 5 MB.":                     {"20 MB", "5 MB"},
		"Move the boat from Pier 6 for 2 hours.":                               {"2 hours"},
		"It costs 1,500 g or 1,5 kg.":                                          {"1500 grams", "1.5 kilograms"},
		"On 2026-12-30 at 10:15 it ran for 1 hour.":                            {"1 hour"},
		"Pier 6 is Dock 9 now.":                                                {},
		"2 hours, or 10 minutes, and 7 of them":                                {"2 hours", "10 minutes"},
		"Take 5 m of rope.":                                                    {},
		"The 20-minute walk is a 25-minute one now; the room is 4 metres high": {"20 minutes", "25 minutes", "4 metres"},
	} {
		got := []string{}
		for _, amount := range harnessAskedAmounts(asked) {
			got = append(got, amount.text())
		}
		if !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", asked, got, want)
		}
	}
}

// A line that gives a name a number is a named value in whatever kind of file, and has the unit that its name says.
func TestTheNamedValuesOfAFile(t *testing.T) {
	for line, want := range map[string]string{
		`  "keep_hours": 48,`:              "keep_hours 48 hours",
		`keepHours: 48`:                    "keepHours 48 hours",
		`KEEP_DAYS = 2 # of the backups`:   "KEEP_DAYS 2 days",
		`const maxUploadBytes = 20971520;`: "maxUploadBytes 20971520 bytes",
		`timeout_s=12`:                     "timeout_s 12 seconds",
		`bars: 2`:                          "bars 2 ",
		`s: 2`:                             "s 2 ",
		`port: 8080`:                       "port 8080 ",
		`- 2 days`:                         "",
		`Keep it: 2 days`:                  "",
		`version: 1.2.3`:                   "",
	} {
		got := ""
		if value := harnessNamedValueOf(line, 1); value != nil {
			got = value.name + " " + value.text + " "
			if value.unit != nil {
				got += value.unit.many
			}
		}
		if got != want {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
}

// The same amount is found in another unit, in a text and in a named value, and no other one is.
func TestAnAmountIsFoundInAnotherUnit(t *testing.T) {
	two := harnessAskedAmounts("for 2 days")[0]
	for line, want := range map[string]string{
		"Backups stay for 2 days.":  "",
		"Backups stay for 48 hours": "hours",
		"keep_seconds: 172800":      "seconds",
		"bars: 2":                   "none",
		"Backups stay for 2 weeks.": "none",
		"12 days":                   "none",
	} {
		got, ok := harnessHasAmount(line, two)
		if !ok {
			got = "none"
		}
		if got != want {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
	megabytes := harnessAskedAmounts("up to 20 MB")[0]
	for _, line := range []string{"max_bytes: 20971520", "max_bytes: 20000000"} {
		if _, ok := harnessHasAmount(line, megabytes); !ok {
			t.Errorf("%s isn't 20 MB", line)
		}
	}
	for _, one := range [][4]string{{"5", "mb", "5242880", "20971520"}, {"5", "mb", "5000000", "20000000"}} {
		from, _ := harnessNumberOf(one[0])
		to, _ := harnessNumberOf(one[2])
		if got, ok := harnessInUnit(from, harnessUnits()[one[1]], to, harnessUnits()["bytes"], 20); !ok || harnessNumberText(got) != one[3] {
			t.Errorf("20 MB where 5 MB is %s: %v", one[2], got)
		}
	}
}
