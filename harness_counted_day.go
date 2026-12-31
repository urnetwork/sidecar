//go:build !ios_extension && !sidecar_http

// A day that an answer only counts to (DESIGN-COMPUTE §36.10). "30 days from 12 November 2026" was a run's whole answer to
// when something ends: the sum was left to its person, and nobody saw that the day was past. So before the run ends it is told
// the day, reckoned here, and how far it is from today:
//
//	your answer counts 30 days from 12 November 2026: that is 2026-12-12, 18 days before today, 2026-12-30. Say that day
//
//	counts   a number of days, weeks, months or years, then "from" or "after", then a day that is known here with its year
//	         (harness_days.go), in one sentence with no other number between. "every 3 months from" counts to no day, and
//	         working days aren't known here
//	months   end with the month where it has no such day, as edate does in ur calc: a month from 31 January is 28 February
//	silent   where the message has that day or the one before it, in any form that is known, or a day that is only numbers,
//	         as 12/12/2026, which may be it
//
// It says the sum and nothing on what follows from it.

package sidecar

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The numbers that are written as words, by their place.
var harnessCountWords = []string{"zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve"}

var harnessCountedStretchPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)(\b(?:every|each|per)\s+)?\b(\d{1,4}|an?|` + strings.Join(harnessCountWords[1:], "|") + `)[ \t-]+(?:calendar[ \t]+)?(day|week|month|year)s?\b['’]?[^\d.!?;:\n]{0,30}?\b(from|after)\b([^\d.!?;:\n]{0,30})`)
})

// A day that a text counts to: how it says it, and the day.
type harnessCountedDay struct {
	text string
	day  time.Time
}

// The days that a text counts to and doesn't say.
func harnessCountedDays(text string) []*harnessCountedDay {
	counted := []*harnessCountedDay{}
	if harnessDayPatterns()["numbers"].MatchString(text) {
		return counted
	}
	written, rest := harnessWrittenDays(text)
	yearless := harnessYearlessDays(rest)
	isSaid := func(day time.Time) bool {
		return slices.ContainsFunc(written, func(one harnessWrittenDay) bool { return one.digits == day.Format("20060102") }) || slices.Contains(yearless, day.Format("0102"))
	}
	for _, at := range harnessCountedStretchPattern().FindAllStringSubmatchIndex(text, -1) {
		if 0 <= at[2] {
			continue
		}
		number, unit := strings.ToLower(text[at[4]:at[5]]), strings.ToLower(text[at[6]:at[7]])
		count, err := strconv.Atoi(number)
		if err != nil {
			count = max(1, slices.Index(harnessCountWords, number))
		}
		// the day begins where the words end, or with its month among them
		line, _, _ := strings.Cut(text[at[9]:], "\n")
		days, _ := harnessWrittenDays(line)
		if len(days) == 0 {
			continue
		}
		start := strings.Index(line, days[0].text)
		if start < 0 || strings.ContainsAny(line[:start], ".!?;:0123456789") || 30 < start {
			continue
		}
		from, err := time.Parse("20060102", days[0].digits)
		if err != nil {
			continue
		}
		day := harnessDayAfter(from, count, unit)
		if isSaid(day) || isSaid(day.AddDate(0, 0, -1)) || day.Year() < 1900 || 9999 < day.Year() {
			continue
		}
		said := fmt.Sprintf("%s %ss %s %s", number, unit, strings.ToLower(text[at[8]:at[9]]), days[0].text)
		if count == 1 {
			said = strings.Replace(said, unit+"s ", unit+" ", 1)
		}
		if !slices.ContainsFunc(counted, func(held *harnessCountedDay) bool { return held.text == said }) {
			counted = append(counted, &harnessCountedDay{text: said, day: day})
		}
	}
	return counted
}

func harnessDayAfter(from time.Time, count int, unit string) time.Time {
	switch unit {
	case "day":
		return from.AddDate(0, 0, count)
	case "week":
		return from.AddDate(0, 0, 7*count)
	case "year":
		count *= 12
	}
	last := time.Date(from.Year(), from.Month()+time.Month(count)+1, 0, 0, 0, 0, 0, time.UTC)
	return last.AddDate(0, 0, min(from.Day(), last.Day())-last.Day())
}

// How many of them an end tells.
const harnessCountedDayCount = 2

// What an end says of the days that the last message only counts to. today is written as 2026-12-30.
func harnessCountedDayFacts(answer string, today string) []*harnessEndFact {
	facts := []*harnessEndFact{}
	now, err := time.Parse(time.DateOnly, today)
	for _, one := range harnessCountedDays(answer) {
		if err != nil || len(facts) == harnessCountedDayCount {
			break
		}
		where := "today"
		if count := int(one.day.Sub(now) / (24 * time.Hour)); count < 0 {
			where = harnessCounted(-count, "day", "days") + " before today, " + today
		} else if 0 < count {
			where = harnessCounted(count, "day", "days") + " after today, " + today
		}
		facts = append(facts, &harnessEndFact{text: fmt.Sprintf("your answer counts %s: that is %s, %s. Say that day", one.text, one.day.Format(time.DateOnly), where)})
	}
	return facts
}
