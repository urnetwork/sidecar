//go:build !ios_extension && !sidecar_http

// The time a person gives a run in their own words (§35.5): "in 20 minutes" or "by 5 pm tomorrow". A bound read wrong
// stops the run early, so only words that say when the work is due count, never a time the work is about, and a day, a
// date or a zone the Harness cannot place gives none. The agent then proposes one, marked as its own.
package sidecar

import (
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// What a request quotes, whose times are not its own: code, a quotation and the lines of a letter it answers.
var harnessQuotedWords = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile("(?s:```.*?(?:```|$))|(?s:~~~.*?(?:~~~|$))|`[^`\n]*`|\"[^\"\n]*\"|“[^”]*”|(?m:^[ \t]*>[^\n]*$)")
})

// An interval from now: how it is bounded, its amount and its unit.
var harnessRelativeTime = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)\b(in|within)\s+(?:(about|around|under|less\s+than|at\s+most|no\s+more\s+than|the\s+next|the)\s+)?` +
		`(?:(half\s+an?|a\s+half(?:\s+an)?|(?:[0-9]{1,6}(?:\.[0-9]{1,3})?|an?|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|` +
		`fifteen|twenty|thirty|forty[\s-]five|forty|sixty|ninety)(?:\s+and\s+a\s+half)?)[\s-]*)?(minutes?|mins?|hours?|hrs?|h|days?|weeks?)\b`)
})

// The amounts people write out.
var harnessTimeAmounts = map[string]float64{"half a": 0.5, "half an": 0.5, "a half": 0.5, "a half an": 0.5, "a": 1, "an": 1, "one": 1,
	"two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12,
	"fifteen": 15, "twenty": 20, "thirty": 30, "forty": 40, "forty five": 45, "sixty": 60, "ninety": 90}

// The rest of an interval: "an hour and a half", "2 hours and 15 minutes", "1h 30m".
var harnessTimeRest = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)^(?:\s+and\s+(a\s+half)|(?:\s+and)?\s+([0-9]{1,3})\s*(minutes?|mins?|m|hours?|hrs?|h))\b`)
})

// Words before an interval that make it what the work is about: "sessions expire in 5 minutes", "after 5 failures within
// 10 minutes", "make the tests run in 5 minutes", "100 requests in 1 minute".
var harnessTimeOfWork = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)\b(?:expir(?:e|es|ed|ing)|tim(?:e|es|ed|ing)[\s-]?out|timeouts?|laps(?:e|es|ed)|renew(?:s|ed)?|` +
		`refresh(?:es|ed)?|repeats?|retr(?:y|ies|ied)|respond(?:s|ed)?|happen(?:s|ed)?|occur(?:s|red)?|loads?|finishes|completes|` +
		`(?:tests|builds?|suite|jobs?|scripts?|it|that|should|must|can|to)\s+runs?|(?:after|than)\s+[0-9]+\s+(?:\w+\s+)?\w+|` +
		`(?:[0-9][0-9,]*|three|five|ten)\s+(?:[\w-]+\s+)?(?:requests|calls|queries|attempts|logins|sign-ins|hits|times))\s*$`)
})

// Words after an interval that make it no bound from now: "within 30 days of purchase", "in 1 hour slots".
var harnessTimeOfOther = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)^(?:-|\s+(?:of|after|from|each|every|apart|per|blocks?|slots?|increments?|steps?|chunks?|intervals?|windows?|sessions?|pieces?|segments?)\b)`)
})
var harnessTimeFromNow = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)^\s+from\s+(?:now|today)\b`)
})

// A word that follows, which a singular unit then belongs to: "in 30 minute blocks".
var harnessTimeOfNoun = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^[\s-]+[A-Za-z]`)
})

// The days a person names, today's or one of the next seven.
const harnessDayWords = `today|tonight|tomorrow(?:\s+(?:morning|afternoon|evening|night))?|this\s+(?:morning|afternoon|evening)|` +
	`(?:this\s+)?(?:mon|tues?|wed(?:nes)?|thu(?:rs?)?|fri|sat(?:ur)?|sun)(?:day)?`
const harnessMonthWords = `(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?`

// A clock time the work is due by, with the day where it comes first.
var harnessWallTime = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)\bby\s+(?:(` + harnessDayWords + `)\s+(?:(?:at|by)\s+)?)?` +
		`(?:([0-9]{1,2})(?:([:.])([0-9]{2}))?(?:\s*(am|pm|a\.m\.?|p\.m\.?))?|(noon|midnight))`)
})

// The day or the zone after a clock time, in either order.
var harnessTimeTail = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^\s*\(?(?:(?i:(?:on\s+)?(` + harnessDayWords + `))|((?i:utc|gmt)(?:[+-][0-9]{1,2}(?::?[0-9]{2})?)?|` +
		`(?i:[pmce][sd]t|cest|cet|aest|aedt|jst)|[PMCE]T|AKST|AKDT|HST|AST|ADT|NST|NDT|BST|IST|WET|WEST|EET|EEST|MSK|SAST|PKT|SGT|HKT|KST|` +
		`ACST|ACDT|AWST|NZST|NZDT|(?:Pacific|Mountain|Central|Eastern)(?:\s+[Tt]ime)?))\b\)?`)
})

// The day just before a clock time: "tomorrow by 5 pm".
var harnessDayBefore = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)(?:\b(on|next)\s+)?\b(` + harnessDayWords + `)\s*,?\s*$`)
})

// A date, or a place's own time, which the Harness does not work out.
var harnessDateBefore = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)\b` + harnessMonthWords + `\s+[0-9]{1,2}(?:st|nd|rd|th)?(?:,?\s+[0-9]{4})?\s*,?\s*$`)
})
var harnessDateAfter = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^(?i:\s*(?:next\s+(?:week|month|year|day|mon|tue|wed|thu|fri|sat|sun)|the\s+(?:day\s+(?:after|before)|next|following)\b|` +
		`(?:on\s+)?(?:the\s+)?[0-9]{1,2}(?:st|nd|rd|th|[/.-][0-9]))|\s*,?\s*(?:on\s+)?(?:the\s+)?` + harnessMonthWords + `\s+[0-9])|` +
		`^\s*\(?(?:in\s+[A-Z]|[A-Z][a-z]+(?:\s[A-Z][a-z]+)?\s+time\b)`)
})

// A time that comes round, or went by, bounds no run: "every day by 9 am", "by 5 pm on Fridays".
var harnessTimeRoundBefore = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)\b(?:daily|weekly|nightly|(?:every|each)\s+[a-z]+|yesterday)\s*,?\s*$`)
})
var harnessTimeRoundAfter = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)^\s*(?:every|each|daily|weekly|nightly|yesterday|(?:on\s+)?(?:week|mon|tues|wednes|thurs|fri|satur|sun)days)\b`)
})

// Resolve a concrete time from the admitted person's request only, zero where it names none. The model's account of the
// same words has no authority over the bound.
func harnessRequestDeadline(text string, now time.Time, zone *time.Location) time.Time {
	if zone != nil {
		now = now.In(zone)
	}
	text = harnessQuotedWords().ReplaceAllString(text, " | ")
	if span := harnessRelativeSpan(text); 0 < span {
		return now.Add(span)
	}
	return harnessNamedTime(text, now)
}

// A submatch in lower case, its spaces single, empty where it is absent.
func harnessTimeWords(text string, at []int, group int) string {
	if at[2*group] < 0 {
		return ""
	}
	return strings.Join(strings.Fields(strings.ToLower(strings.ReplaceAll(text[at[2*group]:at[2*group+1]], "-", " "))), " ")
}

// The first interval in text that bounds the work, zero where none does.
func harnessRelativeSpan(text string) time.Duration {
	for _, at := range harnessRelativeTime().FindAllStringSubmatchIndex(text, -1) {
		before, after := text[:at[0]], text[at[1]:]
		bound, amountWords, unitWord := harnessTimeWords(text, at, 2), harnessTimeWords(text, at, 3), harnessTimeWords(text, at, 4)
		amount := 1.0
		switch {
		case amountWords != "":
			base, half := strings.CutSuffix(amountWords, " and a half")
			if named, ok := harnessTimeAmounts[base]; ok {
				amount = named
			} else if count, err := strconv.ParseFloat(base, 64); err == nil {
				amount = count
			} else {
				continue
			}
			if half {
				amount += 0.5
			}
		// "in the next hour", and "within the hour", but not the minutes of a meeting
		case bound == "the next" && !strings.HasSuffix(unitWord, "s"):
		case bound == "the" && unitWord == "hour" && harnessTimeWords(text, at, 1) == "within":
		default:
			continue
		}
		if bound == "the" && amountWords != "" || amountWords == "a" && unitWord == "minute" {
			// "in the 20 minutes before", and "back in a minute"
			continue
		}
		singular := unitWord == "minute" || unitWord == "hour" || unitWord == "day" || unitWord == "week"
		if singular && 1 < amount && harnessTimeOfNoun().MatchString(after) ||
			harnessTimeOfOther().MatchString(after) && !harnessTimeFromNow().MatchString(after) || harnessTimeOfWork().MatchString(before) {
			continue
		}
		span := amount * float64(harnessTimeUnit(unitWord))
		if rest := harnessTimeRest().FindStringSubmatch(after); rest != nil {
			if rest[1] != "" {
				span += 0.5 * float64(harnessTimeUnit(unitWord))
			} else if smaller := harnessTimeUnit(strings.ToLower(rest[3])); smaller < harnessTimeUnit(unitWord) {
				count, _ := strconv.Atoi(rest[2])
				span += float64(count) * float64(smaller)
			}
		}
		if span <= 0 || float64(1<<62) < span {
			continue
		}
		return time.Duration(span)
	}
	return 0
}

// The length of a unit by its first letter.
func harnessTimeUnit(word string) time.Duration {
	switch word[0] {
	case 'h':
		return time.Hour
	case 'd':
		return 24 * time.Hour
	case 'w':
		return 7 * 24 * time.Hour
	}
	return time.Minute
}

// The first clock time in text the work is due by, in now's zone unless it names another. Zero where none does, and where
// one names a day, a date or a zone that is not known here.
func harnessNamedTime(text string, now time.Time) time.Time {
	for _, at := range harnessWallTime().FindAllStringSubmatchIndex(text, -1) {
		before, after := text[:at[0]], text[at[1]:]
		day, hourWords, half, word := harnessTimeWords(text, at, 1), harnessTimeWords(text, at, 2), harnessTimeWords(text, at, 5), harnessTimeWords(text, at, 6)
		minuteWords := harnessTimeWords(text, at, 4)
		if word == "" && half == "" && (minuteWords == "" || text[at[6]] == '.') || harnessTimeGoesOn(after) ||
			harnessTimeRoundBefore().MatchString(before) || harnessTimeRoundAfter().MatchString(after) {
			// a bare number, "by 1.15", or a time that is not this work's
			continue
		}
		hour, _ := strconv.Atoi(hourWords)
		minute, _ := strconv.Atoi(minuteWords)
		if 59 < minute || 23 < hour || half != "" && (hour == 0 || 12 < hour) {
			continue
		}
		var hours []int
		switch {
		case word == "noon":
			hours = []int{12}
		case word == "midnight":
			// the end of its day
			hours = []int{24}
		case strings.HasPrefix(half, "a"):
			hours = []int{hour % 12}
		case half != "":
			hours = []int{hour%12 + 12}
		case hour == 0 || 12 < hour || hourWords[0] == '0':
			hours = []int{hour}
		default:
			// either half of the day, the sooner one unless the day's own word says which
			hours = []int{hour % 12, hour%12 + 12}
		}
		zone := now.Location()
		for range 3 {
			tail := harnessTimeTail().FindStringSubmatch(after)
			if tail == nil {
				break
			}
			if tail[1] != "" {
				day = strings.Join(strings.Fields(strings.ToLower(tail[1])), " ")
			} else if zone = harnessNamedZone(tail[2], now); zone == nil {
				return time.Time{}
			}
			after = after[len(tail[0]):]
		}
		if harnessTimeRoundAfter().MatchString(after) {
			continue
		}
		if harnessDateAfter().MatchString(after) || harnessDateBefore().MatchString(before) {
			return time.Time{}
		}
		if day == "" {
			if earlier := harnessDayBefore().FindStringSubmatch(before); earlier != nil {
				if strings.EqualFold(earlier[1], "next") {
					return time.Time{}
				}
				day = strings.Join(strings.Fields(strings.ToLower(earlier[2])), " ")
			}
		}
		return harnessTimeOn(now.In(zone), day, hours, minute)
	}
	return time.Time{}
}

// Whether after runs on from a time with no break, so that what was read is only its start.
func harnessTimeGoesOn(after string) bool {
	if after == "" {
		return false
	}
	first := after[0]
	return first == '%' || first == ':' && 1 < len(after) && '0' <= after[1] && after[1] <= '9' ||
		'0' <= first && first <= '9' || 'a' <= first|0x20 && first|0x20 <= 'z'
}

// The first of hours:minute after now on day, in now's zone. With no day it is today's or else tomorrow's. Zero where the
// day named has none left.
func harnessTimeOn(now time.Time, day string, hours []int, minute int) time.Time {
	if len(hours) == 2 {
		switch {
		case strings.HasSuffix(day, "morning"):
			hours = hours[:1]
		case strings.HasSuffix(day, "afternoon"), strings.HasSuffix(day, "evening"), strings.HasSuffix(day, "night"):
			hours = hours[1:]
		}
	}
	days := []int{0, 1}
	switch {
	case day == "":
	case day == "tonight" && len(hours) == 1 && hours[0] < 6:
		days = []int{1}
	case strings.HasPrefix(day, "tomorrow"):
		days = []int{1}
	case day == "today", day == "tonight", strings.HasPrefix(day, "this ") && !harnessWeekdayNamed(day):
		days = []int{0}
	default:
		ahead := (int(harnessWeekdayOf(day)) - int(now.Weekday()) + 7) % 7
		days = []int{ahead, ahead + 7}
	}
	for _, ahead := range days {
		for _, hour := range hours {
			if due := time.Date(now.Year(), now.Month(), now.Day()+ahead, hour, minute, 0, 0, now.Location()); due.After(now) {
				return due
			}
		}
	}
	return time.Time{}
}

// Whether day, "this friday" or "fri", names a day of the week.
func harnessWeekdayNamed(day string) bool {
	switch strings.TrimPrefix(day, "this ") {
	case "morning", "afternoon", "evening":
		return false
	}
	return true
}

// The day of the week that day's first three letters name.
func harnessWeekdayOf(day string) time.Weekday {
	name := strings.TrimPrefix(day, "this ")[:3]
	for weekday := time.Sunday; weekday <= time.Saturday; weekday += 1 {
		if strings.EqualFold(weekday.String()[:3], name) {
			return weekday
		}
	}
	return time.Sunday
}

// The zone name stands for: UTC with its offset, or now's own by one of its names. Nil for any other, whose rules the
// Harness does not have.
func harnessNamedZone(name string, now time.Time) *time.Location {
	name = strings.ToUpper(name)
	if offset, ok := strings.CutPrefix(strings.Replace(name, "GMT", "UTC", 1), "UTC"); ok {
		if offset == "" {
			return time.UTC
		}
		digits := strings.ReplaceAll(offset[1:], ":", "")
		minutes := "0"
		if 2 < len(digits) {
			digits, minutes = digits[:len(digits)-2], digits[len(digits)-2:]
		}
		hour, _ := strconv.Atoi(digits)
		minute, _ := strconv.Atoi(minutes)
		if 14 < hour || 59 < minute {
			return nil
		}
		seconds := (hour*60 + minute) * 60
		if offset[0] == '-' {
			seconds = -seconds
		}
		return time.FixedZone(name, seconds)
	}
	switch first, _, _ := strings.Cut(name, " "); first {
	case "PACIFIC", "MOUNTAIN", "CENTRAL", "EASTERN":
		name = first[:1] + "T"
	}
	for _, month := range []time.Month{time.January, time.July} {
		own, _ := time.Date(now.Year(), month, 1, 12, 0, 0, 0, now.Location()).Zone()
		// PT is PST in winter and PDT in summer
		if name == own || len(own) == 3 && (own[1] == 'S' || own[1] == 'D') && own[2] == 'T' && name == own[:1]+"T" {
			return now.Location()
		}
	}
	return nil
}
