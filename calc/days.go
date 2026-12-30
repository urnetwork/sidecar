package calc

import (
	"math/big"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Days. In Excel a day is a number that is shown as a day. Here it is a text that is written as the standard has it,
// 2025-03-14, so an answer never is the number that Excel has for one. What Excel does with days is done with these: a day
// and a number is a day, a day less a day is a number.

// A day that isn't a cell's own text, which only another day compares with.
func dayValue(text string) value { return value{kind: valueText, text: text, isDay: true} }

// The empty cell of a column of days. Excel has it for the first day of 1900, which nobody means.
var missingDay = value{isDay: true}

// A day with its month as a word, which can be only one: 14 March 2025, 14th of March 2025, 14-Mar-2025 and March 14, 2025.
var wordDay = sync.OnceValue(func() *regexp.Regexp {
	const month = `(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)`
	return regexp.MustCompile(`(?i)^(?:(\d{1,2})(?:(?:st|nd|rd|th)?[ \t]+(?:of[ \t]+)?` + month + `\.?,?[ \t]+|-` + month + `-)|` +
		month + `\.?[ \t]+(\d{1,2})(?:st|nd|rd|th)?,?[ \t]+)(\d{4})`)
})

// The day that a text begins with, its month a word, as it is written here, and how much of the text it is, 0 for none.
func wordDayOf(text string) (day string, length int) {
	found := wordDay().FindStringSubmatch(text)
	if found == nil {
		return "", 0
	}
	word := strings.ToLower(found[2] + found[3] + found[4])
	month := strings.Index("jan feb mar apr may jun jul aug sep oct nov dec", word[:3])/4 + 1
	number := found[1] + found[5]
	if day = found[6] + "-" + twoDigits(month) + "-" + strings.Repeat("0", 2-len(number)) + number; !isDay(day) {
		return "", 0
	}
	return day, len(found[0])
}

func isMonth(word string) bool {
	_, length := wordDayOf("1 " + word + " 2025")
	return length != 0
}

func twoDigits(number int) string {
	return string([]byte{byte('0' + number/10), byte('0' + number%10)})
}

// The day that a whole text is, as it is written here, with the time that it has: itself, or with its month as a word. ""
// for any other text.
func plainDay(text string) string {
	if isDay(text) {
		return text
	}
	// most texts are none, and the last of one that is are its year's digits
	if len(text) < len("1 May 2025") || len("30th of September, 2025")+4 < len(text) || !allDigits(text[len(text)-4:]) {
		return ""
	}
	if day, length := wordDayOf(text); length == len(text) {
		return day
	}
	return ""
}

// The day that a text is and what follows it, a time as " 08:30" or nothing.
func partDay(text string) (day string, rest string, ok bool) {
	if text = plainDay(text); text == "" || strings.Trim(text[10:], "T 0123456789:.+-Z") != "" {
		return "", "", false
	}
	return text[:10], text[10:], true
}

// The day of a value, without its time.
func (self *evaluator) dayOf(one *node, day value) (time.Time, *value) {
	if day.kind == valueFailure {
		return time.Time{}, &day
	}
	shown := shorten(day.show(self.settings), self.settings)
	if text := plainDay(day.text); day.kind == valueText && text != "" {
		found, err := time.Parse(time.DateOnly, text[:10])
		if err == nil {
			return found, nil
		}
		failed := fail(failureValue, "%s: there is no day %s", self.source(one), text[:10])
		return time.Time{}, &failed
	}
	failed := fail(failureValue, "%s: %q isn't written as a day is, 2025-03-14", self.source(one), shown)
	return time.Time{}, &failed
}

// A day as an answer has it. Excel has none before 1900 or after 9999.
func (self *evaluator) madeDay(one *node, day time.Time, rest string) value {
	if day.Year() < 1900 || 9999 < day.Year() {
		return fail(failureNumber, "%s isn't in the years 1900 to 9999", self.source(one))
	}
	return dayValue(day.Format(time.DateOnly) + rest)
}

// How many days, months or years a value says: its whole part, as Excel takes it.
func (self *evaluator) countOf(one *node, count value) (int, *value) {
	if count.kind == valueFailure {
		return 0, &count
	}
	number, ok := count.asNumber()
	if !ok {
		failed := fail(failureValue, "%s: %q is no number", self.source(one), shorten(count.text, self.settings))
		return 0, &failed
	}
	// more of them than there are in all of Excel's years
	const most = 10 * 1000 * 1000
	whole := self.meant(number).number.To(0).Value
	if whole.CmpAbs(big.NewInt(most)) > 0 {
		failed := fail(failureNumber, "%s isn't in the years 1900 to 9999", self.source(one))
		return 0, &failed
	}
	return int(whole.Int64()), nil
}

// Adds or takes away where one of the two may be a day.
func (self *evaluator) operateDays(one *node, left value, right value) value {
	isDays := func(one value) bool { return one.kind == valueText || one.isDay }
	if !isDays(left) && !isDays(right) {
		if one.wantsDay {
			if _, failed := self.dayOf(one, left); left.kind != valueBlank {
				return *failed
			}
			return missingDay
		}
		left, _ = left.asNumber()
		right, _ = right.asNumber()
		return self.operate(one, one.operator, left, right)
	}
	isTaken := one.operator == "-"
	switch {
	case left.kind == valueBlank && (left.isDay || isTaken) || right.kind == valueBlank && right.isDay:
		// nothing is known of a day that isn't there
		return missingDay
	case isDays(left) && isDays(right) && isTaken:
		return self.daysBetween(one, left, right)
	case isDays(left) && isDays(right):
		return fail(failureUnclear, "%s adds two days. A day less a day is how many days lie between them%s", self.source(one), self.hintOf(one, left, right))
	case isDays(right) && isTaken:
		return fail(failureUnclear, "%s takes a day from a number%s", self.source(one), self.hintOf(one, right))
	case isDays(right):
		left, right = right, left
	}
	day, failed := self.dayOf(one, left)
	if failed != nil {
		return *failed
	}
	added, _ := right.asNumber()
	number := trimmed(self.meant(added).number, 0)
	if number.Scale != 0 {
		return fail(failureUnclear, "%s: a part of a day is a time, and ur calc has no times yet", self.source(one))
	}
	count, failed := self.countOf(one, value{kind: valueNumber, number: number})
	if failed != nil {
		return *failed
	}
	if isTaken {
		count = -count
	}
	_, rest, _ := partDay(left.text)
	return self.madeDay(one, day.AddDate(0, 0, count), rest)
}

func (self *evaluator) daysBetween(one *node, end value, start value) value {
	_, endTime, _ := partDay(end.text)
	_, startTime, _ := partDay(start.text)
	if endTime != startTime {
		x, y := self.source(one.parts[0]), self.source(one.parts[1])
		return fail(failureUnclear, "%s: %s has a time, and ur calc has no times yet. days(%s, %s) counts the days alone", self.source(one),
			quoted(map[bool]string{true: end.text, false: start.text}[endTime != ""]), x, y)
	}
	return eachDays(self, one, []value{end, start})
}

// What is said where a day that the expression names stands for a number: 2025-10-14 is 2001 to one who takes away.
func (self *evaluator) hintOf(one *node, values ...value) string {
	if at := slices.IndexFunc(values, func(value value) bool {
		return value.isDay && value.kind == valueText && strings.Contains(self.source(one), value.text)
	}); 0 <= at {
		return ". " + values[at].text + " is read as a day. To take one number from another, put spaces around the sign"
	}
	return ""
}

func eachYear(self *evaluator, one *node, values []value) value {
	return self.dayPart(one, values[0], func(day time.Time) int { return day.Year() })
}

func eachMonth(self *evaluator, one *node, values []value) value {
	return self.dayPart(one, values[0], func(day time.Time) int { return int(day.Month()) })
}

func eachDay(self *evaluator, one *node, values []value) value {
	return self.dayPart(one, values[0], func(day time.Time) int { return day.Day() })
}

func (self *evaluator) dayPart(one *node, day value, part func(day time.Time) int) value {
	if day.kind == valueBlank {
		return value{}
	}
	found, failed := self.dayOf(one, day)
	if failed != nil {
		return *failed
	}
	return wholeValue(int64(part(found)))
}

// How many days there are from the second to the first, as in Excel.
func eachDays(self *evaluator, one *node, values []value) value {
	end, failed := self.dayOf(one, values[0])
	if failed != nil {
		return *failed
	}
	start, failed := self.dayOf(one, values[1])
	if failed != nil {
		return *failed
	}
	return wholeValue(int64(end.Sub(start) / (24 * time.Hour)))
}

// The same day so many months on, and the month's last where it has no such day.
func eachEdate(self *evaluator, one *node, values []value) value {
	return self.months(one, values, func(day time.Time, last time.Time) time.Time {
		return last.AddDate(0, 0, min(day.Day(), last.Day())-last.Day())
	})
}

func eachEomonth(self *evaluator, one *node, values []value) value {
	return self.months(one, values, func(_ time.Time, last time.Time) time.Time { return last })
}

// Goes so many months from a day, and answers what is made of it and that month's last day.
func (self *evaluator) months(one *node, values []value, reckon func(day time.Time, last time.Time) time.Time) value {
	if values[0].kind == valueBlank {
		return missingDay
	}
	day, failed := self.dayOf(one, values[0])
	if failed != nil {
		return *failed
	}
	count, failed := self.countOf(one, values[1])
	if failed != nil {
		return *failed
	}
	return self.madeDay(one, reckon(day, time.Date(day.Year(), day.Month()+time.Month(count)+1, 0, 0, 0, 0, 0, time.UTC)), "")
}

// A month past December and a day past the month's last go on from there, as in Excel, and so do those below 1.
func eachDate(self *evaluator, one *node, values []value) value {
	parts := []int{}
	for _, part := range values {
		count, failed := self.countOf(one, part)
		if failed != nil {
			return *failed
		}
		parts = append(parts, count)
	}
	year := parts[0]
	switch {
	case year < 0:
		return fail(failureNumber, "%s: a year is from 1900 to 9999", self.source(one))
	case year < 100:
		return fail(failureUnclear, "%s: the year %d is %d in Excel. Write all of its four digits", self.source(one), year, 1900+year)
	case year < 1900:
		// Excel counts these from 1900
		year += 1900
	}
	return self.madeDay(one, time.Date(year, time.Month(parts[1]), parts[2], 0, 0, 0, 0, time.UTC), "")
}

func eachToday(self *evaluator, _ *node, _ []value) value {
	now := self.now()
	day, zone := now.Format(time.DateOnly), "by this device's clock"
	text := ""
	if self.zoneText != nil {
		text = self.zoneText()
	}
	if text != "" {
		zone = "in " + text
	} else if now.Location() != time.Local {
		zone = "in " + now.Location().String()
	}
	addOnce(&self.facts.told, "today is "+day+" "+zone)
	return dayValue(day)
}
