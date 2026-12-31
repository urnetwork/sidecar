package bash

import (
	"strconv"
	"strings"
	"time"
)

// What the Mac's date takes and GNU's has no meaning for: -v changes the date, -j reads one from an operand and leaves the
// clock alone, by the form that -f gives where there is one, and -r takes seconds. What GNU's date can do with the words
// stays what it does (dates.go).

// A date by the parts that a clock and a calendar show. A part may be past its end, as day 32 for the 1st of the next month.
type dateParts struct {
	year, month, day, hour, minute, second, nanos int64
}

func datePartsOf(at time.Time) *dateParts {
	year, month, day := at.Date()
	hour, minute, second := at.Clock()
	return &dateParts{year: int64(year), month: int64(month), day: int64(day), hour: int64(hour), minute: int64(minute), second: int64(second), nanos: int64(at.Nanosecond())}
}

func (self *dateParts) in(zone *time.Location) time.Time {
	return time.Date(int(self.year), time.Month(self.month), int(self.day), int(self.hour), int(self.minute), int(self.second), int(self.nanos), zone)
}

// The moment that a zone's clocks show these parts: the first one where they show them twice, and as much later as the clocks
// skip where they never do.
func (self *dateParts) time(zone *time.Location) time.Time {
	const day = 24 * 60 * 60
	shown := self.in(time.UTC).Unix()
	for _, near := range []int64{shown - day, shown + day} {
		_, offset := time.Unix(near, 0).In(zone).Zone()
		at := time.Unix(shown-int64(offset), self.nanos).In(zone)
		if datePartsOf(at).in(time.UTC).Unix() == shown {
			return at
		}
	}
	_, before := time.Unix(shown-day, 0).In(zone).Zone()
	return time.Unix(shown-int64(before), self.nanos).In(zone)
}

// Brings a month past the year's ends into its year, and a day past the month's end to its last one.
func (self *dateParts) endInMonth() {
	first := time.Date(int(self.year), time.Month(self.month), 1, 0, 0, 0, 0, time.UTC)
	self.year, self.month = int64(first.Year()), int64(first.Month())
	self.day = min(self.day, monthDayCount(self.year, self.month))
}

func monthDayCount(year int64, month int64) int64 {
	return int64(time.Date(int(year), time.Month(month+1), 0, 0, 0, 0, 0, time.UTC).Day())
}

// One -v. Without a sign it sets a part of the date, and with one it moves the date.
type dateChange struct {
	text string
	// 1, -1, or 0 for none.
	sign int64
	// How many of the unit, or which day of the week (Sunday is 0) or month (January is 0) is named.
	count int64
	// y, m, w, d, H, M or S, or a for a day's name and b for a month's.
	unit byte
}

const maxDateChange = 1 << 31

// Reads a -v: [+|-]N with a unit, or the name of a day or a month, whole or its first three letters and more.
func readDateChange(text string) (*dateChange, bool) {
	change, rest := &dateChange{text: text}, text
	if text != "" && strings.IndexByte("+-", text[0]) >= 0 {
		change.sign, rest = map[byte]int64{'+': 1, '-': -1}[text[0]], text[1:]
	}
	if len(rest) < 2 {
		return nil, false
	}
	if last := len(rest) - 1; '0' <= rest[0] && rest[0] <= '9' {
		count, err := strconv.ParseUint(rest[:last], 10, 64)
		change.count, change.unit = int64(count), rest[last]
		return change, err == nil && count <= maxDateChange && strings.IndexByte("ymwdHMS", change.unit) >= 0
	}
	for unit, names := range map[byte][]string{'a': longWeekdays, 'b': longMonths} {
		for i, name := range names {
			if 3 <= len(rest) && len(rest) <= len(name) && strings.EqualFold(name[:len(rest)], rest) {
				change.count, change.unit = int64(i), unit
				return change, true
			}
		}
	}
	return nil, false
}

// The date after the change, and whether there is such a part to set and such a year. Hours, minutes and seconds go by as
// they do, and a longer step leaves the time of day as it is.
func (self *dateChange) apply(at time.Time) (time.Time, bool) {
	changed, ok := self.changed(at)
	return changed, ok && 1 <= changed.Year() && changed.Year() <= 9999
}

func (self *dateChange) changed(at time.Time) (time.Time, bool) {
	step := self.sign * self.count
	if seconds := map[byte]int64{'H': 3600, 'M': 60, 'S': 1}[self.unit]; seconds != 0 && self.sign != 0 {
		return time.Unix(at.Unix()+step*seconds, int64(at.Nanosecond())).In(at.Location()), true
	}
	parts, weekday, ok := datePartsOf(at), int64(at.Weekday()), true
	switch self.unit {
	case 'y':
		switch {
		case self.sign != 0:
			parts.year += step
		case self.count < 69:
			parts.year = 2000 + self.count
		case self.count <= 1900:
			parts.year = 1900 + self.count
		default:
			parts.year = self.count
		}
	case 'm':
		if self.sign == 0 {
			parts.month, ok = self.count, 1 <= self.count && self.count <= 12
		}
		parts.month += step
		parts.endInMonth()
	case 'b':
		switch self.sign {
		case 0:
			parts.month = self.count + 1
		case 1:
			parts.month += (self.count + 1 - parts.month + 12) % 12
		case -1:
			parts.month -= (parts.month - self.count - 1 + 12) % 12
		}
		parts.endInMonth()
	case 'w':
		if self.sign == 0 {
			parts.day, ok = parts.day+self.count-weekday, self.count <= 6
		}
		parts.day += 7 * step
	case 'a':
		switch self.sign {
		case 0:
			parts.day += self.count - weekday
		case 1:
			parts.day += (self.count - weekday + 7) % 7
		case -1:
			parts.day -= (weekday - self.count + 7) % 7
		}
	case 'd':
		if self.sign == 0 {
			parts.day, ok = self.count, 1 <= self.count && self.count <= monthDayCount(parts.year, parts.month)
		}
		parts.day += step
	case 'H':
		parts.hour, ok = self.count, self.count <= 23
	case 'M':
		parts.minute, ok = self.count, self.count <= 59
	case 'S':
		parts.second, ok = self.count, self.count <= 59
	}
	return parts.time(at.Location()), ok
}

// Reads a text by a form, whose conversions are those of the output's.
type dateFormReader struct {
	text  string
	parts *dateParts
	zones map[string]int64
	// The seconds that the text's own zone is ahead of UTC, nil for one that names none.
	offset *int64
	// The first two digits of the year and the last two, -1 for not given.
	century, shortYear int64
	isAfternoon        *bool
	// What names a day without its month: the day of the year, or a week with its first day (Sunday is 0) and a day of it.
	yearDay, week, weekStart, weekday int64
}

// What some conversions stand for.
var dateFormLayouts = map[byte]string{'D': "%m/%d/%y", 'x': "%m/%d/%y", 'F': "%Y-%m-%d", 'R': "%H:%M", 'T': "%H:%M:%S", 'X': "%H:%M:%S", 'r': "%I:%M:%S %p", 'v': "%e-%b-%Y",
	'c': "%a %b %e %H:%M:%S %Y", '+': "%a %b %e %H:%M:%S %Z %Y"}

// Reads a date by a form, as the Mac's date -j -f does, and answers what of the text is left. What the form doesn't name is
// as it is now.
func parseDateByForm(text string, form string, now time.Time) (time.Time, string, bool) {
	reader := &dateFormReader{text: text, parts: datePartsOf(now), zones: dateZonesAt(now), century: -1, shortYear: -1, yearDay: -1, week: -1, weekday: -1}
	reader.parts.nanos = 0
	if !reader.read(form) || !reader.settle() {
		return time.Time{}, "", false
	}
	if reader.offset != nil {
		return time.Unix(reader.parts.in(time.UTC).Unix()-*reader.offset, 0).In(now.Location()), reader.text, true
	}
	return reader.parts.time(now.Location()), reader.text, true
}

func (self *dateFormReader) skipSpace() { self.text = strings.TrimLeft(self.text, " \t\n\v\f\r") }

// Reads a number of so many digits at most, spaces before it aside.
func (self *dateFormReader) number(digits int, least int64, most int64) (int64, bool) {
	self.skipSpace()
	end := 0
	for ; end < min(digits, len(self.text)) && '0' <= self.text[end] && self.text[end] <= '9'; end++ {
	}
	number, err := strconv.ParseInt(self.text[:end], 10, 64)
	self.text = self.text[end:]
	return number, err == nil && least <= number && number <= most
}

// Reads one of the names, whole or by its first three letters, and answers its place among them.
func (self *dateFormReader) name(names []string) (int64, bool) {
	for _, isWhole := range []bool{true, false} {
		for i, name := range names {
			if !isWhole {
				name = name[:3]
			}
			if len(name) <= len(self.text) && strings.EqualFold(self.text[:len(name)], name) {
				self.text = self.text[len(name):]
				return int64(i), true
			}
		}
	}
	return 0, false
}

func (self *dateFormReader) read(form string) bool {
	for i := 0; i < len(form); i++ {
		if strings.IndexByte(" \t\n\v\f\r", form[i]) >= 0 {
			self.skipSpace()
			continue
		}
		if form[i] != '%' {
			rest, ok := strings.CutPrefix(self.text, form[i:i+1])
			if !ok {
				return false
			}
			self.text = rest
			continue
		}
		// a flag of the output's, as in %-d, says nothing about what is read
		for i++; i < len(form) && strings.IndexByte("-_0EO", form[i]) >= 0; i++ {
		}
		if i == len(form) || !self.conversion(form[i]) {
			return false
		}
	}
	return true
}

func (self *dateFormReader) conversion(kind byte) (ok bool) {
	if layout := dateFormLayouts[kind]; layout != "" {
		return self.read(layout)
	}
	switch kind {
	case '%':
		self.text, ok = strings.CutPrefix(self.text, "%")
	case 'n', 't':
		self.skipSpace()
		ok = true
	case 'Y':
		self.parts.year, ok = self.number(4, 100, 9999)
	case 'C':
		self.century, ok = self.number(2, 0, 99)
	case 'y':
		self.shortYear, ok = self.number(2, 0, 99)
	case 'm':
		self.parts.month, ok = self.number(2, 1, 12)
	case 'b', 'B', 'h':
		month := int64(0)
		month, ok = self.name(longMonths)
		self.parts.month = month + 1
	case 'd', 'e':
		self.parts.day, ok = self.number(2, 1, 31)
	case 'j':
		self.yearDay, ok = self.number(3, 1, 366)
	case 'U', 'W':
		self.week, ok = self.number(2, 0, 53)
		self.weekStart = map[byte]int64{'U': 0, 'W': 1}[kind]
	case 'a', 'A':
		self.weekday, ok = self.name(longWeekdays)
	case 'w':
		self.weekday, ok = self.number(1, 0, 6)
	case 'u':
		self.weekday, ok = self.number(1, 1, 7)
		self.weekday %= 7
	case 'H', 'k':
		self.parts.hour, ok = self.number(2, 0, 23)
	case 'I', 'l':
		self.parts.hour, ok = self.number(2, 1, 12)
	case 'M':
		self.parts.minute, ok = self.number(2, 0, 59)
	case 'S':
		self.parts.second, ok = self.number(2, 0, 60)
	case 'p', 'P':
		half := strings.ToUpper(self.text[:min(2, len(self.text))])
		if ok = half == "AM" || half == "PM"; ok {
			self.text, self.isAfternoon = self.text[2:], new(half == "PM")
		}
	case 's':
		sign := int64(1)
		if rest, isNegative := strings.CutPrefix(self.text, "-"); isNegative {
			sign, self.text = -1, rest
		}
		seconds := int64(0)
		seconds, ok = self.number(12, 0, 1<<40)
		self.parts, self.offset = datePartsOf(time.Unix(sign*seconds, 0).UTC()), new(int64(0))
	case 'z', 'Z':
		ok = self.zone()
	}
	return ok
}

// Reads a zone: Z, a name as CEST, or how far it is ahead of UTC as +0200, +02:00 or +02.
func (self *dateFormReader) zone() bool {
	end := strings.IndexFunc(self.text, func(c rune) bool { return c < 'A' || 'Z' < c && c < 'a' || 'z' < c })
	if end < 0 {
		end = len(self.text)
	}
	if name := strings.ToUpper(self.text[:end]); name != "" {
		minutes, ok := self.zones[name]
		if !ok {
			minutes, ok = dateZones[name]
		}
		self.text, self.offset = self.text[end:], new(60*minutes)
		return ok && 1 < len(name) || name == "Z"
	}
	sign := int64(1)
	switch {
	case strings.HasPrefix(self.text, "-"):
		sign = -1
	case !strings.HasPrefix(self.text, "+"):
		return false
	}
	self.text = self.text[1:]
	hours, ok := self.number(2, 0, 14)
	if !ok {
		return false
	}
	rest := strings.TrimPrefix(self.text, ":")
	minutes := int64(0)
	if rest != "" && '0' <= rest[0] && rest[0] <= '9' {
		self.text = rest
		if minutes, ok = self.number(2, 0, 59); !ok {
			return false
		}
	}
	self.offset = new(sign * (3600*hours + 60*minutes))
	return true
}

// Puts together what one conversion alone doesn't tell.
func (self *dateFormReader) settle() bool {
	switch {
	case 0 <= self.century:
		self.parts.year = 100*self.century + max(self.shortYear, 0)
	case 69 <= self.shortYear:
		self.parts.year = 1900 + self.shortYear
	case 0 <= self.shortYear:
		self.parts.year = 2000 + self.shortYear
	}
	if self.isAfternoon != nil {
		if 12 < self.parts.hour {
			return false
		}
		self.parts.hour %= 12
		if *self.isAfternoon {
			self.parts.hour += 12
		}
	}
	switch {
	case 0 <= self.yearDay:
		self.parts.month, self.parts.day = 1, self.yearDay
	case 0 <= self.week:
		if self.weekday < 0 {
			self.weekday = self.weekStart
		}
		// week 1 begins with the year's first Sunday or Monday
		newYear := int64(time.Date(int(self.parts.year), 1, 1, 0, 0, 0, 0, time.UTC).Weekday())
		self.parts.month, self.parts.day = 1, 1+(self.weekStart-newYear+7)%7+7*(self.week-1)+(self.weekday-self.weekStart+7)%7
	}
	return true
}

// Reads the Mac's [[[mm]dd]HH]MM[[cc]yy][.SS], which for eight digits and more is GNU's MMDDhhmm[[CC]YY][.ss].
func parseMinuteStamp(text string, now time.Time) (time.Time, bool) {
	digits, seconds, dotted := strings.Cut(text, ".")
	form := map[int]string{2: "%M", 4: "%H%M", 6: "%d%H%M", 8: "%m%d%H%M", 10: "%m%d%H%M%y", 12: "%m%d%H%M%Y"}[len(digits)]
	if form == "" || strings.Trim(digits+seconds, "0123456789") != "" || dotted && len(seconds) != 2 {
		return time.Time{}, false
	}
	if !dotted {
		text += ".00"
	}
	at, _, ok := parseDateByForm(text, form+".%S", now)
	return at, ok
}

var longWeekdays, longMonths = namesOf(time.Sunday, time.Saturday), namesOf(time.January, time.December)

func namesOf[T interface {
	~int
	String() string
}](first T, last T) []string {
	names := []string{}
	for one := first; one <= last; one++ {
		names = append(names, one.String())
	}
	return names
}
