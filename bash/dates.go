package bash

import (
	"encoding/binary"
	"math"
	"strings"
	"time"
)

// Dates as GNU's date reads them: words in any order, each a date, a time, a zone, a weekday or a step.

// What one word of a date is.
type dateKind int

const (
	dateEnd dateKind = iota
	dateNumber
	dateSigned
	dateFraction
	dateSignedFraction
	dateMeridian
	dateMonth
	dateDay
	dateZone
	dateLetterT
	dateSummer
	dateYears
	dateMonths
	dateDays
	dateHours
	dateMinutes
	dateSeconds
	dateShift
	dateOrdinal
	dateAgo
	// a mark, which is in value
	dateMark
	dateUnknown
)

type dateToken struct {
	kind   dateKind
	value  int64
	nanos  int64
	digits int
	// -0 is negative too
	negative bool
}

// The words that a date knows, in capitals.
var dateWords = func() map[string]dateToken {
	words := map[string]dateToken{"AM": {kind: dateMeridian, value: 1}, "A.M.": {kind: dateMeridian, value: 1}, "PM": {kind: dateMeridian, value: 2}, "P.M.": {kind: dateMeridian, value: 2},
		"DST": {kind: dateSummer}, "YEAR": {kind: dateYears, value: 1}, "MONTH": {kind: dateMonths, value: 1}, "FORTNIGHT": {kind: dateDays, value: 14}, "WEEK": {kind: dateDays, value: 7},
		"DAY": {kind: dateDays, value: 1}, "HOUR": {kind: dateHours, value: 1}, "MINUTE": {kind: dateMinutes, value: 1}, "MIN": {kind: dateMinutes, value: 1}, "SECOND": {kind: dateSeconds, value: 1},
		"SEC": {kind: dateSeconds, value: 1}, "TOMORROW": {kind: dateShift, value: 1}, "YESTERDAY": {kind: dateShift, value: -1}, "TODAY": {kind: dateShift}, "NOW": {kind: dateShift},
		"LAST": {kind: dateOrdinal, value: -1}, "THIS": {kind: dateOrdinal}, "NEXT": {kind: dateOrdinal, value: 1}, "AGO": {kind: dateAgo, value: -1}, "HENCE": {kind: dateAgo, value: 1},
		"T": {kind: dateLetterT}}
	for name, count := range map[string]int64{"FIRST": 1, "THIRD": 3, "FOURTH": 4, "FIFTH": 5, "SIXTH": 6, "SEVENTH": 7, "EIGHTH": 8, "NINTH": 9, "TENTH": 10, "ELEVENTH": 11, "TWELFTH": 12} {
		words[name] = dateToken{kind: dateOrdinal, value: count}
	}
	return words
}()

var dateMonthNames = map[string]int64{"SEPT": 9}

var dateDayNames = map[string]int64{"TUES": 2, "WEDNES": 3, "THUR": 4, "THURS": 4}

// The zones a date may name, in minutes east. Summer time has its hour in it.
var dateZones = map[string]int64{"GMT": 0, "UT": 0, "UTC": 0, "WET": 0, "WEST": 60, "BST": 60, "ART": -180, "BRT": -180, "BRST": -120, "NST": -210, "NDT": -150, "AST": -240, "ADT": -180,
	"CLT": -240, "CLST": -180, "EST": -300, "EDT": -240, "CST": -360, "CDT": -300, "MST": -420, "MDT": -360, "PST": -480, "PDT": -420, "AKST": -540, "AKDT": -480, "HST": -600, "HAST": -600,
	"HADT": -540, "SST": -720, "WAT": 60, "CET": 60, "CEST": 120, "MET": 60, "MEZ": 60, "MEST": 120, "MESZ": 120, "EET": 120, "EEST": 180, "CAT": 120, "SAST": 120, "EAT": 180, "MSK": 180,
	"MSD": 240, "IST": 330, "SGT": 480, "KST": 540, "JST": 540, "GST": 600, "NZST": 720, "NZDT": 780}

func init() {
	for month := time.January; month <= time.December; month++ {
		dateMonthNames[strings.ToUpper(month.String())] = int64(month)
	}
	for day := time.Sunday; day <= time.Saturday; day++ {
		dateDayNames[strings.ToUpper(day.String())] = int64(day)
	}
	// A to M are east, N to Y west
	for i, letter := range "ABCDEFGHIKLM" {
		dateZones[string(letter)] = int64(60 * (i + 1))
	}
	for i, letter := range "NOPQRSTUVWXY" {
		if letter != 'T' {
			dateZones[string(letter)] = int64(-60 * (i + 1))
		}
	}
	dateZones["Z"] = 0
}

func dateWord(word string, zones map[string]int64) dateToken {
	word = strings.ToUpper(word[:min(len(word), 19)])
	if found, ok := dateWords[word]; ok && found.kind == dateMeridian {
		return found
	}
	short := len(word) == 3 || len(word) == 4 && word[3] == '.'
	for _, names := range []struct {
		kind  dateKind
		names map[string]int64
	}{{dateMonth, dateMonthNames}, {dateDay, dateDayNames}} {
		for name, value := range names.names {
			if name == word || short && name[:3] == word[:3] {
				return dateToken{kind: names.kind, value: value}
			}
		}
	}
	zone := func(name string) (dateToken, bool) {
		minutes, ok := dateZones[name]
		if local, is := zones[name]; is && !(ok && minutes == 0 && strings.HasPrefix(name, "U")) {
			minutes, ok = local, true
		}
		return dateToken{kind: dateZone, value: minutes}, ok && 1 < len(name)
	}
	if found, ok := zone(word); ok {
		return found
	}
	if found, ok := dateWords[word]; ok {
		return found
	}
	if one, ok := strings.CutSuffix(word, "S"); ok {
		if found, ok := dateWords[one]; ok && dateYears <= found.kind && found.kind <= dateSeconds {
			return found
		}
	}
	if minutes, ok := dateZones[word]; ok {
		return dateToken{kind: dateZone, value: minutes}
	}
	if word == "J" {
		// the zone that is the person's own
		return dateToken{kind: dateMark, value: 'J'}
	}
	if strings.Contains(word, ".") {
		if found, ok := zone(strings.ReplaceAll(word, ".", "")); ok {
			return found
		}
	}
	return dateToken{kind: dateUnknown}
}

// Splits a date into its words. A sign may stand apart from its number, and what is in parentheses says nothing.
func dateTokens(text string, zones map[string]int64) []dateToken {
	tokens := []dateToken{}
	at := func(i int) byte {
		if i < len(text) {
			return text[i]
		}
		return 0
	}
	digit := func(c byte) bool { return '0' <= c && c <= '9' }
	letter := func(c byte) bool { return 'a' <= c|0x20 && c|0x20 <= 'z' }
	space := func(c byte) bool { return c == ' ' || '\t' <= c && c <= '\r' }
	for i := 0; i < len(text); {
		c := text[i]
		switch {
		case space(c):
			i += 1
		case digit(c) || c == '-' || c == '+':
			signed := !digit(c)
			if signed {
				for i += 1; space(at(i)); i++ {
				}
				if !digit(at(i)) {
					// a sign without a number says nothing
					continue
				}
			}
			one, start := dateToken{kind: dateNumber, negative: c == '-'}, i
			for ; digit(at(i)); i++ {
				if one.value > (math.MaxInt64-9)/10 {
					return append(tokens, dateToken{kind: dateUnknown})
				}
				one.value = 10*one.value + int64(text[i]-'0')
			}
			one.digits = i - start
			if one.negative {
				one.value = -one.value
			}
			if (at(i) == '.' || at(i) == ',') && digit(at(i+1)) {
				one.kind = dateFraction
				unit, more := int64(1e8), false
				for i += 1; digit(at(i)); i++ {
					one.nanos += unit * int64(text[i]-'0')
					more = more || unit == 0 && text[i] != '0'
					unit /= 10
				}
				if one.negative && more {
					one.nanos += 1
				}
				if one.negative && one.nanos != 0 {
					one.value, one.nanos = one.value-1, 1e9-one.nanos
				}
			}
			if signed {
				one.kind += 1
			}
			tokens = append(tokens, one)
		case letter(c):
			start := i
			for letter(at(i)) || at(i) == '.' {
				i += 1
			}
			tokens = append(tokens, dateWord(text[start:i], zones))
		case c == '(':
			depth := 0
			for ; i < len(text); i++ {
				if text[i] == '(' {
					depth += 1
				} else if text[i] == ')' {
					if depth -= 1; depth == 0 {
						i += 1
						break
					}
				}
			}
		default:
			tokens = append(tokens, dateToken{kind: dateMark, value: int64(c)})
			i += 1
		}
	}
	return tokens
}

type dateReader struct {
	tokens []dateToken
	at     int
	// The time that a text without a day and an hour of its own goes from.
	now time.Time

	year, month, day        int64
	yearDigits              int
	hour, minute, second    int64
	nanos                   int64
	meridian                int64
	dayOrdinal, dayNumber   int64
	zone                    int64
	years, months, days     int64
	hours, minutes, seconds int64
	stepNanos               int64
	dates, times, weekdays  int
	zones, steps, summers   int
}

func (self *dateReader) peek(ahead int) dateToken {
	if self.at+ahead < len(self.tokens) {
		return self.tokens[self.at+ahead]
	}
	return dateToken{}
}

func (self *dateReader) next() dateToken {
	one := self.peek(0)
	self.at += 1
	return one
}

func (self *dateReader) isMark(ahead int, mark byte) bool {
	one := self.peek(ahead)
	return one.kind == dateMark && one.value == int64(mark)
}

func isDateUnit(kind dateKind) bool { return dateYears <= kind && kind <= dateSeconds }

// A step of so many of a unit, which "ago" turns around.
func (self *dateReader) step(count int64, nanos int64, unit dateToken, ago bool) bool {
	if ago && self.peek(0).kind == dateAgo {
		if self.next().value < 0 {
			count, nanos = -count, -nanos
		}
	}
	if count < -math.MaxInt32*1000 || math.MaxInt32*1000 < count {
		return false
	}
	self.steps += 1
	count *= max(unit.value, 1)
	switch unit.kind {
	case dateYears:
		self.years += count
	case dateMonths:
		self.months += count
	case dateDays:
		self.days += count
	case dateHours:
		self.hours += count
	case dateMinutes:
		self.minutes += count
	case dateSeconds:
		self.seconds += count
		self.stepNanos += nanos
	}
	return true
}

// A zone as numbers: +2, +0530 or +05:30. A bare number of two digits is hours.
func (self *dateReader) offset() bool {
	one := self.next()
	minutes := one.value/100*60 + one.value%100
	if one.digits <= 2 {
		minutes = one.value * 60
	}
	if self.isMark(0, ':') && self.peek(1).kind == dateNumber {
		self.at += 1
		part := self.next().value
		if one.negative {
			part = -part
		}
		minutes = one.value*60 + part
	}
	self.zone = minutes * 60
	self.zones += 1
	return -24*60 <= minutes && minutes <= 24*60
}

// What follows the number of an hour.
func (self *dateReader) clock(hour int64, onlyIso bool) bool {
	self.times += 1
	self.hour, self.minute, self.second, self.nanos, self.meridian = hour, 0, 0, 0, 0
	if self.isMark(0, ':') {
		self.at += 1
		if self.peek(0).kind != dateNumber {
			return false
		}
		self.minute = self.next().value
		if self.isMark(0, ':') {
			self.at += 1
			one := self.next()
			if one.kind != dateNumber && one.kind != dateFraction {
				return false
			}
			self.second, self.nanos = one.value, one.nanos
		}
	} else if one := self.peek(0).kind; one != dateMeridian && one != dateSigned {
		return false
	}
	switch self.peek(0).kind {
	case dateMeridian:
		self.meridian = self.next().value
		return !onlyIso
	case dateSigned:
		return self.offset()
	}
	return true
}

// A number that says nothing itself: a year after a date and a time, a date of more than four digits, or a time.
func (self *dateReader) digits(one dateToken) {
	switch {
	case self.dates != 0 && self.yearDigits == 0 && self.steps == 0 && (self.times != 0 || 2 < one.digits):
		self.year, self.yearDigits = one.value, one.digits
	case 4 < one.digits:
		self.dates += 1
		self.year, self.yearDigits, self.month, self.day = one.value/10000, one.digits-4, one.value/100%100, one.value%100
	default:
		self.times += 1
		self.hour, self.minute = one.value, 0
		if 2 < one.digits {
			self.hour, self.minute = one.value/100, one.value%100
		}
		self.second, self.nanos, self.meridian = 0, 0, 0
	}
}

func (self *dateReader) setYear(one dateToken) {
	self.year, self.yearDigits = one.value, one.digits
	if one.kind == dateSigned {
		self.year = -one.value
	}
}

// One date, time, zone, weekday or step.
func (self *dateReader) item() bool {
	one := self.next()
	switch one.kind {
	case dateNumber:
		next := self.peek(0)
		switch {
		case next.kind == dateMeridian || self.isMark(0, ':'):
			return self.clock(one.value, false)
		case next.kind == dateSigned && self.peek(1).kind == dateSigned:
			// 2026-12-20, and a time after T
			self.setYear(one)
			self.month, self.day = -self.next().value, -self.next().value
			self.dates += 1
			if self.peek(0).kind == dateLetterT {
				self.at += 1
				hour := self.next()
				return hour.kind == dateNumber && self.clock(hour.value, true)
			}
			return true
		case next.kind == dateSigned && isDateUnit(self.peek(1).kind):
			self.digits(one)
			self.at += 1
			return self.step(next.value, 0, self.next(), false)
		case next.kind == dateSigned:
			return self.clock(one.value, true)
		case self.isMark(0, '/'):
			self.at += 1
			self.dates += 1
			second := self.next()
			if second.kind != dateNumber {
				return false
			}
			self.month, self.day = one.value, second.value
			if !self.isMark(0, '/') {
				return true
			}
			self.at += 1
			third := self.next()
			if third.kind != dateNumber {
				return false
			}
			if 4 <= one.digits {
				self.month, self.day = second.value, third.value
				third = one
			}
			self.setYear(third)
			return true
		case next.kind == dateMonth:
			self.at += 1
			self.dates += 1
			self.day, self.month = one.value, next.value
			if kind := self.peek(0).kind; kind == dateNumber || kind == dateSigned {
				self.setYear(self.next())
			}
			return true
		case next.kind == dateDay:
			self.at += 1
			self.weekdays += 1
			self.dayOrdinal, self.dayNumber = one.value, next.value
			return true
		case isDateUnit(next.kind):
			self.at += 1
			return self.step(one.value, 0, next, true)
		}
		self.digits(one)
		return true
	case dateSigned:
		unit := self.next()
		return isDateUnit(unit.kind) && self.step(one.value, 0, unit, true)
	case dateFraction, dateSignedFraction:
		unit := self.next()
		return unit.kind == dateSeconds && self.step(one.value, one.nanos, unit, true)
	case dateMonth:
		self.dates += 1
		self.month = one.value
		day := self.next()
		switch day.kind {
		case dateSigned:
			year := self.next()
			self.day = -day.value
			self.setYear(year)
			return year.kind == dateSigned
		case dateNumber:
			self.day = day.value
			if self.isMark(0, ',') {
				self.at += 1
				year := self.next()
				self.setYear(year)
				return year.kind == dateNumber
			}
			return true
		}
		return false
	case dateDay:
		self.weekdays += 1
		self.dayOrdinal, self.dayNumber = 0, one.value
		if self.isMark(0, ',') {
			self.at += 1
		}
		return true
	case dateOrdinal:
		next := self.next()
		if next.kind == dateDay {
			self.weekdays += 1
			self.dayOrdinal, self.dayNumber = one.value, next.value
			return true
		}
		return isDateUnit(next.kind) && self.step(one.value, 0, next, true)
	case dateYears, dateMonths, dateDays, dateHours, dateMinutes, dateSeconds:
		return self.step(1, 0, one, true)
	case dateShift:
		return self.step(one.value, 0, dateToken{kind: dateDays}, false)
	case dateMark:
		return one.value == 'J'
	case dateZone, dateLetterT:
		if one.kind == dateLetterT {
			one.value = -7 * 60
		}
		self.zone = one.value * 60
		if next := self.peek(0); next.kind == dateSigned {
			if isDateUnit(self.peek(1).kind) {
				self.zones += 1
				self.at += 1
				return self.step(next.value, 0, self.next(), false)
			}
			if one.kind == dateLetterT || !self.offset() {
				return false
			}
			self.zone += one.value * 60
			return true
		}
		self.zones += 1
		if self.peek(0).kind == dateSummer {
			self.at += 1
			self.summers += 1
			self.zone += 60 * 60
		}
		return true
	}
	return false
}

// Reads a date as GNU's date -d does. What the text leaves out is as it is now, but the time is midnight as soon as a day
// is named.
func parseDate(text string, now time.Time, zone *time.Location) (time.Time, error) {
	text = strings.TrimLeft(text, " \t\n\v\f\r")
	if rest, ok := strings.CutPrefix(text, `TZ="`); ok {
		name, end := strings.Builder{}, 0
		for ; end < len(rest) && rest[end] != '"'; end++ {
			if rest[end] == '\\' && end+1 < len(rest) {
				end += 1
			}
			name.WriteByte(rest[end])
		}
		if end == len(rest) {
			return time.Time{}, errDate
		}
		zone, text = namedZone(name.String()), strings.TrimLeft(rest[end+1:], " \t\n\v\f\r")
	}
	if text == "" {
		text = "0"
	}
	now = now.In(zone)
	reader := &dateReader{tokens: dateTokens(text, dateZonesAt(now)), now: now, year: int64(now.Year()), month: int64(now.Month()), day: int64(now.Day()), hour: int64(now.Hour()), minute: int64(now.Minute()),
		second: int64(now.Second()), nanos: int64(now.Nanosecond())}
	if reader.isMark(0, '@') {
		one := reader.peek(1)
		if one.kind < dateNumber || dateSignedFraction < one.kind || len(reader.tokens) != 2 {
			return time.Time{}, errDate
		}
		return time.Unix(one.value, one.nanos).In(zone), nil
	}
	for reader.at < len(reader.tokens) {
		if !reader.item() || len(reader.tokens) < reader.at {
			return time.Time{}, errDate
		}
	}
	return reader.time(zone)
}

// The names that a moment's own zone has in the year after it, in minutes east.
func dateZonesAt(now time.Time) map[string]int64 {
	zones := map[string]int64{}
	for quarter := range 4 {
		name, offset := now.AddDate(0, 3*quarter, 0).Zone()
		zones[strings.ToUpper(name)] = int64(offset / 60)
	}
	return zones
}

func (self *dateReader) time(zone *time.Location) (time.Time, error) {
	failed := time.Time{}
	if 1 < max(self.times, self.dates, self.weekdays, self.summers, self.zones) {
		return failed, errDate
	}
	year := self.year
	if self.yearDigits == 2 && 0 <= year {
		if year += 1900; year < 1969 {
			year += 100
		}
	}
	hour, minute, second, nanos := self.hour, self.minute, self.second, self.nanos
	if self.times != 0 || self.steps != 0 && self.dates == 0 && self.weekdays == 0 {
		if self.meridian != 0 {
			if hour < 1 || 12 < hour {
				return failed, errDate
			}
			hour = hour%12 + 12*(self.meridian-1)
		}
	} else {
		hour, minute, second, nanos = 0, 0, 0, 0
	}
	const most = math.MaxInt32
	for _, value := range []int64{year, self.month, self.day, hour, minute, second, self.years, self.months, self.days} {
		if value < -most || most < value {
			return failed, errDate
		}
	}
	made := func(zone *time.Location) (time.Time, bool) {
		at := time.Date(int(year), time.Month(self.month), int(self.day), int(hour), int(minute), int(second), int(nanos), zone)
		return at, int64(at.Year()) == year && int64(at.Month()) == self.month && int64(at.Day()) == self.day && int64(at.Hour()) == hour && int64(at.Minute()) == minute && int64(at.Second()) == second
	}
	at, ok := made(zone)
	if self.steps != 0 && self.dates+self.times+self.weekdays+self.zones+self.summers == 0 {
		// this very moment: of the hour that comes twice in autumn, its clocks alone don't tell which
		at, ok = self.now, true
	}
	if !ok {
		// an hour that this zone skips may be there in the zone that is named
		if self.zones != 0 {
			_, ok = made(time.FixedZone("", int(self.zone)))
		}
		if !ok {
			return failed, errDate
		}
	}
	if self.weekdays != 0 && self.dates == 0 {
		ahead := (self.dayNumber - int64(at.Weekday()) + 7) % 7
		weeks := self.dayOrdinal
		if 0 < weeks && ahead != 0 {
			weeks -= 1
		}
		if weeks < -most || most < weeks {
			return failed, errDate
		}
		at = moveDate(at, 0, 0, int(7*weeks+ahead))
	}
	if self.years|self.months|self.days != 0 {
		at = moveDate(at, int(self.years), int(self.months), int(self.days))
	}
	if self.zones != 0 {
		_, offset := at.Zone()
		at = at.Add(time.Duration(int64(offset)-self.zone) * time.Second)
	}
	return time.Unix(at.Unix()+3600*self.hours+60*self.minutes+self.seconds, int64(at.Nanosecond())+self.stepNanos).In(zone), nil
}

// Moves a date by days, months and years, with its hour as it is. An hour that the day skips is an hour later.
func moveDate(at time.Time, years int, months int, days int) time.Time {
	moved := at.AddDate(years, months, days)
	if moved.Hour() < at.Hour() && moved.Minute() == at.Minute() {
		if later := moved.Add(time.Hour); later.Hour() != moved.Hour()+1 {
			return later
		}
	}
	return moved
}

// The zone that TZ names: one of the known ones, or a text as EST5EDT,M3.2.0,M11.1.0. Anything else is UTC under its
// own name.
func namedZone(name string) *time.Location {
	name = strings.TrimPrefix(name, ":")
	if name == "" || name == "Local" {
		return time.UTC
	}
	if zone, err := time.LoadLocation(name); err == nil {
		return zone
	}
	abbreviation, rest := name, ""
	if inner, ok := strings.CutPrefix(name, "<"); ok {
		abbreviation, rest, _ = strings.Cut(inner, ">")
	} else if end := strings.IndexFunc(name, func(c rune) bool { return c|0x20 < 'a' || 'z' < c|0x20 }); 0 <= end {
		abbreviation, rest = name[:end], name[end:]
	}
	if len(abbreviation) < 3 {
		return time.FixedZone("", 0)
	}
	if rest == "" || !strings.ContainsRune("+-0123456789", rune(rest[0])) {
		return time.FixedZone(abbreviation, 0)
	}
	// a zone's file with no change in it and the text as what follows
	data := []byte{}
	for range 2 {
		data = append(data, "TZif2"+strings.Repeat("\x00", 15)...)
		for _, count := range []uint32{0, 0, 0, 0, 1, uint32(len(abbreviation) + 1)} {
			data = binary.BigEndian.AppendUint32(data, count)
		}
		data = append(data, 0, 0, 0, 0, 0, 0)
		data = append(data, abbreviation+"\x00"...)
	}
	zone, err := time.LoadLocationFromTZData(name, append(data, "\n"+name+"\n"...))
	if err != nil {
		return time.FixedZone(abbreviation, 0)
	}
	return zone
}
