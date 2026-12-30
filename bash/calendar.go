package bash

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// cal and ncal, as Debian and FreeBSD have them. A day is a number that goes on over the change from the Julian calendar
// to the Gregorian one, which each country made when it did.

const calendarUsage = `Usage: cal [general options] [-jy] [[month] year]
       cal [general options] [-j] [-m month] [year]
       ncal -C [general options] [-jy] [[month] year]
       ncal -C [general options] [-j] [-m month] [year]
       ncal [general options] [-bhJjpwySM] [-H yyyy-mm-dd] [-s country_code] [-W number of days] [[month] year]
       ncal [general options] [-Jeo] [year]
General options: [-31] [-A months] [-B months] [-d yyyy-mm]
`

// The status of a wrong call, from sysexits.h.
const statusCalendarUsage = 64

type calendarSwitch struct {
	code, country    string
	year, month, day int
}

// The last Julian day of each country.
var calendarSwitches = []calendarSwitch{{"AL", "Albania", 1912, 11, 30}, {"AT", "Austria", 1583, 10, 5}, {"AU", "Australia", 1752, 9, 2}, {"BE", "Belgium", 1582, 12, 14}, {"BG", "Bulgaria", 1916, 3, 31},
	{"CA", "Canada", 1752, 9, 2}, {"CH", "Switzerland", 1655, 2, 28}, {"CN", "China", 1911, 12, 18}, {"CZ", "Czech Republic", 1584, 1, 6}, {"DE", "Germany", 1700, 2, 18}, {"DK", "Denmark", 1700, 2, 18},
	{"ES", "Spain", 1582, 10, 4}, {"FI", "Finland", 1753, 2, 17}, {"FR", "France", 1582, 12, 9}, {"GB", "United Kingdom", 1752, 9, 2}, {"GR", "Greece", 1924, 3, 9}, {"HU", "Hungary", 1587, 10, 21},
	{"IS", "Iceland", 1700, 11, 16}, {"IT", "Italy", 1582, 10, 4}, {"JP", "Japan", 1918, 12, 18}, {"LI", "Lithuania", 1918, 2, 1}, {"LU", "Luxembourg", 1582, 12, 14}, {"LV", "Latvia", 1918, 2, 1},
	{"NL", "Netherlands", 1582, 12, 14}, {"NO", "Norway", 1700, 2, 18}, {"PL", "Poland", 1582, 10, 4}, {"PT", "Portugal", 1582, 10, 4}, {"RO", "Romania", 1919, 3, 31}, {"RU", "Russia", 1918, 1, 31},
	{"SI", "Slovenia", 1919, 3, 4}, {"SE", "Sweden", 1753, 2, 17}, {"TR", "Turkey", 1926, 12, 18}, {"US", "United States", 1752, 9, 2}, {"YU", "Yugoslavia", 1919, 3, 4}}

// The number of a day, which is one more than that of the day before in both calendars.
func dayNumber(year int, month int, day int, isJulian bool) int {
	back := (14 - month) / 12
	years, months := year+4800-back, month+12*back-3
	number := day + (153*months+2)/5 + 365*years + years/4
	if isJulian {
		return number - 32083
	}
	return number - years/100 + years/400 - 32045
}

func dayOfNumber(number int, isJulian bool) (year int, month int, day int) {
	rest, centuries := number+32082, 0
	if !isJulian {
		from := number + 32044
		centuries = (4*from + 3) / 146097
		rest = from - 146097*centuries/4
	}
	years := (4*rest + 3) / 1461
	rest -= 1461 * years / 4
	months := (5*rest + 2) / 153
	return 100*centuries + years - 4800 + months/10, months + 3 - 12*(months/10), rest - (153*months+2)/5 + 1
}

type calendarForm struct {
	// the last day of the Julian calendar
	lastJulian int
	// whether days stand in rows of a week, as cal has them, and not in columns
	isBlock  bool
	isMonday bool
	// whether a day shows its number in the year
	isYearDay bool
	isWeek    bool
	// how many days of a week have to be in a year for it to be the year's first
	leastDays int
	// 0 for none
	marked int
}

func (self *calendarForm) first(year int, month int) int {
	if number := dayNumber(year, month, 1, true); number <= self.lastJulian {
		return number
	}
	return max(self.lastJulian+1, dayNumber(year, month, 1, false))
}

// A day's place in its week, from 0.
func (self *calendarForm) weekday(number int) int {
	if self.isMonday {
		return number % 7
	}
	return (number + 1) % 7
}

func (self *calendarForm) week(number int) int {
	begin := number - self.weekday(number)
	firstWeek := func(year int) int {
		first := self.first(year, 1)
		if start := first - self.weekday(first); 7-self.weekday(first) >= self.leastDays {
			return start
		} else {
			return start + 7
		}
	}
	year, _, _ := dayOfNumber(number, number <= self.lastJulian)
	from := firstWeek(year)
	if next := firstWeek(year + 1); next <= begin {
		from = next
	} else if begin < from {
		from = firstWeek(year - 1)
	}
	return (begin-from)/7 + 1
}

func (self *calendarForm) cell(number int) string {
	_, _, shown := dayOfNumber(number, number <= self.lastJulian)
	width := 2
	if self.isYearDay {
		year, _, _ := dayOfNumber(number, number <= self.lastJulian)
		shown, width = number-self.first(year, 1)+1, 3
	}
	text := fmt.Sprintf("%*d", width, shown)
	if number == self.marked && self.isBlock {
		// as a printer underlines, by going back a letter
		text = "_\b" + strings.Join(strings.Split(text, ""), "_\b")
	}
	return " " + text
}

func nextMonth(year int, month int) (int, int) { return year + month/12, month%12 + 1 }

// The lines of a month: weeks in rows, or in columns with the numbers of the weeks as the last line.
func (self *calendarForm) lines(year int, month int) []string {
	blank := "   "
	if self.isYearDay {
		blank = "    "
	}
	cells, weeks := map[int]string{}, map[int]int{}
	nextYear, after := nextMonth(year, month)
	first := self.first(year, month)
	offset := self.weekday(first)
	for number := first; number < self.first(nextYear, after); number++ {
		at := offset + number - first
		cells[at] = self.cell(number)
		if _, ok := weeks[at/7]; !ok {
			weeks[at/7] = self.week(number)
		}
	}
	rows, columns, step := 6, 7, 7
	if !self.isBlock {
		rows, columns, step = 7, 6, 1
	}
	lines := []string{}
	for row := range rows {
		line := strings.Builder{}
		for column := range columns {
			at := row*step + column
			if !self.isBlock {
				at = 7*column + row
			}
			if cell, ok := cells[at]; ok {
				line.WriteString(cell)
			} else {
				line.WriteString(blank)
			}
		}
		text := line.String()
		if self.isBlock && self.isWeek {
			before := "   "
			if week, ok := weeks[row]; ok {
				before = fmt.Sprintf("%2d|", week)
			}
			text = before + text + " "
		} else if self.isBlock {
			text = text[1:]
		}
		lines = append(lines, text)
	}
	if !self.isBlock && self.isWeek {
		line := strings.Builder{}
		for column := range columns {
			if week, ok := weeks[column]; ok {
				fmt.Fprintf(&line, "%*d", len(blank), week)
			} else {
				line.WriteString(blank)
			}
		}
		lines = append(lines, line.String())
	}
	return lines
}

// Writes the months from one on, some beside each other.
func (self *calendarForm) print(ctx context.Context, call *Call, year int, month int, count int) {
	across, width := 4, 18
	switch {
	case self.isBlock && self.isYearDay:
		across, width = 2, 27
	case self.isBlock:
		across, width = 3, 20
	case self.isYearDay:
		across, width = 3, 24
	}
	if self.isBlock && self.isWeek {
		width += 5
	}
	between := ""
	if self.isBlock {
		between = "  "
	}
	// a year has a line of its own where whole rows begin with one
	isYearLine, shownYear := across <= count && (month-1)%across == 0, math.MinInt
	names := []string{"Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"}
	if !self.isMonday {
		names = []string{"Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"}
	}
	for from := 0; from < count && ctx.Err() == nil; from += across {
		if 0 < from {
			call.print("\n")
		}
		if isYearLine && year != shownYear {
			shownYear = year
			call.print("%s\n", centered(strconv.Itoa(year), across*width))
		}
		titles, months := []string{}, [][]string{}
		for i := from; i < min(from+across, count); i++ {
			title := time.Month(month).String()
			if !isYearLine {
				title += " " + strconv.Itoa(year)
			}
			if self.isBlock {
				title = centered(title, width)
			}
			titles = append(titles, fmt.Sprintf("%-*s", width, title))
			months = append(months, self.lines(year, month))
			year, month = nextMonth(year, month)
		}
		if !self.isBlock {
			call.print("    ")
		}
		call.print("%s\n", strings.Join(titles, between)+between)
		if self.isBlock {
			row := strings.Join(names, " ") + "  "
			if self.isYearDay {
				row = " " + strings.Join(names, "  ") + "  "
			}
			if self.isWeek {
				row = " w| " + strings.Join(names, " ") + "   "
				if self.isYearDay {
					row = " w|  " + strings.Join(names, "  ") + "   "
				}
			}
			call.print("%s\n", strings.Repeat(row, len(months)))
		}
		for i := range months[0] {
			row := ""
			if !self.isBlock {
				if row = "  "; i < len(names) {
					row = names[i]
				}
			}
			for _, one := range months {
				row += one[i] + between
			}
			call.print("%s\n", row)
		}
	}
}

func centered(text string, width int) string {
	return strings.Repeat(" ", max(0, (width-len(text))/2)) + text
}

// Easter in a year, and whether its date is of the Julian calendar.
func easter(year int, isJulian bool) (month int, day int) {
	golden := year % 19
	if isJulian {
		moon := (19*golden + 15) % 30
		sunday := (2*(year%4) + 4*(year%7) - moon + 34) % 7
		return (moon + sunday + 114) / 31, (moon+sunday+114)%31 + 1
	}
	century, rest := year/100, year%100
	moon := (19*golden + century - century/4 - (century-(century+8)/25+1)/3 + 15) % 30
	sunday := (32 + 2*(century%4) + 2*(rest/4) - moon - rest%4) % 7
	late := (golden + 11*moon + 22*sunday) / 451
	return (moon + sunday - 7*late + 114) / 31, (moon+sunday-7*late+114)%31 + 1
}

// A number at the beginning of a text, or 0, as C's atoi has it.
func leadingNumber(text string) int {
	text = strings.TrimLeft(text, " \t\n")
	digits := strings.TrimLeft(text, "+-")
	end := 0
	for end < len(digits) && '0' <= digits[end] && digits[end] <= '9' {
		end += 1
	}
	value, _ := strconv.Atoi(digits[:min(end, 9)])
	if strings.HasPrefix(text, "-") {
		return -value
	}
	return value
}

func calendar(ctx context.Context, call *Call) int {
	usage := func() int {
		fmt.Fprint(call.Stderr, calendarUsage)
		return statusCalendarUsage
	}
	fail := func(format string, values ...any) int {
		call.Fail(format, values...)
		return statusCalendarUsage
	}
	parsed, _ := call.options(optionSpec{short: "31A:B:Cd:eH:hjJm:Mops:SwW:yb", usage: statusCalendarUsage, isShort: true})
	if parsed == nil {
		return usage()
	}
	isCal := call.Name == "cal" || parsed.has("C")
	if isCal && parsed.has("b", "e", "h", "H", "J", "M", "o", "p", "s", "S", "w", "W") {
		return usage()
	}
	now := call.now().In(call.zone())
	year, month, marked := now.Year(), int(now.Month()), 0
	form := &calendarForm{isBlock: isCal || parsed.has("b"), isMonday: parsed.last("M", "S") == "M", isYearDay: parsed.has("j"), isWeek: parsed.has("w"), leastDays: 4}
	country, before, after := "US", 0, 0
	for _, given := range parsed.given {
		switch given.name {
		case "3":
			before, after = before+1, after+1
		case "A":
			after += min(leadingNumber(given.value), 12*9999)
		case "B":
			before += min(leadingNumber(given.value), 12*9999)
		case "d":
			first, second, _ := strings.Cut(given.value, "-")
			if year = leadingNumber(first); year < 1 || 9999 < year {
				return fail("year `%d' not in range 1..9999", year)
			}
			year, month = year+(leadingNumber(second)+11)/12-1, (leadingNumber(second)+11)%12+1
		case "H":
			parts := append(strings.SplitN(given.value, "-", 3), "", "")
			marked = dayNumber(leadingNumber(parts[0]), max(1, min(12, leadingNumber(parts[1]))), leadingNumber(parts[2]), false)
		case "s":
			country = ""
			for _, one := range calendarSwitches {
				if one.code == given.value {
					country = one.code
				}
			}
			if country == "" {
				return fail("%s: invalid country code", given.value)
			}
		case "W":
			form.leastDays = leadingNumber(given.value)
		}
	}
	form.marked = marked
	for _, one := range calendarSwitches {
		if one.code == country {
			form.lastJulian = dayNumber(one.year, one.month, one.day, true)
		}
	}
	if parsed.has("J") && !form.isBlock {
		form.lastJulian = math.MaxInt
	}
	if parsed.has("p") {
		rows := (len(calendarSwitches) + 1) / 2
		for i := range rows {
			row := ""
			for _, at := range []int{i, i + rows} {
				if at < len(calendarSwitches) {
					one, mark := calendarSwitches[at], " "
					if one.code == country {
						mark = "*"
					}
					row += fmt.Sprintf("%s%s %-14s %04d-%02d-%02d", mark, one.code, one.country, one.year, one.month, one.day)
				}
				if at == i {
					row += "     "
				}
			}
			call.print("%s\n", row)
		}
		return 0
	}
	words, isWhole := parsed.operands, parsed.has("y")
	isMonth := false
	monthOf := func(word string) bool {
		value, err := strconv.Atoi(word)
		for one := time.January; err != nil && one <= time.December; one++ {
			if name := one.String(); 2 < len(word) && len(word) <= len(name) && strings.EqualFold(word, name[:len(word)]) {
				value, err = int(one), nil
			}
		}
		if err != nil || value < 1 || 12 < value {
			fail("%s is neither a month number (1..12) nor a name", word)
			return false
		}
		month, isMonth = value, true
		return true
	}
	if 2 < len(words) || parsed.has("e", "o") && (1 < len(words) || form.isBlock || parsed.has("j", "w")) {
		return usage()
	}
	if 0 < len(words) {
		word := words[len(words)-1]
		value, err := strconv.Atoi(word)
		switch {
		case err != nil && word != "":
			return fail("not a valid year %s", word)
		case value < 1 || 9999 < value:
			return fail("year `%s' not in range 1..9999", word)
		}
		year = value
	}
	if word := parsed.value("m", ""); parsed.has("m") {
		// 5f is the next May and 5p the last one
		side := byte(0)
		if last := len(word) - 1; 0 < last && word[last-1] <= '9' && (word[last] == 'f' || word[last] == 'p') {
			side, word = word[last], word[:last]
		}
		current := month
		if !monthOf(word) {
			return statusCalendarUsage
		}
		if side == 'f' && month <= current {
			year += 1
		} else if side == 'p' && current <= month {
			year -= 1
		}
	}
	if len(words) == 2 && !monthOf(words[0]) {
		return statusCalendarUsage
	}
	if parsed.has("e", "o") {
		isJulian := parsed.has("o") || year < 1583
		easterMonth, day := easter(year, isJulian)
		if parsed.has("o") && !parsed.has("J") {
			_, easterMonth, day = dayOfNumber(dayNumber(year, easterMonth, day, true), false)
		}
		return call.print("%02d/%02d/%02d\n", easterMonth, day, year%100)
	}
	if len(words) == 1 && !isMonth {
		if one := parsed.last("1", "3"); one != "" && !isWhole {
			return fail("-%s together with a given year but no given month is not supported.", one)
		}
		isWhole = true
	}
	if isWhole && !(parsed.has("3") && len(words) == 0) {
		month, after = 1, after+11
	}
	from := 12*year + month - 1 - before
	form.print(ctx, call, from/12, from%12+1, max(1, before+after+1))
	return 0
}
