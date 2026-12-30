//go:build !ios_extension && !sidecar_http

// Days in names and texts (DESIGN-COMPUTE §33.8). A model that wanted to put files in order by their days looked for
// "YYYY-MM-DD", was told that no file has a word like it, and gave a file a day that its text doesn't have.
//
//	form   a search for a day's form, in letters or in digits, that met nothing: the first line of each file that has a day or
//	       a year, and the files that have none that is known here
//	new    a day or a year that a move brings into a name, where the text of the file has another one or no year at all
//	names  a new name in a folder where each of the names that stood there before the run, two at least, begins with a day
//
// Known are 2026-06-04, 2026/06/04 and 20260604, a day with its month in English, with its year or without, 06/2026 and a year.
// A number beside a / that is none of those is part of a path or an address. How a day is written that is only numbers, as
// 1/2/26, is for the reader to know, so nothing is said against such a text, and nothing against one that has the name's year in
// a form that isn't known, as 4. Juni 2026.

package sidecar

import (
	"cmp"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

const harnessMonthPattern = `(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)`

var harnessDayPatterns = sync.OnceValue(func() map[string]*regexp.Regexp {
	return map[string]*regexp.Regexp{
		"plain": regexp.MustCompile(`\b((?:19|20)\d\d)(?:-(\d\d)-|/(\d\d?)/|\.(\d\d)\.)(\d\d?)(?:\b|T)`),
		"whole": regexp.MustCompile(`\b((?:19|20)\d\d)(\d\d)(\d\d)(?:\b|T)`),
		"first": regexp.MustCompile(`(?i)\b(\d{1,2})(?:st|nd|rd|th|\.)?[ \t]+(?:of[ \t]+)?(` + harnessMonthPattern + `)\.?,?[ \t]+((?:19|20)\d\d)\b`),
		"month": regexp.MustCompile(`(?i)\b(` + harnessMonthPattern + `)\.?[ \t]+(\d{1,2})(?:st|nd|rd|th)?,?[ \t]+((?:19|20)\d\d)\b`),
		// without its year
		"day":      regexp.MustCompile(`(?i)\b(\d{1,2})(?:st|nd|rd|th|\.)?[ \t]+(?:of[ \t]+)?(` + harnessMonthPattern + `)\b`),
		"monthDay": regexp.MustCompile(`(?i)\b(` + harnessMonthPattern + `)\.?[ \t]+(\d{1,2})(?:st|nd|rd|th)?\b`),
		// without its day
		"yearMonth": regexp.MustCompile(`(?:^|[^\w/.-])(?:(?:0?[1-9]|1[0-2])/(?:19|20)\d\d|(?:0[1-9]|1[0-2])\.(?:19|20)\d\d|(?:19|20)\d\d[-/](?:0[1-9]|1[0-2]))(?:$|[^\w/.-]|\.(?:$|\W))`),
		// with half of its year
		"halfYear": regexp.MustCompile(`['’]\d\d\b`),
		// only numbers, in an order that the text doesn't say
		"numbers": regexp.MustCompile(`(?:^|[\s(\["',:;*_|>])\d{1,2}(?:/\d{1,2}/|\.\d{1,2}\.|-\d{1,2}-)(?:\d{4}|\d{2})(?:$|[^\d/.-]|[.](?:$|[^\d]))`),
		"year":    regexp.MustCompile(`(?:^|[^\d/.,-])(?:19|20)\d\d(?:$|[^\d/.,-]|[.,](?:$|[^\d]))`),
		// in a name: a year, with its month, or with its day too
		"name":  regexp.MustCompile(`(?:^|\D)((?:19|20)\d\d(?:[-_.]?\d\d(?:[-_.]?\d\d)?)?)(?:$|\D)`),
		"begin": regexp.MustCompile(`^(?:19|20)\d\d[-_.]?\d\d[-_.]?\d\d(?:$|\D)`),
	}
})

// A day as a text says it, and as a name has it: 20260604.
type harnessWrittenDay struct{ text, digits string }

// The number of a month of the year by its English name, as 06.
func harnessMonthNumber(word string) string {
	return fmt.Sprintf("%02d", strings.Index("jan feb mar apr may jun jul aug sep oct nov dec", strings.ToLower(word)[:3])/4+1)
}

// The days of a text with their years, and the text without them.
func harnessWrittenDays(text string) (days []harnessWrittenDay, rest string) {
	patterns, blank := harnessDayPatterns(), []byte(text)
	days = []harnessWrittenDay{}
	find := func(name string, partsOf func(found []string) (year string, month string, day string)) {
		for _, at := range patterns[name].FindAllStringSubmatchIndex(text, -1) {
			found := []string{}
			for i := 0; i < len(at); i += 2 {
				if found = append(found, ""); 0 <= at[i] {
					found[i/2] = text[at[i]:at[i+1]]
				}
			}
			year, month, day := partsOf(found)
			month, day = strings.Repeat("0", 2-len(month))+month, strings.Repeat("0", 2-len(day))+day
			if month < "01" || "12" < month || day < "01" || "31" < day {
				continue
			}
			for i := at[0]; i < at[1]; i += 1 {
				blank[i] = ' '
			}
			one := harnessWrittenDay{text: strings.Join(strings.Fields(strings.TrimSuffix(found[0], "T")), " "), digits: year + month + day}
			if !slices.ContainsFunc(days, func(held harnessWrittenDay) bool { return held.digits == one.digits }) {
				days = append(days, one)
			}
		}
	}
	find("plain", func(found []string) (string, string, string) {
		return found[1], cmp.Or(found[2], found[3], found[4]), found[5]
	})
	find("whole", func(found []string) (string, string, string) { return found[1], found[2], found[3] })
	find("first", func(found []string) (string, string, string) {
		return found[3], harnessMonthNumber(found[2]), found[1]
	})
	find("month", func(found []string) (string, string, string) {
		return found[3], harnessMonthNumber(found[1]), found[2]
	})
	return days, string(blank)
}

// The days of a text that has them without a year, as 0604. "may" and "march" are words too, and are months where they begin
// with a capital.
func harnessYearlessDays(text string) []string {
	days, patterns := []string{}, harnessDayPatterns()
	add := func(month string, day string) {
		number, _ := strconv.Atoi(day)
		if number < 1 || 31 < number || slices.Contains([]string{"may", "mar", "march"}, month) {
			return
		}
		days = append(days, harnessMonthNumber(month)+fmt.Sprintf("%02d", number))
	}
	for _, found := range patterns["day"].FindAllStringSubmatch(text, -1) {
		add(found[2], found[1])
	}
	for _, found := range patterns["monthDay"].FindAllStringSubmatch(text, -1) {
		add(found[1], found[2])
	}
	return days
}

// Whether a line has a day or a year that is known here.
func harnessHasDay(line string) bool {
	patterns := harnessDayPatterns()
	days, _ := harnessWrittenDays(line)
	return len(days) != 0 || len(harnessYearlessDays(line)) != 0 ||
		slices.ContainsFunc([]string{"numbers", "year", "yearMonth"}, func(name string) bool { return patterns[name].MatchString(line) })
}

// How many days of a text are named beside a name.
const harnessNamedDayCount = 3

// What there is to say of a day or a year that a move brings into a file's name, "" for a move that brings none in, for one that
// the text agrees with and for one that it may agree with in a form that isn't known. text is nil where it isn't known.
func harnessNewNameDay(from string, to string, text *string) string {
	patterns, name := harnessDayPatterns(), ""
	for _, part := range strings.Split(to, "/") {
		for _, found := range patterns["name"].FindAllStringSubmatch(part, -1) {
			if len(name) < len(found[1]) {
				name = found[1]
			}
		}
	}
	if name == "" || strings.Contains(from, name[:4]) || text == nil || !utf8.ValidString(*text) {
		return ""
	}
	first := "the new name brings in " + name + ", and "
	if patterns["numbers"].MatchString(*text) || patterns["halfYear"].MatchString(*text) {
		return ""
	}
	days, rest := harnessWrittenDays(*text)
	// the years that aren't in one of those days
	years := slices.DeleteFunc(strings.FieldsFunc(rest, func(r rune) bool { return r < '0' || '9' < r }), func(year string) bool {
		return len(year) != 4 && len(year) != 8 || year[:2] != "19" && year[:2] != "20"
	})
	if len(days)+len(years) == 0 {
		return first + "no year stands in its text"
	}
	digits := strings.Map(func(r rune) rune {
		if r < '0' || '9' < r {
			return -1
		}
		return r
	}, name)
	if len(days) == 0 || slices.ContainsFunc(years, func(year string) bool { return strings.HasPrefix(year, name[:4]) }) ||
		len(digits) == 8 && slices.Contains(harnessYearlessDays(rest), digits[4:]) {
		return ""
	}
	said := []string{}
	for _, day := range days {
		if strings.HasPrefix(day.digits, digits) {
			return ""
		}
		said = append(said, day.text)
	}
	if harnessNamedDayCount < len(said) {
		return first + "none of the " + strconv.Itoa(len(said)) + " days in its text is that one: " + strings.Join(said[:harnessNamedDayCount], ", ") + ", …"
	}
	return first + "its text says " + strings.Join(said, ", ")
}

// Says of new names in a folder that they don't begin with a day, where all do that were there before the run.
func (self *harnessShellNoter) withNameForms(changes []*harnessChange) {
	begins := func(name string) bool { return harnessDayPatterns()["begin"].MatchString(name) }
	for _, change := range changes {
		at := cmp.Or(change.movedTo, change.path)
		if change.beside == nil || change.isOutside || begins(path.Base(at)) || change.movedTo == "" && (change.stood || change.removed) {
			continue
		}
		folder := path.Dir(at)
		before := slices.DeleteFunc(slices.Clone(change.beside), func(name string) bool {
			whole := path.Join(folder, name)
			return strings.HasSuffix(name, "/") || path.Base(at) == name || self.memory.file(whole) != nil ||
				slices.ContainsFunc(changes, func(one *harnessChange) bool { return one.path == whole || one.movedTo == whole })
		})
		if len(before) < 2 || slices.ContainsFunc(before, func(name string) bool { return !begins(name) }) || self.memory.isTold("names\x00"+folder) {
			continue
		}
		change.formNews = "The " + strconv.Itoa(len(before)) + " that were there before this run begin with a day, and " + HarnessSanitizeLine(path.Base(at)) + " doesn't"
	}
}

// A file that was looked at for a day, with the first line that has one, 0 for none.
type harnessDayFile struct {
	name string
	line int
	text string
	// A line that isn't shown may have had one.
	isHidden bool
}

var harnessDayFormPatterns = sync.OnceValue(func() map[string]*regexp.Regexp {
	return map[string]*regexp.Regexp{
		"digit":   regexp.MustCompile(`\\d|\[0-9\]|\[\[:digit:\]\]`),
		"months":  regexp.MustCompile(`(?i)` + harnessMonthPattern + `(?:\\?\|` + harnessMonthPattern + `)*`),
		"word":    regexp.MustCompile(`\\w[+*]?|(?:\[[A-Za-z-]+\](?:[+*]|\\?\{[\d,]+\\?\})?)+`),
		"count":   regexp.MustCompile("\x01\\\\?\\{(\\d+)(?:,(\\d*))?\\\\?\\}"),
		"century": regexp.MustCompile("(?:19|20|\\((?:\\?:)?(?:19\\\\?\\|20|20\\\\?\\|19)\\\\?\\))\x01"),
		"letters": regexp.MustCompile(`(?i)^(?:yyyy|yy|mm|dd)(?:[-/._ ]?(?:yyyy|yy|mm|dd))*$`),
		"signs":   regexp.MustCompile("^(?:\x01+)(?:[-/._, ]+\x01+)*$"),
		"edges":   regexp.MustCompile(`\\[b<>()]|[\^$()*?]|\.\*|\?:`),
	}
})

// Whether a search looks for days or years by their form: YYYY-MM-DD, or digits as a day has them.
func harnessIsDayForm(search *HarnessScriptSearch) bool {
	return len(search.Patterns) != 0 && !slices.ContainsFunc(search.Patterns, func(pattern string) bool { return harnessDayFormOf(pattern, search) == "" })
}

// "letters" or "digits" for a pattern of a day's form, "" for any other.
func harnessDayFormOf(pattern string, search *HarnessScriptSearch) string {
	forms := harnessDayFormPatterns()
	if search.Names {
		if ending := path.Ext(pattern); len(ending) <= 5 && !strings.ContainsAny(ending, "*[]") {
			pattern = strings.TrimSuffix(pattern, ending)
		}
	}
	bare := strings.Trim(strings.ReplaceAll(pattern, ".*", ""), `*^$ "'()-_.`)
	if upper := strings.ToUpper(bare); forms["letters"].MatchString(bare) && (strings.Contains(upper, "YYYY") || strings.Contains(upper, "MM") && strings.Contains(upper, "DD")) {
		return "letters"
	}
	text := forms["digit"].ReplaceAllString(pattern, "\x01")
	if !strings.Contains(text, "\x01") {
		return ""
	}
	text = forms["century"].ReplaceAllString(text, "\x01\x01\x01")
	text = forms["count"].ReplaceAllStringFunc(text, func(found string) string {
		counts := forms["count"].FindStringSubmatch(found)
		count, _ := strconv.Atoi(cmp.Or(counts[2], counts[1]))
		return strings.Repeat("\x01", max(1, min(count, 9)))
	})
	text = forms["months"].ReplaceAllString(forms["word"].ReplaceAllString(text, ""), "")
	isForm := false
	for _, one := range strings.Split(forms["edges"].ReplaceAllString(text, ""), "|") {
		if one = strings.Trim(strings.TrimSuffix(one, `\`), " -/._,"); one == "" {
			continue
		}
		plain := strings.ReplaceAll(one, "+", "")
		if !forms["signs"].MatchString(plain) {
			return ""
		}
		hasYear, parts := false, strings.FieldsFunc(plain, func(r rune) bool { return r != 1 })
		for _, part := range parts {
			if len(part) != 1 && len(part) != 2 && len(part) != 4 && len(part) != 8 {
				return ""
			}
			hasYear = hasYear || 4 <= len(part)
		}
		if !hasYear && len(parts) != 3 {
			return ""
		}
		isForm = true
	}
	if isForm {
		return "digits"
	}
	return ""
}

func (self *harnessNearSearch) lookForDay(name string, number int, line []byte) {
	if len(self.dayFiles) == 0 {
		return
	}
	file := self.dayFiles[len(self.dayFiles)-1]
	if file.line != 0 || file.name != name || !utf8.Valid(line) || !harnessHasDay(string(line)) {
		return
	}
	if text := self.cut(line, 0); harnessHasDay(text) {
		file.line, file.text = number, text
	} else {
		file.isHidden = true
	}
}

// What a search for a day's form that met nothing is answered with, "" for another search and where the texts weren't all
// looked at.
func (self *harnessNearSearch) dayText(settings *HarnessNoteSettings, header func(name string, line int) string) string {
	texts := self
	if self.search.Names {
		texts = self.inside
	}
	if !self.isDayForm || texts == nil || self.unreadCount != 0 || self.passedCount != 0 || self.isPart || texts.isFull || len(texts.dayFiles) == 0 || len(texts.dayFiles) != texts.fileCount {
		return ""
	}
	given, isLetters := []string{}, true
	for _, pattern := range self.search.Patterns {
		given = append(given, strconv.Quote(harnessNoteLine(pattern, 0, settings)))
		isLetters = isLetters && harnessDayFormOf(pattern, self.search) == "letters"
	}
	count := harnessCounted(self.fileCount, "file", "files")
	first := "Nothing holds " + harnessNoteNames(given, settings) + ", in " + count + " searched."
	if self.search.Names {
		first = "No name fits " + harnessNoteNames(given, settings) + ", of " + harnessCounted(self.fileCount, "name", "names") + "."
	}
	if isLetters {
		first += " The letters stand for themselves."
	}
	held, without := []*harnessDayFile{}, []string{}
	for _, file := range texts.dayFiles {
		if file.line != 0 {
			held = append(held, file)
		} else if !file.isHidden {
			without = append(without, file.name)
		}
	}
	if len(held) == 0 {
		if len(without) == len(texts.dayFiles) {
			return first + " No day and no year that is known here stands in what the files hold."
		}
		return ""
	}
	first += " A day or a year stands in " + strconv.Itoa(len(held)) + ":"
	lines, named := []string{first}, map[string]bool{}
	for i, file := range held {
		line := "  " + self.place(file.name, file.line) + texts.shown(file.name, file.line, file.text, named, settings, header)
		if settings.ByteCount < len(strings.Join(lines, "\n"))+len(line) {
			lines = append(lines, "  and in "+harnessCounted(len(held)-i, "more", "more"))
			break
		}
		lines = append(lines, line)
	}
	if len(without) != 0 {
		lines = append(lines, "  none that is known here in "+harnessNoteNames(without, settings))
	}
	return strings.Join(lines, "\n")
}
