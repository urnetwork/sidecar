//go:build !ios_extension && !sidecar_http

// Lines that an edit adds, where it replaces nothing (DESIGN-COMPUTE §31.5; CO-292): below a line of the file, above one, or at
// its end. A model that had only a replacement for it gave the line beside the new one as oldText, and that line was gone.
//
//	the line  is found once: as whole lines, else but for the white space at their ends, else as whole words in a line. One that
//	          stands more than once, or not at all, is answered as oldText is
//	where     exactly there, but in a text with headings and lists, where such a line goes: below a heading and the empty line
//	          after it, below all that belongs to an item, below the line of dashes under a table's head, and at the end of a
//	          list that the file ends with
//	as what   an item takes its list's form: the mark, the indent, the next number, an open box. One plain line beside an item
//	          becomes one. All else is written as it was given, and so is anything in a block of code
//	twice     lines that stand there already aren't added again: a model sends the same call once more

package sidecar

import (
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// What a call is told whose newText had the named line as well.
const harnessAddOwnLineNote = "newText without the line that it is added to"

// Whether an edit adds newText and replaces nothing.
func (self *harnessEditReplacement) isAdding() bool {
	return self.After != "" || self.Before != "" || self.AtEnd
}

// The line that an addition names, with the field that names it. "" for the file's end.
func (self *harnessEditReplacement) beside() (field string, text string) {
	switch {
	case self.After != "":
		return "after", self.After
	case self.Before != "":
		return "before", self.Before
	}
	return "atEnd", ""
}

// The edit as it is meant where it has oldText beside a place: a replacement where newText holds the line, an addition where
// both name the same one, and otherwise what is wrong with it.
func (self *harnessEditReplacement) oneOf(label func(field string) string) (edit *harnessEditReplacement, reason *harnessEditReason) {
	places := []string{}
	for _, place := range []struct {
		field   string
		isGiven bool
	}{{field: "after", isGiven: self.After != ""}, {field: "before", isGiven: self.Before != ""}, {field: "atEnd", isGiven: self.AtEnd}} {
		if place.isGiven {
			places = append(places, label(place.field))
		}
	}
	if len(places) == 0 {
		return self, nil
	}
	if 1 < len(places) {
		return nil, &harnessEditReason{text: strings.Join(places, " and ") + " name more places than one. Give the one that newText goes to"}
	}
	if strings.Trim(harnessEditLineEnds(self.NewText), "\n") == "" {
		return nil, &harnessEditReason{text: label("newText") + " is empty, so there is nothing to add"}
	}
	if self.OldText == "" {
		return self, nil
	}
	_, beside := self.beside()
	switch named := strings.TrimSpace(harnessEditLineEnds(self.OldText)); {
	case named != strings.TrimSpace(harnessEditLineEnds(beside)):
		return nil, &harnessEditReason{text: label("oldText") + " is what newText takes the place of, and " + places[0] +
			" is where it is added. Give one of them"}
	case strings.Contains(harnessEditLineEnds(self.NewText), named):
		return &harnessEditReplacement{OldText: self.OldText, NewText: self.NewText}, nil
	}
	return &harnessEditReplacement{After: self.After, Before: self.Before, NewText: self.NewText}, nil
}

// The change of content, the text of the file name, that an addition makes, with how it was read, or why it isn't made.
func (self *harnessEditReplacement) added(content string, name string, label func(field string) string) (
	match *harnessEditMatch, readSo []string, reason *harnessEditReason,
) {
	layout := newHarnessEditLayout(name, content)
	field, beside := self.beside()
	newText := harnessEditLineEnds(self.NewText)
	from, to := len(layout.lines), len(layout.lines)
	if field != "atEnd" {
		if strings.TrimSpace(beside) == "" {
			return nil, nil, &harnessEditReason{text: label(field) + " has no words. It is the line that newText goes next to"}
		}
		beside = harnessEditLineEnds(beside)
		for _, reading := range []struct {
			beside, newText, note string
			isAsked               bool
		}{
			{beside: beside, newText: newText, isAsked: true},
			{beside: strings.ReplaceAll(beside, `\n`, "\n"), newText: strings.ReplaceAll(newText, `\n`, "\n"),
				note:    `\n in ` + field + " and newText as the end of a line",
				isAsked: !strings.Contains(content, `\n`)},
			{beside: harnessWithoutQuotes(beside), newText: harnessWithoutQuotes(newText), note: harnessEditQuoteNote, isAsked: true},
		} {
			if !reading.isAsked || reading.note != "" && reading.beside == beside {
				continue
			}
			places, lineCount := layout.named(reading.beside)
			if 1 < len(places) {
				near := "above"
				if field == "before" {
					near = "below"
				}
				return nil, nil, &harnessEditReason{text: fmt.Sprintf("%s stands %d times in %s, in lines %s. Give the line %s it as well",
					label(field), len(places), harnessShownName(name), harnessLineNumbers(places), near)}
			}
			if len(places) == 1 {
				if from, to, newText = places[0], places[0]+lineCount, reading.newText; reading.note != "" {
					readSo = append(readSo, reading.note)
				}
				break
			}
		}
		if from == len(layout.lines) {
			return nil, nil, harnessEditNear(content, beside, harnessShownName(name), label(field))
		}
	}
	lines := strings.Split(strings.TrimSuffix(newText, "\n"), "\n")
	if bare, isBare := harnessWithoutLines(lines, layout.lines[min(from, to):to], field == "before"); isBare {
		lines, readSo = bare, append(readSo, harnessAddOwnLineNote)
	}
	at, written := to, lines
	switch field {
	case "after":
		at, written = layout.below(to, lines)
	case "before":
		at, written = layout.above(from, lines)
	default:
		at, written = layout.last(lines)
	}
	if number := layout.standing(at, written, field == "after"); number != 0 {
		return nil, nil, &harnessEditReason{text: fmt.Sprintf("line %d says that already", number)}
	}
	return layout.match(at, written), readSo, nil
}

// lines without held at their start, or at their end, false where nothing else would be left or they aren't there.
func harnessWithoutLines(lines []string, held []string, isAtEnd bool) ([]string, bool) {
	isSame := func(a string, b string) bool { return strings.TrimSpace(a) == strings.TrimSpace(b) }
	start := 0
	if isAtEnd {
		start = len(lines) - len(held)
	}
	if len(held) == 0 || len(lines) <= len(held) || !slices.EqualFunc(lines[start:start+len(held)], held, isSame) {
		return lines, false
	}
	rest := slices.Concat(lines[:start], lines[start+len(held):])
	return rest, strings.TrimSpace(strings.Join(rest, "")) != ""
}

// Lines by their places from 0 on, as a text names them.
func harnessLineNumbers(places []int) string {
	const mostCount = 6
	named := []string{}
	for _, place := range places[:min(len(places), mostCount)] {
		named = append(named, strconv.Itoa(place+1))
	}
	if more := len(places) - mostCount; 0 < more {
		return strings.Join(named, ", ") + " and " + strconv.Itoa(more) + " more"
	}
	return strings.Join(named[:len(named)-1], ", ") + " and " + named[len(named)-1]
}

// A file's lines, and which of them are headings, items of lists and rows.
type harnessEditLayout struct {
	content string
	lines   []string
	// It is one of the kinds of text that have headings and lists.
	isText bool
	// The lines of blocks of code and of what stands between lines of dashes at a text's start.
	plains []bool
}

var (
	harnessHeadingLine = &lazyRegexp{expression: `^ {0,3}#{1,6}(?:[ \t]+\S|[ \t]*$)`}
	// The line under a heading that has no mark of its own, and the one under a table's head.
	harnessUnderline = &lazyRegexp{expression: `^ {0,3}(?:={3,}|-{3,})[ \t]*$`}
	harnessTableRule = &lazyRegexp{expression: `^\s*\|?\s*:?-+:?\s*(?:\|\s*:?-+:?\s*)*\|?\s*$`}
	harnessFenceLine = &lazyRegexp{expression: "^ {0,3}(```+|~~~+)"}
	harnessItemLine  = &lazyRegexp{expression: `^(\s*)([-*+•]|[0-9]{1,9}[.)])(\s+)(\[[ xX]\]\s+)?(\S.*)$`}
)

func newHarnessEditLayout(name string, content string) *harnessEditLayout {
	layout := &harnessEditLayout{content: content, lines: harnessTextLines(content)}
	layout.isText = slices.Contains([]string{".md", ".markdown", ".txt", ".text", ".docx"}, strings.ToLower(path.Ext(name)))
	layout.plains = make([]bool, len(layout.lines))
	fence := ""
	if len(layout.lines) != 0 && strings.TrimRight(layout.lines[0], " \t") == "---" && slices.Contains(layout.lines[1:], "---") {
		fence = "---"
	}
	for i, line := range layout.lines {
		mark := ""
		if found := harnessFenceLine.get().FindStringSubmatch(line); found != nil {
			mark = found[1]
		}
		layout.plains[i] = fence != "" || mark != ""
		switch {
		case fence == "---":
			if 0 < i && strings.TrimRight(line, " \t") == fence {
				fence = ""
			}
		case fence == "":
			fence = mark
		case strings.HasPrefix(mark, fence):
			fence = ""
		}
	}
	return layout
}

// Where text stands, by the first of its lines, and how many lines it has.
func (self *harnessEditLayout) named(text string) (places []int, lineCount int) {
	wanted := strings.Split(strings.Trim(text, "\n"), "\n")
	for _, isIt := range []func(line string, wanted string) bool{
		func(line string, wanted string) bool { return line == wanted },
		func(line string, wanted string) bool { return strings.TrimSpace(line) == strings.TrimSpace(wanted) },
		harnessHoldsWords,
	} {
		for start := range max(0, len(self.lines)-len(wanted)+1) {
			if slices.EqualFunc(self.lines[start:start+len(wanted)], wanted, isIt) {
				places = append(places, start)
			}
		}
		if len(places) != 0 {
			break
		}
	}
	return places, len(wanted)
}

// Whether words stand in a line, and not as a part of longer ones.
func harnessHoldsWords(line string, words string) bool {
	if words = strings.TrimSpace(words); words == "" {
		return strings.TrimSpace(line) == ""
	}
	isWord := func(one rune) bool { return unicode.IsLetter(one) || unicode.IsDigit(one) }
	first, _ := utf8.DecodeRuneInString(words)
	last, _ := utf8.DecodeLastRuneInString(words)
	for start := 0; ; {
		at := strings.Index(line[start:], words)
		if at < 0 {
			return false
		}
		before, _ := utf8.DecodeLastRuneInString(line[:start+at])
		after, _ := utf8.DecodeRuneInString(line[start+at+len(words):])
		if !(isWord(first) && isWord(before)) && !(isWord(last) && isWord(after)) {
			return true
		}
		_, size := utf8.DecodeRuneInString(line[start+at:])
		start += at + size
	}
}

func (self *harnessEditLayout) isBlank(at int) bool { return strings.TrimSpace(self.lines[at]) == "" }

// Whether the line is a heading, by its own mark or by the line under it.
func (self *harnessEditLayout) isHeading(at int) bool {
	if !self.isText || self.plains[at] {
		return false
	}
	return harnessHeadingLine.MatchString(self.lines[at]) || self.isUnderlined(at)
}

func (self *harnessEditLayout) isUnderlined(at int) bool {
	if len(self.lines) <= at+1 || self.isBlank(at) || self.plains[at+1] || !harnessUnderline.MatchString(self.lines[at+1]) {
		return false
	}
	return harnessItemOf(self.lines[at]) == nil && !strings.Contains(self.lines[at], "|")
}

// Whether the line is a table's head, with the line of dashes under it.
func (self *harnessEditLayout) isTableHead(at int) bool {
	if !self.isText || self.plains[at] || len(self.lines) <= at+1 {
		return false
	}
	head, rule := self.lines[at], self.lines[at+1]
	return strings.Contains(head, "|") && strings.Contains(rule, "|") && harnessTableRule.MatchString(rule)
}

// An item of a list, by the parts of its first line.
type harnessListItemLine struct {
	indent, mark, space, box, body string
}

// The item that a line is, nil for any other line.
func harnessItemOf(line string) *harnessListItemLine {
	found := harnessItemLine.get().FindStringSubmatch(line)
	if found == nil || strings.Trim(line, " \t-*_") == "" {
		// none, or a line of dashes
		return nil
	}
	return &harnessListItemLine{indent: found[1], mark: found[2], space: found[3], box: found[4], body: found[5]}
}

// The number of an item, false for one without.
func (self *harnessListItemLine) number() (int, bool) {
	number, err := strconv.Atoi(strings.TrimRight(self.mark, ".)"))
	return number, err == nil
}

func harnessIndentOf(line string) int { return len(line) - len(strings.TrimLeft(line, " \t")) }

// The item that the line at belongs to: itself, or one above that it is indented under, the one whose indent is that of added
// where there are several. nil for a line of no list, and for a plain line that could go to more items than one.
func (self *harnessEditLayout) itemAround(at int, added *harnessListItemLine) (item *harnessListItemLine, place int) {
	indent := harnessIndentOf(self.lines[at]) + 1
	for i := at; 0 <= i; i -= 1 {
		if self.isBlank(i) || indent <= harnessIndentOf(self.lines[i]) {
			continue
		}
		one := harnessItemOf(self.lines[i])
		if one == nil && harnessIndentOf(self.lines[i]) == 0 {
			break
		}
		if indent = harnessIndentOf(self.lines[i]); one == nil {
			continue
		}
		switch {
		case item == nil || added != nil && len(added.indent) < len(item.indent):
			item, place = one, i
		case added == nil:
			return nil, 0
		}
	}
	return item, place
}

// The next item of the same list from the one at in steps of 1 or -1, -1 for none, and whether an empty line sets them apart.
func (self *harnessEditLayout) nextItem(at int, step int) (place int, isApart bool) {
	indent := harnessIndentOf(self.lines[at])
	for i := at + step; 0 <= i && i < len(self.lines); i += step {
		if self.isBlank(i) || indent < harnessIndentOf(self.lines[i]) {
			continue
		}
		if indent != harnessIndentOf(self.lines[i]) || harnessItemOf(self.lines[i]) == nil {
			break
		}
		return i, self.isBlank(max(i, at) - 1)
	}
	return -1, false
}

// added without the empty lines at its end, where it is to be an item or more beside this one: it begins with one at its level,
// or it is one plain line. nil for anything else.
func (self *harnessListItemLine) taking(added []string) []string {
	if self == nil {
		return nil
	}
	for 1 < len(added) && strings.TrimSpace(added[len(added)-1]) == "" {
		added = added[:len(added)-1]
	}
	if first := harnessItemOf(added[0]); first != nil {
		if len(self.indent) < len(first.indent) {
			return nil
		}
		return added
	}
	if len(added) != 1 || added[0] == "" || strings.ContainsAny(added[0][:1], " \t#>|`~") || harnessUnderline.MatchString(added[0]) {
		return nil
	}
	return added
}

// added as items of the list of the one at, below it or above.
func (self *harnessEditLayout) asItems(added []string, at int, isBelow bool) []string {
	like := harnessItemOf(self.lines[at])
	number, isNumbered := like.number()
	above, isApartAbove := self.nextItem(at, -1)
	below, isApartBelow := self.nextItem(at, 1)
	isLast, isApart, step := isBelow && below == -1, isApartAbove || isApartBelow, 1
	if above != -1 {
		if earlier, ok := harnessItemOf(self.lines[above]).number(); ok && earlier == number {
			// every item has the same number
			step = 0
		}
	}
	first, indent := harnessItemOf(added[0]), 0
	if first != nil {
		indent = len(first.indent)
	}
	written, count := []string{}, 0
	for _, line := range added {
		item := harnessItemOf(line)
		if item != nil && len(item.indent) != indent || item == nil && first != nil {
			// what belongs to an item of added
			if strings.TrimSpace(line) != "" {
				line = like.indent + line[min(indent, harnessIndentOf(line)):]
			}
			written = append(written, line)
			continue
		}
		if item == nil {
			item = &harnessListItemLine{body: strings.TrimRight(line, " \t")}
		}
		mark, own := like.mark, 0
		if isNumbered {
			given, isGiven := item.number()
			if own = number; isBelow {
				own += step * (count + 1)
			}
			if isGiven && !isLast && step != 0 {
				own = given
			}
			mark = strconv.Itoa(own) + like.mark[len(like.mark)-1:]
		}
		if item.box == "" && like.box != "" {
			item.box = "[ ] "
		}
		if isApart && (isBelow || 0 < count) {
			written = append(written, "")
		}
		written, count = append(written, like.indent+mark+like.space+item.box+item.body), count+1
	}
	if isApart && !isBelow {
		written = append(written, "")
	}
	return written
}

// added without the empty lines at its ends where one stands beside them already.
func (self *harnessEditLayout) trimmed(at int, added []string) []string {
	for 1 < len(added) && strings.TrimSpace(added[0]) == "" && (at == 0 || self.isBlank(at-1)) {
		added = added[1:]
	}
	for 1 < len(added) && strings.TrimSpace(added[len(added)-1]) == "" && (at == len(self.lines) || self.isBlank(at)) {
		added = added[:len(added)-1]
	}
	return added
}

// Where added goes, by the line that it goes before, and as what, below the line before to.
func (self *harnessEditLayout) below(to int, added []string) (at int, written []string) {
	last := to - 1
	switch {
	case !self.isText || self.plains[last]:
		return to, added
	case self.isTableHead(last) && strings.Contains(added[0], "|"):
		return to + 1, added
	case self.isHeading(last) || 0 < last && self.isUnderlined(last-1):
		return self.belowHeading(last, added)
	}
	item := harnessItemOf(self.lines[last])
	if items := item.taking(added); items != nil {
		return self.belowItem(last), self.asItems(items, last, true)
	}
	return to, self.trimmed(to, added)
}

// The same, below the heading at, or below the line under it: behind the empty lines that follow it.
func (self *harnessEditLayout) belowHeading(heading int, added []string) (at int, written []string) {
	to := heading + 1
	if self.isUnderlined(heading) && !harnessHeadingLine.MatchString(self.lines[heading]) {
		to += 1
	}
	at = to
	for at < len(self.lines) && self.isBlank(at) {
		at += 1
	}
	if at < len(self.lines) && !self.plains[at] && harnessItemOf(added[0]) != nil {
		if items := harnessItemOf(self.lines[at]).taking(added); items != nil {
			return at, self.asItems(items, at, false)
		}
	}
	added = self.trimmed(at, added)
	if to < at && at < len(self.lines) && !self.isSameKind(added[len(added)-1], at) {
		added = append(slices.Clone(added), "")
	}
	return at, added
}

// The line after all that belongs to the item at.
func (self *harnessEditLayout) belowItem(at int) int {
	end, indent := at+1, harnessIndentOf(self.lines[at])
	for i := end; i < len(self.lines); i += 1 {
		if self.isBlank(i) {
			continue
		}
		if harnessIndentOf(self.lines[i]) <= indent {
			break
		}
		end = i + 1
	}
	return end
}

// Whether a line can stand right above the one at without becoming a part of it: two items, or two lines of words.
func (self *harnessEditLayout) isSameKind(line string, at int) bool {
	return !self.isHeading(at) && (harnessItemOf(line) != nil) == (harnessItemOf(self.lines[at]) != nil)
}

// The same, above the line from.
func (self *harnessEditLayout) above(from int, added []string) (at int, written []string) {
	if !self.isText || self.plains[from] {
		return from, added
	}
	if self.isHeading(from) && 0 < from && self.isBlank(from-1) {
		end := from
		for 0 < end && self.isBlank(end-1) {
			end -= 1
		}
		if first := harnessItemOf(added[0]); 0 < end && first != nil && !self.plains[end-1] {
			item, place := self.itemAround(end-1, first)
			if items := item.taking(added); items != nil {
				return self.belowItem(place), self.asItems(items, place, true)
			}
		}
		if added = self.trimmed(from, added); strings.TrimSpace(added[len(added)-1]) != "" {
			added = append(slices.Clone(added), "")
		}
		return from, added
	}
	if item := harnessItemOf(self.lines[from]); item != nil {
		above, _ := self.nextItem(from, -1)
		// one plain line above a list's first item is words before the list
		if items := item.taking(added); items != nil && (above != -1 || harnessItemOf(added[0]) != nil) {
			return from, self.asItems(items, from, false)
		}
	}
	return from, self.trimmed(from, added)
}

// The same, at the file's end.
func (self *harnessEditLayout) last(added []string) (at int, written []string) {
	end := len(self.lines)
	if !self.isText {
		return end, added
	}
	for 0 < end && self.isBlank(end-1) {
		end -= 1
	}
	if 0 < end && !self.plains[end-1] {
		item, place := self.itemAround(end-1, harnessItemOf(added[0]))
		if items := item.taking(added); items != nil {
			return self.belowItem(place), self.asItems(items, place, true)
		}
	}
	return len(self.lines), self.trimmed(len(self.lines), added)
}

// The number of the first line that says what written would say there, 0 where nothing does: right below at, or right above.
// In a text an item is the same whatever its mark is.
func (self *harnessEditLayout) standing(at int, written []string, isBelow bool) int {
	bodies := func(lines []string) (bodies []string) {
		for _, line := range lines {
			if item := harnessItemOf(line); self.isText && item != nil {
				line = item.body
			}
			if strings.TrimSpace(line) != "" {
				bodies = append(bodies, strings.TrimRight(line, " \t"))
			}
		}
		return bodies
	}
	wanted, held, first := bodies(written), []string{}, -1
	if isBelow {
		for i := at; i < len(self.lines) && len(held) < len(wanted); i += 1 {
			if self.isBlank(i) {
				continue
			}
			if held = append(held, self.lines[i]); first == -1 {
				first = i
			}
		}
	} else {
		for i := at - 1; 0 <= i && len(held) < len(wanted); i -= 1 {
			if !self.isBlank(i) {
				held, first = slices.Insert(held, 0, self.lines[i]), i
			}
		}
	}
	if len(wanted) == 0 || !slices.Equal(bodies(held), wanted) {
		return 0
	}
	return first + 1
}

// The replacement of nothing that puts lines before the one at. A file without a line end at its end keeps none.
func (self *harnessEditLayout) match(at int, lines []string) *harnessEditMatch {
	text, offset := strings.Join(lines, "\n"), 0
	if at == len(self.lines) {
		if self.content == "" || strings.HasSuffix(self.content, "\n") {
			return &harnessEditMatch{at: len(self.content), newText: text + "\n"}
		}
		return &harnessEditMatch{at: len(self.content), newText: "\n" + text}
	}
	for _, line := range self.lines[:at] {
		offset += len(line) + 1
	}
	return &harnessEditMatch{at: offset, newText: text + "\n"}
}
