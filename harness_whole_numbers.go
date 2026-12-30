//go:build !ios_extension && !sidecar_http

// Whole numbers in an agent's replacements (DESIGN-COMPUTE §31.5; CO-278). An agent that has "Pier 6" replaced never means the
// 6 of "Pier 63", and doesn't look whether it did that. So a replacement whose old text begins or ends in a digit leaves a
// place where one more digit stands beside it, or a point and a digit:
//
//	sed    s in a command of the agent's own that reads a file, in ur_bash and in an agent's ur bash (bash/whole_numbers.go).
//	       A script file, a program and a person's session have the real sed
//	edit   each oldText. One that stands nowhere else is refused, with the lines that it stands in
//	said   every time and first: how many places were left, the first of them, and the call that takes them too
//	search of rg and grep shows every line that fits. Where some have the number only as part of a longer one, a line says how
//	       many, with the call that leaves them out
//
// Nothing else is taken as a whole: a word may go on.

package sidecar

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// A place that a replacement left as it was, since its number is part of a longer one there.
type HarnessLeftNumber struct {
	// The file by its whole name, and the line, "" for one that isn't shown.
	Name   string
	Number int
	Line   string
	// What the replacement looked for there, where in the line it begins, and what the line would have become, "" for a text
	// of several lines.
	Text    string
	Start   int
	Instead string
	// What takes the place too: a command that its files are put after, or an edit of its own.
	Command string
	Edit    *harnessEditReplacement
}

// The most places that are kept of a script, and that a text shows.
const (
	harnessLeftCount      = 10_000
	harnessLeftShownCount = 3
)

// The places that a script's commands left. Safe for concurrent use.
type HarnessLeftNumbers struct {
	stateLock sync.Mutex
	places    []*HarnessLeftNumber
	// The files with such a place, until a sed is through with them.
	names map[string]bool
}

// Keeps a place, as long as there is room for one.
func (self *HarnessLeftNumbers) Add(left *HarnessLeftNumber) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.names == nil {
		self.names = map[string]bool{}
	}
	self.names[left.Name] = true
	if len(self.places) < harnessLeftCount {
		self.places = append(self.places, left)
	}
}

// Whether the sed that is through with a file left a place in it.
func (self *HarnessLeftNumbers) takeName(name string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	was := self.names[name]
	delete(self.names, name)
	return was
}

// What was left, one text for each that was looked for.
func (self *HarnessLeftNumbers) Texts(check func(text string) string, settings *HarnessNoteSettings) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return harnessLeftNumbersOf(self.places, check, settings)
}

// Keeps what is to be said of a search, once for each.
func (self *harnessShellSeen) noteInNumbers(text string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if text = HarnessSanitizeLine(text); len(self.inNumbers) < harnessLeftShownCount && !slices.Contains(self.inNumbers, text) && (self.check == nil || self.check(text) == text) {
		self.inNumbers = append(self.inNumbers, text)
	}
}

// What is said of the places that the script left.
func (self *harnessShellNoter) leftNumbers(ctx context.Context) []string {
	return self.seen.left.Texts(self.seen.check, self.seen.settings.HarnessNoteSettings)
}

// lines after what the script's replacements left, which says first that nothing was changed where that is so.
func (self *harnessShellNoter) withLeftNumbers(ctx context.Context, lines []string, isChanged bool) []string {
	left := self.leftNumbers(ctx)
	if len(left) != 0 && !isChanged {
		left[0] = "Nothing was changed: " + left[0]
	}
	return append(left, lines...)
}

// check answers a text as it may be shown, and another one for a text that may not.
func harnessLeftNumbersOf(places []*HarnessLeftNumber, check func(text string) string, settings *HarnessNoteSettings) []string {
	texts, textPlaces := []string{}, map[string][]*HarnessLeftNumber{}
	for _, place := range places {
		if textPlaces[place.Text] == nil {
			texts = append(texts, place.Text)
		}
		textPlaces[place.Text] = append(textPlaces[place.Text], place)
	}
	said := []string{}
	for _, text := range texts {
		said = append(said, harnessLeftText(text, textPlaces[text], check, settings))
	}
	return said
}

// What is said of the places that one text left.
func harnessLeftText(text string, places []*HarnessLeftNumber, check func(text string) string, settings *HarnessNoteSettings) string {
	isShown := func(text string) bool { return text != "" && check(text) == text }
	head, what := harnessCounted(len(places), "place was left as it was", "places were left as they were")+", since the number", "it"
	if 1 < len(places) {
		what = "they"
	}
	if isShown(text) {
		head += " in " + strconv.Quote(harnessNoteLine(text, 0, settings))
	}
	lines := []string{head + " is part of a longer one there:"}
	// a line with several of them is shown once
	placeLines := slices.CompactFunc(slices.Clone(places), func(a *HarnessLeftNumber, b *HarnessLeftNumber) bool { return a.Name == b.Name && a.Number == b.Number })
	for i, place := range placeLines {
		if i == harnessLeftShownCount {
			lines = append(lines, "  and "+harnessCounted(len(placeLines)-i, "more line", "more lines"))
			break
		}
		line := fmt.Sprintf("  %s:%d", HarnessSanitizeLine(place.Name), place.Number)
		if isShown(place.Line) {
			line += "  " + strconv.Quote(harnessNoteLine(place.Line, place.Start, settings))
		}
		lines = append(lines, line)
	}
	command := ""
	if first := places[0]; first.Edit != nil && isShown(first.Edit.OldText) && isShown(first.Edit.NewText) && isShown(first.Line) {
		if edit, err := harnessToolReadingJson(first.Edit); err == nil {
			command = string(edit)
		}
	} else if first.Command != "" && isShown(first.Command) {
		names := []string{}
		for _, place := range places {
			if name := harnessNoteWord(HarnessSanitizeLine(place.Name)); place.Command == first.Command && !slices.Contains(names, name) && len(names) < settings.NameCount {
				names = append(names, name)
			}
		}
		command = first.Command + " " + strings.Join(names, " ")
	}
	if what == "it" {
		what += " was"
	} else {
		what += " were"
	}
	if command == "" {
		return strings.Join(append(lines, "  if "+what+" meant too, give the whole number"), "\n")
	}
	becomes := ""
	if first := places[0]; isShown(first.Instead) && isShown(first.Line) {
		becomes = " makes " + strconv.Quote(harnessNoteLine(first.Instead, first.Start, settings)) + " of the first"
		if len(places) == 1 {
			becomes = strings.Replace(becomes, "the first", "it", 1)
		}
	} else {
		becomes = " changes it"
		if 1 < len(places) {
			becomes = " changes them"
		}
	}
	return strings.Join(append(lines, "  if "+what+" meant too, this"+becomes+": "+command), "\n")
}

// The lines that an agent's search found, some of which have its number only as part of a longer one, "" for none or all of them.
// command is the same search for the whole number.
func HarnessNumberLinesText(count int, lineCount int, command string) string {
	if count == 0 || count == lineCount {
		return ""
	}
	has := "have"
	if count == 1 {
		has = "has"
	}
	return fmt.Sprintf("%d of the %d lines %s the number only as part of a longer one. Without them: %s", count, lineCount, has, command)
}

// Counts what a search finds. Nil counts nothing.
type harnessNumberSearch struct {
	// What is looked for, folded.
	text      string
	count     int
	lineCount int
}

// The count of a search for one text that begins or ends in a digit, nil for any other: a pattern with an operator says itself
// what may stand there.
func newHarnessNumberSearch(patterns []string, fixed bool) *harnessNumberSearch {
	if len(patterns) != 1 || !fixed && strings.ContainsAny(patterns[0], `\.[]{}()*+?^$|`) {
		return nil
	}
	text := strings.ToLower(patterns[0])
	first, _ := utf8.DecodeRuneInString(text)
	last, _ := utf8.DecodeLastRuneInString(text)
	if !unicode.IsDigit(first) && !unicode.IsDigit(last) {
		return nil
	}
	return &harnessNumberSearch{text: text}
}

// Counts a line that the search found.
func (self *harnessNumberSearch) found(line string) {
	if self == nil {
		return
	}
	self.lineCount += 1
	if whole, part := harnessNumberPlaces(strings.ToLower(line), self.text); len(whole) == 0 && len(part) != 0 {
		self.count += 1
	}
}

// What is said of it, with call as the arguments of the same tool.
func (self *harnessNumberSearch) said(call any) string {
	if self == nil {
		return ""
	}
	arguments, err := harnessToolReadingJson(call)
	if err != nil {
		return ""
	}
	return HarnessNumberLinesText(self.count, self.lineCount, string(arguments))
}

// The same call of Pi's grep for the whole number.
func (self *harnessGrepArgs) wholeNumber() map[string]any {
	call := map[string]any{"pattern": `\b` + regexp.QuoteMeta(self.Pattern) + `\b`}
	if self.Path != "" {
		call["path"] = self.Path
	}
	if self.Glob != "" {
		call["glob"] = self.Glob
	}
	if self.IgnoreCase {
		call["ignoreCase"] = true
	}
	return call
}

// Whether content[start:end] has a digit at an end of it that a longer number goes on from.
func harnessIsPartOfNumber(content string, start int, end int) bool {
	first, _ := utf8.DecodeRuneInString(content[start:end])
	last, _ := utf8.DecodeLastRuneInString(content[start:end])
	before, size := utf8.DecodeLastRuneInString(content[:start])
	further, _ := utf8.DecodeLastRuneInString(content[:start-size])
	if unicode.IsDigit(first) && (unicode.IsDigit(before) || before == '.' && unicode.IsDigit(further)) {
		return true
	}
	after, size := utf8.DecodeRuneInString(content[end:])
	further, _ = utf8.DecodeRuneInString(content[end+size:])
	return unicode.IsDigit(last) && (unicode.IsDigit(after) || after == '.' && unicode.IsDigit(further))
}

// Where text stands in content with whole numbers at its ends, one place after another, and where it is part of a longer one.
func harnessNumberPlaces(content string, text string) (whole []int, part []int) {
	for at := 0; text != ""; {
		next := strings.Index(content[at:], text)
		if next < 0 {
			break
		}
		at += next
		if harnessIsPartOfNumber(content, at, at+len(text)) {
			part = append(part, at)
			// one digit further it may be whole
			_, size := utf8.DecodeRuneInString(content[at:])
			at += size
			continue
		}
		whole = append(whole, at)
		at += len(text)
	}
	return whole, part
}

// The places of content that the edits, which it took, left as they were. name is what the call has the file by.
func harnessEditLeft(content string, edits []*harnessEditReplacement, name string) []*HarnessLeftNumber {
	left := []*HarnessLeftNumber{}
	for _, edit := range edits {
		text := harnessEditLineEnds(edit.OldText)
		_, part := harnessNumberPlaces(content, text)
		for _, at := range part {
			end := at + len(text)
			start := strings.LastIndexByte(content[:at], '\n') + 1
			line, _, _ := strings.Cut(content[start:], "\n")
			place := &HarnessLeftNumber{Name: name, Number: strings.Count(content[:at], "\n") + 1, Line: line, Text: text, Start: at - start}
			if !strings.Contains(text, "\n") && !strings.Contains(edit.NewText, "\n") {
				from, to := harnessNumberAround(content, at, end)
				place.Instead = line[:at-start] + edit.NewText + line[end-start:]
				place.Edit = &harnessEditReplacement{OldText: content[from:to], NewText: content[from:at] + edit.NewText + content[end:to]}
			}
			left = append(left, place)
		}
	}
	return left
}

// content[start:end] with the whole of the numbers that it is part of.
func harnessNumberAround(content string, start int, end int) (from int, to int) {
	from, to = start, end
	for {
		one, size := utf8.DecodeLastRuneInString(content[:from])
		further, _ := utf8.DecodeLastRuneInString(content[:from-size])
		if !unicode.IsDigit(one) && (one != '.' || !unicode.IsDigit(further)) {
			break
		}
		from -= size
	}
	for {
		one, size := utf8.DecodeRuneInString(content[to:])
		further, _ := utf8.DecodeRuneInString(content[to+size:])
		if !unicode.IsDigit(one) && (one != '.' || !unicode.IsDigit(further)) {
			break
		}
		to += size
	}
	return from, to
}
