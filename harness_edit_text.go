//go:build !ios_extension && !sidecar_http

// How an edit's old text is found in its file, and what an edit that can't be made is answered with (DESIGN-COMPUTE §31.5):
// all that is wrong with its texts at once, with the lines of the file that come nearest.
//
//	as written   each old text stands once in the file as it was, and no two of them overlap
//	line ends    \n written out as two characters is a line's end where the text fits so, once, and in no other way, and the
//	             file has no such characters itself. The answer says that it was read so
//	our mark     "> " before a line that begins with [sidecar] is what a model was shown it with (harness_own_lines.go), and
//	             is left out where the file has the text so, once, and not as written
//	adding       an edit with after, before or atEnd replaces nothing (harness_edit_add.go)
//	taking out   an empty new text takes whole lines out with their line ends
//	white space  text that differs in white space alone is shown and never taken: in many files white space means something
//	numbers      a number at an end of it is a whole one, and stands elsewhere where a longer one has it (harness_whole_numbers.go)
//	outside      lines of a file that others wrote are left out of a refusal, which has no untrusted marks around it

package sidecar

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// How much of the nearest place a refusal shows.
	harnessEditNearLineCount = 6
	harnessEditNearByteCount = 480
	// The most that a refusal takes, below what a refused call may answer with (HarnessSettings.ToolRefusalByteCount).
	harnessEditRefusalByteCount = 960
	// The most pairs of lines that are compared for the nearest place. A larger file is answered without one.
	harnessEditNearPairCount = 400_000
	// How much of the text's words the nearest place has at least.
	harnessEditNearShare = 0.5
)

// What a call is told that had \n in place of the ends of lines.
const harnessEditLineEndNote = `\n in oldText and newText as the end of a line`

// What a call is told that had the lines as it was shown them.
const harnessEditQuoteNote = `without the "> " that marks a file's own [sidecar] line`

// One text of an edit that can't be replaced. from is the first of lines, 0 for a reason that shows none.
type harnessEditReason struct {
	text  string
	lines []string
	from  int
}

// An edit that changed nothing.
type harnessEditRefusal struct {
	reasons []*harnessEditReason
}

// Every reason, each with the file's lines where it has some, as far as there is room.
func (self *harnessEditRefusal) Error() string {
	text := "Nothing was changed"
	for i, reason := range self.reasons {
		next, lines := ": "+reason.text, ""
		if 0 < i {
			next = "\n" + reason.text
		}
		if len(reason.lines) != 0 {
			lines = ":\n" + strings.Join(reason.lines, "\n")
		}
		switch {
		case len(text)+len(next)+len(lines) <= harnessEditRefusalByteCount:
			text += next + lines
		case i == 0 || len(text)+len(next) <= harnessEditRefusalByteCount:
			text += next
		default:
			return text + fmt.Sprintf("\nand %d more", len(self.reasons)-i)
		}
	}
	return text
}

// err without the file's own lines, for a file that others wrote.
func harnessEditErrorOutside(err error) error {
	refusal := (*harnessEditRefusal)(nil)
	if !errors.As(err, &refusal) {
		return err
	}
	bare := &harnessEditRefusal{}
	for _, reason := range refusal.reasons {
		bare.reasons = append(bare.reasons, &harnessEditReason{text: reason.text, from: reason.from})
	}
	return bare
}

// A matched replacement.
type harnessEditMatch struct {
	editIndex int
	at        int
	length    int
	newText   string
	// It takes out the last line of a file that has no line end there.
	isLastLine bool
}

// Has a match that takes whole lines out take their line end too, where the next one doesn't begin with it.
func (self *harnessEditMatch) takeLineEnd(content string, later []*harnessEditMatch) {
	end := self.at + self.length
	if self.newText != "" || self.length == 0 || content[end-1] == '\n' || self.at != 0 && content[self.at-1] != '\n' {
		return
	}
	switch {
	case end == len(content):
		self.isLastLine = true
	case content[end] == '\n' && (len(later) == 0 || end < later[0].at):
		self.length += 1
	}
}

// content, the text of the file named name, with edits applied, each matched once against content as it was, never
// overlapping. readSo says what of the edits was read another way than it was written.
func harnessApplyEdits(content string, edits []*harnessEditReplacement, name string) (edited string, readSo []string, err error) {
	refusal, shown := &harnessEditRefusal{}, harnessShownName(name)
	label := func(index int, text string) string {
		if len(edits) == 1 {
			return text
		}
		return fmt.Sprintf("edits[%d].%s", index, text)
	}
	refuse := func(reason *harnessEditReason) { refusal.reasons = append(refusal.reasons, reason) }
	matches, isSame := []*harnessEditMatch{}, true
	for i, edit := range edits {
		field := func(field string) string { return label(i, field) }
		edit, reason := edit.oneOf(field)
		if reason != nil {
			refuse(reason)
			continue
		}
		if edit.isAdding() {
			isSame = false
			match, notes, reason := edit.added(content, name, field)
			if reason != nil {
				refuse(reason)
				continue
			}
			match.editIndex, matches = i, append(matches, match)
			for _, note := range notes {
				if !slices.Contains(readSo, note) {
					readSo = append(readSo, note)
				}
			}
			continue
		}
		oldText, newText := harnessEditLineEnds(edit.OldText), harnessEditLineEnds(edit.NewText)
		isSame = isSame && oldText == newText
		if oldText == "" {
			refuse(&harnessEditReason{text: label(i, "oldText") + " is empty. It is the text of " + shown + " that newText takes the place of. To add newText and replace nothing, give after, before or atEnd"})
			continue
		}
		places, part := harnessNumberPlaces(content, oldText)
		for _, other := range []struct {
			oldText, newText, note string
			isAsked                bool
		}{
			{oldText: strings.ReplaceAll(oldText, `\n`, "\n"), newText: strings.ReplaceAll(newText, `\n`, "\n"), note: harnessEditLineEndNote, isAsked: !strings.Contains(content, `\n`)},
			{oldText: harnessWithoutQuotes(oldText), newText: harnessWithoutQuotes(newText), note: harnessEditQuoteNote, isAsked: true},
		} {
			if len(places) != 0 || len(part) != 0 || !other.isAsked || other.oldText == oldText || strings.Count(content, other.oldText) != 1 {
				continue
			}
			oldText, newText = other.oldText, other.newText
			if places, part = harnessNumberPlaces(content, oldText); !slices.Contains(readSo, other.note) {
				readSo = append(readSo, other.note)
			}
		}
		switch {
		case len(places) == 0 && 0 < len(part):
			refuse(harnessEditInNumbers(content, oldText, part, shown, label(i, "oldText")))
		case len(places) == 0:
			refuse(harnessEditNear(content, oldText, shown, label(i, "oldText")))
		case 1 < len(places):
			refuse(&harnessEditReason{text: fmt.Sprintf("%s stands %d times in %s, %s. Give more of the text around the one that you mean",
				label(i, "oldText"), len(places), shown, harnessEditPlaces(content, places))})
		default:
			matches = append(matches, &harnessEditMatch{editIndex: i, at: places[0], length: len(oldText), newText: newText})
		}
	}
	// what is added at the start of a text that is replaced comes before it
	slices.SortStableFunc(matches, func(a *harnessEditMatch, b *harnessEditMatch) int {
		return cmp.Or(a.at-b.at, min(a.length, 1)-min(b.length, 1))
	})
	for i := 1; i < len(matches); i += 1 {
		previous, current := matches[i-1], matches[i]
		if current.at < previous.at+previous.length {
			refuse(&harnessEditReason{text: fmt.Sprintf("edits[%d] and edits[%d] overlap in %s. Make one edit of them", previous.editIndex, current.editIndex, shown)})
		}
	}
	if len(refusal.reasons) != 0 {
		return "", nil, refusal
	}
	builder := strings.Builder{}
	last := 0
	for i, match := range matches {
		match.takeLineEnd(content, matches[i+1:])
		builder.WriteString(content[last:match.at])
		if match.isLastLine {
			// the line above is the last one now, and has no line end either
			held := strings.TrimSuffix(builder.String(), "\n")
			builder.Reset()
			builder.WriteString(held)
		}
		builder.WriteString(match.newText)
		last = match.at + match.length
	}
	builder.WriteString(content[last:])
	if edited = builder.String(); edited != content {
		return edited, readSo, nil
	}
	switch {
	case isSame && len(edits) == 1:
		refuse(&harnessEditReason{text: "oldText and newText are the same"})
	case isSame:
		refuse(&harnessEditReason{text: "in each edit oldText and newText are the same"})
	default:
		refuse(&harnessEditReason{text: shown + " already has the text that the edits make"})
	}
	return "", nil, refusal
}

// text with \n at the end of each line, whichever end it had.
func harnessEditLineEnds(text string) string {
	return strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
}

// Why a text that is only ever part of a longer number isn't replaced, with the first line that has it.
func harnessEditInNumbers(content string, oldText string, part []int, name string, label string) *harnessEditReason {
	line := strings.Count(content[:part[0]], "\n") + 1
	return &harnessEditReason{text: "the number in " + label + " is part of a longer one wherever it stands in " + name + ", " + harnessEditPlaces(content, part) +
		". If that is the one that is meant, give the whole number", lines: harnessEditShown(strings.Split(content, "\n")[line-1 : line+strings.Count(oldText, "\n")]), from: line}
}

// The lines that places of content are in.
func harnessEditPlaces(content string, places []int) string {
	const mostCount = 6
	lines, line, last := []int{}, 1, 0
	for _, at := range places {
		line, last = line+strings.Count(content[last:at], "\n"), at
		if len(lines) == 0 || lines[len(lines)-1] != line {
			lines = append(lines, line)
		}
	}
	if len(places) == 1 {
		return fmt.Sprintf("in line %d", line)
	}
	if len(lines) == 1 {
		return fmt.Sprintf("all in line %d", lines[0])
	}
	named := []string{}
	for _, one := range lines[:min(len(lines), mostCount)] {
		named = append(named, fmt.Sprint(one))
	}
	if mostCount < len(lines) {
		return fmt.Sprintf("in lines %s and %d more", strings.Join(named, ", "), len(lines)-mostCount)
	}
	return "in lines " + strings.Join(named[:len(named)-1], ", ") + " and " + named[len(named)-1]
}

// Why a text that content hasn't isn't found, with the place that comes nearest to it.
func harnessEditNear(content string, text string, name string, label string) *harnessEditReason {
	reason := &harnessEditReason{text: name + " has no text like " + label}
	from, count, isSpace := harnessEditNearSpace(content, text)
	lines := strings.Split(content, "\n")
	if count == 0 {
		from, count = harnessEditNearWords(lines, strings.Split(strings.Trim(text, "\n"), "\n"))
	}
	if count == 0 {
		if strings.TrimSpace(content) == "" {
			reason.text = name + " is empty"
		}
		return reason
	}
	place := fmt.Sprintf("line %d", from)
	if 1 < count {
		place = fmt.Sprintf("lines %d to %d", from, from+count-1)
	}
	reason.text = label + " isn't in " + name + " as it is written. The nearest is " + place
	if isSpace {
		reason.text = label + " isn't in " + name + " as it is written. The nearest differs only in white space, " + place
	}
	reason.from, reason.lines = from, harnessEditShown(lines[from-1:from-1+count])
	return reason
}

// The lines as a refusal shows them, cut where they are many or long.
func harnessEditShown(lines []string) []string {
	shown, left := []string{}, harnessEditNearByteCount
	for i, line := range lines {
		if i == harnessEditNearLineCount || left <= 0 {
			return append(shown, fmt.Sprintf("[%d more lines]", len(lines)-i))
		}
		if left < len(line) {
			cut := left
			for 0 < cut && !utf8.RuneStart(line[cut]) {
				cut -= 1
			}
			shown, left = append(shown, fmt.Sprintf("%s [%d more bytes]", line[:cut], len(line)-cut)), 0
			continue
		}
		shown, left = append(shown, line), left-len(line)-1
	}
	return shown
}

// The lines of content that have text but for its white space, count 0 for none.
func harnessEditNearSpace(content string, text string) (from int, count int, isSpace bool) {
	bare := func(text string) (string, []int) {
		// the bytes that are no white space, and where in them each line begins
		kept, starts := strings.Builder{}, []int{0}
		for _, one := range text {
			if one == '\n' {
				starts = append(starts, kept.Len())
			}
			if !unicode.IsSpace(one) {
				kept.WriteRune(one)
			}
		}
		return kept.String(), starts
	}
	wanted, _ := bare(text)
	held, starts := bare(content)
	at := strings.Index(held, wanted)
	if wanted == "" || at < 0 {
		return 0, 0, false
	}
	// the last line that begins at or before a byte has it
	lineOf := func(at int) int {
		line, _ := slices.BinarySearch(starts, at+1)
		return line
	}
	from = lineOf(at)
	return from, lineOf(at+len(wanted)-1) - from + 1, true
}

// The lines that share the most words with those of text, line by line, count 0 where no place has half of them.
func harnessEditNearWords(lines []string, text []string) (from int, count int) {
	if len(lines) < len(text) || harnessEditNearPairCount < len(lines)*len(text) {
		return 0, 0
	}
	wordsOf := func(line string) map[string]bool {
		words := map[string]bool{}
		for _, word := range strings.FieldsFunc(strings.ToLower(line), func(one rune) bool { return !unicode.IsLetter(one) && !unicode.IsDigit(one) }) {
			words[word] = true
		}
		return words
	}
	held, wanted, wantedCount := []map[string]bool{}, []map[string]bool{}, 0
	for _, line := range lines {
		held = append(held, wordsOf(line))
	}
	for _, line := range text {
		words := wordsOf(line)
		wanted, wantedCount = append(wanted, words), wantedCount+len(words)
	}
	best, bestRest := 0, 0
	for start := 0; start+len(wanted) <= len(held); start += 1 {
		shared, rest := 0, 0
		for i, words := range wanted {
			same := 0
			for word := range words {
				if held[start+i][word] {
					same += 1
				}
			}
			shared, rest = shared+same, rest+len(held[start+i])-same
		}
		if best < shared || best == shared && 0 < shared && rest < bestRest {
			from, best, bestRest = start+1, shared, rest
		}
	}
	if best == 0 || float64(best) < harnessEditNearShare*float64(wantedCount) {
		return 0, 0
	}
	return from, len(wanted)
}
