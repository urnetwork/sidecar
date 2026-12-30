//go:build !ios_extension && !sidecar_http

// What a call changed, said in one form by every tool that changes files (DESIGN-COMPUTE §31.5; CO-267, CO-269): ur_bash
// (harness_shell_notes.go), edit, write, evs_write and evs_delete.
//
//	changed /evs/shed/list.csv: 1 line changed (columns who,place)
//	  2 - Oren,Quay 4
//	  2 + Oren,Quay 9
//	new /evs/shed/sums.csv, 3 lines, after reading 2 files: /evs/shed/a.csv, /evs/shed/b.csv
//	moved /evs/shed/a.md to /evs/attic/a.md. Beside it: b.md
//	deleted /evs/shed/c.md. Version 3 of it is kept: ur evs read /evs/shed/c.md --version 3
//
// What a file held before is given only by a caller that may show it: harnessChange.before is nil otherwise, and the line
// says no more than what is there now. The live check of what the person hid reads each text whole, before a line is taken
// out of it or cut (§37.8).

package sidecar

import (
	"bytes"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The bounds of what a tool says beside its answer: what it changed (this file), what is near what it didn't find
// (harness_near.go) and what sets the files that it read apart (harness_shell_notes.go).
type HarnessNoteSettings struct {
	// The most bytes of each of them, about a quarter as many tokens.
	ByteCount int
	// How many files are told of by themselves before the rest is counted.
	FileCount int
	// How many changed lines each file shows at the least, and all of them together where they are few files.
	LineCount    int
	AllLineCount int
	// How much of a line is shown.
	LineLength int
	// How many names a list of them has.
	NameCount int
	// The largest file whose lines are compared, and the most that is kept of a script's files for it.
	ContentByteCount int64
	KeepByteCount    int64
}

func DefaultHarnessNoteSettings() *HarnessNoteSettings {
	return &HarnessNoteSettings{
		ByteCount: 1200, FileCount: 10, LineCount: 3, AllLineCount: 12, LineLength: 120, NameCount: 6,
		ContentByteCount: 256 * 1024, KeepByteCount: 4 * 1024 * 1024,
	}
}

// One file that a call changed.
type harnessChange struct {
	path string
	// It was there before, and at which version, 0 for none that is kept.
	stood   bool
	version uint64
	// What it held then, nil where that isn't known or isn't this caller's to see.
	before *string
	// What it holds now, nil for one that is gone and for one whose content isn't known.
	after   *string
	removed bool
	// Where a file that is gone here stands now, and whether that is on no network, where the person doesn't find it.
	movedTo   string
	isOutside bool
	// The other names in its folder now, for a new one. Nil where they aren't known.
	beside []string
	// The files that the call had read before it wrote this one.
	readPaths []string
	// The names of columns of tables that the call read.
	columns []string
	// Whether the caller wrote a line itself, so that it needn't read it again. Nil for no line.
	isGiven func(line string) bool
	// It holds what it held.
	isSame bool
}

// The change as it may be shown, with its texts as check gives them.
func (self *harnessChange) checked(check func(text string) string) *harnessChange {
	checked := *self
	checked.path, checked.movedTo = HarnessSanitizeLine(self.path), HarnessSanitizeLine(self.movedTo)
	checked.isSame = self.before != nil && self.after != nil && *self.before == *self.after
	for _, text := range []**string{&checked.before, &checked.after} {
		if *text != nil && utf8.ValidString(**text) {
			shown := check(**text)
			*text = &shown
		}
	}
	return &checked
}

// The lines of what a call changed, "" for nothing. check is the live check of a whole text.
func harnessChangedText(changes []*harnessChange, settings *HarnessNoteSettings, check func(text string) string) string {
	shown := []*harnessChange{}
	for _, change := range changes {
		shown = append(shown, change.checked(check))
	}
	changes = shown
	blocks := [][]string{}
	fileCounts := []int{}
	lineCount := max(settings.LineCount, settings.AllLineCount/max(1, len(changes)))
	for _, group := range harnessChangeGroups(changes, settings) {
		blocks, fileCounts = append(blocks, group[0].lines(group, lineCount, settings)), append(fileCounts, len(group))
	}
	return harnessNoteText(blocks, fileCounts, settings)
}

// Joins the lines of files up to the bounds, and counts the files that are left out.
func harnessNoteText(blocks [][]string, fileCounts []int, settings *HarnessNoteSettings) string {
	text, left := strings.Builder{}, 0
	for i, block := range blocks {
		lines := strings.Join(block, "\n") + "\n"
		if left != 0 || settings.FileCount <= i || 0 < i && settings.ByteCount < text.Len()+len(lines) {
			left += fileCounts[i]
			continue
		}
		text.WriteString(lines)
	}
	if 0 < left {
		text.WriteString("and " + harnessCounted(left, "more file", "more files") + "\n")
	}
	return strings.TrimSuffix(text.String(), "\n")
}

func harnessCounted(count int, one string, many string) string {
	if count == 1 {
		return "1 " + one
	}
	return strconv.Itoa(count) + " " + many
}

// Files that went the same way together, from one folder, are told of in one line where they are many.
func harnessChangeGroups(changes []*harnessChange, settings *HarnessNoteSettings) [][]*harnessChange {
	key := func(change *harnessChange) string {
		switch {
		case change.movedTo != "" && path.Base(change.movedTo) == path.Base(change.path):
			return "moved\x00" + path.Dir(change.path) + "\x00" + path.Dir(change.movedTo)
		case change.removed && change.movedTo == "":
			return "deleted\x00" + path.Dir(change.path)
		case !change.stood && change.movedTo == "":
			return "new\x00" + path.Dir(change.path)
		}
		return ""
	}
	keyCounts := map[string]int{}
	for _, change := range changes {
		keyCounts[key(change)] += 1
	}
	groups, keyGroups := [][]*harnessChange{}, map[string]int{}
	for _, change := range changes {
		at := key(change)
		if i, ok := keyGroups[at]; ok {
			groups[i] = append(groups[i], change)
			continue
		}
		if at != "" && settings.LineCount < keyCounts[at] {
			keyGroups[at] = len(groups)
		}
		groups = append(groups, []*harnessChange{change})
	}
	return groups
}

func (self *harnessChange) lines(group []*harnessChange, lineCount int, settings *HarnessNoteSettings) []string {
	if 1 < len(group) {
		names := []string{}
		for _, change := range group {
			names = append(names, path.Base(change.path))
		}
		count := harnessCounted(len(group), "file", "files")
		switch {
		case self.movedTo != "":
			return []string{fmt.Sprintf("moved %s from %s to %s%s: %s", count, path.Dir(self.path), path.Dir(self.movedTo), self.outsideWords(), harnessNoteNames(names, settings))}
		case self.removed:
			return []string{fmt.Sprintf("deleted %s of %s: %s", count, path.Dir(self.path), harnessNoteNames(names, settings))}
		}
		return []string{fmt.Sprintf("new: %s in %s: %s", count, path.Dir(self.path), harnessNoteNames(names, settings))}
	}
	switch {
	case self.movedTo != "":
		if self.isOutside {
			return []string{"moved " + self.path + " to " + self.movedTo + self.outsideWords()}
		}
		return []string{"moved " + self.path + " to " + self.movedTo + self.besideWords(settings)}
	case self.removed:
		return []string{"deleted " + self.path + self.keptWords()}
	case !self.stood:
		return self.newLines(lineCount, settings)
	case self.after == nil:
		return []string{"changed " + self.path}
	case self.before == nil:
		return append([]string{"changed " + self.path + ", " + harnessCountedLines(*self.after) + " now" + self.columnWords(*self.after)}, self.tableLines(settings)...)
	}
	return self.changedLines(lineCount, settings)
}

func (self *harnessChange) outsideWords() string {
	if self.isOutside {
		return ", out of your person's files"
	}
	return ""
}

func (self *harnessChange) keptWords() string {
	if self.version == 0 {
		return ""
	}
	return fmt.Sprintf(". Version %d of it is kept: ur evs read %s --version %d", self.version, harnessNoteWord(self.path), self.version)
}

func (self *harnessChange) besideWords(settings *HarnessNoteSettings) string {
	switch {
	case self.beside == nil:
		return ""
	case len(self.beside) == 0:
		return ". Nothing else is in its folder"
	}
	return ". Beside it: " + harnessNoteNames(self.beside, settings)
}

func (self *harnessChange) newLines(lineCount int, settings *HarnessNoteSettings) []string {
	first := "new " + self.path
	if self.after == nil {
		return []string{first + self.besideWords(settings)}
	}
	first += ", " + harnessCountedLines(*self.after)
	if 1 < len(self.readPaths) {
		first += ", after reading " + harnessCounted(len(self.readPaths), "file", "files") + ": " + harnessNoteNames(self.readPaths, settings)
	}
	lines := []string{first + self.besideWords(settings)}
	if utf8.ValidString(*self.after) {
		// what a caller spelled out isn't shown to it again
		shown := 0
		for i, line := range harnessTextLines(*self.after) {
			if shown == min(settings.LineCount, lineCount) {
				break
			}
			if self.isGiven != nil && !self.isGiven(line) {
				lines, shown = append(lines, fmt.Sprintf("  %d + %s", i+1, harnessNoteLine(line, 0, settings))), shown+1
			}
		}
	}
	return append(lines, self.tableLines(settings)...)
}

// Whole lines of a text, without what ends them.
func harnessTextLines(text string) []string {
	if text == "" {
		return []string{}
	}
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

func harnessCountedLines(text string) string {
	if !utf8.ValidString(text) {
		return harnessCounted(len(text), "byte", "bytes")
	}
	return harnessCounted(len(harnessTextLines(text)), "line", "lines")
}

// The lines that differ, of a file that was there and is.
func (self *harnessChange) changedLines(lineCount int, settings *HarnessNoteSettings) []string {
	before, after := *self.before, *self.after
	switch {
	case self.isSame:
		return []string{"saved " + self.path + " again, and nothing in it changed"}
	case before == after:
		return []string{"changed " + self.path + ", only in what is hidden here"}
	case !utf8.ValidString(before) || !utf8.ValidString(after):
		return []string{fmt.Sprintf("changed %s: %s before, %s now", self.path, harnessCountedLines(before), harnessCountedLines(after))}
	case after == "":
		return []string{"emptied " + self.path + ", which had " + harnessCountedLines(before) + self.keptWords()}
	case strings.TrimSuffix(before, "\n") == strings.TrimSuffix(after, "\n"):
		return []string{"changed " + self.path + ": only the newline at its end"}
	}
	whole := func(text string) []byte { return []byte(strings.TrimSuffix(text, "\n") + "\n") }
	runs, beforeLines, afterLines := gitMyers(whole(before), whole(after), DefaultGitDiffSettings())
	changedCount, added, taken, lastAfter := 0, 0, 0, 0
	for _, run := range runs {
		both := min(run.Count1, run.Count2)
		changedCount, added, taken = changedCount+both, added+run.Count2-both, taken+run.Count1-both
		if 0 < run.Count2 {
			lastAfter = run.Start2 + run.Count2
		}
	}
	said := []string{}
	for _, one := range []struct {
		count int
		said  string
	}{{count: changedCount, said: "changed"}, {count: added, said: "added"}, {count: taken, said: "taken out"}} {
		if 0 < one.count {
			said = append(said, harnessCounted(one.count, "line", "lines")+" "+one.said)
		}
	}
	first := "changed " + self.path + ": " + strings.Join(said, ", ")
	if changedCount+added == len(afterLines) && changedCount+taken == len(beforeLines) && 1 < len(beforeLines) {
		first = fmt.Sprintf("wrote over %s: %s before, %d now, none of them the same%s", self.path, harnessCounted(len(beforeLines), "line", "lines"), len(afterLines), self.keptWords())
	} else if 1 < lastAfter {
		first += self.columnWords(after)
	}
	lines, shown := []string{first}, 0
	line := func(number int, mark string, texts [][]byte, from int) {
		lines = append(lines, fmt.Sprintf("  %d %s %s", number+1, mark, harnessNoteLine(strings.TrimSuffix(string(texts[number]), "\n"), from, settings)))
	}
	total := changedCount + added + taken
	for _, run := range runs {
		for i := 0; i < max(run.Count1, run.Count2) && shown < lineCount; i++ {
			from := 0
			if i < run.Count1 && i < run.Count2 {
				from = harnessSameStart(beforeLines[run.Start1+i], afterLines[run.Start2+i])
			}
			if i < run.Count1 {
				line(run.Start1+i, "-", beforeLines, from)
			}
			if i < run.Count2 {
				line(run.Start2+i, "+", afterLines, from)
			}
			shown += 1
		}
	}
	if shown < total {
		lines = append(lines, "  and "+harnessCounted(total-shown, "more line", "more lines"))
	}
	return append(lines, self.tableLines(settings)...)
}

// How many bytes two lines begin with that are the same.
func harnessSameStart(a []byte, b []byte) int {
	same := 0
	for same < len(a) && same < len(b) && a[same] == b[same] {
		same += 1
	}
	return same
}

// The names of a table's columns, for a line that shows rows of it.
func (self *harnessChange) columnWords(content string) string {
	if table := ToolTableOf(self.path, []byte(content)); table != nil && table.Header != "" {
		return " (columns " + HarnessSanitizeLine(table.Header) + ")"
	}
	return ""
}

// What a table that was written has that a table seldom means to have: no names over its columns, or a row of names among
// the others, its own or those of a table that it was made from.
func (self *harnessChange) tableLines(settings *HarnessNoteSettings) []string {
	if self.after == nil {
		return []string{}
	}
	table := ToolTableOf(self.path, []byte(*self.after))
	if table == nil {
		return []string{}
	}
	lines := []string{}
	if table.Headless && 0 < len(table.Rows) {
		lines = append(lines, "  its first row isn't a header: "+harnessNoteLine(strings.Join(table.Rows[0], ","), 0, settings))
	}
	for i, row := range table.Rows {
		// a table without names has nothing but those of the tables before it to know one by
		isNames := slices.Contains(table.Repeated, i) || table.Header == "" && 0 < i && slices.ContainsFunc(row, func(cell string) bool {
			return cell != "" && slices.ContainsFunc(self.columns, func(column string) bool { return strings.EqualFold(column, cell) })
		})
		if isNames {
			lines = append(lines, fmt.Sprintf("  line %d holds a header's words, not a row's: %s", table.Lines[i], harnessNoteLine(strings.Join(row, ","), 0, settings)))
			break
		}
	}
	return lines
}

// A line of a file as it is shown: cut to its bound, and from where it differs on where that is far in it.
func harnessNoteLine(line string, from int, settings *HarnessNoteSettings) string {
	start := ""
	if length := settings.LineLength; length < len(line) && length/2 < from {
		cut := from - length/4
		for 0 < cut && !utf8.RuneStart(line[cut]) {
			cut -= 1
		}
		start, line = "…", line[cut:]
	}
	line = HarnessSanitizeLine(line)
	if utf8.RuneCountInString(line) <= settings.LineLength {
		return start + line
	}
	return start + string([]rune(line)[:settings.LineLength]) + "…"
}

// Names in a list, the first ones and how many more there are.
func harnessNoteNames(names []string, settings *HarnessNoteSettings) string {
	shown := []string{}
	for _, name := range names[:min(len(names), settings.NameCount)] {
		shown = append(shown, HarnessSanitizeLine(name))
	}
	text := strings.Join(shown, ", ")
	if more := len(names) - len(shown); 0 < more {
		text += " and " + strconv.Itoa(more) + " more"
	}
	return text
}

// A path as a word of a command.
func harnessNoteWord(name string) string {
	if strings.ContainsAny(name, " '\"\\$&;()<>|*?[]#~!`{}") {
		return "'" + strings.ReplaceAll(name, "'", `'\''`) + "'"
	}
	return name
}

// Text of a file for a change, nil for one that is larger than what is compared.
func (self *HarnessNoteSettings) text(content []byte) *string {
	if self.ContentByteCount < int64(len(content)) {
		return nil
	}
	text := string(bytes.Clone(content))
	return &text
}
