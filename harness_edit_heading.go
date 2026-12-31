//go:build !ios_extension && !sidecar_http

// The line that gives a file its form, a heading or a table's head row, stays where an entry was given in its place
// (DESIGN-COMPUTE §31.5; CO-292). A model that means "put this below" gives the heading as oldText and the entry as newText.
// The whole change is looked at before anything of it is written.
//
//	the line  a heading with its own marks in a .md or .markdown file, the head row of a table in one, and that of a .csv or
//	          .tsv file, as their content tells them
//	entry     an item of a list, a row, or more lines than one. edit adds it below the line and says so, with the call that takes
//	          the line out all the same
//	plain     one plain line may be a new name for the heading, and a row that doesn't tell what it is may be a new head row:
//	          nothing is written, and both calls are given
//	script    what a command of ur_bash would save so isn't saved, and the call that adds is given: a script gets what it asked
//	          for or a refusal, and never something near it
//	as asked  an oldText that has the line beside it too, a newText that is empty, has a heading or begins with the heading's own
//	          words, a line that this run wrote, a patch, and any change of a program that the person approved

package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// How long a line, and how many of them, a call that is offered may have.
const (
	harnessEditCallCharCount = 160
	harnessEditCallLineCount = 6
)

// What a script's save is refused with, beside the text that says why.
const scriptHeadingChange = "it wasn't changed"

// What a text in the place of such a line is.
type harnessFormChange int

const (
	harnessFormAsAsked harnessFormChange = iota
	harnessFormEntry
	harnessFormUntold
)

// The heading or the head row that a text is.
type harnessFormLine struct {
	layout *harnessEditLayout
	name   string
	at     int
	// "heading" or "head row".
	what string
}

func (self *harnessFormLine) line() string { return self.layout.lines[self.at] }

// The line of content that text is alone, nil for any other text and for a line that stands there more than once.
func harnessFormLineOf(name string, content string, text string) *harnessFormLine {
	text = strings.TrimSpace(text)
	if text == "" || strings.Contains(text, "\n") {
		return nil
	}
	form := &harnessFormLine{layout: newHarnessEditLayout(name, content), name: name, at: -1}
	for i, line := range form.layout.lines {
		if strings.TrimSpace(line) != text {
			continue
		}
		if form.at != -1 {
			return nil
		}
		form.at = i
	}
	if form.at == -1 {
		return nil
	}
	switch strings.ToLower(path.Ext(name)) {
	case ".md", ".markdown":
		switch {
		case form.layout.plains[form.at]:
			return nil
		case harnessHeadingLine.MatchString(form.line()):
			form.what = "heading"
			return form
		case form.layout.isTableHead(form.at):
			form.what = "head row"
			return form
		}
	case ".csv", ".tsv", ".tab":
		if table := ToolTableOf(name, []byte(content)); form.at == 0 && table != nil && table.Header != "" {
			form.what = "head row"
			return form
		}
	}
	return nil
}

// What newText is in the line's place.
func (self *harnessFormLine) changedTo(newText string) harnessFormChange {
	newText = strings.Trim(harnessEditLineEnds(newText), "\n")
	if strings.TrimSpace(newText) == "" {
		return harnessFormAsAsked
	}
	if self.what == "heading" {
		return self.headingTo(newText)
	}
	return self.headRowTo(newText)
}

func (self *harnessFormLine) headingTo(newText string) harnessFormChange {
	layout, lineCount := newHarnessEditLayout(self.name, newText), 0
	for i := range layout.lines {
		if layout.isHeading(i) {
			return harnessFormAsAsked
		}
		if !layout.isBlank(i) {
			lineCount += 1
		}
	}
	words := func(line string) string { return strings.ToLower(strings.Trim(line, "#*_ \t")) }
	first := strings.TrimSpace(layout.lines[0])
	if harnessItemOf(first) != nil || strings.HasPrefix(first, "|") {
		return harnessFormEntry
	}
	if own := words(self.line()); own != "" {
		if rest, isOwn := strings.CutPrefix(words(first), own); isOwn && (rest == "" || harnessHoldsWords(words(first), own)) {
			return harnessFormAsAsked
		}
	}
	if 1 < lineCount {
		return harnessFormEntry
	}
	return harnessFormUntold
}

// A row that names the columns is a new head row, and so is one that has a name of the old one.
func (self *harnessFormLine) headRowTo(newText string) harnessFormChange {
	lines := strings.Split(newText, "\n")
	rest := self.layout.lines[self.at+1:]
	var held []string
	var rows [][]string
	if self.at == 0 && !self.layout.isText {
		table := ToolTableOf(self.name, []byte(self.layout.content))
		held = table.Columns
		now := ToolTableOf(self.name, []byte(newText+"\n"+strings.Join(rest, "\n")))
		if now == nil {
			return harnessFormUntold
		}
		if rows = now.Rows; now.Header != "" {
			rows = slices.Insert(slices.Clone(rows), 0, now.Columns)
		}
	} else {
		if slices.ContainsFunc(lines, harnessTableRule.MatchString) || !strings.Contains(lines[0], "|") {
			return harnessFormAsAsked
		}
		held = harnessRowCells(self.line())
		for _, line := range append(slices.Clone(lines), rest[1:]...) {
			if !strings.Contains(line, "|") {
				break
			}
			rows = append(rows, harnessRowCells(line))
		}
	}
	if slices.ContainsFunc(rows[0], func(cell string) bool {
		return cell != "" && slices.ContainsFunc(held, func(name string) bool { return strings.EqualFold(cell, name) })
	}) {
		return harnessFormAsAsked
	}
	if slices.ContainsFunc(rows[0], func(cell string) bool { return cell != "" && toolTableNothing[strings.ToLower(cell)] }) {
		// no column is called so
		return harnessFormEntry
	}
	switch named, told := ToolTableHasHeader(rows); {
	case named:
		return harnessFormAsAsked
	case told:
		return harnessFormEntry
	}
	return harnessFormUntold
}

// The cells of a row between its lines.
func harnessRowCells(line string) []string {
	cells := strings.Split(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(line), "|"), "|"), "|")
	for i := range cells {
		cells[i] = strings.TrimSpace(cells[i])
	}
	return cells
}

// The first line below this one that isn't blank, nor the line of dashes under a table's head, with all from this one on up to
// it. false for none.
func (self *harnessFormLine) withNext() (whole string, next string, ok bool) {
	for i := self.at + 1; i < len(self.layout.lines); i += 1 {
		if !self.layout.isBlank(i) && !(i == self.at+1 && self.layout.isTableHead(self.at)) {
			return strings.Join(self.layout.lines[self.at:i+1], "\n"), self.layout.lines[i], true
		}
	}
	return "", "", false
}

// The arguments of an edit as a call that is offered, "" where a text of it is long or can't be shown as it is.
func harnessEditCall(file string, edit *harnessEditReplacement) string {
	for _, text := range []string{edit.OldText, edit.NewText, edit.After, file} {
		lines := strings.Split(text, "\n")
		if harnessEditCallLineCount < len(lines) || slices.ContainsFunc(lines, func(line string) bool {
			// a tab is written as \t
			line = strings.ReplaceAll(line, "\t", " ")
			return harnessEditCallCharCount < utf8.RuneCountInString(line) || HarnessSanitizeLine(line) != line
		}) {
			return ""
		}
	}
	arguments, err := harnessToolReadingJson(struct {
		Path  string                    `json:"path"`
		Edits []*harnessEditReplacement `json:"edits"`
	}{Path: file, Edits: []*harnessEditReplacement{edit}})
	if err != nil {
		return ""
	}
	return string(arguments)
}

// The call that has newText in the line's place all the same, with the line beside it in both texts, "" for none that can be
// offered.
func (self *harnessFormLine) replacing(file string, newText string) string {
	whole, next, ok := self.withNext()
	if !ok || strings.Count(self.layout.content, whole) != 1 {
		return ""
	}
	return harnessEditCall(file, &harnessEditReplacement{OldText: whole, NewText: strings.TrimSuffix(newText, "\n") + "\n" + next})
}

// The call that adds newText below the line.
func (self *harnessFormLine) adding(file string, newText string) string {
	return harnessEditCall(file, &harnessEditReplacement{After: strings.TrimSpace(self.line()), NewText: newText})
}

// Why an edit with one plain line for this one changes nothing.
func (self *harnessFormLine) untold(file string, newText string, label func(field string) string) *harnessEditReason {
	reason := &harnessEditReason{from: self.at + 1}
	other, isNew := "", "To have it as the new head row, have the row below in both texts as well"
	if self.what == "heading" {
		line := strings.TrimSpace(self.line())
		mark := line[:len(line)-len(strings.TrimLeft(line, "#"))] + " "
		isNew = "To give the heading a new name, begin newText with its mark, " + strconv.Quote(mark)
		other = harnessEditCall(file, &harnessEditReplacement{OldText: line, NewText: mark + strings.TrimSpace(newText)})
	} else {
		other = self.replacing(file, newText)
	}
	reason.text = fmt.Sprintf("%s is the %s alone, and newText may be a new one or a line to add. %s. To add it below, give after in place of oldText",
		label("oldText"), self.what, isNew)
	if add := self.adding(file, newText); add != "" && other != "" {
		reason.lines = []string{other, add}
	}
	return reason
}

// What the answer to an edit says beside the lines that changed. A nil one says nothing.
type harnessEditSaid struct {
	// Each added line is shown with the lines beside it.
	isAround bool
	kept     []*harnessKeptForm
}

// A heading or head row that an edit kept.
type harnessKeptForm struct {
	// "heading" or "head row", and "edits[1]" where there are more edits than one.
	what, edit string
	// The call that takes it out all the same, "" for none that can be shown.
	call string
}

// Behind the count of the lines that changed, or behind another first line.
func (self *harnessEditSaid) behind(first string, isCounted bool) string {
	if self == nil {
		return first
	}
	for i, kept := range self.kept {
		none := "newText has none"
		if kept.what != "heading" {
			none = "newText is no other one"
		}
		switch {
		case kept.edit != "":
			first += fmt.Sprintf(". The lines of %s are below the %s, which stays: its oldText was the %s alone, and its %s", kept.edit, kept.what, kept.what, none)
		case isCounted && i == 0:
			first += fmt.Sprintf(" below its %s, which stays. Your oldText was the %s alone, and %s", kept.what, kept.what, none)
		default:
			first += fmt.Sprintf(". The new lines are below its %s, which stays. Your oldText was the %s alone, and %s", kept.what, kept.what, none)
		}
	}
	return first
}

// The lines beside each run of added lines, by the pairs that it begins and ends with: the nearest that aren't blank, -1 for none
// and for one that is shown already.
func (self *harnessEditSaid) linesAround(pairs []*harnessChangedPair, lines [][]byte) map[*harnessChangedPair][2]int {
	around := map[*harnessChangedPair][2]int{}
	if self == nil || !self.isAround {
		return around
	}
	isShown := map[int]bool{-1: true}
	for _, pair := range pairs {
		isShown[pair.after] = true
	}
	next := func(at int, step int) int {
		for at += step; 0 <= at && at < len(lines); at += step {
			if len(bytes.TrimSpace(lines[at])) != 0 {
				if isShown[at] {
					return -1
				}
				isShown[at] = true
				return at
			}
		}
		return -1
	}
	for _, pair := range pairs {
		if pair.before == -1 {
			around[pair] = [2]int{next(pair.after, -1), next(pair.after, 1)}
		}
	}
	return around
}

// text with what stands at the end of the answer: how to do as asked all the same.
func (self *harnessEditSaid) after(text string, check func(text string) string) string {
	if self == nil {
		return text
	}
	for _, kept := range self.kept {
		if text += "\nTo take the " + kept.what + " out all the same"; kept.call != "" && check(kept.call) == kept.call {
			text += ": " + kept.call
		} else {
			text += ", have the line below it in oldText and in newText too"
		}
	}
	return text
}

// The same for a file that others wrote, whose lines don't stand outside their marks.
func (self *harnessEditSaid) outside() *harnessEditSaid {
	if self == nil {
		return nil
	}
	said := &harnessEditSaid{}
	for _, kept := range self.kept {
		said.kept = append(said.kept, &harnessKeptForm{what: kept.what, edit: kept.edit})
	}
	return said
}

// The edits as they are made to content: an entry in the place of a heading or of a head row is added below it. refusal is why
// nothing is.
func (self *harnessEditArgs) keeping(content string, name string) (edits []*harnessEditReplacement, said *harnessEditSaid, refusal error) {
	said, reasons := &harnessEditSaid{}, []*harnessEditReason{}
	for i, edit := range self.Edits {
		label, which := func(field string) string { return field }, ""
		if 1 < len(self.Edits) {
			which = fmt.Sprintf("edits[%d]", i)
			label = func(field string) string { return which + "." + field }
		}
		form := (*harnessFormLine)(nil)
		if !self.patch && !edit.isAdding() {
			form = harnessFormLineOf(name, content, harnessEditLineEnds(edit.OldText))
		}
		change := harnessFormAsAsked
		if form != nil && !self.agent.ownsLine(name, form.line()) {
			change = form.changedTo(edit.NewText)
		}
		switch change {
		case harnessFormEntry:
			edit = &harnessEditReplacement{After: form.line(), NewText: strings.TrimLeft(harnessEditLineEnds(edit.NewText), "\n")}
			said.kept = append(said.kept, &harnessKeptForm{what: form.what, edit: which})
		case harnessFormUntold:
			reasons = append(reasons, form.untold(self.Path, strings.Trim(harnessEditLineEnds(edit.NewText), "\n"), label))
		}
		said.isAround = said.isAround || edit.isAdding()
		edits = append(edits, edit)
	}
	if len(reasons) != 0 {
		return nil, nil, &harnessEditRefusal{reasons: reasons}
	}
	return edits, said, nil
}

// Fills in the calls that take out what was kept, over the text as it is now. Each has the first of the new lines beside the one
// that goes, so that it changes nothing the second time.
func (self *harnessEditSaid) offer(file string, name string, edits []*harnessEditReplacement, now string) {
	at := 0
	for i, edit := range edits {
		if at == len(self.kept) || !edit.isAdding() || 1 < len(edits) && self.kept[at].edit != fmt.Sprintf("edits[%d]", i) {
			continue
		}
		kept := self.kept[at]
		at += 1
		if form := harnessFormLineOf(name, now, edit.After); form != nil {
			if whole, next, ok := form.withNext(); ok && strings.Count(now, whole) == 1 {
				kept.call = harnessEditCall(file, &harnessEditReplacement{OldText: whole, NewText: next})
			}
		}
	}
}

// Whether a line of the file name is the run's own, or the agent does as asked in any case.
func (self *harnessAgent) ownsLine(name string, line string) bool {
	if self == nil {
		return false
	}
	if self.template != nil {
		return true
	}
	if self.run == nil {
		return false
	}
	file := self.runMemory(self.run.runId).file(name)
	return file != nil && (file.isMade || file.before != nil && !slices.Contains(harnessTextLines(harnessEditLineEnds(*file.before)), line))
}

// Why a script's save isn't made that puts something else in the place of a heading or of a head row, nil for one that is.
func (self *harnessAgent) headingSave(ctx context.Context, look *harnessQuietLook, seen *harnessShellSeen, params *ScriptSaveParams) *ScriptRefusal {
	places, settings := harnessPlacesOf(ctx, self.harness.network, self.harness.clock.Now()), DefaultHarnessNoteSettings()
	for _, change := range params.Changes {
		if change.Remove || change.Folder || change.BaseVersion == 0 || settings.ContentByteCount < int64(len(change.Content)) || !utf8.Valid(change.Content) {
			continue
		}
		place := harnessShellPlace{repoId: params.RepoId, path: change.Path}
		name := places.File(EvsPlace{RepoId: params.RepoId, Path: change.Path})
		switch strings.ToLower(path.Ext(name)) {
		case ".md", ".markdown", ".csv", ".tsv", ".tab":
		default:
			continue
		}
		// the version that the script had, whose text the run may be shown
		read := look.read(ctx, place, 0)
		if read == nil || read.version.Version != change.BaseVersion || !utf8.Valid(read.content) || seen.isOwnOrMoved(place, name) {
			continue
		}
		form, now := harnessFormReplaced(name, harnessEditLineEnds(string(read.content)), harnessEditLineEnds(string(change.Content)))
		if form == nil || self.ownsLine(name, form.line()) {
			continue
		}
		if form.changedTo(now) == harnessFormAsAsked {
			continue
		}
		text := form.scriptText(name, now, self.holdsTool("edit"), settings)
		if others := len(params.Changes) - 1; 0 < others {
			text += "\n" + harnessCounted(others, "other change was", "other changes were") + " to be saved with it, and that wasn't done either"
		}
		seen.noteSaid(text)
		return &ScriptRefusal{Kind: ScriptDenied, Path: change.Path, Text: scriptHeadingChange}
	}
	return nil
}

// The heading or head row that a change puts other lines in the place of, and nothing else, with those lines. nil for none.
func harnessFormReplaced(name string, before string, after string) (form *harnessFormLine, now string) {
	held, lines := harnessTextLines(before), harnessTextLines(after)
	first, last := 0, 0
	for first < len(held) && first < len(lines) && held[first] == lines[first] {
		first += 1
	}
	for last < len(held)-first && last < len(lines)-first && held[len(held)-1-last] == lines[len(lines)-1-last] {
		last += 1
	}
	if len(held)-first-last != 1 || len(lines)-first-last < 1 {
		return nil, ""
	}
	if form = harnessFormLineOf(name, before, held[first]); form == nil || form.at != first {
		return nil, ""
	}
	return form, strings.Join(lines[first:len(lines)-last], "\n")
}

// What the agent is told of a script that would have done so. The call that adds comes last, since the last is the one that is
// made.
func (self *harnessFormLine) scriptText(name string, now string, canEdit bool, settings *HarnessNoteSettings) string {
	quote := func(line string) string { return strconv.Quote(harnessNoteLine(strings.TrimSpace(line), 0, settings)) }
	first, _, _ := strings.Cut(now, "\n")
	text := fmt.Sprintf("%s wasn't changed: line %d, its %s %s, would be gone, and %s would stand in its place",
		HarnessSanitizeLine(name), self.at+1, self.what, quote(self.line()), quote(first))
	replace, add := self.replacing(name, now), self.adding(name, now)
	if !canEdit || replace == "" || add == "" {
		return text + fmt.Sprintf("\nTo take the %s out all the same, have the script change the line below it with it. "+
			"To keep it and add a line below, add in sed with a, and not with c or s", self.what)
	}
	return text + "\nTo take the " + self.what + " out all the same, call edit with " + replace + "\nTo keep it and add below it, call edit with " + add
}

// Whether the agent can call a tool itself.
func (self *harnessAgent) holdsTool(name string) bool {
	self.stateLock.Lock()
	toolSet := self.toolSet
	self.stateLock.Unlock()
	if toolSet == nil {
		return false
	}
	_, _, ok := toolSet.tool(name)
	return ok
}
