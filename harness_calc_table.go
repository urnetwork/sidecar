//go:build !ios_extension && !sidecar_http

// A table that ur calc made and the file that it is for (DESIGN-COMPUTE §31.5, §36.10). A small model reckons the right table,
// sees it on its screen, and then writes something else into the file. So the call that writes this very table is given twice:
//
//	answer  at the end of the answer that showed a table which stands in no file, once for each table: the same call with > and
//	        the file behind it. Where no file is known, how it is written, once a run
//	end     before the run ends, where the file isn't there, is empty, or holds the rows that the table was made of, as work;
//	        and where it has the table's rows with other values, to be weighed against the person's words
//
// Which file that is comes from the record and is never a guess: a .csv that the person's words name, or else one that a call
// of the run was to write. A name without a folder stands beside the table's source, unless their words name another folder
// there. A file that stood there before the run, one that was read, moved or deleted, and one that was looked for in vain
// before anything was reckoned are no such file, nor is one of the run's own that is right as it is: the call would write it
// over. Two that fit are none.
//
// The call has the words that the script itself has, so nothing in it comes from what the script read. Nothing of a file's
// text is said.

package sidecar

import (
	"context"
	"fmt"
	"math/big"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// A table that ur calc wrote to its standard output, as calc.Printed has it: who runs it hears of it.
type HarnessScriptTable struct {
	// Its call's words, each file by its whole name, nil where they can't be given one by one.
	Words   []string
	Files   []string
	IsPiped bool
	Text    string
}

// One that a script of the prompt made.
type harnessCalcTable struct {
	turn int
	// What writes it to the standard output, "" where that can't be said.
	call  string
	files []string
	text  string
	// Its call showed it or put it into a file, and no other command went on with it.
	isKept bool
}

func (self *harnessCalcTable) writes(name string) string {
	return self.call + " > " + harnessNoteWord(name)
}

func (self *harnessCalcTable) table() *ToolTable { return ToolTableOf("a.csv", []byte(self.text)) }

func (self *harnessShellSeen) noteTable(table *HarnessScriptTable) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.tables) < self.settings.SaidCount && int64(len(table.Text)) <= self.settings.ContentByteCount {
		self.tables = append(self.tables, table)
	}
}

// Remembers the script's tables, and answers how those that it showed and that stand in no file get into one.
func (self *harnessShellNoter) calcTables(ctx context.Context) []string {
	self.noteSought()
	shown := []*harnessCalcTable{}
	own, _ := self.workspace.changes(true)
	for _, one := range self.seen.tables {
		table := &harnessCalcTable{turn: self.memory.atTurn(), call: self.tableCall(one), files: slices.Clone(one.Files), text: one.Text}
		for _, read := range self.seen.reads {
			if name := self.shown(read.place); one.IsPiped && ToolTableOf(read.place.path, read.content) != nil && !slices.Contains(table.files, name) {
				table.files = append(table.files, name)
			}
		}
		isShown := strings.HasPrefix(self.stdout, one.Text) || strings.Contains(self.stdout, "\n"+one.Text)
		isSaved := slices.ContainsFunc(self.seen.saves, func(save *harnessShellSave) bool { return !save.removed && string(save.content) == one.Text })
		isDraft := slices.ContainsFunc(own, func(change *harnessChange) bool { return change.after != nil && *change.after == one.Text })
		table.isKept = isShown || isSaved || isDraft
		self.memory.madeTable(table)
		if isShown && !isSaved && !isDraft {
			shown = append(shown, table)
		}
	}
	if len(self.seen.tables) != 0 {
		self.memory.stands("calc table", self.memory.tableLeft)
	}
	if len(shown) == 0 {
		return []string{}
	}
	home := &harnessTableHome{look: self.look, places: self.places, memory: self.memory, asked: self.look.guard.call.agent.askedWhole()}
	lines := []string{}
	for _, table := range shown {
		if self.memory.isTold("calc table\x00" + table.text) {
			continue
		}
		target := home.of(ctx, table)
		switch {
		case target != nil && target.isHeld(table):
		case target != nil && target.state(table, self.memory, home.asked) < harnessTargetOther && table.call != "" && len(shown) == 1:
			lines = append(lines, "This table is in no file yet. To write it into "+harnessShownName(target.name)+": "+table.writes(target.name))
		case !self.memory.isTold("calc table"):
			lines = append(lines, "This table is in no file yet. If your person wants it in one: the same command, with > and the file's path at its end")
		}
	}
	return lines
}

// The call that writes the table to its standard output again, "" where the script's own words don't say it.
func (self *harnessShellNoter) tableCall(table *HarnessScriptTable) string {
	script := strings.TrimSpace(self.script)
	if len(table.Words) != 0 && !table.IsPiped {
		words := []string{"ur calc"}
		for _, word := range table.Words {
			isFile := slices.Contains(table.Files, word)
			if isFile && !self.look.guard.call.run.plainName(word) || !isFile && (!strings.Contains(script, word) || !harnessIsOffered(word)) {
				return ""
			}
			words = append(words, harnessNoteWord(word))
		}
		return strings.Join(words, " ")
	}
	// one pipe alone, which ends with the table
	if self.stdout != table.Text || strings.ContainsAny(script, ";&<>#`") || strings.Contains(script, "$(") || !harnessIsOffered(script) {
		return ""
	}
	return script
}

// Remembers the tables that the script looked for and that aren't there, until the first is reckoned: a name of the person's
// that stands for a source is no file to write.
func (self *harnessShellNoter) noteSought() {
	names := []string{}
	for line := range strings.Lines(self.stderr) {
		if !strings.Contains(line, "No such file or directory") && !strings.Contains(line, "there is no file ") {
			continue
		}
		for _, word := range harnessPathWords(line) {
			if word = strings.TrimRight(word, ".,;"); harnessIsCsvName(word) && !slices.ContainsFunc(self.seen.failed, func(failed *harnessShellFailed) bool { return slices.Contains(failed.names, word) }) {
				names = append(names, strings.ToLower(path.Base(word)))
			}
		}
	}
	if self.memory == nil || len(names) == 0 {
		return
	}
	self.memory.stateLock.Lock()
	defer self.memory.stateLock.Unlock()
	if len(self.memory.calcTables) != 0 {
		return
	}
	if self.memory.soughtNames == nil {
		self.memory.soughtNames = map[string]bool{}
	}
	for _, name := range names {
		self.memory.soughtNames[name] = true
	}
}

func (self *harnessRunMemory) madeTable(table *harnessCalcTable) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.calcTables = slices.DeleteFunc(self.calcTables, func(held *harnessCalcTable) bool { return held.text == table.text })
	if len(self.calcTables) < harnessOpenCount {
		self.calcTables = append(self.calcTables, table)
	}
}

func (self *harnessRunMemory) tablesMade() []*harnessCalcTable {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.calcTables)
}

// What the prompt's tables left open as the files are now, nil for nothing. See harnessOpenStanding.
func (self *harnessRunMemory) tableLeft(ctx context.Context, look *harnessOpenLook) *harnessEndFact {
	if look.look == nil || look.asked == "" {
		return nil
	}
	home, made := &harnessTableHome{look: look.look, places: look.places, memory: self, asked: look.asked}, self.tablesMade()
	kept := slices.DeleteFunc(slices.Clone(made), func(table *harnessCalcTable) bool { return !table.isKept })
	named := slices.DeleteFunc(slices.Clone(kept), func(table *harnessCalcTable) bool { return !table.isNamedBy(look.asked) })
	if len(named) == 0 {
		named = kept
	}
	if len(named) == 0 {
		return nil
	}
	table := named[len(named)-1]
	target := home.of(ctx, table)
	if target == nil || !home.look.guard.call.run.plainName(target.name) || slices.ContainsFunc(made, target.isHeld) {
		return nil
	}
	fact := &harnessEndFact{file: target.name}
	switch target.state(table, self, look.asked) {
	case harnessTargetGood:
		return nil
	case harnessTargetOther:
		fact.isWeighed = true
		fact.text = fmt.Sprintf("%s has other values than the table that ur calc made at turn %d", target.name, table.turn)
	case harnessTargetAbsent:
		fact.text = fmt.Sprintf("%s isn't there. ur calc made a table at turn %d", target.name, table.turn)
	case harnessTargetEmpty:
		fact.text = fmt.Sprintf("%s is empty. ur calc made a table at turn %d", target.name, table.turn)
	default:
		fact.text = fmt.Sprintf("%s holds rows that were read, and not the table that ur calc made at turn %d", target.name, table.turn)
	}
	if table.call == "" || len(named) != 1 && !table.isNamedBy(look.asked) {
		// which of them it is to be, or how it is made, isn't known here
		return fact
	}
	if fact.isWeighed {
		fact.text += ". If that table is the one they want"
	} else {
		fact.text += ". To write that table there"
	}
	fact.call = table.writes(target.name)
	return fact
}

// Whether a call of facts writes this file whole.
func harnessIsWrittenAnew(facts []*harnessEndFact, name string) bool {
	return name != "" && slices.ContainsFunc(facts, func(fact *harnessEndFact) bool { return fact.file == name && fact.call != "" })
}

// Whether a text names all columns of the table.
func (self *harnessCalcTable) isNamedBy(asked string) bool {
	table := self.table()
	return table != nil && len(table.Columns) != 0 && !slices.ContainsFunc(table.Columns, func(column string) bool { return !harnessNamesWord(asked, column) })
}

func harnessNamesWord(text string, word string) bool {
	return harnessNamesPart(strings.ToLower(text), []string{strings.ToLower(word)}, 0, true)
}

// Where a table goes.
type harnessTableHome struct {
	look   *harnessQuietLook
	places *EvsPlaces
	memory *harnessRunMemory
	// The person's words.
	asked string
}

// The file that a table is for, by its whole name, and what it holds, nil where it isn't there.
type harnessTableTarget struct {
	name    string
	content *string
}

// How a target stands to a table.
type harnessTargetState int

const (
	harnessTargetAbsent harnessTargetState = iota
	harnessTargetEmpty
	// It holds the rows that the table was made of.
	harnessTargetRows
	// The table's rows with other values.
	harnessTargetOther
	harnessTargetGood
)

// The one file that a table is for, nil for none that is known.
func (self *harnessTableHome) of(ctx context.Context, table *harnessCalcTable) *harnessTableTarget {
	names := harnessCsvNames(self.asked)
	if len(names) == 0 {
		names = self.memory.csvsTried()
	}
	targets := []*harnessTableTarget{}
	for _, name := range names {
		target := self.at(ctx, name, table.files)
		if target == nil || slices.ContainsFunc(self.memory.tablesMade(), func(other *harnessCalcTable) bool { return other.text != table.text && target.isHeld(other) }) {
			// not one to write, or it has another table of the run
			continue
		}
		targets = append(targets, target)
	}
	if len(targets) != 1 {
		return nil
	}
	return targets[0]
}

// The file that a name of the person's means as one to write, nil where it isn't one or where it is to stand isn't known.
// sources are the files that what goes into it comes from.
func (self *harnessTableHome) at(ctx context.Context, name string, sources []string) *harnessTableTarget {
	isOne := func(whole string) bool {
		return strings.EqualFold(whole, name) || strings.HasSuffix(strings.ToLower(whole), "/"+strings.ToLower(name))
	}
	if self.memory == nil || slices.ContainsFunc(sources, isOne) || slices.ContainsFunc(self.memory.tablesRead(), func(table *harnessRememberedTable) bool { return isOne(table.name) }) {
		return nil
	}
	made, isOther := []string{}, false
	func() {
		self.memory.stateLock.Lock()
		defer self.memory.stateLock.Unlock()
		isOther = self.memory.soughtNames[strings.ToLower(path.Base(name))]
		for _, file := range self.memory.files {
			switch {
			case !isEvsPlaceText(file.name) || !isOne(file.name) && !(file.origin != "" && isOne(file.origin)):
			case file.isMade && !file.isGone:
				made = append(made, file.name)
			case file.isMade && file.movedTo == "":
				// it made it and took it away
			default:
				isOther = true
			}
		}
	}()
	if isOther || 1 < len(made) {
		return nil
	}
	if len(made) == 1 {
		target := &harnessTableTarget{name: made[0]}
		place, err := self.places.Place("", target.name)
		if err != nil || place.Path == "" || place.Ref != "" {
			return nil
		}
		read := self.look.readOwn(ctx, harnessShellPlace{repoId: place.RepoId, path: place.Path}, 0, true)
		if read == nil || !utf8.Valid(read.content) {
			return nil
		}
		text := string(read.content)
		target.content = &text
		return target
	}
	folder := self.folderOf(ctx, name, sources)
	if folder == "" {
		return nil
	}
	target := &harnessTableTarget{name: path.Join(folder, path.Base(name))}
	place, err := self.places.Place("", folder)
	if err != nil || place.Ref != "" {
		return nil
	}
	held := self.look.names(ctx, harnessShellPlace{repoId: place.RepoId, path: place.Path})
	if held == nil || slices.ContainsFunc(held, func(one string) bool { return strings.EqualFold(strings.TrimSuffix(one, "/"), path.Base(name)) }) {
		// it stood there before, or that isn't known
		return nil
	}
	return target
}

// The folder that a new file of this name is for, "" for none that is known.
func (self *harnessTableHome) folderOf(ctx context.Context, name string, sources []string) string {
	if isEvsPlaceText(name) {
		place, err := self.places.Place("", name)
		if err != nil || place.Path == "" || place.Ref != "" {
			return ""
		}
		return path.Dir(self.places.Path(place.RepoId, place.Path))
	}
	folder := ""
	for _, source := range sources {
		if !isEvsPlaceText(source) || folder != "" && folder != path.Dir(source) {
			return ""
		}
		folder = path.Dir(source)
	}
	if below := path.Dir(name); folder == "" || below != "." && !strings.HasSuffix(strings.ToLower(folder), "/"+strings.ToLower(below)) {
		return ""
	}
	// a folder beside those that lead there, which their words name
	for _, word := range strings.Fields(self.asked) {
		if word = strings.Trim(word, "\"'`,;:()<>?!."); (isEvsPlaceText(word) || strings.HasSuffix(word, "/")) && !strings.HasSuffix(folder+"/", "/"+strings.Trim(word, "/")+"/") &&
			!harnessIsWithin(folder, strings.TrimSuffix(word, "/")) && !harnessIsWithin(word, folder) {
			return ""
		}
	}
	for at := folder; at != evsPlaceRoot && at != "/" && at != "."; at = path.Dir(at) {
		place, err := self.places.Place("", at)
		if err != nil || place.Ref != "" {
			return ""
		}
		names := self.look.names(ctx, harnessShellPlace{repoId: place.RepoId, path: place.Path})
		if names == nil {
			return ""
		}
		for _, one := range names {
			if one, isFolder := strings.CutSuffix(one, "/"); isFolder && !harnessIsWithin(folder, path.Join(at, one)) && harnessNamesWord(self.asked, one) {
				return ""
			}
		}
	}
	return folder
}

// The .csv files of the network that calls of the run wrote or were to write.
func (self *harnessRunMemory) csvsTried() []string {
	names := []string{}
	if self == nil {
		return names
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	add := func(name string) {
		if isEvsPlaceText(name) && harnessIsCsvName(name) && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	for _, file := range self.files {
		if file.isMade && !file.isGone {
			add(file.name)
		}
	}
	for _, change := range self.open {
		if change.how == harnessOpenRedirect && !change.isRefused {
			add(change.file)
		}
	}
	return names
}

// ur calc writes its tables with commas, so that they go into no other kind.
func harnessIsCsvName(name string) bool {
	return strings.EqualFold(path.Ext(name), ".csv") && len(path.Base(name)) != len(".csv")
}

// The names of .csv files in the person's words, each once.
func harnessCsvNames(asked string) []string {
	names := []string{}
	add := func(name string) {
		if name = strings.TrimPrefix(strings.TrimSpace(name), "./"); harnessIsCsvName(name) && HarnessSanitizeLine(name) == name && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	rest := harnessQuotedNamePattern().ReplaceAllStringFunc(asked, func(quoted string) string {
		_, first := utf8.DecodeRuneInString(quoted)
		_, last := utf8.DecodeLastRuneInString(quoted)
		if inner := quoted[first : len(quoted)-last]; harnessIsCsvName(inner) {
			add(inner)
			return " "
		}
		return quoted
	})
	for _, word := range strings.FieldsFunc(rest, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune("\"'`“”„‘’«»,;()[]<>", r)
	}) {
		add(strings.TrimRight(word, ".:!?"))
	}
	return names
}

// A name between quotation marks, which may have spaces in it.
var harnessQuotedNamePattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile("\"[^\"\\n]{1,120}\"|“[^”\\n]{1,120}”|„[^“”\\n]{1,120}[“”]|«[^»\\n]{1,120}»|`[^`\\n]{1,120}`|'[^'\\n ][^'\\n]{0,118}'")
})

// Whether the file has every row of the table, whatever stands around their values and over them.
func (self *harnessTableTarget) isHeld(table *harnessCalcTable) bool {
	if self.content == nil {
		return false
	}
	if *self.content == table.text {
		return true
	}
	made, held := table.table(), ToolTableOf(self.name, []byte(*self.content))
	if made == nil || held == nil || len(made.Rows) == 0 {
		return false
	}
	return !slices.ContainsFunc(made.Rows, func(row []string) bool {
		return !slices.ContainsFunc(held.Rows, func(other []string) bool {
			return !slices.ContainsFunc(row, func(cell string) bool {
				return !slices.ContainsFunc(other, func(one string) bool { return harnessIsSameValue(cell, one) })
			})
		})
	})
}

// Two cells that are one text or one number.
func harnessIsSameValue(a string, b string) bool {
	if a == b {
		return true
	}
	isPlain := func(text string) bool {
		return len(text) < harnessOfferedCharCount && strings.Trim(text, "-0123456789.") == ""
	}
	if !isPlain(a) || !isPlain(b) {
		return false
	}
	x, isNumber := new(big.Rat).SetString(a)
	y, isOther := new(big.Rat).SetString(b)
	return isNumber && isOther && x.Cmp(y) == 0
}

// How the file stands to a table that it doesn't have. It holds the rows that the table was made of where at least half of its
// rows are some that were read, and either one of them is a header or it lacks a column of the table that the person named:
// rows of a source may be just what they want.
func (self *harnessTableTarget) state(table *harnessCalcTable, memory *harnessRunMemory, asked string) harnessTargetState {
	switch {
	case self.content == nil:
		return harnessTargetAbsent
	case strings.TrimSpace(*self.content) == "":
		return harnessTargetEmpty
	}
	made, held := table.table(), ToolTableOf(self.name, []byte(*self.content))
	if made == nil || held == nil || len(held.Rows) == 0 {
		return harnessTargetGood
	}
	sources, count := memory.tablesRead(), 0
	for _, row := range held.Rows {
		if slices.ContainsFunc(sources, func(source *harnessRememberedTable) bool {
			return slices.ContainsFunc(source.rows, func(one []string) bool { return slices.Equal(one, row) })
		}) {
			count += 1
		}
	}
	if len(held.Rows) <= 2*count {
		flaw := (&harnessChange{path: self.name, after: self.content, sources: sources}).tableFlaw()
		lacks := slices.ContainsFunc(made.Columns, func(column string) bool {
			return !slices.ContainsFunc(held.Columns, func(other string) bool { return strings.EqualFold(column, other) })
		})
		if flaw != nil && 0 <= flaw.named || lacks && table.isNamedBy(asked) {
			return harnessTargetRows
		}
		return harnessTargetGood
	}
	// the same rows by their first cell, one for one
	if len(made.Rows) == len(held.Rows) && len(made.Columns) == len(held.Rows[0]) && !slices.ContainsFunc(made.Rows, func(row []string) bool {
		return !slices.ContainsFunc(held.Rows, func(other []string) bool {
			return len(row) != 0 && len(other) != 0 && harnessIsSameValue(row[0], other[0])
		})
	}) {
		return harnessTargetOther
	}
	return harnessTargetGood
}
