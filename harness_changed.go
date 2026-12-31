//go:build !ios_extension && !sidecar_http

// What a call changed, said in one form by every tool that changes files (DESIGN-COMPUTE §31.5; CO-267, CO-269, CO-280):
// ur_bash (harness_shell_notes.go), edit, write, evs_write, evs_delete and git (git_changed.go). The first line counts, and
// that of a single file is its own:
//
//	changed 1 file, 1 line; new 1 file, 3 lines; moved 1 file; deleted 1 file; 2 more were read and stay as they were
//	what stood there before is kept, as of /evs/shed/list.csv: ur evs read /evs/shed/list.csv --version 3
//	changed /evs/shed/list.csv: 1 line changed (columns who,place)
//	  2 - "Oren,the mill"
//	  2 + "Oren,the barn"
//	new /evs/shed/sums.csv, 3 lines, after reading 2 files: /evs/shed/a.csv, /evs/shed/b.csv
//	moved /evs/shed/a.md to /evs/attic/a.md
//	/evs/attic now holds 2 files: a.md, b.md
//	deleted /evs/shed/old/c.md
//	the folder /evs/shed/old is gone with it
//	made the folder /evs/shed/new. It is empty: it is there for this session, and stays once a file is in it
//
// A call that was to change something and changed nothing says that first, and why (harness_change_heard.go).
//
// What is odd stands before the lines: what a table has that a table seldom means to have, and a line that has nothing left
// on it or is the same as the next one. Blank lines count only where nothing else changed. Files that were saved as they
// were come last.
//
// What a file held before is given only by a caller that may show it: harnessChange.before is nil otherwise, and the line
// says no more than what is there now. The live check of what the person hid reads each text whole, before a line is taken
// out of it or cut (§37.8).

package sidecar

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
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
	// The same where it may hold a stranger's words, to be counted and never quoted (harnessQuietLook.readOwn), and whether
	// what it holds now may hold some that stood there.
	countedBefore *string
	isCounted     bool
	// What it holds now, nil for one that is gone and for one whose content isn't known.
	after   *string
	removed bool
	// Where a file that is gone here stands now, and whether that is on no network, where the person doesn't find it.
	movedTo   string
	isOutside bool
	// The other names in the folder where it stands now. Nil where they aren't known.
	beside []string
	// What is to be said of the day in its new name, and of how the names look that were there before.
	dayNews, formNews string
	// Nothing is left in the folder that it is gone from, or that is gone too.
	isLast, isFolderGone bool
	// The caller wrote it itself in this run, and what it held was no version of the person's.
	isOwn bool
	// What the file was called before the run, where the run had moved it here. version is of that one.
	origin string
	// The files that the caller had read before it wrote this one: each by its shown name, with what is to be said of it.
	readPaths []string
	// The tables that earlier calls of the run read, said the same way, for a table that was written without a look at any.
	tables []string
	// The tables that the run read before it, the call's own first (harness_source_tables.go), and what the two that a table
	// was made from share.
	sources []*harnessRememberedTable
	shared  string
	// Whether the caller wrote a line itself, so that it needn't read it again. Nil for no line.
	isGiven func(line string) bool
	// It holds what it held.
	isSame bool
	// What was changed where it isn't what a file holds: harnessAskedFolder, harnessAskedLink, harnessAskedMode or
	// harnessAskedTime. "" for that.
	kind string
	// The mode that it was given, or where the link leads, as the line says it.
	how string
	// A folder that nothing is in, which EVS doesn't keep.
	isEmpty bool
	// What an edit's answer says beside its lines, nil for any other change (harness_edit_heading.go).
	edited *harnessEditSaid

	comparedLines *harnessCompared
}

// The change as its lines are counted, nil where they aren't known.
func (self *harnessChange) compared() *harnessCompared {
	if self.comparedLines == nil && self.before != nil && self.after != nil && utf8.ValidString(*self.before) && utf8.ValidString(*self.after) {
		self.comparedLines = harnessCompare(*self.before, *self.after)
	}
	return self.comparedLines
}

// Takes what the file held before the change, nil for what isn't known.
func (self *harnessChange) stoodAs(read *harnessShellRead, settings *HarnessShellNoteSettings, isTainted bool) {
	switch {
	case read == nil:
	case read.isCounted:
		self.countedBefore = settings.text(read.content)
	default:
		self.before = settings.text(read.content)
	}
	self.isCounted = isTainted && self.before == nil
}

// The change as it may be shown, with its texts as check gives them.
func (self *harnessChange) checked(check func(text string) string) *harnessChange {
	checked := *self
	checked.how, checked.comparedLines = HarnessSanitizeLine(self.how), nil
	checked.isSame = self.before != nil && self.after != nil && *self.before == *self.after
	checked.sources = []*harnessRememberedTable{}
	for _, source := range self.sources {
		held := *source
		held.header = check(source.header)
		checked.sources = append(checked.sources, &held)
	}
	if checked.dayNews != "" {
		checked.dayNews = HarnessSanitizeLine(check(self.dayNews))
	}
	for _, text := range []**string{&checked.before, &checked.after} {
		if *text != nil && utf8.ValidString(**text) {
			shown := check(**text)
			*text = &shown
		}
	}
	return &checked
}

// The lines of what a call changed, "" for nothing. readCount is how many more files it read, and check the live check of a
// whole text.
func harnessChangedText(changes []*harnessChange, readCount int, settings *HarnessNoteSettings, check func(text string) string) string {
	return harnessChangedTextWith(nil, changes, readCount, settings, check)
}

// As harnessChangedText, with what else is to be known of the changes right behind the line that counts them.
func harnessChangedTextWith(notes []string, changes []*harnessChange, readCount int, settings *HarnessNoteSettings, check func(text string) string) string {
	shown := []*harnessChange{}
	for _, change := range changes {
		shown = append(shown, change.checked(check))
	}
	same, sameLines := []string{}, []string{}
	changes = slices.DeleteFunc(shown, func(change *harnessChange) bool {
		if change.isSame {
			same, sameLines = append(same, change.path), change.tableLines(settings)
		}
		return change.isSame
	})
	blocks, fileCounts := [][]string{}, []int{}
	add := func(lines []string, fileCount int) {
		blocks, fileCounts = append(blocks, lines), append(fileCounts, fileCount)
	}
	groups := harnessChangeGroups(changes, settings)
	kept := harnessKeptLine(changes, 1 < len(groups))
	if 1 < len(groups) || len(groups) != 0 && len(notes) != 0 {
		head := harnessChangedCounts(changes)
		if 0 < readCount && 1 < len(groups) {
			head += "; " + strconv.Itoa(readCount) + " more " + harnessWasOrWere(readCount) + " read and " + harnessStays(readCount)
		}
		lines := append([]string{head}, notes...)
		if 1 < len(groups) && kept != "" {
			lines, kept = append(lines, kept), ""
		}
		add(lines, 0)
	}
	lineCount := max(settings.LineCount, settings.AllLineCount/max(1, len(changes)))
	folders := map[string]bool{}
	for _, change := range changes {
		if change.kind == harnessAskedFolder && !change.removed {
			// that it is new says as much
			folders[harnessShownName(change.path)+" holds nothing else"] = true
		}
	}
	groups, rest := harnessChangedRest(groups, lineCount, settings)
	for _, group := range groups {
		lines := group[0].lines(group, lineCount, settings)
		// each folder once
		arrived := harnessArrivedLines(group, settings)
		for _, change := range group {
			if change.formNews != "" {
				arrived = append(arrived, change.formNews)
			}
		}
		for _, line := range append(arrived, harnessLeftLines(group)...) {
			if !folders[line] {
				folders[line], lines = true, append(lines, line)
			}
		}
		if kept != "" {
			lines = append(lines, kept)
		}
		add(lines, len(group))
	}
	if len(rest) != 0 {
		add([]string{harnessChangedRestText(rest, settings)}, len(rest))
	}
	start := ""
	if len(changes) == 0 {
		start = "Nothing was changed: "
	}
	switch {
	case 1 < len(same):
		add([]string{start + fmt.Sprintf("%d files were saved again as they were: %s", len(same), harnessNoteNames(same, settings))}, len(same))
	case len(same) == 1:
		add(append([]string{start + harnessShownName(same[0]) + " was saved again as it was"}, sameLines...), 1)
	}
	// what else is to be known takes no file's place
	bounds := *settings
	for _, note := range notes {
		bounds.ByteCount += len(note) + 1
	}
	return harnessNoteText(blocks, fileCounts, &bounds)
}

// Of files that were changed in place, those whose lines have no room: the names say more than the lines of the first few.
func harnessChangedRest(groups [][]*harnessChange, lineCount int, settings *HarnessNoteSettings) (told [][]*harnessChange, rest []*harnessChange) {
	size := 0
	for _, group := range groups {
		for _, line := range group[0].lines(group, lineCount, settings) {
			size += len(line) + 1
		}
	}
	if size <= settings.ByteCount*3/4 {
		return groups, nil
	}
	count := 0
	for _, group := range groups {
		one := group[0]
		if isPlain := len(group) == 1 && one.kind == "" && one.stood && !one.removed && one.before != nil && one.after != nil && len(one.tableLines(settings)) == 0; isPlain {
			if count += 1; settings.LineCount < count {
				rest = append(rest, one)
				continue
			}
		}
		told = append(told, group)
	}
	if len(rest) == 1 {
		return groups, nil
	}
	return told, rest
}

// "changed 8 more files, 1 line changed in each: a.md, b.md"
func harnessChangedRestText(rest []*harnessChange, settings *HarnessNoteSettings) string {
	names, how := []string{}, ""
	for i, change := range rest {
		names = append(names, change.path)
		counted := ""
		if compared := change.compared(); compared != nil {
			counted = compared.counted()
		}
		if i == 0 {
			how = counted
		} else if how != counted {
			how = ""
		}
	}
	if how != "" {
		how = ", " + how + " in each"
	}
	return fmt.Sprintf("changed %d more files%s: %s", len(rest), how, harnessNoteNames(names, settings))
}

func harnessWasOrWere(count int) string {
	if count == 1 {
		return "was"
	}
	return "were"
}

func harnessStays(count int) string {
	if count == 1 {
		return "stays as it was"
	}
	return "stay as they were"
}

// What a file held before, where a version of it is kept: of one file its own command, of several that of the first. isHead
// is whether the line stands before those of the files.
func harnessKeptLine(changes []*harnessChange, isHead bool) string {
	kept := slices.DeleteFunc(slices.Clone(changes), func(change *harnessChange) bool {
		return change.version == 0 || change.isOwn || change.movedTo != "" && !change.isOutside
	})
	if len(kept) == 0 {
		return ""
	}
	first := kept[0]
	if first.origin != "" {
		moved := *first
		moved.path = first.origin
		first = &moved
	}
	read := fmt.Sprintf("ur evs read %s --version %d", harnessNoteWord(first.path), first.version)
	if len(kept) == 1 && !isHead {
		return fmt.Sprintf("version %d of it is kept: %s", first.version, read)
	}
	return "what stood there before is kept, as of " + harnessShownName(first.path) + ": " + read
}

// How many files a call changed and how, each with its lines where all of them are known.
func harnessChangedCounts(changes []*harnessChange) string {
	said := []string{}
	for _, one := range []struct {
		how, name, names string
		isOne            func(change *harnessChange) bool
	}{
		{how: "changed", isOne: func(change *harnessChange) bool { return change.kind == "" && !change.removed && change.stood }},
		{how: "new", isOne: func(change *harnessChange) bool { return change.kind == "" && !change.removed && !change.stood }},
		{how: "moved", isOne: func(change *harnessChange) bool { return change.kind == "" && change.removed && change.movedTo != "" }},
		{how: "deleted", isOne: func(change *harnessChange) bool { return change.kind == "" && change.removed && change.movedTo == "" }},
		{how: "made", name: "folder", names: "folders", isOne: func(change *harnessChange) bool { return change.kind == harnessAskedFolder && !change.removed }},
		{how: "moved", name: "folder", names: "folders", isOne: func(change *harnessChange) bool { return change.kind == harnessAskedFolder && change.movedTo != "" }},
		{how: "deleted", name: "folder", names: "folders", isOne: func(change *harnessChange) bool {
			return change.kind == harnessAskedFolder && change.removed && change.movedTo == ""
		}},
		{how: "made", name: "link", names: "links", isOne: func(change *harnessChange) bool { return change.kind == harnessAskedLink }},
		{how: "set the mode of", isOne: func(change *harnessChange) bool { return change.kind == harnessAskedMode }},
		{how: "set the time of", isOne: func(change *harnessChange) bool { return change.kind == harnessAskedTime }},
	} {
		count, lineCount, isCounted := 0, 0, true
		for _, change := range changes {
			if !one.isOne(change) {
				continue
			}
			count += 1
			switch compared := change.compared(); {
			case compared != nil:
				lineCount += compared.changedCount + compared.addedCount + compared.takenCount
			case !change.stood && change.after != nil && utf8.ValidString(*change.after):
				lineCount += len(harnessTextLines(*change.after))
			default:
				isCounted = false
			}
		}
		if count == 0 {
			continue
		}
		if one.name == "" {
			one.name, one.names = "file", "files"
		}
		text := one.how + " " + harnessCounted(count, one.name, one.names)
		if isCounted && 0 < lineCount {
			text += ", " + harnessCounted(lineCount, "line", "lines")
		}
		said = append(said, text)
	}
	return strings.Join(said, "; ")
}

// What a folder holds, by its names, a folder's with / at its end.
func harnessHolds(names []string) string {
	folderCount := 0
	for _, name := range names {
		if strings.HasSuffix(name, "/") {
			folderCount += 1
		}
	}
	said := []string{}
	if folderCount < len(names) {
		said = append(said, harnessCounted(len(names)-folderCount, "file", "files"))
	}
	if 0 < folderCount {
		said = append(said, harnessCounted(folderCount, "folder", "folders"))
	}
	return strings.Join(said, " and ")
}

// What the folder holds that files are new in, the names that stand beside the new one in it where they are many.
func harnessArrivedLines(group []*harnessChange, settings *HarnessNoteSettings) []string {
	change := group[0]
	if change.kind != "" || change.isOutside || change.beside == nil || change.movedTo == "" && (change.removed || change.stood && !change.isRewritten()) {
		return []string{}
	}
	names, at := slices.Clone(change.beside), ""
	for _, one := range group {
		if at = one.movedTo; at == "" {
			at = one.path
		}
		if name := path.Base(at); !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	if len(names) == len(group) {
		return []string{harnessShownName(path.Dir(at)) + " holds nothing else"}
	}
	first := harnessShownName(path.Dir(at)) + " now holds " + harnessHolds(names) + ": "
	if len(names) <= settings.NameCount || 1 < len(group) {
		return []string{first + harnessNoteNames(names, settings)}
	}
	start := min(max(0, slices.Index(names, path.Base(at))-settings.NameCount/2), len(names)-settings.NameCount)
	near := harnessNoteNames(names[start:start+settings.NameCount], settings)
	if 0 < start {
		near = "…, " + near
	}
	if start+settings.NameCount < len(names) {
		near += ", …"
	}
	return []string{first + near}
}

func harnessLeftLines(group []*harnessChange) []string {
	folder := harnessShownName(path.Dir(group[0].path))
	switch {
	case group[0].kind != "":
	case slices.ContainsFunc(group, func(change *harnessChange) bool { return change.isFolderGone }):
		if len(group) == 1 {
			return []string{"the folder " + folder + " is gone with it"}
		}
		return []string{"the folder " + folder + " is gone with them"}
	case slices.ContainsFunc(group, func(change *harnessChange) bool { return change.isLast }):
		return []string{"nothing is left in " + folder}
	}
	return []string{}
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
		case change.kind == harnessAskedFolder && change.movedTo == "":
			return change.kind + map[bool]string{true: "\x00gone", false: "\x00made"}[change.removed]
		case change.kind == harnessAskedMode || change.kind == harnessAskedTime:
			return change.kind + "\x00" + change.how
		case change.kind != "":
			return ""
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
		if at != "" && (settings.LineCount < keyCounts[at] || change.kind != "" && 1 < keyCounts[at]) {
			keyGroups[at] = len(groups)
		}
		groups = append(groups, []*harnessChange{change})
	}
	return groups
}

// The line of what was changed beside what files hold.
func (self *harnessChange) kindLine(group []*harnessChange, settings *HarnessNoteSettings) string {
	names, empty := []string{}, []string{}
	for _, change := range group {
		if names = append(names, change.path); change.isEmpty {
			empty = append(empty, change.path)
		}
	}
	what, folder, file := harnessNoteNames(names, settings), "the folder ", ""
	if 1 < len(group) {
		folder, file = harnessCounted(len(group), "folder", "folders")+": ", harnessCounted(len(group), "file", "files")+": "
	}
	switch self.kind {
	case harnessAskedFolder:
		switch {
		case self.movedTo != "":
			return "moved the folder " + harnessShownName(self.path) + " to " + harnessShownName(self.movedTo)
		case self.removed:
			return "deleted " + folder + what
		}
		stays := ""
		switch which := harnessNoteNames(empty, settings); {
		case len(empty) == 1 && len(group) == 1:
			stays = ". It is empty: it is there for this session, and stays once a file is in it"
		case len(empty) == 1:
			stays = ". " + which + " is empty: it is there for this session, and stays once a file is in it"
		case 1 < len(empty):
			if len(empty) == len(group) {
				which = "They"
			}
			stays = ". " + which + " are empty: they are there for this session, and stay once a file is in them"
		}
		return "made " + folder + what + stays
	case harnessAskedLink:
		return "made the link " + harnessShownName(self.path) + self.how
	case harnessAskedMode:
		return "set the mode " + self.how + " of " + file + what
	}
	return "set the time of " + file + what
}

func (self *harnessChange) lines(group []*harnessChange, lineCount int, settings *HarnessNoteSettings) []string {
	if self.kind != "" {
		return []string{self.kindLine(group, settings)}
	}
	if 1 < len(group) {
		names := []string{}
		for _, change := range group {
			names = append(names, path.Base(change.path))
		}
		count := harnessCounted(len(group), "file", "files")
		switch {
		case self.movedTo != "":
			lines := []string{fmt.Sprintf("moved %s from %s to %s%s: %s", count, harnessShownName(path.Dir(self.path)), harnessShownName(path.Dir(self.movedTo)), self.outsideWords(), harnessNoteNames(names, settings))}
			for _, change := range group {
				if change.dayNews != "" && len(lines) <= lineCount {
					lines = append(lines, "  "+harnessShownName(path.Base(change.path))+": "+change.dayNews)
				}
			}
			return lines
		case self.removed:
			return []string{fmt.Sprintf("deleted %s of %s: %s", count, harnessShownName(path.Dir(self.path)), harnessNoteNames(names, settings))}
		}
		return []string{fmt.Sprintf("new: %s in %s: %s", count, harnessShownName(path.Dir(self.path)), harnessNoteNames(names, settings))}
	}
	name := harnessShownName(self.path)
	switch {
	case self.movedTo != "":
		if self.isOutside {
			return []string{"moved " + name + " to " + harnessShownName(self.movedTo) + self.outsideWords()}
		}
		lines := []string{"moved " + name + " to " + harnessShownName(self.movedTo) + self.ownWords()}
		if self.dayNews != "" {
			lines = append(lines, "  "+self.dayNews)
		}
		return lines
	case self.removed:
		return []string{"deleted " + name + self.ownWords()}
	case !self.stood:
		return self.newLines(lineCount, settings)
	case self.after == nil:
		return []string{self.edited.behind("changed "+name, false)}
	case self.before == nil:
		return append([]string{self.edited.behind(self.countedLine(), false)}, self.tableLines(settings)...)
	}
	return self.changedLines(lineCount, settings)
}

// What was changed in a file whose text from before can't be quoted or isn't known, by its numbers.
func (self *harnessChange) countedLine() string {
	name := harnessShownName(self.path)
	first := "changed " + name + ", " + harnessCountedLines(*self.after) + " now"
	if !self.isCounted {
		return first + self.columnWords(*self.after)
	}
	if self.countedBefore == nil || !utf8.ValidString(*self.countedBefore) || !utf8.ValidString(*self.after) {
		return first
	}
	compared := harnessCompare(*self.countedBefore, *self.after)
	switch said := compared.counted(); {
	case compared.sameCount == 0 && 1 < len(compared.beforeLines):
		return fmt.Sprintf("wrote over %s: %s before, %d now, none of them the same", name, harnessCounted(len(compared.beforeLines), "line", "lines"), len(compared.afterLines))
	case said != "":
		return first + ": " + said
	}
	return first
}

func (self *harnessChange) outsideWords() string {
	if self.isOutside {
		return ", out of your person's files"
	}
	return ""
}

func (self *harnessChange) ownWords() string {
	switch {
	case self.isOwn:
		return ", which this run had put there"
	case self.origin != "" && self.removed && self.movedTo == "":
		return ", your person's, which was " + harnessShownName(self.origin) + " before this run"
	}
	return ""
}

// Whether no line of what it held is left.
func (self *harnessChange) isRewritten() bool {
	if self.before == nil || self.after == nil {
		return false
	}
	lines := map[string]bool{}
	for _, line := range harnessTextLines(*self.before) {
		lines[line] = true
	}
	return !slices.ContainsFunc(harnessTextLines(*self.after), func(line string) bool { return lines[line] })
}

func (self *harnessChange) newLines(lineCount int, settings *HarnessNoteSettings) []string {
	first := "new " + harnessShownName(self.path)
	if self.after == nil {
		return []string{first}
	}
	first += ", " + harnessCountedLines(*self.after)
	if 1 < len(self.readPaths) {
		first += ", after reading " + harnessCounted(len(self.readPaths), "file", "files") + ": " + harnessNoteFirst(self.readPaths, settings)
		if self.shared != "" {
			first += "; " + self.shared
		}
	}
	if len(self.tables) != 0 {
		first += "; this run had read " + harnessCounted(len(self.tables), "table", "tables") + ": " + harnessNoteFirst(self.tables, settings)
	}
	lines, isHeaderShown := append([]string{""}, self.tableLines(settings)...), false
	if order := harnessTableOrder(ToolTableOf(self.path, []byte(*self.after))); order != "" {
		lines = append(lines, "  "+order)
	}
	if utf8.ValidString(*self.after) {
		// what a caller spelled out isn't shown to it again. The rest whole where there is room, since the line that was left
		// out may be the one that the person asks about
		made := []int{}
		for i, line := range harnessTextLines(*self.after) {
			if self.isGiven != nil && !self.isGiven(line) {
				made = append(made, i)
			}
		}
		more := 0
		if lineCount < len(made) {
			shown := min(settings.LineCount, lineCount)
			made, more = made[:shown], len(made)-shown
		}
		for _, i := range made {
			lines = append(lines, fmt.Sprintf("  %d + %s", i+1, strconv.Quote(harnessNoteLine(harnessTextLines(*self.after)[i], 0, settings))))
			isHeaderShown = isHeaderShown || i == 0
		}
		if 0 < more {
			lines = append(lines, "  and "+harnessCounted(more, "more line", "more lines"))
		}
	}
	if !isHeaderShown {
		first += self.columnWords(*self.after)
	}
	lines[0] = first
	return lines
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
	before, after, name := *self.before, *self.after, harnessShownName(self.path)
	switch {
	case before == after:
		return []string{"changed " + name + ", only in what is hidden here"}
	case !utf8.ValidString(before) || !utf8.ValidString(after):
		return []string{fmt.Sprintf("changed %s: %s before, %s now", name, harnessCountedLines(before), harnessCountedLines(after))}
	case after == "":
		return []string{"emptied " + name + ", which had " + harnessCountedLines(before) + self.ownWords()}
	case strings.TrimSuffix(before, "\n") == strings.TrimSuffix(after, "\n"):
		return []string{"changed " + name + ": only the newline at its end"}
	}
	compared := self.compared()
	pairs, beforeLines, afterLines := compared.pairs, compared.beforeLines, compared.afterLines
	if len(pairs) == 0 {
		return []string{"changed " + name + ": only blank lines"}
	}
	first := "changed " + name + ": " + compared.counted()
	if compared.sameCount == 0 && 1 < len(beforeLines) {
		first = fmt.Sprintf("wrote over %s: %s before, %d now, none of them the same%s", name, harnessCounted(len(beforeLines), "line", "lines"), len(afterLines), self.ownWords())
	}
	if 1 < compared.lastAfter {
		first += self.columnWords(after)
	}
	if self.isOwn && 0 < compared.changedCount+compared.addedCount {
		// what the caller itself had written before is no news to it. The comparison is asked for more than once, and stays
		// as it is
		pairs = []*harnessChangedPair{}
		for _, pair := range compared.pairs {
			if pair.after != -1 {
				came := *pair
				came.before = -1
				pairs = append(pairs, &came)
			}
		}
	}
	lines := append([]string{self.edited.behind(first, true)}, self.tableLines(settings)...)
	lines = append(lines, harnessLeftOfLines(pairs, beforeLines, afterLines)...)
	line := func(number int, mark string, texts [][]byte, from int) {
		if number != -1 {
			lines = append(lines, harnessShownLine(number, mark, texts, from, settings))
		}
	}
	around := self.edited.linesAround(pairs, afterLines)
	shown := slices.Clone(pairs)
	if lineCount < len(shown) {
		// what a line became says more than one that is gone
		slices.SortStableFunc(shown, func(a *harnessChangedPair, b *harnessChangedPair) int { return a.order() - b.order() })
		shown = shown[:lineCount]
	}
	for _, pair := range pairs {
		if !slices.Contains(shown, pair) {
			continue
		}
		from := 0
		if pair.before != -1 && pair.after != -1 {
			from = harnessSameStart(beforeLines[pair.before], afterLines[pair.after])
		}
		if beside, isAdded := around[pair]; isAdded {
			line(beside[0], " ", afterLines, 0)
		}
		line(pair.before, "-", beforeLines, from)
		line(pair.after, "+", afterLines, from)
		if beside, isAdded := around[pair]; isAdded {
			line(beside[1], " ", afterLines, 0)
		}
	}
	if more := len(pairs) - len(shown); 0 < more {
		lines = append(lines, "  and "+harnessCounted(more, "more line", "more lines"))
	}
	return lines
}

// A line that went or came, in the one form that all of them have: its number, - or +, and the line in quotation marks, so
// that a list's own mark isn't taken for ours.
func harnessShownLine(at int, mark string, texts [][]byte, from int, settings *HarnessNoteSettings) string {
	return fmt.Sprintf("  %d %s %s", at+1, mark, strconv.Quote(harnessNoteLine(strings.TrimSuffix(string(texts[at]), "\n"), from, settings)))
}

// Two texts line by line.
type harnessCompared struct {
	beforeLines, afterLines [][]byte
	// The lines that differ, blank ones aside.
	pairs                                []*harnessChangedPair
	changedCount, addedCount, takenCount int
	// How many lines of the second were in the first, and the place after the last that wasn't.
	sameCount, lastAfter int
	// In how many places they differ, and which lines of the first that is in the last of them.
	runCount, runFrom, runTo int
}

func harnessCompare(before string, after string) *harnessCompared {
	whole := func(text string) []byte { return []byte(strings.TrimSuffix(text, "\n") + "\n") }
	runs, beforeLines, afterLines := gitMyers(whole(before), whole(after), DefaultGitDiffSettings())
	compared := &harnessCompared{beforeLines: beforeLines, afterLines: afterLines, sameCount: len(afterLines)}
	for _, run := range runs {
		compared.sameCount -= run.Count2
		compared.runCount, compared.runFrom, compared.runTo = compared.runCount+1, run.Start1, run.Start1+run.Count1
		if 0 < run.Count2 {
			compared.lastAfter = run.Start2 + run.Count2
		}
		for i := range max(run.Count1, run.Count2) {
			pair := &harnessChangedPair{before: -1, after: -1}
			if i < run.Count1 && len(bytes.TrimSpace(beforeLines[run.Start1+i])) != 0 {
				pair.before = run.Start1 + i
			}
			if i < run.Count2 && len(bytes.TrimSpace(afterLines[run.Start2+i])) != 0 {
				pair.after = run.Start2 + i
			}
			pair.isEmptied = pair.before != -1 && i < run.Count2 && pair.after == -1
			switch {
			case pair.before == -1 && pair.after == -1:
				continue
			case pair.after == -1:
				compared.takenCount += 1
			case pair.before == -1:
				compared.addedCount += 1
			default:
				compared.changedCount += 1
			}
			compared.pairs = append(compared.pairs, pair)
		}
	}
	return compared
}

// How many lines went which way, "" for none.
func (self *harnessCompared) counted() string {
	said := []string{}
	for _, one := range []struct {
		count int
		said  string
	}{{count: self.changedCount, said: "changed"}, {count: self.addedCount, said: "added"}, {count: self.takenCount, said: "taken out"}} {
		if 0 < one.count {
			said = append(said, harnessCounted(one.count, "line", "lines")+" "+one.said)
		}
	}
	return strings.Join(said, ", ")
}

// A line that differs: what stood there and what stands in its place, by their places, -1 for none and for a blank one.
type harnessChangedPair struct {
	before, after int
	// A blank line is left where it stood.
	isEmptied bool
}

func (self *harnessChangedPair) order() int {
	switch {
	case self.after == -1:
		return 2
	case self.before == -1:
		return 1
	}
	return 0
}

// A line with nothing on it but the marks of a list, a heading or a row.
var harnessMarksPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^(?:[-*+>#|:,;.\[\]()_~\s]*|\s*[0-9]+[.)]\s*)$`)
})

// What is odd about the lines that a change left: one that has nothing on it any more, and one that is now the same as its
// neighbour. The first of each.
func harnessLeftOfLines(pairs []*harnessChangedPair, beforeLines [][]byte, afterLines [][]byte) []string {
	empty, same, marks := "", "", harnessMarksPattern()
	if first := harnessSameNow(pairs, beforeLines, afterLines); 0 <= first {
		same = fmt.Sprintf("  lines %d and %d are the same now", first+1, first+2)
	}
	for _, pair := range pairs {
		if empty == "" && pair.before != -1 && !marks.Match(beforeLines[pair.before]) {
			if pair.isEmptied {
				empty = fmt.Sprintf("  a blank line is left where line %d was", pair.before+1)
			} else if pair.after != -1 && marks.Match(afterLines[pair.after]) {
				empty = fmt.Sprintf("  line %d is still there, with nothing left on it but %s", pair.after+1, strconv.Quote(HarnessSanitizeLine(strings.TrimRight(string(afterLines[pair.after]), "\r\n"))))
			}
		}
	}
	return slices.DeleteFunc([]string{empty, same}, func(line string) bool { return line == "" })
}

// The first line that a change made the same as the one after it, -1 for none.
func harnessSameNow(pairs []*harnessChangedPair, beforeLines [][]byte, afterLines [][]byte) int {
	marks := harnessMarksPattern()
	for _, pair := range pairs {
		if pair.after == -1 || marks.Match(afterLines[pair.after]) {
			continue
		}
		for _, first := range []int{pair.after - 1, pair.after} {
			wereSame := pair.before != -1 && harnessIsSameAsNext(beforeLines, pair.before+first-pair.after)
			if harnessIsSameAsNext(afterLines, first) && !wereSame {
				return first
			}
		}
	}
	return -1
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

func harnessIsSameAsNext(lines [][]byte, at int) bool {
	return 0 <= at && at+1 < len(lines) && bytes.Equal(bytes.TrimSpace(lines[at]), bytes.TrimSpace(lines[at+1]))
}

// By which column the rows of a table go, "" for a table without names and where they go by none: the first column of
// numbers or days that only rises or only falls.
func harnessTableOrder(table *ToolTable) string {
	if table == nil || table.Header == "" || len(table.Rows) < 3 || len(table.Repeated) != 0 {
		return ""
	}
	for column, name := range table.Columns {
		values, isDays := []float64{}, true
		for _, row := range table.Rows {
			if len(row) <= column {
				break
			}
			day := ToolTableDay(row[column])
			value, err := strconv.ParseFloat(strings.NewReplacer("-", "", ",", "").Replace(day), 64)
			if day == "" {
				isDays = false
				value, err = strconv.ParseFloat(strings.ReplaceAll(row[column], ",", ""), 64)
			}
			if err != nil {
				break
			}
			values = append(values, value)
		}
		if len(values) != len(table.Rows) || values[0] == values[len(values)-1] {
			continue
		}
		first := map[bool][2]string{false: {"smallest", "largest"}, true: {"earliest", "latest"}}[isDays]
		name = harnessShownName(name)
		if slices.IsSorted(values) {
			return "its rows go by " + name + ", the " + first[0] + " first"
		}
		slices.Reverse(values)
		if slices.IsSorted(values) {
			return "its rows go by " + name + ", the " + first[1] + " first"
		}
	}
	return ""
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
		shown = append(shown, harnessShownName(name))
	}
	return harnessNoteList(shown, len(names)-len(shown))
}

// What a list of our own words shows, the first ones and how many more there are.
func harnessNoteFirst(texts []string, settings *HarnessNoteSettings) string {
	shown := texts[:min(len(texts), settings.NameCount)]
	return harnessNoteList(shown, len(texts)-len(shown))
}

// Texts as they are shown, and how many more there are.
func harnessNoteList(shown []string, more int) string {
	text := strings.Join(shown, ", ")
	if 0 < more {
		text += " and " + strconv.Itoa(more) + " more"
	}
	return text
}

// Text of a file for a change, nil for one that is larger than what is compared.
func (self *HarnessNoteSettings) text(content []byte) *string {
	if self.ContentByteCount < int64(len(content)) {
		return nil
	}
	text := string(bytes.Clone(content))
	return &text
}
