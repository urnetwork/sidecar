//go:build !ios_extension && !sidecar_http

// What the older versions of a file say, as text (DESIGN-COMPUTE §31.5; CO-267): `ur evs history` lists what each version
// changed, and whoever reads a file is told of the newest version that only took lines out, since nothing in the file says
// so (harness_file_hints.go has when).
//
//	/evs/shed/list.md has 3 versions, the newest first:
//	3  2026-11-12T18:20:07Z  1 line changed
//	     2 - "- ladder from Orin"
//	     2 + "- ladder from Wren"
//	2  2026-11-02T09:02:41Z  took out lines 4 to 9, the end of the file:
//	     5 - "Spare lamps:"
//	     7 - "- two, in the locker"
//	     and 2 more lines
//	1  2026-10-30T09:02:40Z  new, 9 lines
//	the file as it was before version 2: ur evs read /evs/shed/list.md --version 1
//	to put back what version 2 took out, and keep all that came since: ur evs undo /evs/shed/list.md --version 2
//
// The call that carries the work on stands last, since the last line is the one that is run.
//
// Which lines are shown goes by the versions alone, never by what the person asked. The texts come from a caller that may
// show them, each checked whole for what the person hid.

package sidecar

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// One version of a file.
type harnessFileVersion struct {
	version uint64
	time    string
	removed bool
	// There never was such a version: the file is younger than its repository, whose number its first one begins from.
	isAbsent bool
	// Nil where it isn't looked at: large, away, or not to be shown as the run stands.
	text *string
	// The run wrote it itself.
	isOwn bool
	// Its text may hold a stranger's words: it is compared, and no line of it is said.
	isCounted bool
}

// Whether two versions after each other can be compared.
func (self *harnessFileVersion) follows(before *harnessFileVersion) bool {
	return !self.removed && !before.removed && self.text != nil && before.text != nil && utf8.ValidString(*self.text) && utf8.ValidString(*before.text)
}

// All versions of a file, the newest first, and how many older ones aren't among them.
func harnessHistoryText(name string, versions []*harnessFileVersion, olderCount int, settings *HarnessNoteSettings) string {
	if len(versions) == 0 {
		return ""
	}
	name = HarnessSanitizeLine(name)
	if len(versions) == 1 && olderCount == 0 {
		return fmt.Sprintf("%s has 1 version, %d of %s. No older one is kept", name, versions[0].version, versions[0].time)
	}
	lines := []string{fmt.Sprintf("%s has %s, the newest first:", name, harnessCounted(len(versions)+olderCount, "version", "versions"))}
	lost := harnessLostVersion(versions)
	for i, version := range versions {
		what, shown := "", []string{}
		switch {
		case version.removed:
			what = "deleted"
		case i == len(versions)-1 && olderCount == 0 || i < len(versions)-1 && versions[i+1].removed:
			if what = "new"; version.text != nil {
				what += ", " + harnessCountedLines(*version.text)
			}
		case i < len(versions)-1 && version.follows(versions[i+1]):
			what, shown = harnessVersionWords(*versions[i+1].text, *version.text, i == lost, settings)
		}
		lines = append(lines, strings.TrimRight(fmt.Sprintf("%d  %s  %s", version.version, version.time, what), " "))
		lines = append(lines, shown...)
	}
	if 0 < olderCount {
		lines = append(lines, "and "+harnessCounted(olderCount, "older one", "older ones"))
	}
	return strings.Join(append(lines, harnessHistoryCalls(name, versions, lost)...), "\n")
}

// Which of the versions took lines out that aren't in the newest any more, the newest such, -1 for none.
func harnessLostVersion(versions []*harnessFileVersion) int {
	if versions[0].removed || versions[0].text == nil {
		return -1
	}
	standing := map[string]bool{}
	for _, line := range harnessTextLines(*versions[0].text) {
		standing[strings.TrimSpace(line)] = true
	}
	for i := range versions[:len(versions)-1] {
		if versions[i].follows(versions[i+1]) && 0 < len(harnessGoneLines(versions[i+1], versions[i], standing)) {
			return i
		}
	}
	return -1
}

// The lines that a version took out and put nothing in the place of, those aside that stand in the newest.
func harnessGoneLines(before *harnessFileVersion, version *harnessFileVersion, standing map[string]bool) []string {
	compared, gone := harnessCompare(*before.text, *version.text), []string{}
	for _, pair := range compared.pairs {
		if pair.after != -1 {
			continue
		}
		if line := strings.TrimSpace(string(compared.beforeLines[pair.before])); !standing[line] {
			gone = append(gone, line)
		}
	}
	return gone
}

// The calls that a history leads to: how the file is read as it was, and last how one version is undone.
func harnessHistoryCalls(name string, versions []*harnessFileVersion, lost int) []string {
	word, at := harnessNoteWord(name), lost
	for i := 0; at < 0 && i < len(versions)-1; i += 1 {
		if !versions[i].removed && !versions[i+1].removed {
			at = i
		}
	}
	if at < 0 {
		for _, version := range versions[1:] {
			if !version.removed {
				return []string{fmt.Sprintf("the file as it was at version %d: ur evs read %s --version %d", version.version, word, version.version)}
			}
		}
		return []string{}
	}
	version, how := versions[at].version, "undo what version %d did"
	if 0 <= lost {
		how = "put back what version %d took out"
	}
	lines := []string{fmt.Sprintf("the file as it was before version %d: ur evs read %s --version %d", version, word, versions[at+1].version)}
	if !versions[0].removed {
		lines = append(lines, fmt.Sprintf("to "+how+", and keep all that came since: ur evs undo %s --version %d", version, word, version))
	}
	return lines
}

// What a version changed of the one before it, with its first lines. isWhole shows more of them.
func harnessVersionWords(before string, after string, isWhole bool, settings *HarnessNoteSettings) (what string, lines []string) {
	if before == after {
		return "the same text", nil
	}
	compared := harnessCompare(before, after)
	if len(compared.pairs) == 0 {
		return "only blank lines changed", nil
	}
	count := harnessVersionLineCount
	if isWhole {
		count = harnessLostLineCount
	}
	for i, pair := range compared.pairs {
		if i == count {
			lines = append(lines, "     and "+harnessCounted(len(compared.pairs)-i, "more line", "more lines"))
			break
		}
		from := 0
		if pair.before != -1 && pair.after != -1 {
			from = harnessSameStart(compared.beforeLines[pair.before], compared.afterLines[pair.after])
		}
		if pair.before != -1 {
			lines = append(lines, "   "+harnessShownLine(pair.before, "-", compared.beforeLines, from, settings))
		}
		if pair.after != -1 {
			lines = append(lines, "   "+harnessShownLine(pair.after, "+", compared.afterLines, from, settings))
		}
	}
	if from, to, ok := compared.taken(); ok {
		what = "took out line " + strconv.Itoa(from)
		if from < to {
			what = fmt.Sprintf("took out lines %d to %d", from, to)
		}
		if to == len(compared.beforeLines) {
			what += ", the end of the file"
		}
		return what + ":", lines
	}
	return compared.counted(), lines
}

// Where the lines are that went, by their numbers before, where nothing else changed than that they went from one place.
func (self *harnessCompared) taken() (from int, to int, ok bool) {
	if self.takenCount == 0 || self.changedCount != 0 || self.addedCount != 0 || len(self.beforeLines)-len(self.afterLines) != self.runTo-self.runFrom || self.runCount != 1 {
		return 0, 0, false
	}
	return self.runFrom + 1, self.runTo, true
}

// How many changed lines each version of a history shows, and the one that took out what is gone.
const (
	harnessVersionLineCount = 2
	harnessLostLineCount    = 8
)

// What there is to say of the older versions of a file.
type harnessOlderText struct {
	text string
	// The same for a run that was told it before, "" for nothing.
	short string
	// The same beside a change that left them out, "" for no lines.
	still string
	// The version that took lines out, 0 where it is only that older ones are kept, and those lines.
	lostVersion uint64
	lines       []string
}

// Whether an older version, by its number, is what this leads to: one that still has those lines, or any for no lines.
func (self *harnessOlderText) isIn(versions []*harnessFileVersion, number uint64) bool {
	if self.lostVersion == 0 {
		return true
	}
	at := slices.IndexFunc(versions, func(version *harnessFileVersion) bool { return version.version == number })
	if at < 0 || versions[at].text == nil {
		return false
	}
	standing := map[string]bool{}
	for _, line := range harnessTextLines(*versions[at].text) {
		standing[strings.TrimSpace(line)] = true
	}
	return !slices.ContainsFunc(self.lines, func(line string) bool { return !standing[line] })
}

// The lines that a version took out, as many as there are and which: a few short ones whole, else the first, as short has it
// always. Of a text that isn't to be quoted only their number.
func harnessGoneWords(gone []string, isCounted bool, settings *HarnessNoteSettings) (whole string, short string) {
	count := harnessCounted(len(gone), "line", "lines")
	if isCounted || len(gone) == 0 {
		return count, count
	}
	quoted, isShort := []string{}, len(gone) <= harnessGoneLineCount
	for _, line := range gone[:min(len(gone), harnessGoneLineCount)] {
		quoted, isShort = append(quoted, strconv.Quote(harnessNoteLine(line, 0, settings))), isShort && utf8.RuneCountInString(line) <= harnessGoneLineLength
	}
	if short = count + ", " + quoted[0]; 1 < len(gone) {
		short = count + ", from " + quoted[0] + " on"
	}
	if isShort && 1 < len(gone) {
		return count + ": " + strings.Join(quoted, ", "), short
	}
	return short, short
}

// How many lines that went are shown whole, and how long each may be.
const (
	harnessGoneLineCount  = 3
	harnessGoneLineLength = 80
)

// What to say of the older versions of a file that was read, the read one first: which version took lines out that aren't in
// it any more, or that there are older ones, nil for nothing.
func harnessOlderTextOf(name string, versions []*harnessFileVersion, settings *HarnessNoteSettings) *harnessOlderText {
	newest := versions[0]
	if newest.version < 2 {
		return nil
	}
	standing, isAll, isSame, olderCount := map[string]bool{}, uint64(len(versions)) == newest.version, true, newest.version-1
	if at := slices.IndexFunc(versions, func(version *harnessFileVersion) bool { return version.isAbsent }); 0 < at {
		versions, isAll, olderCount = versions[:at], true, uint64(at-1)
	}
	if olderCount == 0 {
		return nil
	}
	if newest.text != nil {
		for _, line := range harnessTextLines(*newest.text) {
			standing[strings.TrimSpace(line)] = true
		}
	}
	history := "ur evs history " + harnessNoteWord(HarnessSanitizeLine(name))
	first := harnessVersionText(name, newest)
	for i, before := range versions[1:] {
		version := versions[i]
		if version.isOwn {
			// its own drafts are no news to it
			continue
		}
		if !version.follows(before) {
			isAll = false
			continue
		}
		isSame = isSame && *version.text == *before.text
		gone := harnessGoneLines(before, version, standing)
		if len(gone) == 0 {
			continue
		}
		which := "Version " + strconv.FormatUint(version.version, 10)
		if i == 0 {
			which = "It"
		}
		whole, short := harnessGoneWords(gone, before.isCounted, settings)
		return &harnessOlderText{text: fmt.Sprintf("%s. %s took out %s. What each version changed: %s", first, which, whole, history),
			short: fmt.Sprintf("%s. %s took out %s: %s", first, which, short, history), lostVersion: version.version, lines: gone,
			still: fmt.Sprintf("version %d took out %s, and %s back: %s", version.version, short, map[bool]string{true: "it isn't", false: "they aren't"}[len(gone) == 1], history)}
	}
	if newest.isOwn || isAll && isSame {
		return nil
	}
	if uint64(len(versions)-1) < olderCount {
		// how far down the numbers go wasn't looked at
		return &harnessOlderText{text: first + ", and older ones are kept: " + history}
	}
	return &harnessOlderText{text: fmt.Sprintf("%s, and %s kept: %s", first, harnessOlderAre(olderCount), history)}
}

// A file at one version: /evs/shed/list.md, 31 lines, version 5 of 2026-11-12.
func harnessVersionText(name string, version *harnessFileVersion) string {
	text := HarnessSanitizeLine(name)
	if version.text != nil {
		text += ", " + harnessCountedLines(*version.text)
	}
	text += ", version " + strconv.FormatUint(version.version, 10)
	if version.time != "" {
		day, _, _ := strings.Cut(version.time, "T")
		text += " of " + day
	}
	return text
}

func harnessOlderAre(count uint64) string {
	if count == 1 {
		return "an older one is"
	}
	return strconv.FormatUint(count, 10) + " older ones are"
}
