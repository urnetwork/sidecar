//go:build !ios_extension && !sidecar_http

// What the older versions of a file say of a change that was just made, and of a read of one of them (DESIGN-COMPUTE §31.5):
//
//	line 5 is from version 1. There it was line 11, below "## Without oars", which isn't back. "- two oars", which went for
//	it, stood there too, as line 5
//	to undo this and put back what version 2 took out: ur evs undo /evs/shed/c.md --version 4, then ur evs undo
//	/evs/shed/c.md --version 2
//
//	version 1 of /evs/shed/c.md, not the file as it is now, which is version 4. Version 2 took out 6 lines, from "## Without
//	oars" on. To put them back, and keep all that came since: ur evs undo /evs/shed/c.md --version 2
//
// It is a fact of the versions alone: a line came in that an older version had and the newest hadn't, and either more of
// what went with it isn't there, or a line went for it that had stood beside it. An old value that comes back is neither.

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// A line without the mark of a list, a heading, a quotation or a row that it begins with, "" for one that says nothing.
func harnessUnmarkedLine(line string) string {
	line = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line), "#->*+| \t"))
	if !strings.ContainsFunc(line, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) {
		return ""
	}
	return line
}

func harnessUnmarkedLines(text string) []string {
	lines := []string{}
	for _, line := range harnessTextLines(text) {
		lines = append(lines, harnessUnmarkedLine(line))
	}
	return lines
}

// One change of a file, held against its older versions.
type harnessHalfBack struct {
	look  *harnessQuietLook
	place harnessShellPlace
	name  string
	// The version that it was made on.
	base     uint64
	agentId  Id
	memory   *harnessRunMemory
	settings *HarnessShellNoteSettings
}

// The lines on what the change brought back of an older version without the rest, none for a change that did no such thing.
func (self *harnessHalfBack) said(ctx context.Context, before *string, after *string) []string {
	if after == nil || self.base < 2 || !harnessPlainName(self.name) {
		return []string{}
	}
	check := self.look.guard.call.run.checkedText
	if before == nil {
		return self.stillGone(ctx, check(*after))
	}
	beforeText, afterText := check(*before), check(*after)
	compared, stood, stands := harnessCompare(beforeText, afterText), harnessUnmarkedLines(beforeText), harnessUnmarkedLines(afterText)
	newer := &harnessFileVersion{version: self.base, text: &beforeText}
	for count := 0; count < self.settings.OlderCount && 1 < newer.version; count += 1 {
		older := self.look.version(ctx, self.place, newer.version-1, self.agentId, check)
		if older.isAbsent {
			break
		}
		if older.follows(newer) || newer.follows(older) {
			for _, pair := range compared.pairs {
				if lines := self.pair(older, newer, compared, pair, stood, stands); len(lines) != 0 {
					return lines
				}
			}
		}
		newer = older
	}
	return self.stillGone(ctx, afterText)
}

// What an older version that the run read still has and the changed file hasn't, told once for each time that it read one:
// it may have meant to bring it back.
func (self *harnessHalfBack) stillGone(ctx context.Context, after string) []string {
	readCount := self.memory.olderReadCount(self.name)
	if readCount == 0 {
		return []string{}
	}
	versions := []*harnessFileVersion{{version: self.base + 1, text: &after, isOwn: true}}
	for version := self.base; 0 < version && len(versions) <= self.settings.OlderCount; version -= 1 {
		versions = append(versions, self.look.versionOwn(ctx, self.place, version, self.agentId, self.look.guard.call.run.checkedText))
		if versions[len(versions)-1].isAbsent {
			break
		}
	}
	said := harnessOlderTextOf(self.name, versions, self.settings.HarnessNoteSettings)
	if said == nil || said.still == "" || !self.memory.isFollowed(self.name, said, versions, nil) || self.memory.isTold(fmt.Sprintf("still\x00%s\x00%d\x00%d", self.name, said.lostVersion, readCount)) {
		return []string{}
	}
	return []string{said.still}
}

func (self *harnessHalfBack) pair(older *harnessFileVersion, newer *harnessFileVersion, compared *harnessCompared, pair *harnessChangedPair, stood []string, stands []string) []string {
	if pair.after == -1 || !newer.follows(older) {
		return []string{}
	}
	came := harnessUnmarkedLine(string(compared.afterLines[pair.after]))
	then := harnessUnmarkedLines(*older.text)
	at := slices.Index(then, came)
	if came == "" || at < 0 || slices.Contains(stood, came) {
		return []string{}
	}
	// the lines that went together with this one, by their numbers then
	part := harnessTakenWith(*older.text, *newer.text, at)
	missing := slices.DeleteFunc(part, func(line int) bool { return then[line] == "" || slices.Contains(stands, then[line]) })
	went, wentAt := "", -1
	if pair.before != -1 {
		went = harnessUnmarkedLine(string(compared.beforeLines[pair.before]))
		if wentAt = slices.Index(then, went); went == "" || slices.Contains(stands, went) {
			wentAt = -1
		}
	}
	if len(missing) == 0 && wentAt < 0 {
		return []string{}
	}
	settings, lines := self.settings.HarnessNoteSettings, harnessTextLines(*older.text)
	quoted := func(line int) string {
		return strconv.Quote(harnessNoteLine(strings.TrimSpace(lines[line]), 0, settings))
	}
	text := fmt.Sprintf("line %d is from version %d. There it was line %d", pair.after+1, older.version, at+1)
	if len(missing) != 0 {
		near, where := missing[0], "above"
		for _, line := range missing {
			if line < at {
				near, where = line, "below"
			}
		}
		text += fmt.Sprintf(", %s %s, which isn't back", where, quoted(near))
		if 1 < len(missing) {
			text += ", like " + harnessCounted(len(missing)-1, "more line", "more lines") + " of that part"
		}
	}
	if 0 <= wentAt {
		text += fmt.Sprintf(". %s, which went for it, stood there too, as line %d", quoted(wentAt), wentAt+1)
	}
	word, made := harnessNoteWord(self.name), self.base+1
	self.memory.stands("half\x00"+self.name, harnessHalfStands(self.name, came, older.version, harnessTexts(then, missing), self.memory.atTurn()))
	return []string{text, fmt.Sprintf("to undo this and put back what version %d took out: ur evs undo %s --version %d, then ur evs undo %s --version %d", newer.version, word, made, word, newer.version)}
}

func harnessTexts(lines []string, at []int) []string {
	texts := []string{}
	for _, line := range at {
		texts = append(texts, lines[line])
	}
	return texts
}

// The places of the lines of older that went in one piece with the one at, itself left out.
func harnessTakenWith(older string, newer string, at int) []int {
	compared := harnessCompare(older, newer)
	gone := map[int]bool{}
	for _, pair := range compared.pairs {
		if pair.before != -1 && (pair.after == -1 || pair.before == at) {
			gone[pair.before] = true
		}
	}
	isBlank := func(line int) bool { return len(strings.TrimSpace(string(compared.beforeLines[line]))) == 0 }
	lines := []int{}
	for from := at - 1; 0 <= from && (gone[from] || isBlank(from)); from -= 1 {
		if gone[from] {
			lines = append(lines, from)
		}
	}
	for to := at + 1; to < len(compared.beforeLines) && (gone[to] || isBlank(to)); to += 1 {
		if gone[to] {
			lines = append(lines, to)
		}
	}
	slices.Sort(lines)
	return lines
}

// A look at whether the line still stands without the rest of its part.
func harnessHalfStands(name string, came string, version uint64, missing []string, turn int) func(ctx context.Context, look *harnessOpenLook) *harnessEndFact {
	return func(ctx context.Context, look *harnessOpenLook) *harnessEndFact {
		read := look.read(ctx, name)
		if read == nil || len(missing) == 0 {
			return nil
		}
		lines := harnessUnmarkedLines(string(read.content))
		at := slices.Index(lines, came)
		count := 0
		for _, line := range missing {
			if !slices.Contains(lines, line) {
				count += 1
			}
		}
		if at < 0 || count == 0 {
			return nil
		}
		return &harnessEndFact{isWeighed: true,
			text: fmt.Sprintf("turn %d: line %d of %s is from version %d, and %s of the part that it stood in there %s back", turn, at+1, name, version, harnessCounted(count, "line", "lines"), harnessIsOrAre(count))}
	}
}

func harnessIsOrAre(count int) string {
	if count == 1 {
		return "isn't"
	}
	return "aren't"
}

// An older version of a file that a script read by its number.
type harnessOlderRead struct {
	name    string
	version uint64
	// It asked for no version, and got the file as it is.
	isNewest bool
}

// The version that a call of evs_read got, nil for one that got none.
func harnessOlderReadOf(args []byte, result *HarnessToolResult) *harnessOlderRead {
	in, envelope, out := &harnessEvsReadIn{}, &harnessDesignEnvelope{}, &harnessEvsReadOut{}
	if json.Unmarshal(args, in) != nil || json.Unmarshal([]byte(result.Text), envelope) != nil || json.Unmarshal(envelope.Data, out) != nil || out.Version == 0 {
		return nil
	}
	return &harnessOlderRead{name: out.Path, version: out.Version, isNewest: in.Version == 0}
}

func (self *harnessShellSeen) noteOlder(read *harnessOlderRead) {
	if self == nil || read == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if read.isNewest {
		if len(self.openedNames) < self.settings.ShownCount && !slices.Contains(self.openedNames, read.name) {
			self.openedNames = append(self.openedNames, read.name)
		}
		return
	}
	if len(self.olderReads) < self.settings.VainCount {
		self.olderReads = append(self.olderReads, read)
	}
}

// What there is to say of the older versions that a script read: which they are, and what is gone since. Nothing of a file
// that the script then wrote.
func (self *harnessShellNoter) olderVersions(ctx context.Context) []string {
	lines := []string{}
	for _, read := range self.seen.olderReads {
		place := self.placeOf(read.name)
		if place == nil {
			continue
		}
		file := self.memory.file(self.shown(*place))
		newest := self.look.readOwn(ctx, *place, 0, file != nil && file.isEdited)
		if newest == nil {
			continue
		}
		isSaved := slices.ContainsFunc(self.seen.saves, func(save *harnessShellSave) bool { return save.place == *place })
		if read.version < newest.version.Version {
			self.memory.readOlder(self.shown(*place), read.version, isSaved)
		}
		if isSaved {
			continue
		}
		if text := self.olderVersion(ctx, read, *place, newest); text != "" {
			lines = append(lines, text)
		}
	}
	return lines
}

func (self *harnessShellNoter) olderVersion(ctx context.Context, read *harnessOlderRead, place harnessShellPlace, newest *harnessShellRead) string {
	settings, name := self.seen.settings, harnessShownName(read.name)
	word, count := harnessNoteWord(read.name), newest.version.Version
	if read.version == count {
		return fmt.Sprintf("version %d of %s is the newest: this is the file as it is now", count, name)
	}
	first := fmt.Sprintf("version %d of %s, not the file as it is now, which is version %d", read.version, name, count)
	if uint64(settings.OlderCount*2) < count-read.version {
		return first
	}
	versions := []*harnessFileVersion{self.look.versionOwn(ctx, place, count, self.agentId, self.seen.check)}
	for version := count - 1; 0 < version && read.version <= version+1; version -= 1 {
		versions = append(versions, self.look.versionOwn(ctx, place, version, self.agentId, self.seen.check))
	}
	lost := harnessLostVersion(versions)
	if lost < 0 {
		return first
	}
	standing := map[string]bool{}
	for _, line := range harnessTextLines(*versions[0].text) {
		standing[strings.TrimSpace(line)] = true
	}
	version, which := versions[lost].version, ""
	_, what := harnessGoneWords(harnessGoneLines(versions[lost+1], versions[lost], standing), versions[lost+1].isCounted, settings.HarnessNoteSettings)
	if which = fmt.Sprintf("Version %d took out", version); version == read.version {
		which = fmt.Sprintf("Version %d still had what this one took out:", version-1)
	}
	return fmt.Sprintf("%s. %s %s. To put that back, and keep all that came since: ur evs undo %s --version %d", first, which, what, word, version)
}
