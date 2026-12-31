//go:build !ios_extension && !sidecar_http

// When an answer tells of the older versions of a file (DESIGN-COMPUTE §31.5; CO-267). A hint belongs to one file, and comes
// with what is in it, since that is where it is used:
//
//	shown   an answer that shows the file's text tells it each time, in whole at first and in short while it says the same
//	named   one that only read the file, as a search that prints a line of it, tells it once, and where few files were read.
//	        What it told is told in whole again beside the text
//	gone    once the run read a version that still has those lines, until it changes the file without them, or they are back
//	bound   HintCount lines an answer: first a line that was searched for and is gone, then lines that a version took out,
//	        then that older ones are kept

package sidecar

import (
	"context"
	"slices"
	"strconv"
	"strings"
)

// What a run was told of one thing before.
type harnessHintForm int

const (
	harnessHintNew harnessHintForm = iota
	// It was told beside the thing itself, which is shown again.
	harnessHintAgain
	// It was told, and the thing isn't shown.
	harnessHintKnown
)

// How a hint is told now. isShown is whether the answer shows what it belongs to.
func (self *harnessRunMemory) hintForm(key string, isShown bool) harnessHintForm {
	if self == nil {
		return harnessHintNew
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	wasShown, isTold := self.hints[key]
	switch {
	case isTold && !isShown:
		return harnessHintKnown
	case wasShown:
		return harnessHintAgain
	}
	return harnessHintNew
}

// Keeps that a hint was told.
func (self *harnessRunMemory) hinted(key string, isShown bool) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.hints == nil {
		self.hints = map[string]bool{}
	}
	self.hints[key] = self.hints[key] || isShown
}

// Keeps that the run read a version of a file that isn't its newest. isSaved is whether the same script changed the file,
// maybe with what it read.
func (self *harnessRunMemory) readOlder(name string, version uint64, isSaved bool) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.olderRead == nil {
		self.olderRead = map[string]map[uint64]int{}
	}
	if self.olderRead[name] == nil {
		self.olderRead[name] = map[uint64]int{}
	}
	// 1 for a file that the run hasn't changed
	count := 1 + self.changeCountWithLock(name)
	if isSaved {
		count -= 1
	}
	self.olderRead[name][version] = count
}

func (self *harnessRunMemory) changeCountWithLock(name string) int {
	if file := self.fileWithLock(name); file != nil {
		return file.changeCount
	}
	return 0
}

// How often the run had changed a file when it last read an older version of it, and one more, 0 for none that it read.
func (self *harnessRunMemory) olderReadCount(name string) int {
	if self == nil {
		return 0
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count := 0
	for _, held := range self.olderRead[name] {
		count = max(count, held)
	}
	return count
}

// Whether the run read an older version that said leads to. isChanged is set to whether it changed the file since, nil for
// whoever doesn't ask.
func (self *harnessRunMemory) isFollowed(name string, said *harnessOlderText, versions []*harnessFileVersion, isChanged *bool) bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count, isFollowed := 0, false
	for version, held := range self.olderRead[name] {
		if said.isIn(versions, version) {
			count, isFollowed = max(count, held), true
		}
	}
	if isChanged != nil {
		*isChanged = isFollowed && count <= self.changeCountWithLock(name)
	}
	return isFollowed
}

// How many lines after each other show a file's text, where a search shows one here and there.
const harnessShownLineCount = 3

// What an answer printed, for whether a file's text is in it: its lines after each other, one, two and three of them, but
// the empty ones, as they are and without a number before them.
type harnessPrinted [harnessShownLineCount]map[string]bool

func newHarnessPrinted(stdout string) *harnessPrinted {
	printed := &harnessPrinted{}
	for i := range printed {
		printed[i] = map[string]bool{}
	}
	for _, clean := range []func(line string) string{strings.TrimSpace, harnessUnnumbered} {
		part := []string{}
		for line := range strings.Lines(stdout) {
			if line = clean(line); line == "" {
				continue
			}
			part = append(part[max(0, len(part)-harnessShownLineCount+1):], line)
			for i := range part {
				printed[i][strings.Join(part[len(part)-1-i:], "\n")] = true
			}
		}
	}
	return printed
}

// A line without the number that cat -n, nl or a search puts before it.
func harnessUnnumbered(line string) string {
	line = strings.TrimSpace(line)
	rest := strings.TrimLeft(line, "0123456789")
	if rest == "" {
		// an empty line's
		return ""
	}
	if rest == line || !strings.ContainsRune(":- \t", rune(rest[0])) {
		return line
	}
	return strings.TrimSpace(rest[1:])
}

// Whether some of the file's lines stand there after each other, or all of a file that has few.
func (self *harnessPrinted) shows(content string) bool {
	part, lineCount := []string{}, 0
	for line := range strings.Lines(content) {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		lineCount += 1
		if !self[0][line] {
			part = part[:0]
			continue
		}
		part = append(part[max(0, len(part)-harnessShownLineCount+1):], line)
		if len(part) == harnessShownLineCount && self[harnessShownLineCount-1][strings.Join(part, "\n")] {
			return true
		}
	}
	return 0 < lineCount && lineCount == len(part) && self[lineCount-1][strings.Join(part, "\n")]
}

// One line on the older versions of a file.
type harnessFileHint struct {
	// The file and what is said of it.
	name, key, text string
	isShown         bool
	// The less, the more it is of use.
	rank int
}

// Whether the answer shows what is in a file.
func (self *harnessShellNoter) isShown(read *harnessShellRead) bool {
	if self.isOpened {
		return true
	}
	if self.printed == nil {
		self.printed = newHarnessPrinted(self.stdout)
	}
	return read != nil && read.content != nil && self.printed.shows(string(read.content))
}

// The files that a script read and left as they are, each once.
func (self *harnessShellNoter) readFiles(ctx context.Context) []*harnessShellRead {
	files, isLeft := []*harnessShellRead{}, map[harnessShellPlace]bool{}
	for _, save := range self.seen.saves {
		isLeft[save.place] = true
	}
	add := func(read *harnessShellRead) {
		if !isLeft[read.place] {
			isLeft[read.place] = true
			files = append(files, read)
		}
	}
	for _, read := range self.seen.reads {
		add(read)
	}
	for _, name := range self.seen.openedNames {
		// what ur evs read gave
		if place := self.placeOf(name); place != nil {
			if read := self.look.read(ctx, *place, 0); read != nil {
				add(read)
			}
		}
	}
	return files
}

// What there is to say of the older versions of the files that a script read.
func (self *harnessShellNoter) hints(ctx context.Context) []string {
	settings := self.seen.settings
	hints := self.goneFrom(ctx)
	goneCount := len(hints)
	files, shownCount := self.readFiles(ctx), 0
	for _, read := range files {
		isShown := self.isShown(read)
		if isShown {
			shownCount += 1
		}
		if isShown && settings.ShownCount < shownCount || !isShown && settings.ReadCount < len(files) {
			continue
		}
		hint := self.older(ctx, read, isShown)
		if hint == nil {
			continue
		}
		if slices.ContainsFunc(hints[:goneCount], func(gone *harnessFileHint) bool { return gone.name == hint.name }) {
			// the version that had the line is named already
			self.memory.hinted(hint.key, false)
			continue
		}
		hints = append(hints, hint)
	}
	slices.SortStableFunc(hints, func(a *harnessFileHint, b *harnessFileHint) int { return a.rank - b.rank })
	lines := []string{}
	for _, hint := range hints[:min(len(hints), settings.HintCount)] {
		lines = append(lines, hint.text)
		self.memory.hinted(hint.key, hint.isShown)
	}
	return lines
}

// What there is to say of the older versions of one file, nil for nothing (harness_versions.go).
func (self *harnessShellNoter) older(ctx context.Context, read *harnessShellRead, isShown bool) *harnessFileHint {
	name := self.shown(read.place)
	if read.version.Version < 2 || read.version.Copied || read.place.ref != "" {
		return nil
	}
	file := self.memory.file(name)
	if file != nil && file.isMade {
		// its versions are the run's own drafts
		return nil
	}
	versions := []*harnessFileVersion{{version: read.version.Version, time: harnessTimeZoneOf(self.look.network).MillisText(read.version.TimeMillis)}}
	if read.content != nil {
		text := self.seen.check(string(read.content))
		versions[0].text = &text
	}
	if newest := self.look.readOwn(ctx, read.place, read.version.Version, false); newest != nil {
		versions[0].isOwn = newest.agentId != nil && *newest.agentId == self.agentId
	}
	for version := read.version.Version - 1; 0 < version && len(versions) <= self.seen.settings.OlderCount; version -= 1 {
		versions = append(versions, self.look.versionOwn(ctx, read.place, version, self.agentId, self.seen.check))
		if versions[len(versions)-1].isAbsent {
			break
		}
	}
	said := harnessOlderTextOf(name, versions, self.seen.settings.HarnessNoteSettings)
	if said == nil || said.lostVersion == 0 && file != nil {
		// that the version from before the run is kept was said beside its change
		return nil
	}
	isChanged := false
	isFollowed := self.memory.isFollowed(name, said, versions, &isChanged)
	if isFollowed && (!isChanged || said.lostVersion == 0) {
		return nil
	}
	hint := &harnessFileHint{name: name, key: "older\x00" + name + "\x00" + strconv.FormatUint(said.lostVersion, 10), text: said.text, isShown: isShown, rank: 1}
	if said.lostVersion == 0 {
		hint.rank = 3
	}
	switch form := self.memory.hintForm(hint.key, isShown); {
	case form == harnessHintKnown:
		return nil
	case form == harnessHintAgain, isFollowed:
		if hint.text = said.short; hint.text == "" {
			return nil
		}
		hint.rank += 1
	}
	return hint
}
