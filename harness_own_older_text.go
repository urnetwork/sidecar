//go:build !ios_extension && !sidecar_http

// A change that brings another file's line into a file which once had a part of its own on the same (DESIGN-COMPUTE §31.5).
// Whoever asks for what a file used to say wants that file's words, and a model that met the other file first takes the ones
// it saw:
//
//	Nothing was changed in /evs/shed/boat.md: line 5, "- 3 oars", was there before you began, and would be lost. The new line
//	is line 7 of /evs/shed/skiff.md, word for word. It goes in all the same where your call has the line beside it too
//	/evs/shed/boat.md had a part of its own, which isn't in it any more: version 2 took out 2 lines: "## Without oars", "One
//	pole." To put that back, and keep all that came since: ur evs undo /evs/shed/boat.md --version 2
//
//	line 6 of /evs/shed/boat.md is line 7 of /evs/shed/skiff.md, word for word. /evs/shed/boat.md had a part of its own, ...
//	to undo this and put back what version 2 took out: ur evs undo /evs/shed/boat.md --version 4 && ur evs undo ...
//
//	another's  a line of two words or more, but for the mark of a list or a heading, that the run was shown in another file of
//	           the network and that neither this file nor one of its last versions has
//	its own    lines that a version took out and that aren't back, under the heading that the other line stands under and that
//	           went with them, or on the same words (harness_own_older_words.go)
//	where      edit, a script's save, write and evs_write. The refusal comes in place of the one that would write the other's
//	           line into its calls (harness_odd_change.go), and below any other that an edit has
//	silent     where the person's words name the other file, where the run made it, and where a stranger may have written what
//	           this file held

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// One change of a file, held against the other files that the run was shown.
type harnessOwnOlder struct {
	look  *harnessQuietLook
	place harnessShellPlace
	name  string
	// The version that it is made on.
	base     uint64
	agentId  Id
	memory   *harnessRunMemory
	settings *HarnessShellNoteSettings
	// What the script at hand read, which the run's memory hasn't yet.
	reads []*harnessShellRead
	// The lines without a mark that find met in other files.
	found map[string]bool
}

// A line of another file that a change brings in.
type harnessAnothersLine struct {
	// Its place in what is looked at, and its words without a mark.
	at   int
	came string
	// The other file, the line's number in it, 0 where that isn't known, and the heading over it.
	source       string
	sourceNumber int
	heading      string
}

// Where it is from, as a sentence ends.
func (self *harnessAnothersLine) from() string {
	if self.sourceNumber == 0 {
		return "stands in " + harnessShownName(self.source) + ", word for word"
	}
	return fmt.Sprintf("is line %d of %s, word for word", self.sourceNumber, harnessShownName(self.source))
}

// The part that a file had itself: what one of its versions took out and what isn't back.
type harnessOwnPart struct {
	name    string
	version uint64
	gone    []string
}

func (self *harnessOwnPart) said(isShort bool, settings *HarnessNoteSettings) string {
	whole, short := harnessGoneWords(self.gone, false, settings)
	if isShort {
		whole = short
	}
	return fmt.Sprintf("%s had a part of its own, which isn't in it any more: version %d took out %s", harnessShownName(self.name), self.version, whole)
}

func (self *harnessOwnPart) undo() string {
	return fmt.Sprintf("ur evs undo %s --version %d", harnessNoteWord(self.name), self.version)
}

// The texts of other files that the run was shown, by their whole names, those aside that the person named and those that it
// made itself.
func (self *harnessOwnOlder) sources(ctx context.Context) []*harnessReadText {
	places := harnessPlacesOf(ctx, self.look.network, self.look.files.clock.Now())
	texts := self.memory.textsRead()
	for _, read := range self.reads {
		if read.place.ref == "" {
			texts = append(texts, &harnessReadText{name: places.File(EvsPlace{RepoId: read.place.repoId, Path: read.place.path}), text: string(read.content)})
		}
	}
	asked, sources := self.look.guard.call.agent.personWords(), []*harnessReadText{}
	for _, read := range slices.Backward(texts) {
		if !isEvsPlaceText(read.name) {
			continue
		}
		place, err := places.Place("", read.name)
		if err != nil || place.Path == "" || place.Ref != "" {
			continue
		}
		name := places.File(EvsPlace{RepoId: place.RepoId, Path: place.Path})
		file := self.memory.file(name)
		if name == self.name || !harnessPlainName(name) || harnessNamesBare(asked, name) || file != nil && (file.isMade || file.movedTo == self.name) {
			continue
		}
		sources = append(sources, &harnessReadText{name: name, text: read.text})
	}
	return sources
}

// The first of lines, by their places, that is another file's while this one had its own part on the same, nil for none.
// newest is the file as it would be told, nil for the version that the change is made on.
func (self *harnessOwnOlder) find(ctx context.Context, lines map[int]string, stood []string, newest *harnessFileVersion) (*harnessAnothersLine, *harnessOwnPart) {
	self.found = map[string]bool{}
	wanted, others := map[string]int{}, []*harnessAnothersLine{}
	for at, line := range lines {
		came := harnessUnmarkedLine(line)
		if held, ok := wanted[came]; harnessIsPhrase(came) && !slices.Contains(stood, came) && (!ok || at < held) {
			wanted[came] = at
		}
	}
	if len(wanted) == 0 {
		return nil, nil
	}
	for _, source := range self.sources(ctx) {
		shown := harnessTextLines(source.text)
		for i, line := range shown {
			came := harnessUnmarkedLine(line)
			if at, ok := wanted[came]; ok && !self.found[came] {
				self.found[came] = true
				others = append(others, &harnessAnothersLine{at: at, came: came, source: source.name, heading: harnessHeadingOver(shown, i)})
			}
		}
	}
	if len(others) == 0 {
		return nil, nil
	}
	slices.SortFunc(others, func(a *harnessAnothersLine, b *harnessAnothersLine) int { return a.at - b.at })
	versions, had := self.versions(ctx, newest)
	if len(versions) == 0 || versions[0].text == nil {
		return nil, nil
	}
	places := harnessPlacesOf(ctx, self.look.network, self.look.files.clock.Now())
	for _, another := range others[:min(len(others), self.settings.ListedCount)] {
		if had[another.came] {
			continue
		}
		// a search shows a line without what stands over it
		if place, err := places.Place("", another.source); err == nil {
			another.lookUp(self.look.read(ctx, harnessShellPlace{repoId: place.RepoId, path: place.Path}, 0))
		}
		if part := self.part(another, versions); part != nil {
			return another, part
		}
	}
	return nil, nil
}

// Sets where in its file the line stands, as the file is now.
func (self *harnessAnothersLine) lookUp(read *harnessShellRead) {
	if read == nil {
		return
	}
	lines := harnessTextLines(string(read.content))
	if at := slices.IndexFunc(lines, func(line string) bool { return harnessUnmarkedLine(line) == self.came }); 0 <= at {
		self.sourceNumber, self.heading = at+1, harnessHeadingOver(lines, at)
	}
}

// The file's last versions, the newest first, and the lines without a mark of those that the change is made after.
func (self *harnessOwnOlder) versions(ctx context.Context, newest *harnessFileVersion) (versions []*harnessFileVersion, had map[string]bool) {
	had = map[string]bool{}
	if newest != nil {
		versions = append(versions, newest)
	}
	for _, older := range self.look.lastVersions(ctx, self.place, self.base, self.agentId, self.look.guard.call.run.checkedText, self.settings.OlderCount) {
		if older.text != nil && !older.isOwn {
			for _, line := range harnessUnmarkedLines(*older.text) {
				had[line] = true
			}
		}
		versions = append(versions, older)
	}
	return versions, had
}

// What the file itself had on the same as another's line, nil for nothing.
func (self *harnessOwnOlder) part(another *harnessAnothersLine, versions []*harnessFileVersion) *harnessOwnPart {
	standing := map[string]bool{}
	for _, line := range harnessTextLines(*versions[0].text) {
		standing[strings.TrimSpace(line)] = true
	}
	for i, before := range versions[1:] {
		version := versions[i]
		if version.isOwn || before.isCounted || !version.follows(before) {
			continue
		}
		if gone := harnessGoneLines(before, version, standing); harnessIsOwnPart(gone, another.came, another.heading) {
			return &harnessOwnPart{name: self.name, version: version.version, gone: gone}
		}
	}
	return nil
}

// A refusal with the way that leads on in its place, for the time when it comes again (harness_refused_again.go).
type harnessRefusalWay struct {
	error
	way string
}

func (self *harnessRefusalWay) Unwrap() error { return self.error }

// What a refused change is answered with where one of added is another file's line and this file had its own part, "" for no
// such change. head is what is said first, tail what is said of the new line, and most the longest that all may be.
func (self *harnessOwnOlder) refused(ctx context.Context, head string, tail string, before string, added []string, most int) (text string, way string) {
	if self.base < 2 || self.place.ref != "" || !harnessPlainName(self.name) {
		return "", ""
	}
	lines := map[int]string{}
	for i, line := range added {
		lines[i] = line
	}
	another, part := self.find(ctx, lines, harnessUnmarkedLines(before), nil)
	if part == nil {
		return "", ""
	}
	for _, isShort := range []bool{false, true} {
		way = part.said(isShort, self.settings.HarnessNoteSettings) + ". To put that back, and keep all that came since: " + part.undo()
		if text = head + "The new line " + another.from() + tail + "\n" + way; len(text) <= most {
			return text, way
		}
	}
	return "", ""
}

// How a call says that the other file's line is meant, which is the same for edit and for a script (harness_odd_change.go).
const harnessAnothersAllTheSame = ". It goes in all the same where your call has the line beside it too"

// The beginning of what is said of an odd line whose place another file's would take, up to that one.
func (self *harnessOddLine) lost(settings *HarnessNoteSettings) string {
	return fmt.Sprintf("line %d, %s, was there before you began, and would be lost. ", self.number, strconv.Quote(harnessNoteLine(strings.TrimSpace(self.held), 0, settings)))
}

// Why an edit isn't made, err itself where none of its lines is another file's. after is what it would have made, "" where it
// came to none.
func (self *harnessOwnOlder) refusal(ctx context.Context, edit *harnessEditArgs, err error, before string, after string) error {
	odd := harnessOddLineOf(self.name, before, after)
	isOdd, unfit := errors.Is(err, errHarnessOddChange) && odd != nil, (*harnessEditRefusal)(nil)
	if !isOdd && !errors.As(err, &unfit) || isOdd && odd.sameAs != 0 {
		return err
	}
	added := []string{}
	for _, one := range edit.Edits {
		added = append(added, harnessTextLines(harnessEditLineEnds(one.NewText))...)
	}
	most := harnessToolRefusalLimit(self.look.guard.call.agent.harness.settings.ToolRefusalByteCount)
	if isOdd {
		if text, way := self.refused(ctx, "Nothing was changed in "+harnessShownName(self.name)+": "+odd.lost(self.settings.HarnessNoteSettings), harnessAnothersAllTheSame, before, added, most); text != "" {
			return &harnessRefusalWay{error: refusalSaying(errHarnessOddChange, text), way: way}
		}
		return err
	}
	for _, said := range []error{err, harnessEditErrorOutside(err)} {
		if text, way := self.refused(ctx, said.Error()+"\n", "", before, added, most); text != "" {
			return &harnessRefusalWay{error: refusalSaying(err, text), way: way}
		}
	}
	return err
}

// The same for what a script saves, text being what is said of the save without it.
func (self *harnessAgent) oddSaveSaid(ctx context.Context, look *harnessQuietLook, seen *harnessShellSeen, odd *ScriptOddLook, params *ScriptSaveParams, refusal *ScriptRefusal, text string) string {
	at := slices.IndexFunc(params.Changes, func(change *ScriptChange) bool { return change.Path == refusal.Path })
	if at < 0 {
		return text
	}
	change := params.Changes[at]
	before, ok := odd.Read(ctx, params.RepoId, change)
	name := odd.Name(ctx, params.RepoId, change)
	line := harnessOddLineOf(name, before, string(change.Content))
	if !ok || line == nil || line.sameAs != 0 {
		return text
	}
	older := &harnessOwnOlder{look: look, place: harnessShellPlace{repoId: params.RepoId, path: change.Path}, name: name, base: change.BaseVersion,
		agentId: look.guard.call.AgentId(), memory: self.runMemory(self.run.runId), settings: seen.settings, reads: seen.readsSoFar()}
	said, _ := older.refused(ctx, harnessShownName(name)+" wasn't changed: "+line.lost(seen.settings.HarnessNoteSettings), harnessAnothersAllTheSame, before, line.now, harnessToolRefusalLimit(self.harness.settings.ToolRefusalByteCount))
	if said == "" {
		return text
	}
	if others := len(params.Changes) - 1; 0 < others {
		said += "\n" + text[strings.LastIndexByte(text, '\n')+1:]
	}
	return said
}

// What the script read by now.
func (self *harnessShellSeen) readsSoFar() []*harnessShellRead {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.reads)
}

// What the run was shown of files, mail and pages so far.
func (self *harnessRunMemory) textsRead() []*harnessReadText {
	if self == nil {
		return []*harnessReadText{}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.texts)
}

// What is said of a change that was made with another file's line, none where there is no such line.
func (self *harnessHalfBack) anothers(ctx context.Context, compared *harnessCompared, stood []string, after string) []string {
	older := &harnessOwnOlder{look: self.look, place: self.place, name: self.name, base: self.base, agentId: self.agentId, memory: self.memory, settings: self.settings, reads: self.reads}
	lines := map[int]string{}
	for _, pair := range compared.pairs {
		if pair.after != -1 {
			lines[pair.after] = string(compared.afterLines[pair.after])
		}
	}
	another, part := older.find(ctx, lines, stood, &harnessFileVersion{version: self.base + 1, text: &after, isOwn: true})
	if part == nil {
		return []string{}
	}
	first := fmt.Sprintf("line %d of %s %s. %s", another.at+1, harnessShownName(self.name), another.from(), part.said(false, self.settings.HarnessNoteSettings))
	self.memory.stands("another\x00"+self.name, harnessAnothersStands(another, part, self.memory.atTurn()))
	if 1 < self.madeCount {
		// several saves of one script, which one call doesn't undo
		return []string{first + ". What each version changed: ur evs history " + harnessNoteWord(self.name)}
	}
	return []string{first, fmt.Sprintf("to undo this and put back what version %d took out: ur evs undo %s --version %d%s && %s", part.version, harnessNoteWord(self.name), self.base+1,
		older.undoneLines(compared, another), part.undo())}
}

// Which lines of the change are to be undone, "" for all of it: those of the other file and of the file's own part, where the
// change did something else too and they stand together.
func (self *harnessOwnOlder) undoneLines(compared *harnessCompared, another *harnessAnothersLine) string {
	from, to, others := another.at, another.at, []int{}
	for _, pair := range compared.pairs {
		if pair.after == -1 {
			// a line that only went has no number to name it by
			return ""
		}
		line := string(compared.afterLines[pair.after])
		if self.found[harnessUnmarkedLine(line)] || harnessHeadingOf(line) != "" && harnessHeadingOf(line) == another.heading {
			from, to = min(from, pair.after), max(to, pair.after)
			continue
		}
		others = append(others, pair.after)
	}
	if len(others) == 0 || slices.ContainsFunc(others, func(at int) bool { return from < at && at < to }) {
		return ""
	}
	if from == to {
		return " --line " + strconv.Itoa(from+1)
	}
	return fmt.Sprintf(" --line %d-%d", from+1, to+1)
}

// A look at whether the other file's line still stands, and the file's own part doesn't.
func harnessAnothersStands(another *harnessAnothersLine, part *harnessOwnPart, turn int) func(ctx context.Context, look *harnessOpenLook) *harnessEndFact {
	return func(ctx context.Context, look *harnessOpenLook) *harnessEndFact {
		read := look.read(ctx, part.name)
		if read == nil {
			return nil
		}
		lines := harnessTextLines(string(read.content))
		at := slices.IndexFunc(lines, func(line string) bool { return harnessUnmarkedLine(line) == another.came })
		isBack := !slices.ContainsFunc(part.gone, func(gone string) bool {
			return !slices.ContainsFunc(lines, func(line string) bool { return strings.TrimSpace(line) == gone })
		})
		if at < 0 || isBack {
			return nil
		}
		return &harnessEndFact{isWeighed: true, text: fmt.Sprintf("turn %d: line %d of %s %s, and what version %d took out of %s itself isn't back", turn, at+1, harnessShownName(part.name), another.from(), part.version, harnessShownName(part.name))}
	}
}

// Why an edit of a file of the network isn't made, err itself where none of its lines is another file's. call is the look at
// the file that the edit made, whose version it is on.
func (self *harnessAgent) anothersRefusal(ctx context.Context, call *HarnessCall, place *EvsPlace, file string, base uint64, edit *harnessEditArgs, err error, before string, stood string, after string) error {
	network, settings := self.harness.network, DefaultHarnessShellNoteSettings()
	ctx, cancel := context.WithTimeout(ctx, settings.Time)
	defer cancel()
	older := &harnessOwnOlder{look: newHarnessQuietLook(network, self.harness.clock, &harnessShellGuard{network: network, call: call}), place: harnessShellPlace{repoId: place.RepoId, path: place.Path},
		name: file, base: base, agentId: call.AgentId(), memory: self.runMemory(self.run.runId), settings: settings}
	if stood != "" {
		// a document's text, and not what the file holds
		before = stood
	}
	return older.refusal(ctx, edit, err, before, after)
}
