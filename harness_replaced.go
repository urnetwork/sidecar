//go:build !ios_extension && !sidecar_http

// What a replacement did beside what was meant, said by sed -i in a script and by edit (DESIGN-COMPUTE §31.5; CO-267):
//
//	1 of the 9 places held another number, "Pier 63" and not "Pier 6", and says "Dock 93" now: /evs/shed/list.csv:2
//	  to put that line back: ur evs undo /evs/shed/list.csv --version 4 --line 2
//	"Pier 6" still stands in 2 files that this command didn't change:
//	  /evs/attic/keys.md:3  "spare key: Pier 6"
//	  /evs/attic/log.md:14  "Mended at Pier 6"
//	  to change it there too: sed -i 's/Pier 6/Dock 9/g' /evs/attic/keys.md /evs/attic/log.md
//	Not searched: /evs/bank (locked: only your person can open it)
//
//	odd        a place where the text was a part of a longer number or word. A longer number is told wherever it is, and a
//	           longer word where most places held the text alone. The line itself stands among those that changed. Where no
//	           place held the text alone, and it is a number without a name, it is how longer ones begin: that is a fact
//	           without a way back, and none that the end asks of
//	stands     the text as whole words, where it is two words or a word and a number: a single word stands in too much. It is
//	           looked for in all that the call may read, by the quiet look and within its bounds, and what wasn't read
//	           counts as not searched. An amount and a day stand in many files that have nothing to do with each other, and
//	           nothing is said of those
//	call       the same change for the places where it still stands, only where the person's own words have the text, whole,
//	           and leave none of those places out, and where the new text doesn't hold the old one. Else it is what is there,
//	           and no advice: who meant one folder leaves the rest
//
// Both are asked again at the run's end, by the files as they are then (harness_open_facts.go).

package sidecar

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// What sed -i replaced one text by another in.
type harnessShellReplaced struct {
	text                  string
	wholeCount, partCount int
	// The places that were a part of a longer one, the first of them.
	odd []*harnessOddPlace
	// The first of those that held it alone, which show what stands there now.
	whole []*harnessOddPlace
	// Where all of them stood, as "/evs/shed/list.csv:3".
	places map[string]bool
}

// A place where the text was a part of a longer word or number.
type harnessOddPlace struct {
	name   string
	number int
	line   string
	// Where the longer one stood in the line.
	from, to int
	isNumber bool
	// How many of the script's calls had saved something before it.
	saveCount int
}

func (self *harnessOddPlace) longer() string { return self.line[self.from:self.to] }

// How many odd places a text is told of, and how many files that still hold it.
const (
	harnessOddCount    = 6
	harnessStillCount  = 6
	harnessPlacesCount = 10_000
)

// Whether two letters, or two digits, stand in one word or number.
func harnessGoesOn(a rune, b rune) bool {
	return unicode.IsLetter(a) && unicode.IsLetter(b) || unicode.IsDigit(a) && unicode.IsDigit(b)
}

// The word or number that line[start:end] is a part of, the same place for a whole one.
func harnessWholeAround(line []byte, start int, end int) (from int, to int) {
	from, to = start, end
	if start == end {
		return from, to
	}
	first, _ := utf8.DecodeRune(line[start:end])
	last, _ := utf8.DecodeLastRune(line[start:end])
	for 0 < from {
		before, size := utf8.DecodeLastRune(line[:from])
		if !harnessGoesOn(before, first) {
			break
		}
		from -= size
	}
	for to < len(line) {
		after, size := utf8.DecodeRune(line[to:])
		if !harnessGoesOn(last, after) {
			break
		}
		to += size
	}
	return from, to
}

// See HarnessScriptWatch.
func (self *harnessShellSeen) Replaced(name string, number int, line []byte, start int, end int) {
	from, to := harnessWholeAround(line, start, end)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	at := slices.IndexFunc(self.replaced, func(replaced *harnessShellReplaced) bool { return replaced.text == string(line[start:end]) })
	if at < 0 {
		if self.settings.SearchCount <= len(self.replaced) {
			return
		}
		at = len(self.replaced)
		self.replaced = append(self.replaced, &harnessShellReplaced{text: string(line[start:end]), places: map[string]bool{}})
	}
	replaced := self.replaced[at]
	if len(replaced.places) < harnessPlacesCount {
		replaced.places[fmt.Sprintf("%s:%d", name, number)] = true
	}
	whole := string(line)
	if from == start && to == end {
		if replaced.wholeCount += 1; len(replaced.whole) < harnessOddCount && isEvsPlaceText(name) && self.check(whole) == whole {
			replaced.whole = append(replaced.whole, &harnessOddPlace{name: name, number: number, line: whole, from: from, to: to})
		}
		return
	}
	replaced.partCount += 1
	// what the person hid may be longer than the word
	if len(replaced.odd) < harnessOddCount && isEvsPlaceText(name) && self.check(whole) == whole {
		before, _ := utf8.DecodeRune(line[from:])
		after, _ := utf8.DecodeLastRune(line[:to])
		replaced.odd = append(replaced.odd, &harnessOddPlace{name: name, number: number, line: whole, from: from, to: to, saveCount: self.saveCount,
			isNumber: from < start && unicode.IsDigit(before) || end < to && unicode.IsDigit(after)})
	}
}

// The odd places of a text that are told: a longer number always, and a longer word where it is the odd one.
func (self *harnessShellReplaced) told() []*harnessOddPlace {
	return slices.DeleteFunc(slices.Clone(self.odd), func(odd *harnessOddPlace) bool { return !odd.isNumber && self.wholeCount < self.partCount })
}

// Whether the text is how longer numbers begin or end, and was meant as that: digits that stood alone nowhere.
func (self *harnessShellReplaced) isPart() bool {
	return self.wholeCount == 0 && !strings.ContainsFunc(self.text, unicode.IsLetter)
}

// Whether a place that is odd was surely hit by accident: it is another number of a name that stood alone elsewhere, as Pier 63
// is beside Pier 6.
func (self *harnessShellReplaced) isAccident(odd *harnessOddPlace) bool {
	return odd.isNumber && self.wholeCount != 0 && 1 < len(strings.Fields(self.text)) && strings.ContainsFunc(self.text, unicode.IsLetter)
}

// "pine" and "oak"
func harnessQuotedNames(names []string, settings *HarnessNoteSettings) string {
	quoted := []string{}
	for _, name := range names {
		if text := strconv.Quote(harnessNoteLine(name, 0, settings)); !slices.Contains(quoted, text) {
			quoted = append(quoted, text)
		}
	}
	if len(quoted) < 2 {
		return strings.Join(quoted, "")
	}
	return strings.Join(quoted[:len(quoted)-1], ", ") + " and " + quoted[len(quoted)-1]
}

// The replacements that took a part of something else, with what stands there now and the way back.
func (self *harnessShellNoter) oddReplacements() []string {
	settings, lines := self.seen.settings.HarnessNoteSettings, []string{}
	for _, replaced := range self.seen.replaced {
		odd := replaced.told()
		if len(odd) == 0 {
			continue
		}
		longer, kind := []string{}, "a longer word"
		for _, one := range odd {
			if longer = append(longer, one.longer()); one.isNumber {
				kind = "another number"
			}
		}
		count, text := replaced.wholeCount+replaced.partCount, strconv.Quote(harnessNoteLine(replaced.text, 0, settings))
		if replaced.isPart() {
			which := fmt.Sprintf("None of the %d places held %s alone. It was a part of ", count, text)
			if count == 1 {
				which = fmt.Sprintf("The place didn't hold %s alone. It was a part of ", text)
			}
			lines = append(lines, which+harnessQuotedNames(longer, settings))
			continue
		}
		head := fmt.Sprintf("%d of the %d places held ", len(odd), count)
		if count == 1 {
			head = "The place held "
		}
		head += fmt.Sprintf("%s, %s and not %s", kind, harnessQuotedNames(longer, settings), text)
		places := []string{}
		for _, one := range odd {
			place, now := harnessShownName(one.name)+":"+strconv.Itoa(one.number), ""
			if after, isKnown := one.after(self.savedAs(one.name)); isKnown {
				if now = after[one.from : len(after)-(len(one.line)-one.to)]; now != "" {
					now = strconv.Quote(harnessNoteLine(now, 0, settings))
				}
				isAccident, back := replaced.isAccident(one), ""
				if isAccident {
					back = self.lineBack([]*harnessOddPlace{one})
				}
				self.memory.stands("odd\x00"+one.name+"\x00"+after, harnessOddStands(one, replaced.text, after, self.memory.atTurn(), isAccident, back))
			}
			switch {
			case len(odd) != 1 && now != "":
				place += fmt.Sprintf("  %s is %s now", strconv.Quote(harnessNoteLine(one.longer(), 0, settings)), now)
			case now != "":
				place = ", and says " + now + " now: " + place
			case len(odd) == 1:
				place = ": " + place
			}
			places = append(places, place)
		}
		if len(odd) == 1 {
			head += places[0]
		} else {
			head += ":\n  " + strings.Join(places, "\n  ")
		}
		if back := self.lineBack(odd); back != "" {
			head += "\n  to put " + map[bool]string{true: "that line", false: "those lines"}[len(odd) == 1] + " back: " + back
		}
		lines = append(lines, head)
	}
	return lines[:min(len(lines), self.seen.settings.VainCount)]
}

// The last save of a file by its whole name, nil for one that the script didn't change or that is gone.
func (self *harnessShellNoter) savedAs(name string) *harnessShellSave {
	place := self.placeOf(name)
	if place == nil {
		return nil
	}
	at := slices.IndexFunc(self.seen.saves, func(save *harnessShellSave) bool { return save.place == *place && !save.removed })
	if at < 0 {
		return nil
	}
	return self.seen.saves[at]
}

// What the line of the place is now, where only the replacement changed it.
func (self *harnessOddPlace) after(save *harnessShellSave) (line string, ok bool) {
	if save == nil {
		return "", false
	}
	lines := harnessTextLines(string(save.content))
	if len(lines) < self.number {
		return "", false
	}
	line = lines[self.number-1]
	before, rest := self.line[:self.from], self.line[self.to:]
	return line, len(before)+len(rest) <= len(line) && strings.HasPrefix(line, before) && strings.HasSuffix(line, rest)
}

// The calls that put the lines of places back as they were and leave the others, "" where no version of them is kept.
func (self *harnessShellNoter) lineBack(places []*harnessOddPlace) string {
	calls, lines := []string{}, map[string][]string{}
	for _, one := range places {
		save := self.savedAs(one.name)
		if _, isKnown := one.after(save); !isKnown || save.madeAfter(one.saveCount) == 0 {
			continue
		}
		call := fmt.Sprintf("ur evs undo %s --version %d --line ", harnessNoteWord(one.name), save.madeAfter(one.saveCount))
		if number := strconv.Itoa(one.number); !slices.Contains(lines[call], number) {
			if len(lines[call]) == 0 {
				calls = append(calls, call)
			}
			lines[call] = append(lines[call], number)
		}
	}
	for i, call := range calls {
		calls[i] = call + strings.Join(lines[call], ",")
	}
	return strings.Join(calls, "; ")
}

// A look at whether a line still stands as an odd replacement left it: what it held and what it says now, and for one that was
// surely hit by accident the call that puts it back, "" for none. The words are shown where they are a few plain ones. A place
// that the person's own words name was meant.
func harnessOddStands(odd *harnessOddPlace, text string, line string, turn int, isAccident bool, back string) func(ctx context.Context, look *harnessOpenLook) *harnessEndFact {
	held, now := odd.longer(), line[odd.from:len(line)-(len(odd.line)-odd.to)]
	return func(ctx context.Context, look *harnessOpenLook) *harnessEndFact {
		read := look.read(ctx, odd.name)
		if read == nil || !harnessPlainName(odd.name) || 0 <= harnessWholeIndex(look.asked, held) {
			return nil
		}
		lines, number := harnessTextLines(string(read.content)), odd.number
		if len(lines) < number || lines[number-1] != line {
			if number = slices.Index(lines, line) + 1; number == 0 {
				return nil
			}
		}
		said := fmt.Sprintf("turn %d: %s:%d", turn, odd.name, number)
		if !harnessIsPlainWords(held) || !harnessIsPlainWords(text) || !harnessIsPlainWords(now) {
			said += " held a longer number or word than the one that you replaced, and still stands as you left it"
		} else {
			said += fmt.Sprintf(" held %q, another %s than the %q that you replaced, and says %q now", held, map[bool]string{true: "number", false: "word"}[odd.isNumber], text, now)
		}
		if back != "" {
			said += ". To put it back"
		}
		return &harnessEndFact{text: said, call: back, isWeighed: !isAccident}
	}
}

// Whether a text is a few words that a line of the Harness's own may show.
func harnessIsPlainWords(text string) bool {
	return text != "" && utf8.RuneCountInString(text) <= harnessPlainNameCharCount/2 && utf8.ValidString(text) && HarnessSanitizeLine(text) == text &&
		!strings.ContainsFunc(text, func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsMark(r) && !unicode.IsDigit(r) && !strings.ContainsRune(" .,:-+#%_", r)
		})
}

// A text of two words, or of a word and a number: what stands in a file by itself seldom means something else.
func harnessIsPhrase(text string) bool {
	return 1 < len(strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })) && utf8.ValidString(text)
}

// Where a line holds text as whole words, -1 for nowhere.
func harnessWholeIndex(line string, text string) int {
	for at := 0; at <= len(line)-len(text) && text != ""; at += 1 {
		next := strings.Index(line[at:], text)
		if next < 0 {
			return -1
		}
		at += next
		if from, to := harnessWholeAround([]byte(line), at, at+len(text)); from == at && to == at+len(text) {
			return at
		}
	}
	return -1
}

// A line of a file.
type harnessFoundLine struct {
	name    string
	number  int
	line    string
	content string
	// The call at hand changed the file.
	isChanged bool
}

// A search of all that a call may read, for words that it has just replaced.
type harnessStillLook struct {
	look      *harnessQuietLook
	places    *EvsPlaces
	fileCount int
	time      time.Duration
	// What the call left of a file that it changed, nil for one that it didn't.
	saved func(place harnessShellPlace) []byte
	// Whether a line of a file is one that the call replaced the text in.
	isReplaced func(name string, number int) bool
	// The person's words, what stands now where the text was, "" where that isn't one text, and the files that it was
	// replaced in: whether the same change is offered for the others.
	asked, now    string
	replacedNames []string

	found         []*harnessFoundLine
	searchedCount int
	unreadCount   int
	// There are more files than were looked at.
	isPart bool
	locked []string
}

// The repositories of files that the call may read, and the names of those that are locked.
func (self *harnessQuietLook) repos(places *EvsPlaces) (repoIds []Id, locked []string) {
	names := map[Id]string{}
	for _, repoId := range self.network.RepoIds() {
		name := places.Path(repoId, "")
		if strings.HasPrefix(name, evsPlaceRoot+"/"+repoIdPrefix) || !self.guard.call.run.plainName(name) {
			continue
		}
		switch self.network.RepoKind(repoId) {
		case protocol.RepoKind_REPO_KIND_GENERAL:
			readable, installed := self.network.Allow(protocol.AclAction_ACL_ACTION_READ, AclResource{Kind: AclResourceRepo, RepoId: repoId}, self.files.clock.Now())
			if installed && readable.Allowed {
				repoIds, names[repoId] = append(repoIds, repoId), name
			}
		case protocol.RepoKind_REPO_KIND_SECRET:
			locked = append(locked, name)
		}
	}
	slices.SortFunc(repoIds, func(a Id, b Id) int { return strings.Compare(names[a], names[b]) })
	slices.Sort(locked)
	return repoIds, locked
}

func (self *harnessStillLook) search(ctx context.Context, text string) {
	ctx, cancel := context.WithTimeout(ctx, self.time)
	defer cancel()
	repoIds, locked := self.look.repos(self.places)
	self.locked = locked
	for _, repoId := range repoIds {
		folders := []string{""}
		for len(folders) != 0 {
			folder := folders[0]
			folders = folders[1:]
			if ctx.Err() != nil || self.fileCount <= self.searchedCount+self.unreadCount {
				self.isPart = true
				return
			}
			names := self.look.names(ctx, harnessShellPlace{repoId: repoId, path: folder})
			if names == nil {
				self.isPart = true
				continue
			}
			for _, name := range names {
				place := harnessShellPlace{repoId: repoId, path: path.Join(folder, name)}
				if strings.HasSuffix(name, "/") {
					if name != scriptGitName+"/" {
						folders = append(folders, place.path)
					}
					continue
				}
				if ctx.Err() != nil || self.fileCount <= self.searchedCount+self.unreadCount {
					self.isPart = true
					return
				}
				self.file(ctx, place, text)
			}
		}
	}
}

func (self *harnessStillLook) file(ctx context.Context, place harnessShellPlace, text string) {
	content := self.saved(place)
	isChanged := content != nil
	if !isChanged {
		read := self.look.read(ctx, place, 0)
		if read == nil {
			self.unreadCount += 1
			return
		}
		content = read.content
	}
	self.searchedCount += 1
	if !utf8.Valid(content) {
		return
	}
	name := self.places.File(EvsPlace{RepoId: place.repoId, Path: place.path})
	for i, line := range harnessTextLines(string(content)) {
		if at := harnessWholeIndex(line, text); 0 <= at && !self.isReplaced(name, i+1) {
			self.found = append(self.found, &harnessFoundLine{name: name, number: i + 1, line: line, content: string(content), isChanged: isChanged})
			return
		}
	}
}

// What wasn't searched, "" where all of it was.
func (self *harnessStillLook) notSearched() string {
	said := []string{}
	for _, name := range self.locked {
		said = append(said, harnessShownName(name)+" (locked: only your person can open it)")
	}
	if 0 < self.unreadCount {
		said = append(said, harnessCounted(self.unreadCount, "file", "files")+" that can't be shown here")
	}
	if self.isPart {
		said = append(said, "the files after the first "+strconv.Itoa(self.searchedCount+self.unreadCount))
	}
	return strings.Join(said, ", ")
}

// Where the text still stands, in lines of ours.
func (self *harnessStillLook) said(text string, check func(text string) string, settings *HarnessNoteSettings) string {
	quoted, rest := strconv.Quote(harnessNoteLine(text, 0, settings)), self.notSearched()
	if len(self.found) == 0 {
		if self.searchedCount == 0 {
			return ""
		}
		line := fmt.Sprintf("%s stands in none of the %d files that you can read now", quoted, self.searchedCount)
		if self.searchedCount == 1 {
			line = quoted + " doesn't stand in the 1 file that you can read any more"
		}
		if rest != "" {
			line += ". Not searched: " + rest
		}
		return line
	}
	head := fmt.Sprintf("%s still stands in %s", quoted, harnessCounted(len(self.found), "file", "files"))
	if !slices.ContainsFunc(self.found, func(found *harnessFoundLine) bool { return found.isChanged }) {
		head += " that this command didn't change"
	}
	lines := []string{head + ":"}
	for i, found := range self.found {
		if i == harnessStillCount {
			lines = append(lines, "  and "+harnessCounted(len(self.found)-i, "more file", "more files"))
			break
		}
		line := ""
		if check(found.line) == found.line {
			line = "  " + strconv.Quote(harnessNoteLine(found.line, harnessWholeIndex(found.line, text), settings))
		}
		lines = append(lines, fmt.Sprintf("  %s:%d%s", harnessShownName(found.name), found.number, line))
	}
	if call := self.swap(text, self.found); call != "" && check(call) == call {
		lines = append(lines, "  to change it there too: "+call)
	}
	if rest != "" {
		lines = append(lines, "Not searched: "+rest)
	}
	return strings.Join(lines, "\n")
}

// The call that makes the same change where the text still stands, "" where the person's words don't show that they want it in
// each of these places, and where no such call can be given.
func (self *harnessStillLook) swap(text string, found []*harnessFoundLine) string {
	names, content := []string{}, strings.Builder{}
	for _, one := range found {
		if !harnessIsAskedOf(self.asked, self.replacedNames, one.name) || !harnessHasNumber(self.asked, text) {
			return ""
		}
		names = append(names, one.name)
		content.WriteString(one.content + "\n")
	}
	if len(names) == 0 || harnessStillCount < len(names) {
		return ""
	}
	return harnessOfferedSwap(names, content.String(), text, self.now)
}

// What stands now where the script replaced the text, "" where that isn't one text or isn't known.
func (self *harnessShellNoter) nowOf(replaced *harnessShellReplaced) string {
	now := ""
	for _, one := range replaced.whole {
		after, isKnown := one.after(self.savedAs(one.name))
		if !isKnown {
			// another replacement went into that line
			continue
		}
		text := after[one.from : len(after)-(len(one.line)-one.to)]
		if text == "" || now != "" && now != text {
			return ""
		}
		now = text
	}
	return now
}

// Where the texts that the script replaced still stand, the first few of them.
func (self *harnessShellNoter) stillStands(ctx context.Context) []string {
	lines := []string{}
	for _, replaced := range self.seen.replaced {
		if !harnessIsPhrase(replaced.text) || self.seen.check(replaced.text) != replaced.text || self.seen.settings.VainCount <= len(lines) ||
			harnessIsAmount(replaced.text) || harnessHasDay(replaced.text) {
			continue
		}
		names := []string{}
		for place := range replaced.places {
			names = append(names, place[:strings.LastIndexByte(place, ':')])
		}
		now := self.nowOf(replaced)
		names, now = self.memory.replacedIn(replaced.text, now, names, self.seen.settings)
		look := &harnessStillLook{look: self.look, places: self.places, fileCount: self.seen.settings.InsideCount, time: self.seen.settings.InsideTime,
			asked: self.asked(), now: now, replacedNames: names,
			saved: func(place harnessShellPlace) []byte {
				if at := slices.IndexFunc(self.seen.saves, func(save *harnessShellSave) bool { return save.place == place && !save.removed }); 0 <= at {
					return self.seen.saves[at].content
				}
				return nil
			}, isReplaced: func(name string, number int) bool { return replaced.places[fmt.Sprintf("%s:%d", name, number)] }}
		look.search(ctx, replaced.text)
		if text := look.said(replaced.text, self.seen.check, self.seen.settings.HarnessNoteSettings); text != "" {
			lines = append(lines, text)
		}
	}
	return lines
}

// A text that the prompt replaced: in which files, and by what, "" where that isn't one text.
type harnessReplacedIn struct {
	names []string
	now   string
}

// The keys of the facts that a replaced text still stands somewhere.
const harnessStillKey = "still\x00"

// Keeps that a text was replaced in files, for the end of the prompt, and gives all that it was replaced in and by.
func (self *harnessRunMemory) replacedIn(text string, now string, names []string, settings *HarnessShellNoteSettings) ([]string, string) {
	if self == nil {
		return names, now
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.replaced == nil {
			self.replaced = map[string]*harnessReplacedIn{}
		}
		held := self.replaced[text]
		if held == nil {
			held = &harnessReplacedIn{now: now}
			self.replaced[text] = held
		}
		if held.now != now {
			held.now = ""
		}
		for _, name := range names {
			if !slices.Contains(held.names, name) && len(held.names) < harnessOpenCount {
				held.names = append(held.names, name)
			}
		}
		names, now = slices.Clone(held.names), held.now
	}()
	self.stands(harnessStillKey+text, harnessStillStands(text, now, names, self.atTurn(), settings))
	return names, now
}

// Whether a text is a number with what it counts, as 500 ml is and Pier 6 isn't.
func harnessIsAmount(text string) bool {
	counted := strings.TrimLeft(text, "0123456789.,/ \t")
	if counted == "" || counted == text || !unicode.IsDigit(rune(text[0])) {
		return false
	}
	return len(strings.FieldsFunc(counted, func(r rune) bool { return !unicode.IsLetter(r) })) == 1
}

// Whether a file that still holds a text that was replaced in others is within what the person asked for, by their words: all
// is where they name neither one of those files nor a folder that it is in, and else what they name themselves and what is in
// the folders that they named. The name of a repository counts for nothing here: it is often that of the thing itself.
func harnessIsAskedOf(asked string, replacedNames []string, name string) bool {
	hasScope := false
	for _, replaced := range replacedNames {
		depth := harnessNamedDepth(asked, replaced, true)
		if depth < 2 {
			continue
		}
		hasScope = true
		if parts := strings.Split(strings.TrimPrefix(replaced, evsPlaceRoot+"/"), "/"); harnessIsWithin(name, path.Join(evsPlaceRoot, path.Join(parts[:depth]...))) {
			return true
		}
	}
	return !hasScope || 1 < harnessNamedDepth(asked, name, true)
}

// A look at whether a text that was replaced in some files stands in others at the run's end that the person's words are about
// as well: work with its call where those words have the text itself, and else for the model to weigh. Where the new text
// holds the old one, what stands there may be the new one, and nothing is said.
func harnessStillStands(text string, now string, replacedNames []string, turn int, settings *HarnessShellNoteSettings) func(ctx context.Context, look *harnessOpenLook) *harnessEndFact {
	return func(ctx context.Context, open *harnessOpenLook) *harnessEndFact {
		if open.look == nil || strings.Contains(now, text) {
			return nil
		}
		look := &harnessStillLook{look: open.look, places: open.places, fileCount: settings.InsideCount, time: settings.InsideTime, asked: open.asked, now: now, replacedNames: replacedNames,
			saved: func(place harnessShellPlace) []byte { return nil }, isReplaced: func(name string, number int) bool { return false }}
		look.search(ctx, text)
		names, left := []string{}, []*harnessFoundLine{}
		for _, found := range look.found {
			if harnessPlainName(found.name) && harnessIsAskedOf(open.asked, replacedNames, found.name) {
				names, left = append(names, fmt.Sprintf("%s:%d", found.name, found.number)), append(left, found)
			}
		}
		if len(names) == 0 {
			return nil
		}
		where := " still stands in " + harnessNoteNames(names, settings.HarnessNoteSettings)
		if now == "" || !harnessIsPlainWords(text) || !harnessIsPlainWords(now) || !harnessHasNumber(open.asked, text) {
			return &harnessEndFact{text: fmt.Sprintf("the text that you replaced at turn %d%s", turn, where), isWeighed: true}
		}
		if call := look.swap(text, left); call != "" {
			return &harnessEndFact{text: strconv.Quote(text) + where + ". The same change there", call: call}
		}
		return &harnessEndFact{text: strconv.Quote(text) + where}
	}
}

// The text that one change of a file replaced by another, and that other one, where the same went in each of its lines that
// changed: whole words. "" for none, and for another one that isn't the same everywhere.
func harnessReplacedText(before string, after string) (text string, other string) {
	for _, pair := range harnessCompare(before, after).pairs {
		if pair.before == -1 || pair.after == -1 {
			return "", ""
		}
		old, now := harnessTextLines(before)[pair.before], harnessTextLines(after)[pair.after]
		start := harnessSameStart([]byte(old), []byte(now))
		end := 0
		for end < len(old)-start && end < len(now)-start && old[len(old)-1-end] == now[len(now)-1-end] {
			end += 1
		}
		for 0 < start && start < len(old) && !utf8.RuneStart(old[start]) {
			start -= 1
		}
		if len(old)-end <= start {
			return "", ""
		}
		from, to := harnessWholeAround([]byte(old), start, len(old)-end)
		one, by := strings.TrimSpace(old[from:to]), strings.TrimSpace(now[from:len(now)-(len(old)-to)])
		switch {
		case text == "":
			text, other = one, by
		case text != one:
			return "", ""
		case other != by:
			other = ""
		}
	}
	return text, other
}
