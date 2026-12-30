//go:build !ios_extension && !sidecar_http

// What a replacement did beside what was meant, said by sed -i in a script and by edit (DESIGN-COMPUTE §31.5; CO-267):
//
//	1 of the 9 places held another number, "Pier 63" and not "Pier 6". It says "Dock 93" now:
//	  /evs/shed/list.csv:2 (columns name,place)
//	  2 - "Rope,Pier 63"
//	  2 + "Rope,Dock 93"
//	  to put the file back: ur evs read /evs/shed/list.csv --version 3 > /evs/shed/list.csv
//	"Pier 6" still stands in 2 files that this command didn't change:
//	  /evs/attic/keys.md:3  "spare key: Pier 6"
//	  /evs/attic/log.md:14  "Mended at Pier 6"
//	  not searched: /evs/bank (locked)
//
//	odd        a place where the text was a part of a longer number or word. A longer number is told wherever it is, and a
//	           longer word where most places held the text alone
//	stands     the text as whole words, where it is two words or a word and a number: a single word stands in too much. It is
//	           looked for in all that the call may read, by the quiet look and within its bounds, and what wasn't read
//	           counts as not searched
//	facts      what is there, and no advice: who meant one folder leaves the rest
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
	if from == start && to == end {
		replaced.wholeCount += 1
		return
	}
	replaced.partCount += 1
	// what the person hid may be longer than the word
	if whole := string(line); len(replaced.odd) < harnessOddCount && isEvsPlaceText(name) && self.check(whole) == whole {
		before, _ := utf8.DecodeRune(line[from:])
		after, _ := utf8.DecodeLastRune(line[:to])
		replaced.odd = append(replaced.odd, &harnessOddPlace{name: name, number: number, line: whole, from: from, to: to,
			isNumber: from < start && unicode.IsDigit(before) || end < to && unicode.IsDigit(after)})
	}
}

// The odd places of a text that are told: a longer number always, and a longer word where it is the odd one.
func (self *harnessShellReplaced) told() []*harnessOddPlace {
	return slices.DeleteFunc(slices.Clone(self.odd), func(odd *harnessOddPlace) bool { return !odd.isNumber && self.wholeCount < self.partCount })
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
func (self *harnessShellNoter) oddReplacements(ctx context.Context) []string {
	settings, lines := self.seen.settings.HarnessNoteSettings, []string{}
	for _, replaced := range self.seen.replaced {
		odd := replaced.told()
		if len(odd) == 0 {
			continue
		}
		longer, kind := []string{}, "longer word"
		for _, one := range odd {
			if longer = append(longer, one.longer()); one.isNumber {
				kind = "number"
			}
		}
		count := replaced.wholeCount + replaced.partCount
		which := fmt.Sprintf("%d of the %d places held", len(odd), count)
		if count == 1 {
			which = "The place held"
		}
		head := fmt.Sprintf("%s %s, %s and not %s", which, map[string]string{"number": "another number", "longer word": "a longer word"}[kind], harnessQuotedNames(longer, settings), strconv.Quote(harnessNoteLine(replaced.text, 0, settings)))
		places, files := []string{}, []string{}
		for _, one := range odd {
			save := self.savedAs(one.name)
			after, isKnown := one.after(save)
			place := "  " + HarnessSanitizeLine(one.name) + ":" + strconv.Itoa(one.number)
			if save != nil {
				place += (&harnessChange{path: one.name}).columnWords(string(save.content))
			}
			places = append(places, place, fmt.Sprintf("  %d - %s", one.number, strconv.Quote(harnessNoteLine(one.line, one.from, settings))))
			if isKnown {
				if now := after[one.from : len(after)-(len(one.line)-one.to)]; len(odd) == 1 && now != "" {
					head += ". It says " + strconv.Quote(harnessNoteLine(now, 0, settings)) + " now"
				}
				places = append(places, fmt.Sprintf("  %d + %s", one.number, strconv.Quote(harnessNoteLine(after, one.from, settings))))
				self.memory.stands("odd\x00"+one.name+"\x00"+after, true, harnessOddStands(one, replaced.text, after, self.memory.atTurn()))
			}
			if !slices.Contains(files, one.name) {
				files = append(files, one.name)
			}
		}
		for _, name := range files {
			if back := self.wayBack(ctx, name); back != "" {
				places = append(places, "  "+back)
			}
		}
		lines = append(lines, strings.Join(append([]string{head + ":"}, places...), "\n"))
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

// The call that puts a file back as this script found it, where the odd places are all that the script changed in it, and
// else the one that shows it. "" where no version of it is kept.
func (self *harnessShellNoter) wayBack(ctx context.Context, name string) string {
	save := self.savedAs(name)
	if save == nil || save.keptVersion() == 0 {
		return ""
	}
	before := self.text(self.read(ctx, save.place, save.base))
	if before == nil || !utf8.ValidString(*before) {
		return ""
	}
	odd := map[int]bool{}
	for _, replaced := range self.seen.replaced {
		for _, one := range replaced.told() {
			if one.name == name {
				odd[one.number] = true
			}
		}
	}
	changed := map[int]bool{}
	for _, pair := range harnessCompare(*before, string(save.content)).pairs {
		changed[pair.before+1] = true
	}
	word := harnessNoteWord(HarnessSanitizeLine(name))
	read := fmt.Sprintf("ur evs read %s --version %d", word, save.base)
	for number := range changed {
		if !odd[number] {
			return "the file as it was before this: " + read
		}
	}
	return "to put the file back: " + read + " > " + word
}

// A look at whether a line still stands as an odd replacement left it: what it held, what it says now, and the command that
// puts it back. The words are shown where they are a few plain ones. A place that the person's own words name was meant.
func harnessOddStands(odd *harnessOddPlace, text string, line string, turn int) func(ctx context.Context, look *harnessOpenLook) string {
	held, now := odd.longer(), line[odd.from:len(line)-(len(odd.line)-odd.to)]
	return func(ctx context.Context, look *harnessOpenLook) string {
		read := look.read(ctx, odd.name)
		if read == nil || !harnessPlainName(odd.name) || 0 <= harnessWholeIndex(look.asked, held) {
			return ""
		}
		lines, number := harnessTextLines(string(read.content)), odd.number
		if len(lines) < number || lines[number-1] != line {
			if number = slices.Index(lines, line) + 1; number == 0 {
				return ""
			}
		}
		place := fmt.Sprintf("turn %d: %s:%d", turn, odd.name, number)
		if !harnessIsPlainWords(held) || !harnessIsPlainWords(text) || !harnessIsPlainWords(now) || strings.Index(line, now) != odd.from {
			return place + " held a longer number or word than the one that you replaced, and still stands as you left it"
		}
		said := fmt.Sprintf("%s held %q, another %s than the %q that you replaced, and says %q now", place, held, map[bool]string{true: "number", false: "word"}[odd.isNumber], text, now)
		if look.asked != "" {
			said += ". Your person didn't name that one"
		}
		return said + fmt.Sprintf(". This puts it back: sed -i '%ds/%s/%s/' %s", number, strings.ReplaceAll(now, ".", `\.`), held, odd.name)
	}
}

// Whether a text is a few words that a line of the Harness's own may show and that sed takes as they are but for a dot.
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
	name   string
	number int
	line   string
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
			self.found = append(self.found, &harnessFoundLine{name: name, number: i + 1, line: line, isChanged: isChanged})
			return
		}
	}
}

// What wasn't searched, "" where all of it was.
func (self *harnessStillLook) notSearched() string {
	said := []string{}
	for _, name := range self.locked {
		said = append(said, name+" (locked)")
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
		lines = append(lines, fmt.Sprintf("  %s:%d%s", HarnessSanitizeLine(found.name), found.number, line))
	}
	if rest != "" {
		lines = append(lines, "  not searched: "+rest)
	}
	return strings.Join(lines, "\n")
}

// Where the texts that the script replaced still stand, the first few of them.
func (self *harnessShellNoter) stillStands(ctx context.Context) []string {
	lines := []string{}
	for _, replaced := range self.seen.replaced {
		if !harnessIsPhrase(replaced.text) || self.seen.check(replaced.text) != replaced.text || self.seen.settings.VainCount <= len(lines) {
			continue
		}
		look := &harnessStillLook{look: self.look, places: self.places, fileCount: self.seen.settings.InsideCount, time: self.seen.settings.InsideTime,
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
		self.memory.stands("still\x00"+replaced.text, false, harnessStillStands(replaced.text, self.memory.atTurn(), self.seen.settings))
	}
	return lines
}

// A look at whether a text that was replaced stands anywhere at the run's end.
func harnessStillStands(text string, turn int, settings *HarnessShellNoteSettings) func(ctx context.Context, look *harnessOpenLook) string {
	return func(ctx context.Context, open *harnessOpenLook) string {
		if open.look == nil {
			return ""
		}
		look := &harnessStillLook{look: open.look, places: open.places, fileCount: settings.InsideCount, time: settings.InsideTime,
			saved: func(place harnessShellPlace) []byte { return nil }, isReplaced: func(name string, number int) bool { return false }}
		look.search(ctx, text)
		names := []string{}
		for _, found := range look.found {
			if harnessPlainName(found.name) {
				names = append(names, fmt.Sprintf("%s:%d", found.name, found.number))
			}
		}
		if len(names) == 0 {
			return ""
		}
		return fmt.Sprintf("the text that you replaced at turn %d still stands in %s", turn, harnessNoteNames(names, settings.HarnessNoteSettings))
	}
}

// The text that one change of a file replaced by another, where the same one went in each of its lines that changed: whole
// words. "" for none.
func harnessReplacedText(before string, after string) string {
	text := ""
	for _, pair := range harnessCompare(before, after).pairs {
		if pair.before == -1 || pair.after == -1 {
			return ""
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
			return ""
		}
		from, to := harnessWholeAround([]byte(old), start, len(old)-end)
		if one := strings.TrimSpace(old[from:to]); text == "" || text == one {
			text = one
			continue
		}
		return ""
	}
	return text
}
