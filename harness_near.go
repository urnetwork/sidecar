//go:build !ios_extension && !sidecar_http

// What is near where a search found nothing (DESIGN-COMPUTE §31.5, §32; CO-267): which of its words stand in which files, in
// how many, and the nearest word where one stands nowhere. It is counted from what the search itself reads, while it reads,
// so that it opens no file of its own and knows of none that the search wasn't given.
//
//	Nothing holds "blue lamp from Oren". The nearest of 41 files searched:
//	  /evs/shed/list.md:12  2 of 4 words: blue, lamp   "- one lamp, blue, for the porch"
//	Files that hold each word: blue 2, lamp 5, from 9, oren 0 (orin 3)
//
//	words    of a pattern: what it has beside its operators, classes and repeats. Of words, short ones count only where
//	         there are no others
//	held     a word that a text has in any case, with any accents, or as the start of a longer form or the longer form of it
//	nearest  a word of the texts that differs in few letters, or that begins alike and ends otherwise. A file that holds
//	         rare words comes before one that holds common ones
//	names    the same for a search by name, over the names it went through. One for an ending, as *.csv, looks at endings
//	inside   for a search by name, the same count over what the files hold, where the caller could read them
//	days     a search for the form of a day, as YYYY-MM-DD, is answered with those that the texts have (harness_days.go)
//	there    where nothing is near: the files that were looked at, by name where they are few, or else how many there are
//	         of each ending or in each folder
//
// Counting ends at a bound of bytes and of different words, and the answer then says of how many files it is.

package sidecar

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"math"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// A search of a script's own command, as it begins.
type HarnessScriptSearch struct {
	// As they were given: patterns of grep and rg, or of find's -name.
	Patterns []string
	// They are looked for as they are.
	Fixed bool
	// They are globs, and the names of files are looked at, not what is in them.
	Names bool
	// A | in them stands for itself.
	PlainBars bool
	// What was searched, by whole names.
	Places []string
}

// Hears what a search reads that doesn't fit, in the order it is read. Not for concurrent use.
type HarnessScriptSearchWatch interface {
	// A file whose name or lines are looked at next, by its whole name, "-" for standard input. A folder's ends with /.
	File(name string)
	Line(number int, line []byte)
	// The search is over, and whether it found anything.
	End(found bool)
}

// Hears what a script's commands look for, move and replace. Safe for concurrent use.
type HarnessScriptWatch interface {
	Search(search *HarnessScriptSearch) HarnessScriptSearchWatch
	// mv is about to move a file, by its whole names. false for one that stays where it is, and the watch says why.
	MayMove(ctx context.Context, from string, to string) bool
	// A file or a folder that mv moved, by its whole names.
	Moved(from string, to string)
	// A place of a line, valid until the call returns, that sed -i replaced in a file.
	Replaced(name string, number int, line []byte, start int, end int)
	// A file that sed -i left as it was, with its replacements and its deletions by a pattern as they were given, "" where it
	// did more than that, and all that it looked for.
	Unchanged(name string, commands string, patterns []string)
	// So many commands of a script that only lists them ran, and the others didn't, since one before them failed.
	Skipped(ranCount int, count int)
	// Nothing of the script ran, since a quote on a line of it is never closed. text is what follows it there.
	Unclosed(mark string, line int, text string)
	// What a command that changes files couldn't do, by whole names, the file's and where it should have gone, and why. The
	// command is "" for a redirection.
	Failed(command string, names []string, reason string)
	// A command that is there to change files begins, by its name.
	Changing(command string)
	// What a command asked of the script's files, and what came of it (harness_change_heard.go).
	Asked(change *HarnessScriptChange)
	// A file that a command left as it is where it was called to change it, and why.
	Kept(name string, reason string)
	// What the script's words are there to change, whether it ran or not: commands' names, and "> a.md".
	Changes(commands []string)
	// The folders that the script made and left empty.
	Empty(names []string)
}

type HarnessNearSettings struct {
	// How many words of a pattern are looked at, and how long a word has to be where a longer one stands beside it.
	WordCount  int
	WordLength int
	// How much of the texts and how many different words of them are counted, and how many files that hold any.
	ByteCount  int64
	TokenCount int
	HeldCount  int
	// How many files are shown.
	FileCount int
	// The least part of the best file's weight that a file shown has.
	WeightShare float64
}

func DefaultHarnessNearSettings() *HarnessNearSettings {
	return &HarnessNearSettings{WordCount: 8, WordLength: 4, ByteCount: 16 * 1024 * 1024, TokenCount: 100000, HeldCount: 2000, FileCount: 5, WeightShare: 0.4}
}

// One search's count. It is a HarnessScriptSearchWatch.
type harnessNearSearch struct {
	settings *HarnessNearSettings
	search   *HarnessScriptSearch
	words    []string
	// The live check of what the person hid, which reads a line whole before it is cut.
	check func(text string) string
	// Called once it ended.
	done func(search *harnessNearSearch, found bool)

	// What each word of the texts is to the search: 0 for nothing, the place of the word it holds counted from 1, or below
	// 0 for one that is near.
	tokenKinds map[string]int
	nearTokens []*harnessNearToken
	files      []*harnessNearFile
	current    *harnessNearFile
	// The files that were looked at, up to HeldCount.
	names []string
	// It looks for the ending of a name alone.
	isEnding bool
	// It looks for a day or a year by its form (harness_days.go), and the files looked at for one.
	isDayForm bool
	dayFiles  []*harnessDayFile
	// For a search by name: the count over the texts of those files, nil where nobody looked, and how many weren't read.
	inside      *harnessNearSearch
	unreadCount int
	// How many files were searched by an index alone, beside those that were read.
	passedCount int
	// It was given only what has some of the words, and not all that was searched.
	isPart bool
	// How many files it had when it last went on.
	startCount int
	// The file at hand's number, for a count of files by word.
	fileCount, countedCount int
	wordFileCounts          []int
	byteCount               int64
	isFull                  bool
	token                   []byte
}

type harnessNearFile struct {
	name string
	// Which of the words it holds, and those of its best line.
	held, lineHeld uint64
	line           int
	text           string
}

type harnessNearToken struct {
	text string
	// The place of the word that it is near to.
	word, distance int
	fileCount      int
	lastFile       int
	name           string
	line           int
	shown          string
	isHidden       bool
}

func newHarnessNearSearch(search *HarnessScriptSearch, settings *HarnessNearSettings, check func(text string) string, done func(search *harnessNearSearch, found bool)) *harnessNearSearch {
	self := &harnessNearSearch{settings: settings, search: search, check: check, done: done, tokenKinds: map[string]int{}}
	self.words = harnessNearWords(search, settings)
	self.wordFileCounts = make([]int, len(self.words))
	self.isDayForm = harnessIsDayForm(search)
	self.isEnding = search.Names && 0 < len(search.Patterns) && !slices.ContainsFunc(search.Patterns, func(pattern string) bool {
		ending, ok := strings.CutPrefix(pattern, "*.")
		return !ok || ending == "" || strings.ContainsFunc(ending, func(r rune) bool { return !harnessNearLetter(r) })
	})
	return self
}

var _ HarnessScriptSearchWatch = (*harnessNearSearch)(nil)

// Goes on with a search of the same command for the same thing in other files, which are one search to whoever reads the
// answer. false for another one.
func (self *harnessNearSearch) goOn(search *HarnessScriptSearch) bool {
	held := self.search
	if held.Fixed != search.Fixed || held.Names != search.Names || held.PlainBars != search.PlainBars || !slices.Equal(held.Patterns, search.Patterns) {
		return false
	}
	joined := *held
	joined.Places = append(slices.Clone(held.Places), search.Places...)
	self.search, self.startCount = &joined, self.fileCount
	return true
}

// Begins the count over what the files hold whose names a search looked at. The caller gives it their lines.
func (self *harnessNearSearch) lookInside() *harnessNearSearch {
	self.inside = newHarnessNearSearch(&HarnessScriptSearch{Patterns: self.search.Patterns, Places: self.search.Places}, self.settings, self.check, nil)
	self.inside.words, self.inside.wordFileCounts = self.words, make([]int, len(self.words))
	return self.inside
}

// The words that a pattern has, without its operators.
func harnessNearWords(search *HarnessScriptSearch, settings *HarnessNearSettings) []string {
	words := []string{}
	for _, pattern := range search.Patterns {
		for _, word := range strings.FieldsFunc(harnessPatternText(pattern, search), func(r rune) bool { return !harnessNearLetter(r) }) {
			if word = harnessNearFold(word); !slices.Contains(words, word) {
				words = append(words, word)
			}
		}
	}
	isShort := func(word string) bool {
		return utf8.RuneCountInString(word) < settings.WordLength && !strings.ContainsFunc(word, unicode.IsDigit)
	}
	if slices.ContainsFunc(words, func(word string) bool { return !isShort(word) }) {
		words = slices.DeleteFunc(words, isShort)
	}
	return words[:min(len(words), settings.WordCount)]
}

func harnessNearLetter(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r)
}

// A pattern with a space for each of its operators, and the letters that it surely has.
func harnessPatternText(pattern string, search *HarnessScriptSearch) string {
	if search.Fixed {
		return pattern
	}
	text, runes := []rune{}, []rune(pattern)
	if !search.Names {
		// how often something stands there is no word of it
		runes = []rune(harnessBracesPattern().ReplaceAllString(pattern, "{}"))
	}
	for i := 0; i < len(runes); i++ {
		switch r := runes[i]; {
		case r == '\\' && i+1 < len(runes):
			if i += 1; search.Names {
				text = append(text, runes[i])
				continue
			}
			text = append(text, ' ')
			if strings.ContainsRune("pPxu", runes[i]) && i+1 < len(runes) && runes[i+1] == '{' {
				i += max(0, slices.Index(runes[i:], '}'))
			}
		case r == '[':
			end := i + 1
			if end < len(runes) && strings.ContainsRune("^!", runes[end]) {
				end += 1
			}
			// a ] that comes first is one of the class
			if end += 1; len(runes) < end {
				end = len(runes)
			}
			for end < len(runes) && runes[end] != ']' {
				end += 1
			}
			text = append(text, harnessClassLetter(runes[i+1:min(end, len(runes))]))
			i = end
		case search.Names:
			text = append(text, r)
		case (r == '?' || r == '*') && 0 < len(text):
			// what stands before it needn't be there
			text[len(text)-1] = ' '
		case r == '{':
			if end := slices.Index(runes[i:], '}'); 0 < end {
				i += end
			}
			text = append(text, ' ')
		case r == '(' && i+1 < len(runes) && runes[i+1] == '?':
			for i+1 < len(runes) && !strings.ContainsRune(":)=!>", runes[i+1]) {
				i += 1
			}
			text = append(text, ' ')
		default:
			text = append(text, r)
		}
	}
	return string(text)
}

// A count in braces, as grep takes it with backslashes and without.
var harnessBracesPattern = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`\\?\{\d*,?\d*\\?\}`) })

// The one letter that a class of both its cases stands for, a space for any other class.
func harnessClassLetter(class []rune) rune {
	if len(class) == 2 && unicode.ToLower(class[0]) == unicode.ToLower(class[1]) && unicode.IsLetter(class[0]) {
		return unicode.ToLower(class[0])
	}
	return ' '
}

// A word without its case and its accents.
func harnessNearFold(word string) string {
	for i := range len(word) {
		if utf8.RuneSelf <= word[i] {
			if folded, err := indexNormalize([]byte(word)); err == nil {
				return strings.TrimSpace(string(folded))
			}
			break
		}
	}
	return strings.ToLower(word)
}

func (self *harnessNearSearch) File(name string) {
	if name == "-" {
		// what a command prints into a pipe is no file, and says nothing of what the files hold
		self.current = nil
		return
	}
	isFolder := strings.HasSuffix(name, "/")
	name = strings.TrimSuffix(name, "/")
	if 0 < self.startCount && slices.Contains(self.names, name) {
		// it was counted when the same search looked in it before
		self.current = nil
		return
	}
	if self.fileCount += 1; !isFolder && len(self.names) < self.settings.HeldCount {
		self.names = append(self.names, name)
	}
	if self.isFull = self.isFull || self.settings.ByteCount < self.byteCount; self.isFull {
		return
	}
	self.countedCount, self.current = self.fileCount, &harnessNearFile{name: name}
	if self.isDayForm && len(self.dayFiles) < self.settings.HeldCount {
		self.dayFiles = append(self.dayFiles, &harnessDayFile{name: name})
	}
	if self.search.Names {
		if !slices.ContainsFunc(self.search.Patterns, func(pattern string) bool { return strings.Contains(pattern, "/") }) {
			name = path.Base(name)
		}
		if self.isEnding {
			name = path.Ext(name)
		}
		self.Line(0, []byte(name))
	}
}

func (self *harnessNearSearch) Line(number int, line []byte) {
	file := self.current
	if self.isFull || file == nil || len(self.words) == 0 && !self.isDayForm {
		return
	}
	self.byteCount += int64(len(line))
	if self.isDayForm && 0 < number {
		self.lookForDay(file.name, number, line)
	}
	held := uint64(0)
	for start := 0; start < len(line); {
		r, size := utf8.DecodeRune(line[start:])
		if !harnessNearLetter(r) {
			start += size
			continue
		}
		end := start
		for end < len(line) {
			if r, size = utf8.DecodeRune(line[end:]); !harnessNearLetter(r) {
				break
			}
			end += size
		}
		word := line[start:end]
		start = end
		self.token = self.token[:0]
		plain := true
		for _, letter := range word {
			if 'A' <= letter && letter <= 'Z' {
				letter += 'a' - 'A'
			}
			plain = plain && letter < utf8.RuneSelf
			self.token = append(self.token, letter)
		}
		if !plain {
			self.token = append(self.token[:0], harnessNearFold(string(word))...)
		}
		kind, known := self.tokenKinds[string(self.token)]
		if !known {
			if self.settings.TokenCount <= len(self.tokenKinds) {
				self.isFull = true
				return
			}
			kind = self.judge(string(self.token))
			self.tokenKinds[string(self.token)] = kind
		}
		switch {
		case 0 < kind:
			held |= 1 << (kind - 1)
		case kind < 0:
			if token := self.nearTokens[-kind-1]; token.lastFile != self.fileCount {
				if token.lastFile, token.fileCount = self.fileCount, token.fileCount+1; token.fileCount == 1 {
					token.name, token.line, token.shown = file.name, number, self.cut(line, start-len(word))
					// a word of what is hidden is no word that is near
					token.isHidden = !strings.Contains(harnessNearFold(token.shown), token.text)
				}
			}
		}
	}
	if held == 0 {
		return
	}
	if file.held == 0 && len(self.files) < self.settings.HeldCount {
		self.files = append(self.files, file)
	}
	for i := range self.words {
		if bit := uint64(1) << i; held&bit != 0 && file.held&bit == 0 {
			self.wordFileCounts[i] += 1
		}
	}
	file.held |= held
	if harnessBitCount(file.lineHeld) < harnessBitCount(held) {
		file.lineHeld, file.line, file.text = held, number, self.cut(line, 0)
	}
}

func harnessBitCount(bits uint64) int {
	count := 0
	for ; bits != 0; bits &= bits - 1 {
		count += 1
	}
	return count
}

// A line that is kept, as it may be shown, from near a place in it on where it is long.
func (self *harnessNearSearch) cut(whole []byte, at int) string {
	const most = 512
	line := []byte(self.check(strings.ToValidUTF8(strings.TrimRight(string(whole), "\r\n"), "")))
	if start := at - most/8; most < len(line) && 0 < start {
		line = line[start:]
	}
	return strings.ToValidUTF8(string(line[:min(len(line), most)]), "")
}

// What a word of the texts is to the search. See tokenKinds.
func (self *harnessNearSearch) judge(token string) int {
	best, near := math.MaxInt, 0
	for i, word := range self.words {
		if token == word || harnessSameStem(token, word) {
			return i + 1
		}
		length := utf8.RuneCountInString(word)
		if length < self.settings.WordLength || strings.ContainsFunc(word, unicode.IsDigit) || 2 < max(len(token), len(word))-min(len(token), len(word)) {
			// one digit more or less is another number
			continue
		}
		if distance := harnessCommandDistance(token, word); distance <= max(1, min(2, length/4)) && distance < best {
			best, near = distance, i
		} else if best == math.MaxInt && harnessBeginsAlike(token, word) {
			// after all that differ in fewer letters
			best, near = 3, i
		}
	}
	if best == math.MaxInt {
		return 0
	}
	self.nearTokens = append(self.nearTokens, &harnessNearToken{text: token, word: near, distance: best})
	return -len(self.nearTokens)
}

// Whether one of two words is the other with an ending, as a plural is.
func harnessSameStem(a string, b string) bool {
	if len(b) < len(a) {
		a, b = b, a
	}
	return 4 <= len(a) && len(b)-len(a) <= 3 && strings.HasPrefix(b, a) && !strings.ContainsFunc(b, unicode.IsDigit)
}

// Whether two words are one with two endings, as washer and washing are.
func harnessBeginsAlike(a string, b string) bool {
	same := 0
	for same < len(a) && same < len(b) && a[same] == b[same] {
		same += 1
	}
	return 4 <= same && max(len(a), len(b)) <= 2*same && max(len(a), len(b))-same <= 3 && utf8.ValidString(a[:same])
}

func (self *harnessNearSearch) End(found bool) {
	if self.done != nil {
		self.done(self, found)
	}
}

// Whether the texts have any of the words, or one like them.
func (self *harnessNearSearch) hasNear() bool {
	return len(self.nearest()) != 0 || len(self.nearestTokens()) != 0
}

// What the answer says of it, "" for a search that had nothing to look at. header gives the names of the columns that a
// line of a file is under, "" for none.
func (self *harnessNearSearch) text(settings *HarnessNoteSettings, header func(name string, line int) string) string {
	if text := self.dayText(settings, header); text != "" {
		return text
	}
	if self.fileCount == 0 || len(self.words) == 0 {
		return ""
	}
	given := []string{}
	for _, pattern := range self.search.Patterns {
		given = append(given, strconv.Quote(harnessNoteLine(pattern, 0, settings)))
	}
	first := "Nothing holds " + harnessNoteFirst(given, settings) + "."
	if self.search.Names {
		first = "No name fits " + harnessNoteFirst(given, settings) + "."
	}
	files, tokens := self.nearest(), self.nearestTokens()
	searched := harnessCounted(self.fileCount, "file", "files") + " searched"
	if self.search.Names {
		searched = harnessCounted(self.fileCount, "name", "names")
	}
	if 0 < self.passedCount {
		searched = fmt.Sprintf("%s read, of %d searched", harnessCounted(self.countedCount, "file", "files"), self.fileCount+self.passedCount)
	} else if self.countedCount < self.fileCount {
		searched = fmt.Sprintf("the first %d of %s", self.countedCount, searched)
	}
	isNear, isInside := len(files) != 0 || len(tokens) != 0, self.inside != nil && self.inside.hasNear()
	there := ""
	if !isNear && !isInside {
		there = self.there(settings)
	}
	switch {
	case self.isPart:
		first += " The nearest:"
	case isNear:
		first += " The nearest of " + searched + ":"
	case !self.search.Names:
		if self.passedCount == 0 {
			searched = "the " + strings.TrimPrefix(searched, "the ")
		}
		if first = strings.TrimSuffix(first, ".") + ", nor a word like it, in " + searched; there != "" {
			first += ": " + there
		}
		there = ""
	case !self.isEnding:
		first += " Nor is there a word like it in " + searched + "."
	}
	lines := []string{first}
	if there != "" {
		lines = append(lines, there)
	}
	add := func(line string) {
		// the bound is for the files; what comes after them is short
		if len(strings.Join(lines, "\n"))+len(line) < settings.ByteCount {
			lines = append(lines, line)
		}
	}
	for _, line := range self.nearLines(files, tokens, settings, header) {
		add(line)
	}
	if counts := self.countLine(files, tokens); counts != "" && !(self.isPart && self.isFull) {
		lines = append(lines, counts)
	}
	if self.search.PlainBars {
		lines = append(lines, `Without -E, grep looks for the | itself. With -E it stands for "or".`)
	}
	switch {
	case !self.search.Names || self.isEnding || self.isPart || len(self.names) == 0:
	case isInside:
		files, tokens := self.inside.nearest(), self.inside.nearestTokens()
		lines = append(lines, "What the files hold, of "+harnessCounted(self.inside.countedCount, "file", "files")+" read:")
		for _, line := range self.inside.nearLines(files, tokens, settings, header) {
			add(line)
		}
		if counts := self.inside.countLine(files, tokens); counts != "" {
			lines = append(lines, counts)
		}
	case self.inside != nil && self.unreadCount == 0 && self.inside.countedCount == self.inside.fileCount:
		lines = append(lines, "None of the files holds a word like it either.")
	default:
		words := []string{}
		for _, word := range append([]string{strings.Join(self.words, "|")}, self.search.Places...) {
			words = append(words, harnessNoteWord(word))
		}
		command := "grep -ril "
		if 1 < len(self.words) {
			command = "grep -rilE "
		}
		lines = append(lines, "Only names were looked at. To look inside the files: "+command+strings.Join(words, " "))
	}
	return strings.Join(lines, "\n")
}

// A line for each file that is near, or for each word that is where no file has any of those looked for.
func (self *harnessNearSearch) nearLines(files []*harnessNearFile, tokens []*harnessNearToken, settings *HarnessNoteSettings, header func(name string, line int) string) []string {
	one, many := self.counted()
	lines, named := []string{}, map[string]bool{}
	for _, file := range files {
		held := []string{}
		for i, word := range self.words {
			if file.held&(1<<i) != 0 {
				held = append(held, word)
			}
		}
		words := ""
		if 1 < len(self.words) {
			words = fmt.Sprintf("  %d of %d words: %s", len(held), len(self.words), strings.Join(held, ", "))
		}
		lines = append(lines, "  "+self.place(file.name, file.line)+HarnessSanitizeLine(words)+self.shown(file.name, file.line, file.text, named, settings, header))
	}
	if len(files) == 0 {
		for _, token := range tokens {
			lines = append(lines, fmt.Sprintf("  %s  in %s, as %s%s", harnessShownName(token.text), harnessCounted(token.fileCount, one, many), self.place(token.name, token.line),
				self.shown(token.name, token.line, token.shown, named, settings, header)))
		}
	}
	return lines
}

func (self *harnessNearSearch) counted() (one string, many string) {
	if self.search.Names {
		return "name", "names"
	}
	return "file", "files"
}

// In how many files each word stands, and the nearest word of one that stands in none. "" where the lines say it all.
func (self *harnessNearSearch) countLine(files []*harnessNearFile, tokens []*harnessNearToken) string {
	if len(files) == 0 || len(self.words) < 2 {
		return ""
	}
	counts := []string{}
	for i, word := range self.words {
		count := word + " " + strconv.Itoa(self.wordFileCounts[i])
		if self.wordFileCounts[i] == 0 {
			if at := slices.IndexFunc(tokens, func(token *harnessNearToken) bool { return token.word == i }); 0 <= at {
				count += fmt.Sprintf(" (nearest: %s %d)", tokens[at].text, tokens[at].fileCount)
			}
		}
		counts = append(counts, HarnessSanitizeLine(count))
	}
	_, many := self.counted()
	first := strings.ToUpper(many[:1]) + many[1:]
	if 0 < self.passedCount {
		first = "Of those read, " + many
	}
	return first + " that hold each word: " + strings.Join(counts, ", ")
}

// The files that were looked at, by name where they are few, or else how many there are of each ending or in each folder.
func (self *harnessNearSearch) there(settings *HarnessNoteSettings) string {
	if len(self.names) == 0 {
		if self.search.Names {
			return "There is no file there."
		}
		return ""
	}
	first := "There " + map[bool]string{true: "is ", false: "are "}[len(self.names) == 1] + harnessCounted(len(self.names), "file", "files") + ": "
	if len(self.names) == self.settings.HeldCount {
		first = fmt.Sprintf("Of the first %d files: ", len(self.names))
	}
	if !self.search.Names {
		if first = ""; len(self.names) < self.fileCount {
			return ""
		}
	}
	if len(self.names) <= settings.NameCount {
		return first + harnessNoteNames(self.names, settings)
	}
	kindOf := func(name string) string { return cmp.Or(path.Ext(path.Base(name)), "no ending") }
	if !self.isEnding {
		common := path.Dir(self.names[0])
		for _, name := range self.names {
			for common != "/" && common != "." && !strings.HasPrefix(name, common+"/") {
				common = path.Dir(common)
			}
		}
		kindOf = func(name string) string {
			folder, _, isBelow := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(name, common), "/"), "/")
			if !isBelow {
				return common
			}
			return path.Join(common, folder) + "/"
		}
	}
	kindCounts := map[string]int{}
	for _, name := range self.names {
		kindCounts[kindOf(name)] += 1
	}
	kinds := slices.SortedFunc(maps.Keys(kindCounts), func(a string, b string) int {
		return cmp.Or(cmp.Compare(kindCounts[b], kindCounts[a]), strings.Compare(a, b))
	})
	for i, kind := range kinds {
		kinds[i] = fmt.Sprintf("%s %d", harnessShownName(kind), kindCounts[kind])
	}
	return first + harnessNoteFirst(kinds, settings)
}

func (self *harnessNearSearch) place(name string, line int) string {
	name = harnessShownName(name)
	if 0 < line {
		name += ":" + strconv.Itoa(line)
	}
	return name
}

// The line itself, with the names of its columns once a file.
func (self *harnessNearSearch) shown(name string, line int, text string, named map[string]bool, settings *HarnessNoteSettings, header func(name string, line int) string) string {
	if line == 0 {
		return ""
	}
	shown := "   " + strconv.Quote(harnessNoteLine(strings.TrimSpace(text), 0, settings))
	if header != nil && !named[name] {
		named[name] = true
		if columns := header(name, line); columns != "" {
			shown += " (columns " + HarnessSanitizeLine(columns) + ")"
		}
	}
	return shown
}

// The files that hold most of the words, rare ones before common ones.
func (self *harnessNearSearch) nearest() []*harnessNearFile {
	weights, numbers := map[*harnessNearFile]float64{}, uint64(0)
	for i, word := range self.words {
		if !strings.ContainsFunc(word, unicode.IsLetter) {
			numbers |= 1 << i
		}
	}
	held := slices.Clone(self.files)
	if harnessBitCount(numbers) < len(self.words) {
		// a number stands in many files, and says nothing of the word beside it
		held = slices.DeleteFunc(held, func(file *harnessNearFile) bool { return file.held&^numbers == 0 })
	}
	for _, file := range held {
		for i := range self.words {
			if file.held&(1<<i) != 0 {
				weight := math.Log(1 + float64(self.countedCount)/float64(self.wordFileCounts[i]))
				if weights[file] += weight; file.lineHeld&(1<<i) != 0 {
					// words that stand together are more than words of one file
					weights[file] += weight / 2
				}
			}
		}
	}
	files := held
	slices.SortStableFunc(files, func(a *harnessNearFile, b *harnessNearFile) int {
		return cmp.Or(cmp.Compare(weights[b], weights[a]), strings.Compare(a.name, b.name))
	})
	files = files[:min(len(files), self.settings.FileCount)]
	return slices.DeleteFunc(files, func(file *harnessNearFile) bool { return weights[file] < self.settings.WeightShare*weights[files[0]] })
}

func (self *harnessNearSearch) nearestTokens() []*harnessNearToken {
	tokens := slices.DeleteFunc(slices.Clone(self.nearTokens), func(token *harnessNearToken) bool { return token.isHidden })
	slices.SortStableFunc(tokens, func(a *harnessNearToken, b *harnessNearToken) int {
		return cmp.Or(cmp.Compare(a.distance, b.distance), cmp.Compare(b.fileCount, a.fileCount), strings.Compare(a.text, b.text))
	})
	return tokens[:min(len(tokens), self.settings.FileCount)]
}
