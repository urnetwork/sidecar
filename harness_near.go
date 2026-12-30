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
//	nearest  a word of the texts that differs in few letters. A file that holds rare words comes before one that holds
//	         common ones
//	names    the same for a search by name, over the names it went through
//
// Counting ends at a bound of bytes and of different words, and the answer then says of how many files it is.

package sidecar

import (
	"bytes"
	"cmp"
	"fmt"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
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
	// What was searched, as the command named it.
	Places []string
}

// Hears what a search reads that doesn't fit, in the order it is read. Not for concurrent use.
type HarnessScriptSearchWatch interface {
	// A file whose name or lines are looked at next, by its whole name, "-" for standard input.
	File(name string)
	Line(number int, line []byte)
	// The search is over, and whether it found anything.
	End(found bool)
}

// Hears what a script's commands look for and move. Safe for concurrent use.
type HarnessScriptWatch interface {
	Search(search *HarnessScriptSearch) HarnessScriptSearchWatch
	// A file or a folder that mv moved, by its whole names.
	Moved(from string, to string)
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
	// Called once it ended without anything found.
	done func(search *harnessNearSearch)

	// What each word of the texts is to the search: 0 for nothing, the place of the word it holds counted from 1, or below
	// 0 for one that is near.
	tokenKinds map[string]int
	nearTokens []*harnessNearToken
	files      []*harnessNearFile
	current    *harnessNearFile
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
}

func newHarnessNearSearch(search *HarnessScriptSearch, settings *HarnessNearSettings, done func(search *harnessNearSearch)) *harnessNearSearch {
	self := &harnessNearSearch{settings: settings, search: search, done: done, tokenKinds: map[string]int{}}
	self.words = harnessNearWords(search, settings)
	self.wordFileCounts = make([]int, len(self.words))
	return self
}

var _ HarnessScriptSearchWatch = (*harnessNearSearch)(nil)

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
	self.fileCount += 1
	if self.isFull = self.isFull || self.settings.ByteCount < self.byteCount; self.isFull {
		return
	}
	self.countedCount, self.current = self.fileCount, &harnessNearFile{name: name}
	if self.search.Names {
		if !slices.ContainsFunc(self.search.Patterns, func(pattern string) bool { return strings.Contains(pattern, "/") }) {
			name = path.Base(name)
		}
		self.Line(0, []byte(name))
	}
}

func (self *harnessNearSearch) Line(number int, line []byte) {
	file := self.current
	if self.isFull || file == nil || len(self.words) == 0 {
		return
	}
	self.byteCount += int64(len(line))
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

// A line that is kept, from near a place in it on where it is long.
func (self *harnessNearSearch) cut(line []byte, at int) string {
	const most = 512
	line = bytes.TrimRight(line, "\r\n")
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

func (self *harnessNearSearch) End(found bool) {
	if !found && self.done != nil {
		self.done(self)
	}
}

// What the answer says of it, "" for a search that had nothing to look at. header gives the names of the columns that a
// line of a file is under, "" for none.
func (self *harnessNearSearch) text(settings *HarnessNoteSettings, header func(name string, line int) string) string {
	if self.fileCount == 0 || len(self.words) == 0 {
		return ""
	}
	given := []string{}
	for _, pattern := range self.search.Patterns {
		given = append(given, strconv.Quote(harnessNoteLine(pattern, 0, settings)))
	}
	first := "Nothing holds " + harnessNoteNames(given, settings) + "."
	if self.search.Names {
		first = "No name fits " + harnessNoteNames(given, settings) + "."
	}
	files, tokens := self.nearest(), self.nearestTokens()
	searched := harnessCounted(self.fileCount, "file", "files") + " searched"
	if self.search.Names {
		searched = harnessCounted(self.fileCount, "name", "names")
	}
	if self.countedCount < self.fileCount {
		searched = fmt.Sprintf("the first %d of %s", self.countedCount, searched)
	}
	if len(files) == 0 && len(tokens) == 0 {
		first += " Nor is there a word like it in " + searched + "."
	} else {
		first += " The nearest of " + searched + ":"
	}
	lines := []string{first}
	add := func(line string) {
		// the bound is for the files; what comes after them is short
		if len(strings.Join(lines, "\n"))+len(line) < settings.ByteCount {
			lines = append(lines, line)
		}
	}
	named := map[string]bool{}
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
		add("  " + self.place(file.name, file.line) + HarnessSanitizeLine(words) + self.shown(file.name, file.line, file.text, named, settings, header))
	}
	if len(files) == 0 {
		for _, token := range tokens {
			add(fmt.Sprintf("  %s  in %s, as %s%s", HarnessSanitizeLine(token.text), harnessCounted(token.fileCount, "file", "files"), self.place(token.name, token.line),
				self.shown(token.name, token.line, token.shown, named, settings, header)))
		}
	} else if 1 < len(self.words) {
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
		lines = append(lines, "Files that hold each word: "+strings.Join(counts, ", "))
	}
	if self.search.PlainBars {
		lines = append(lines, `Without -E, grep looks for the | itself. With -E it stands for "or".`)
	}
	if self.search.Names {
		places := []string{}
		for _, place := range self.search.Places {
			places = append(places, harnessNoteWord(place))
		}
		lines = append(lines, "Only names were looked at. To look inside the files: grep -ril "+harnessNoteWord(slices.MaxFunc(self.words, func(a string, b string) int { return len(a) - len(b) }))+" "+strings.Join(places, " "))
	}
	return strings.Join(lines, "\n")
}

func (self *harnessNearSearch) place(name string, line int) string {
	if name == "-" {
		name = "standard input"
	}
	name = HarnessSanitizeLine(name)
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
	weights := map[*harnessNearFile]float64{}
	for _, file := range self.files {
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
	files := slices.Clone(self.files)
	slices.SortStableFunc(files, func(a *harnessNearFile, b *harnessNearFile) int {
		return cmp.Or(cmp.Compare(weights[b], weights[a]), strings.Compare(a.name, b.name))
	})
	files = files[:min(len(files), self.settings.FileCount)]
	return slices.DeleteFunc(files, func(file *harnessNearFile) bool { return weights[file] < self.settings.WeightShare*weights[files[0]] })
}

func (self *harnessNearSearch) nearestTokens() []*harnessNearToken {
	tokens := slices.Clone(self.nearTokens)
	slices.SortStableFunc(tokens, func(a *harnessNearToken, b *harnessNearToken) int {
		return cmp.Or(cmp.Compare(a.distance, b.distance), cmp.Compare(b.fileCount, a.fileCount), strings.Compare(a.text, b.text))
	})
	return tokens[:min(len(tokens), self.settings.FileCount)]
}
