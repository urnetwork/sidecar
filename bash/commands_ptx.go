package bash

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The files of a permuted index, one after the other in one text, so that a place in it says which file it is in.
type indexFile struct {
	name       string
	begin, end int
	// The lines of the files before it, which its own are counted from.
	lineCount int64
}

// A part of the text, as a field of a line holds it. cut says that more would follow, or came before.
type indexField struct {
	from, to int
	cut      bool
}

// A word that the index has a line for.
type indexEntry struct {
	key  indexField
	file *indexFile
	// The sentence or line around it.
	left, right int
	// The line it is on, or where its reference begins.
	line      int64
	reference int
}

// Makes a permuted index as GNU's ptx does: a line for each word, with what stands around it.
type indexer struct {
	ctx  context.Context
	call *Call
	out  *bufio.Writer

	text  []byte
	files []*indexFile
	// What parts words from others: an expression, or the bytes they are of.
	word      *regexp.Regexp
	letters   [256]bool
	context   *regexp.Regexp
	folds     bool
	ignored   map[string]bool
	only      map[string]bool
	entries   []*indexEntry
	longest   int
	lineCount int64

	// As ptx was before GNU's.
	old               bool
	names, references bool
	rightReference    bool
	width, gap        int
	mark              string
	macro             string
	format            string

	referenceWidth int
	half           int
	beforeMost     int
	afterMost      int
}

func (self *indexer) passBlanks(at int, end int) int {
	for at < end && isSpaceByte(int(self.text[at])) {
		at += 1
	}
	return at
}

func (self *indexer) dropBlanks(at int, begin int) int {
	for begin < at && isSpaceByte(int(self.text[at-1])) {
		at -= 1
	}
	return at
}

func (self *indexer) passOthers(at int, end int) int {
	for at < end && !isSpaceByte(int(self.text[at])) {
		at += 1
	}
	return at
}

// Passes a word, or one character that is in none.
func (self *indexer) pass(at int, end int) int {
	if self.word != nil {
		if match := self.word.FindSubmatchIndex(self.text[at:end]); match != nil && match[0] == 0 {
			return at + match[1]
		}
		return at + 1
	}
	if !self.letters[self.text[at]] {
		return at + 1
	}
	for at < end && self.letters[self.text[at]] {
		at += 1
	}
	return at
}

func (self *indexer) fold(word []byte) string {
	if self.folds {
		word = upperLetters(word)
	}
	return string(word)
}

// Reads a file of words, one on each line. An empty one is as none.
func (self *indexer) readWords(name string) (map[string]bool, error) {
	content, err := self.readFile(name)
	if err != nil {
		return nil, err
	}
	words := map[string]bool{}
	for line := range bytes.SplitSeq(content, []byte{'\n'}) {
		if 0 < len(line) {
			words[self.fold(line)] = true
		}
	}
	if len(words) == 0 {
		return nil, nil
	}
	return words, nil
}

func (self *indexer) readFile(name string) ([]byte, error) {
	reader, err := self.call.openInput(self.ctx, name)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return self.call.hold(reader)
}

// GNU's takes a sentence's end that is where the sentence begins as an end without a length, and goes no further.
var errEmptySentence = errors.New("error: regular expression has a match of length zero")

// Finds the words of a file.
func (self *indexer) scan(file *indexFile) error {
	// how far lines have been counted, where the one there begins, and how long its reference is
	counted, line, referenceLength := file.begin, file.begin, 0
	if self.references {
		counted = self.passOthers(counted, file.end)
		referenceLength = counted - line
		counted = self.passBlanks(counted, file.end)
	}
	count := func(to int) {
		for counted < to {
			counted += 1
			if self.text[counted-1] != '\n' {
				continue
			}
			self.lineCount += 1
			line = counted
			counted = self.passOthers(counted, file.end)
			referenceLength = counted - line
		}
	}
	next := 0
	for at := file.begin; at < file.end; at = next {
		begin := at
		if next = file.end; self.context != nil {
			match := self.context.FindSubmatchIndex(self.text[at:file.end])
			if match != nil && match[0] == 0 {
				return errEmptySentence
			}
			if match != nil {
				next = at + match[1]
			}
		}
		end := self.dropBlanks(next, begin)
		if err := self.ctx.Err(); err != nil {
			return err
		}
		for {
			from, to := 0, 0
			if self.word != nil {
				if end < at {
					break
				}
				match := self.word.FindSubmatchIndex(self.text[at:end])
				if match == nil {
					break
				}
				from, to = at+match[0], at+match[1]
			} else {
				for from = at; from < end && !self.letters[self.text[from]]; from++ {
				}
				if end <= from {
					break
				}
				to = self.pass(from, end)
			}
			if at = to; from == to {
				at += 1
				continue
			}
			self.longest = max(self.longest, to-from)
			if self.references {
				if count(from); from < counted {
					// it is in a reference
					continue
				}
			}
			word := self.fold(self.text[from:to])
			if self.ignored[word] || self.only != nil && !self.only[word] {
				continue
			}
			entry := &indexEntry{key: indexField{from: from, to: to}, file: file}
			if self.names {
				count(from)
				entry.line = self.lineCount
			} else if self.references {
				entry.reference = line
				self.referenceWidth = max(self.referenceWidth, referenceLength)
			}
			if self.references && line == begin {
				begin = self.passBlanks(self.passOthers(begin, end), end)
			}
			entry.left, entry.right = begin, end
			if self.entries = append(self.entries, entry); self.call.Settings.HoldByteCount < int64(len(self.entries))*indexEntryByteCount {
				return errHoldLimit
			}
		}
	}
	return nil
}

// Works out how wide the fields of a line are.
func (self *indexer) measure() {
	if self.names {
		self.referenceWidth = 0
		for i, file := range self.files {
			last := self.lineCount
			if i+1 < len(self.files) {
				last = self.files[i+1].lineCount
			}
			self.referenceWidth = max(self.referenceWidth, len(file.name)+len(strconv.FormatInt(last-file.lineCount+1, 10)))
		}
		self.referenceWidth += 1
	}
	if (self.names || self.references) && !self.rightReference {
		self.width -= self.referenceWidth + self.gap
	}
	self.half = max(0, self.width) / 2
	self.beforeMost, self.afterMost = self.half-self.gap, self.half
	if self.old {
		self.afterMost -= 2*len(self.mark) + 1
		return
	}
	self.beforeMost = max(0, self.beforeMost-2*len(self.mark))
	self.afterMost -= 2 * len(self.mark)
}

// The fields of an entry's line: the word with what follows it, what is before it, and what is left of either side's
// room for the end of the one and the beginning of the other.
func (self *indexer) fields(entry *indexEntry) (tail indexField, before indexField, after indexField, head indexField) {
	marks, file := self.mark != "", entry.file
	after = entry.key
	at, most := after.to, after.from+self.afterMost
	for at < entry.right && at <= most {
		after.to = at
		at = self.pass(at, entry.right)
	}
	if at <= most {
		after.to = at
	}
	after.cut = marks && after.to < entry.right
	after.to = self.dropBlanks(after.to, after.from)

	begin := entry.left
	if far := after.from - (self.half + self.longest); begin < far {
		// what is further off can't be shown
		begin = self.pass(far, after.from)
	}
	before = indexField{from: begin, to: self.dropBlanks(after.from, begin)}
	for before.from+self.beforeMost < before.to {
		before.from = self.pass(before.from, before.to)
	}
	before.cut = marks && entry.left < self.dropBlanks(before.from, file.begin)
	before.from = self.passBlanks(before.from, file.end)

	if most := self.beforeMost - (before.to - before.from) - self.gap; 0 < most {
		tail.from = self.passBlanks(after.to, file.end)
		tail.to = tail.from
		at := tail.to
		for at < entry.right && at < tail.from+most {
			tail.to = at
			at = self.pass(at, entry.right)
		}
		if at < tail.from+most {
			tail.to = at
		}
		if tail.from < tail.to {
			after.cut, tail.cut = false, marks && tail.to < entry.right
		}
		tail.to = self.dropBlanks(tail.to, tail.from)
	}
	if most := self.afterMost - (after.to - after.from) - self.gap; 0 < most {
		head.to = self.dropBlanks(before.from, file.begin)
		head.from = begin
		for head.from+most < head.to {
			head.from = self.pass(head.from, head.to)
		}
		if head.from < head.to {
			before.cut, head.cut = false, marks && entry.left < head.from
		}
		head.from = self.passBlanks(head.from, head.to)
	}
	return tail, before, after, head
}

// Writes a text, with a blank for each character that is none and what the format has a meaning for as itself.
func (self *indexer) writeText(text []byte) {
	for _, c := range text {
		switch {
		case isSpaceByte(int(c)):
			self.out.WriteByte(' ')
		case self.format == "roff" && c == '"':
			self.out.WriteString(`""`)
		case self.format == "tex" && strings.IndexByte("$%&#_", c) >= 0:
			self.out.WriteString(`\` + string(c))
		case self.format == "tex" && (c == '{' || c == '}'):
			self.out.WriteString(`$\` + string(c) + `$`)
		case self.format == "tex" && c == '\\':
			self.out.WriteString(`\backslash{}`)
		default:
			self.out.WriteByte(c)
		}
	}
}

func (self *indexer) writeField(field indexField) {
	if field.from < field.to {
		self.writeText(self.text[field.from:field.to])
	}
}

func (self *indexer) reference(entry *indexEntry) []byte {
	if self.names {
		return []byte(entry.file.name + ":" + strconv.FormatInt(entry.line+1-entry.file.lineCount, 10))
	}
	if self.references {
		return self.text[entry.reference:self.passOthers(entry.reference, max(entry.reference, entry.right))]
	}
	return nil
}

func (self *indexer) write(entry *indexEntry) error {
	tail, before, after, head := self.fields(entry)
	reference, hasReference := self.reference(entry), self.names || self.references
	marked := func(cut bool) string {
		if cut {
			return self.mark
		}
		return ""
	}
	switch self.format {
	case "roff":
		self.out.WriteString("." + self.macro + ` "`)
		self.writeField(tail)
		self.out.WriteString(marked(tail.cut) + `" "` + marked(before.cut))
		self.writeField(before)
		self.out.WriteString(`" "`)
		self.writeField(after)
		self.out.WriteString(marked(after.cut) + `" "` + marked(head.cut))
		self.writeField(head)
		self.out.WriteByte('"')
		if hasReference {
			self.out.WriteString(` "`)
			self.writeText(reference)
			self.out.WriteByte('"')
		}
	case "tex":
		self.out.WriteString(`\` + self.macro + " {")
		self.writeField(tail)
		self.out.WriteString("}{")
		self.writeField(before)
		self.out.WriteString("}{")
		end := self.pass(after.from, after.to)
		self.writeField(indexField{from: after.from, to: end})
		self.out.WriteString("}{")
		self.writeField(indexField{from: end, to: after.to})
		self.out.WriteString("}{")
		self.writeField(head)
		self.out.WriteByte('}')
		if hasReference {
			self.out.WriteByte('{')
			self.writeText(reference)
			self.out.WriteByte('}')
		}
	default:
		length := func(field indexField) int { return field.to - field.from + len(marked(field.cut)) }
		blanks := func(count int) { self.out.WriteString(strings.Repeat(" ", max(0, count))) }
		if !self.rightReference {
			self.writeText(reference)
			if count := self.referenceWidth + self.gap - len(reference); self.names {
				self.out.WriteByte(':')
				blanks(count - 1)
			} else {
				blanks(count)
			}
		}
		if tail.from < tail.to {
			self.writeField(tail)
			self.out.WriteString(marked(tail.cut))
			blanks(self.half - self.gap - length(before) - length(tail))
		} else {
			blanks(self.half - self.gap - length(before))
		}
		self.out.WriteString(marked(before.cut))
		self.writeField(before)
		blanks(self.gap)
		self.writeField(after)
		self.out.WriteString(marked(after.cut))
		if head.from < head.to {
			blanks(self.half - length(after) - length(head))
			self.out.WriteString(marked(head.cut))
			self.writeField(head)
		} else if hasReference && self.rightReference {
			blanks(self.half - length(after))
		}
		if hasReference && self.rightReference {
			blanks(self.gap)
			self.writeText(reference)
		}
	}
	return self.out.WriteByte('\n')
}

// A word of an option with the escapes that ptx knows in it.
func unescapeIndexWord(text string) string {
	out := strings.Builder{}
	// the number that up to most digits from a place on make, and where they end
	digits := func(at int, base int, most int) (value int64, end int) {
		for end = at; end < min(len(text), at+most); end++ {
			digit, err := strconv.ParseUint(text[end:end+1], base, 8)
			if err != nil {
				break
			}
			value = value*int64(base) + int64(digit)
		}
		return value, end
	}
	for at := 0; at < len(text); at++ {
		if text[at] != '\\' {
			out.WriteByte(text[at])
			continue
		}
		if at += 1; at == len(text) {
			break
		}
		switch c := text[at]; c {
		case 'x':
			value, end := digits(at+1, 16, 3)
			if end == at+1 {
				out.WriteString(`\x`)
				continue
			}
			out.WriteByte(byte(value))
			at = end - 1
		case '0':
			value, end := digits(at+1, 8, 3)
			out.WriteByte(byte(value))
			at = end - 1
		case 'c':
			return out.String()
		default:
			if escaped := strings.IndexByte("abfnrtv", c); 0 <= escaped {
				out.WriteByte("\a\b\f\n\r\t\v"[escaped])
			} else {
				out.WriteString(`\` + string(c))
			}
		}
	}
	return out.String()
}

const (
	// Where a sentence ends, as emacs has it.
	sentenceEnd = `[.?!][]"')}]*\($\|	\|  \)[ 	
]*`
	defaultIndexWidth = 72
	// What an entry takes in memory, about.
	indexEntryByteCount = 96
	defaultIndexGap     = 3
)

func permutedIndex(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "AF:GM:ORS:TW:b:i:fg:o:rtw:",
		order: "auto-reference break-file flag-truncation ignore-case gap-size ignore-file macro-name only-file references right-side-refs format sentence-regexp traditional typeset-mode width word-regexp",
		long: map[string]string{"auto-reference": "A", "break-file=": "b", "flag-truncation=": "F", "ignore-case": "f", "gap-size=": "g", "ignore-file=": "i", "macro-name=": "M",
			"only-file=": "o", "references": "r", "right-side-refs": "R", "format=": "format", "sentence-regexp=": "S", "traditional": "G", "typeset-mode": "t", "width=": "w", "word-regexp=": "W"}})
	if parsed == nil {
		return status
	}
	self := &indexer{ctx: ctx, call: call, width: defaultIndexWidth, gap: defaultIndexGap, mark: "/", macro: "xx", format: "dumb", folds: parsed.has("f"), names: parsed.has("A"),
		references: parsed.has("r"), rightReference: parsed.has("R")}
	if self.old = parsed.has("G"); self.old {
		self.format = "roff"
	}
	word, sentence, hasSentence := "", "", false
	for _, given := range parsed.given {
		switch given.name {
		case "w", "g":
			what := map[string]string{"w": "line", "g": "gap"}[given.name]
			value, err := strconv.ParseInt(strings.TrimPrefix(given.value, "+"), 0, 64)
			if err != nil || value < 1 || strings.Contains(given.value, "_") {
				return call.Fail("invalid %s width: %s", what, call.quoteWord(given.value))
			}
			value = min(value, int64(call.Settings.LineByteCount))
			if given.name == "w" {
				self.width = int(value)
			} else {
				self.gap = int(value)
			}
		case "F":
			self.mark = unescapeIndexWord(given.value)
		case "M":
			self.macro = given.value
		case "O":
			self.format = "roff"
		case "T":
			self.format = "tex"
		case "format":
			if self.format = call.choice("format", given.value, "roff", "tex"); self.format == "" {
				return 1
			}
		case "S":
			sentence, hasSentence = unescapeIndexWord(given.value), true
		case "W":
			word = unescapeIndexWord(given.value)
		}
	}
	names := slices.Clone(parsed.operands)
	if len(names) == 0 {
		names = []string{"-"}
	}
	names[0] = cmp.Or(names[0], "-")
	target := nopWriteCloser{Writer: call.Stdout}
	self.out = bufio.NewWriter(target)
	closeOutput := func() int { return 0 }
	if self.old && 1 < len(names) {
		file, err := call.openStream(ctx, names[1], writeNew)
		if err != nil {
			return call.FailFile(names[1], err)
		}
		self.out = bufio.NewWriter(file)
		closeOutput = func() int {
			if err := file.Close(); err != nil {
				return call.FailFile(names[1], err)
			}
			return 0
		}
		if 2 < len(names) {
			closeOutput()
			return call.Fail("extra operand %s", call.quoteWord(names[2]))
		}
		names = names[:1]
	}
	status = self.run(names, word, sentence, hasSentence, parsed.value("b", ""), parsed.value("i", ""), parsed.value("o", ""))
	if err := self.out.Flush(); err != nil {
		status = max(status, 1)
	}
	return max(status, closeOutput())
}

func (self *indexer) run(names []string, word string, sentence string, hasSentence bool, breaks string, ignored string, only string) int {
	compile := func(pattern string) (*regexp.Regexp, bool) {
		compiled, err := compileRegex(emacsRegex(pattern), regexBasic, self.folds, true)
		if err != nil {
			self.call.Fail("%s (for regexp %s)", regexText(emacsRegex(pattern), err), self.call.quoteWord(pattern))
			return nil, false
		}
		return compiled, true
	}
	ok := true
	switch {
	case hasSentence:
	case !self.old && !self.references:
		sentence = sentenceEnd
	default:
		sentence = "\n"
	}
	if sentence != "" {
		if self.context, ok = compile(sentence); !ok {
			return 1
		}
	}
	switch {
	case word != "":
		if self.word, ok = compile(word); !ok {
			return 1
		}
	case breaks == "":
		for c := range self.letters {
			self.letters[c] = classCharacters["alpha"](byte(c))
			if self.old {
				self.letters[c] = c != ' ' && c != '\t' && c != '\n'
			}
		}
	}
	if breaks != "" {
		content, err := self.readFile(breaks)
		if err != nil {
			return self.call.FailFile(breaks, err)
		}
		for c := range self.letters {
			self.letters[c] = !(self.old && (c == ' ' || c == '\t' || c == '\n'))
		}
		for _, c := range content {
			self.letters[c] = false
		}
	}
	for _, list := range []struct {
		name  string
		words *map[string]bool
	}{{name: ignored, words: &self.ignored}, {name: only, words: &self.only}} {
		if list.name == "" {
			continue
		}
		words, err := self.readWords(list.name)
		if err != nil {
			return self.call.FailFile(list.name, err)
		}
		*list.words = words
	}
	for _, name := range names {
		content, err := self.readFile(name)
		if err == nil && self.call.Settings.HoldByteCount < int64(len(self.text)+len(content)) {
			err = errHoldLimit
		}
		if err != nil {
			return self.call.FailFile(name, err)
		}
		file := &indexFile{name: name, begin: len(self.text), lineCount: self.lineCount}
		if name == "-" {
			file.name = ""
		}
		self.text = append(self.text, content...)
		file.end = len(self.text)
		self.files = append(self.files, file)
		if err := self.scan(file); err == errEmptySentence {
			return self.call.Fail("%s: %s", err, self.call.quoteWord(sentence))
		} else if err != nil {
			return self.call.FailFile(name, err)
		}
		self.lineCount += 1
	}
	slices.SortStableFunc(self.entries, func(a *indexEntry, b *indexEntry) int {
		return cmp.Or(strings.Compare(self.fold(self.text[a.key.from:a.key.to]), self.fold(self.text[b.key.from:b.key.to])), cmp.Compare(a.key.from, b.key.from))
	})
	self.measure()
	for _, entry := range self.entries {
		if self.write(entry) != nil || self.ctx.Err() != nil {
			return 1
		}
	}
	return 0
}
