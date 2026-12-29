package bash

import (
	"bufio"
	"cmp"
	"context"
	"io"
	"math"
	"strings"
)

// How GNU's fmt weighs the ways to break a paragraph into lines, in squares of characters.
const (
	lineCost       = 70 * 70
	sentenceBonus  = 50 * 50
	noBreakCost    = 600 * 600
	bracketBonus   = 40 * 40
	mediumBonus    = 40 * 40
	lineCredit     = 3 * 3
	shortFactor    = 10
	widestFill     = 2500
	defaultFill    = 75
	fillLeeway     = 7
	paragraphWords = 1000
	paragraphBytes = 5000
	taggedIndent   = 3
	mostCost       = math.MaxInt64
)

// A word of a paragraph, with what the search for the best breaks finds out.
type fillWord struct {
	text []byte
	// The columns after it.
	space int
	// It begins with an open bracket, ends with a sign, ends with one that ends a sentence, and ends one.
	opens, signs, periods, final bool

	// The best line that begins here: its length, its cost with all after it, and the word after its last.
	lineLength int
	cost       int64
	next       int
}

// Fills paragraphs as GNU's fmt does. Its words and characters are bytes.
type filler struct {
	ctx    context.Context
	reader *bufio.Reader
	out    *bufio.Writer
	err    error
	// Nobody reads any more, or the time is over.
	stopped bool

	crown, tagged, splits, uniform bool
	width, goal                    int
	// What a line begins with to belong to a paragraph: blanks, the text, and how long that is with its last blanks.
	prefix       string
	prefixSpace  int
	prefixLength int

	// The input had tabs, so that the output has them too.
	tabs         bool
	column       int
	outColumn    int
	indent       int
	firstIndent  int
	otherIndent  int
	nextIndent   int
	lastLength   int
	nextByte     int
	words        []*fillWord
	wordsByCount int
}

const endOfInput = -1

func (self *filler) read() int {
	if self.stopped {
		return endOfInput
	}
	c, err := self.reader.ReadByte()
	if err != nil {
		if err != io.EOF {
			self.err = cmp.Or(self.err, err)
		}
		return endOfInput
	}
	return int(c)
}

// Passes blanks and answers the first other character.
func (self *filler) readSpace(c int) int {
	for ; ; c = self.read() {
		switch c {
		case ' ':
			self.column += 1
		case '\t':
			self.tabs = true
			self.column = (self.column/tabWidth + 1) * tabWidth
		default:
			return c
		}
	}
}

// Passes the prefix of a line and the blanks after it, and answers the first character that isn't of them.
func (self *filler) readPrefix() int {
	self.column = 0
	c := self.readSpace(self.read())
	if self.prefix == "" {
		self.nextIndent = min(self.prefixSpace, self.column)
		return c
	}
	self.nextIndent = self.column
	for _, want := range []byte(self.prefix) {
		if c != int(want) {
			return c
		}
		self.column += 1
		c = self.read()
	}
	return self.readSpace(c)
}

func (self *filler) writeSpace(count int) {
	to := self.outColumn + count
	if self.tabs {
		if last := to / tabWidth * tabWidth; self.outColumn+1 < last {
			for self.outColumn < last {
				self.out.WriteByte('\t')
				self.outColumn = (self.outColumn/tabWidth + 1) * tabWidth
			}
		}
	}
	for ; self.outColumn < to; self.outColumn++ {
		self.out.WriteByte(' ')
	}
}

// Writes a line that is in no paragraph as it is.
func (self *filler) copyRest(c int) int {
	self.outColumn = 0
	if self.nextIndent < self.column || c != '\n' && c != endOfInput {
		self.writeSpace(self.nextIndent)
		for at := 0; self.outColumn != self.column && at < len(self.prefix); at++ {
			self.out.WriteByte(self.prefix[at])
			self.outColumn += 1
		}
		if c != endOfInput && c != '\n' {
			self.writeSpace(self.column - self.outColumn)
		}
		if c == endOfInput && self.nextIndent+len(self.prefix) <= self.column {
			self.out.WriteByte('\n')
		}
	}
	for ; c != '\n' && c != endOfInput; c = self.read() {
		if self.out.WriteByte(byte(c)) != nil {
			return endOfInput
		}
	}
	return c
}

// Whether a line that begins so may go on with the paragraph.
func (self *filler) goesOn(c int) bool {
	return self.nextIndent == self.indent && self.nextIndent+self.prefixLength <= self.column && c != '\n' && c != endOfInput
}

func (self *filler) setOtherIndent(goesOn bool) {
	switch {
	case self.splits:
		self.otherIndent = self.firstIndent
	case self.crown:
		if self.otherIndent = self.firstIndent; goesOn {
			self.otherIndent = self.column
		}
	case self.tagged:
		if goesOn && self.column != self.firstIndent {
			self.otherIndent = self.column
		} else if self.otherIndent == self.firstIndent {
			// one line alone has the indent of the paragraph before, but never the same twice
			if self.otherIndent = 0; self.firstIndent == 0 {
				self.otherIndent = taggedIndent
			}
		}
	default:
		self.otherIndent = self.firstIndent
	}
}

// Reads the next paragraph, and writes what is before it. false at the end.
func (self *filler) readParagraph() bool {
	self.lastLength = 0
	c := self.nextByte
	for c == '\n' || c == endOfInput || self.nextIndent < self.prefixSpace || self.column < self.nextIndent+self.prefixLength {
		if c = self.copyRest(c); c == endOfInput || self.ctx.Err() != nil {
			self.nextByte = endOfInput
			return false
		}
		if self.out.WriteByte('\n') != nil {
			return false
		}
		c = self.readPrefix()
	}
	self.indent, self.firstIndent = self.nextIndent, self.column
	self.words, self.wordsByCount = nil, 0
	c = self.readLine(c)
	self.setOtherIndent(self.goesOn(c))
	switch {
	case self.splits:
	case self.crown || self.tagged:
		if self.goesOn(c) && (self.crown || self.column != self.firstIndent) {
			c = self.readLine(c)
			for self.goesOn(c) && self.column == self.otherIndent {
				c = self.readLine(c)
			}
		}
	default:
		for self.goesOn(c) && self.column == self.otherIndent {
			c = self.readLine(c)
		}
	}
	if 0 < len(self.words) {
		last := self.words[len(self.words)-1]
		last.periods, last.final = true, true
	}
	self.nextByte = c
	return true
}

func isSpaceByte(c int) bool { return c == ' ' || '\t' <= c && c <= '\r' }

func isSign(c byte) bool { return classCharacters["punct"](c) }

// Reads the words of a line that begins with c, and answers the first character of the next one.
func (self *filler) readLine(c int) int {
	for {
		word := &fillWord{}
		for {
			if self.wordsByCount+len(word.text) == paragraphBytes {
				self.setOtherIndent(true)
				self.flush(word)
			}
			word.text = append(word.text, byte(c))
			if c = self.read(); c == endOfInput || isSpaceByte(c) {
				break
			}
		}
		self.column += len(word.text)
		self.describe(word)
		from := self.column
		c = self.readSpace(c)
		word.space = self.column - from
		word.final = c == endOfInput || word.periods && (c == '\n' || 1 < word.space)
		if c == '\n' || c == endOfInput || self.uniform {
			if word.space = 1; word.final {
				word.space = 2
			}
		}
		if len(self.words) == paragraphWords-2 {
			self.setOtherIndent(true)
			self.flush(word)
		}
		self.words = append(self.words, word)
		self.wordsByCount += len(word.text)
		if c == '\n' || c == endOfInput {
			return self.readPrefix()
		}
	}
}

func (self *filler) describe(word *fillWord) {
	last := len(word.text) - 1
	word.opens = strings.IndexByte("(['`\"", word.text[0]) >= 0
	word.signs = isSign(word.text[last])
	for 0 < last && strings.IndexByte(")]'\"", word.text[last]) >= 0 {
		last -= 1
	}
	word.periods = strings.IndexByte(".?!", word.text[last]) >= 0
}

// Makes room in a paragraph that is too long: writes it up to a break that costs little. word is the one being read.
func (self *filler) flush(word *fillWord) {
	defer func() { self.stopped = self.stopped || self.out.Flush() != nil || self.ctx.Err() != nil }()
	if len(self.words) == 0 {
		self.out.Write(word.text)
		word.text = nil
		return
	}
	self.choose()
	end, best := len(self.words), int64(mostCost)
	costOf := func(at int) int64 {
		if at == len(self.words) {
			return 0
		}
		return self.words[at].cost
	}
	for at := self.words[0].next; at != len(self.words); at = self.words[at].next {
		if cost := self.words[at].cost - costOf(self.words[at].next); cost < best {
			end, best = at, cost
		}
		if best <= mostCost-lineCredit {
			best += lineCredit
		}
	}
	self.write(end)
	self.words = append([]*fillWord{}, self.words[end:]...)
	self.wordsByCount = 0
	for _, one := range self.words {
		self.wordsByCount += len(one.text)
	}
}

func raggedCost(count int) int64 { return shortCost(count) / 2 }

func shortCost(count int) int64 { return int64(count*shortFactor) * int64(count*shortFactor) }

// Finds the breaks that cost least, from the last word back to the first.
func (self *filler) choose() {
	count := len(self.words)
	for from := count - 1; 0 <= from; from-- {
		word, best := self.words[from], int64(mostCost)
		length := self.otherIndent
		if from == 0 {
			length = self.firstIndent
		}
		length += len(word.text)
		for next := from + 1; ; next++ {
			cost := int64(0)
			if next < count {
				cost = shortCost(self.goal-length) + self.words[next].cost
				if self.words[next].next != count {
					cost += raggedCost(length - self.words[next].lineLength)
				}
			}
			if from == 0 && 0 < self.lastLength {
				cost += raggedCost(length - self.lastLength)
			}
			if cost < best {
				best, word.next, word.lineLength = cost, next, length
			}
			if next == count {
				break
			}
			if length += self.words[next-1].space + len(self.words[next].text); self.width <= length {
				break
			}
		}
		word.cost = best + self.beginCost(from)
	}
}

// What a break before a word costs, whatever the lines are like.
func (self *filler) beginCost(at int) int64 {
	cost, word := int64(lineCost), self.words[at]
	if 0 < at {
		switch before := self.words[at-1]; {
		case before.periods && before.final:
			cost -= sentenceBonus
		case before.periods:
			// it would look as the end of a sentence
			cost += noBreakCost
		case before.signs:
			cost -= mediumBonus
		case 1 < at && self.words[at-2].final:
			// a sentence's first word alone
			cost += 200 * 200 / int64(len(before.text)+2)
		}
	}
	if word.opens {
		cost -= bracketBonus
	} else if word.final {
		// a sentence's last word alone
		cost += 150 * 150 / int64(len(word.text)+2)
	}
	return cost
}

// Writes the lines of the words before end, which is where one begins.
func (self *filler) write(end int) {
	for from, indent := 0, self.firstIndent; from != end; from, indent = self.words[from].next, self.otherIndent {
		self.outColumn = 0
		self.writeSpace(self.indent)
		self.out.WriteString(self.prefix)
		self.outColumn += len(self.prefix)
		self.writeSpace(indent - self.outColumn)
		for at := from; at < self.words[from].next; at++ {
			self.out.Write(self.words[at].text)
			self.outColumn += len(self.words[at].text)
			if at+1 < self.words[from].next {
				self.writeSpace(self.words[at].space)
			}
		}
		self.lastLength = self.outColumn
		self.out.WriteByte('\n')
	}
}

func refill(ctx context.Context, call *Call) int {
	oldWidth := ""
	if 0 < len(call.Args) && 1 < len(call.Args[0]) && call.Args[0][0] == '-' && isDigits(call.Args[0][1:2]) {
		oldWidth, call.Args = call.Args[0][1:], call.Args[1:]
	}
	parsed, status := call.options(optionSpec{short: "cstuw:p:g:", noDigits: true, order: "crown-margin prefix split-only tagged-paragraph uniform-spacing width goal",
		long: map[string]string{"crown-margin": "c", "goal=": "g", "prefix=": "p", "split-only": "s", "tagged-paragraph": "t", "uniform-spacing": "u", "width=": "w"}})
	if parsed == nil {
		return status
	}
	for _, given := range parsed.given {
		if isDigits(given.name) {
			return call.Fail("invalid option -- %s; -WIDTH is recognized only when it is the first\noption; use -w N instead", given.name)
		}
	}
	width, goal, ok := int64(defaultFill), int64(0), true
	text := parsed.value("w", oldWidth)
	if parsed.has("w") || oldWidth != "" {
		if width, ok = call.unsigned("invalid width", text, 0, widestFill, outOfRange, outOfRange); !ok {
			return 1
		}
	}
	if goal = width * (2*(100-fillLeeway) + 1) / 200; parsed.has("g") {
		if goal, ok = call.unsigned("invalid width", parsed.value("g", ""), 0, width, outOfRange, tooLarge); !ok {
			return 1
		}
		if !parsed.has("w") && oldWidth == "" {
			width = goal + 10
		}
	}
	names := parsed.operands
	if len(names) == 0 {
		names = []string{"-"}
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	prefix := parsed.value("p", "")
	plain := strings.TrimLeft(prefix, " ")
	for _, name := range names {
		if ctx.Err() != nil {
			return 1
		}
		reader, err := call.openInput(ctx, name)
		if err != nil {
			status = call.failOpen(name, err)
			continue
		}
		self := &filler{ctx: ctx, reader: bufio.NewReader(reader), out: out, crown: parsed.has("c"), tagged: parsed.has("t"), splits: parsed.has("s"), uniform: parsed.has("u"),
			width: int(width), goal: int(goal), prefix: strings.TrimRight(plain, " "), prefixSpace: len(prefix) - len(plain), prefixLength: len(plain)}
		self.nextByte = self.readPrefix()
		for self.readParagraph() {
			self.choose()
			self.write(len(self.words))
			if out.Flush() != nil {
				break
			}
		}
		_ = reader.Close()
		if err := out.Flush(); err != nil {
			return 1
		}
		if self.err != nil && !isPipeClosed(self.err) {
			status = call.Fail("read error")
		}
	}
	return status
}
