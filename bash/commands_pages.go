package bash

import (
	"bufio"
	"cmp"
	"context"
	"fmt"
	"io"
	"math"
	"strings"
)

const (
	headLineCount   = 5
	footLineCount   = 5
	defaultPageLine = 66
	defaultLine     = 72
	numberDigits    = 5
)

// Whether a column of a page has more: its file is open, has ended the page with a form feed, waits for the next page
// after one, or is over.
type columnState int

const (
	columnOpen columnState = iota
	columnFed
	columnHeld
	columnClosed
)

// One column of a page: a part of the one file, or a file of several side by side.
type pageColumn struct {
	name   string
	reader *bufio.Reader
	close  func()
	state  columnState
	// Lines that were read for this page and wait for their turn, by their place in all of them.
	line       int
	lineCount  int
	leftCount  int
	begin      int
	numbered   bool
	stores     bool
	filledPage bool
}

// Lays files out in pages as GNU's pr does, whose terms it has: a separator stands between columns, and what is between
// their texts is not written before a text comes.
type pager struct {
	ctx  context.Context
	call *Call
	out  *bufio.Writer
	// What a write or a read failed with, which ends all.
	failed bool
	status int

	// The options.
	columnCount    int
	hasColumns     bool
	across         bool
	parallel       bool
	titled         bool
	keepsFeeds     bool
	feeds          bool
	doubles        bool
	numbers        bool
	numberSign     byte
	numberDigits   int
	firstNumber    int64
	skipsNumbers   bool
	octal          bool
	carets         bool
	opensQuietly   bool
	joins          bool
	cuts           bool
	pageLines      int
	lineWidth      int
	margin         int
	untabs         bool
	inputTab       byte
	inputTabWidth  int
	tabs           bool
	outputTab      byte
	outputTabWidth int
	separator      string
	separates      bool
	balances       bool
	stores         bool
	header         string
	hasHeader      bool
	dateLayout     string
	firstPage      int64
	lastPage       int64
	bodyLines      int
	columnWidth    int
	numberWidth    int
	lineNumber     int64
	page           int64
	dateText       string
	fileText       string
	columns        []*pageColumn
	readyCount     int
	stored         []byte
	storedLines    []int
	storedEnds     []int
	outPosition    int
	inPosition     int
	spaces         int
	separators     int
	padding        int
	padsDown       bool
	printsHeader   bool
	printsFeed     bool
	emptyLine      bool
	alignsEmpty    bool
	onlyFeed       bool
	skipsLastLine  bool
}

func (self *pager) put(c byte) {
	if self.out.WriteByte(c) != nil {
		self.failed = true
	}
}

func (self *pager) read(column *pageColumn) int {
	c, err := column.reader.ReadByte()
	if err == nil {
		return int(c)
	}
	if err != io.EOF && !self.failed {
		self.failed = true
		self.status = self.call.FailFile(column.name, err)
	}
	return endOfInput
}

// Reads the line's end that may come after a form feed.
func (self *pager) readFeedEnd(column *pageColumn) {
	if c := self.read(column); c != '\n' && c != endOfInput {
		_ = column.reader.UnreadByte()
	}
}

// Works the options out for a number of files side by side, 0 for the standard input alone. false after a mistake.
func (self *pager) prepare(fileCount int) bool {
	self.bodyLines = self.pageLines - headLineCount - footLineCount
	if self.bodyLines <= 0 {
		self.titled, self.keepsFeeds = false, true
	}
	if !self.titled {
		self.bodyLines = self.pageLines
	}
	if self.doubles {
		self.bodyLines = max(1, self.bodyLines/2)
	}
	if fileCount == 0 {
		self.parallel = false
	}
	if self.parallel {
		self.columnCount = fileCount
	}
	if self.stores {
		self.balances = true
	}
	if 1 < self.columnCount {
		if !self.separates {
			if self.separator = " "; self.joins {
				self.separator = "\t"
			}
			self.separates = true
		} else if !self.joins && self.separator == "\t" {
			self.separator = " "
		}
		self.cuts = true
		self.untabs = self.untabs || self.separator != "\t"
		self.tabs = true
	} else {
		self.stores = false
	}
	if self.joins {
		self.cuts = false
	}
	used := 0
	if self.numbers {
		self.lineNumber = self.firstNumber
		if self.numberWidth = self.numberDigits + 1; self.numberSign == '\t' {
			self.numberWidth = self.numberDigits + tabWidth - self.numberDigits%tabWidth
		}
		if self.parallel {
			used = self.numberWidth
		}
	}
	self.columnWidth = (self.lineWidth - used - (self.columnCount-1)*len(self.separator)) / self.columnCount
	if self.columnWidth < 1 {
		self.status = self.call.Fail("page width too narrow")
		return false
	}
	return true
}

func (self *pager) open(name string) *pageColumn {
	reader, err := self.call.openInput(self.ctx, name)
	if err != nil {
		if self.status = 1; !self.opensQuietly {
			self.call.FailFile(name, err)
		}
		return nil
	}
	return &pageColumn{name: inputTitle(name), reader: bufio.NewReader(reader), close: func() { _ = reader.Close() }}
}

// Opens the files. Several columns of one file read from it in turn.
func (self *pager) begin(names []string) bool {
	self.columns = nil
	if self.parallel {
		for _, name := range names {
			if column := self.open(name); column != nil {
				self.columns = append(self.columns, column)
			} else {
				self.columnCount -= 1
			}
		}
		if len(self.columns) == 0 {
			return false
		}
		self.readyCount = len(self.columns)
		self.setHeader("")
		return true
	}
	name := "-"
	if 0 < len(names) {
		name = names[0]
	}
	first := self.open(name)
	if first == nil {
		return false
	}
	for range self.columnCount {
		column := *first
		self.columns = append(self.columns, &column)
	}
	self.readyCount = 1
	if name == "-" {
		name = ""
	}
	self.setHeader(name)
	return true
}

func (self *pager) setHeader(name string) {
	at := self.call.now()
	if name != "" {
		if info, err := self.call.Files.Stat(self.ctx, self.call.Path(name)); err == nil {
			at = info.ModTime()
		}
	}
	self.dateText, self.fileText = formatDate(self.dateLayout, at.In(self.call.zone())), name
	if self.hasHeader {
		self.fileText = self.header
	}
}

// Says for each column where it begins, and whether its lines are read before they are written.
func (self *pager) place() {
	at, next := self.margin, 0
	if self.cuts {
		if next = at + self.columnWidth; self.parallel && self.numbers {
			next += self.numberWidth
		}
	}
	at += len(self.separator)
	for i, column := range self.columns {
		isLast := i+1 == len(self.columns)
		column.stores = self.stores && (!isLast || self.balances)
		column.numbered = self.numbers && (!self.parallel || i == 0)
		column.begin = at
		if !self.cuts {
			at, next = 0, 0
		} else {
			at = next + len(self.separator)
			next = at + self.columnWidth
		}
	}
}

func (self *pager) closeColumn(column *pageColumn) {
	if column.state == columnClosed {
		return
	}
	column.close()
	self.readyCount -= 1
	if self.parallel {
		column.state, column.leftCount = columnClosed, 0
		return
	}
	for _, one := range self.columns {
		if one.state = columnClosed; one.lineCount == 0 {
			one.leftCount = 0
		}
	}
}

// Leaves the rest of a file for the next page, after a form feed.
func (self *pager) hold(column *pageColumn) {
	if self.parallel {
		column.state = columnHeld
	} else {
		for _, one := range self.columns {
			if one.state = columnHeld; self.stores {
				one.state = columnFed
			}
		}
	}
	column.leftCount = 0
	self.readyCount -= 1
}

func (self *pager) release() {
	for _, column := range self.columns {
		if column.state == columnHeld {
			column.state = columnOpen
			self.readyCount += 1
		}
	}
	if self.stores {
		if self.readyCount = 1; self.columns[0].state == columnClosed {
			self.readyCount = 0
		}
	}
}

// How many columns have something for the page.
func (self *pager) ready() int {
	count := 0
	for _, column := range self.columns {
		if column.state == columnOpen || column.state == columnFed || self.stores && 0 < column.lineCount && 0 < column.leftCount {
			count += 1
		}
	}
	return count
}

// Passes pages that aren't wanted.
func (self *pager) skipTo(page int64) bool {
	for number := int64(1); number < page; number++ {
		for i := range self.bodyLines {
			self.skipsLastLine = i+1 == self.bodyLines
			for at, column := range self.columns {
				if column.state == columnOpen {
					self.skipLine(column, at == 0)
				}
			}
			if self.failed || self.readyCount < 1 || i%compareInterval == 0 && self.ctx.Err() != nil {
				break
			}
		}
		if self.stores {
			for _, column := range self.columns {
				if column.state != columnClosed {
					column.state = columnHeld
				}
			}
		}
		self.release()
		self.skipsLastLine = false
		if self.readyCount < 1 {
			if !self.failed {
				self.call.Fail("starting page number %d exceeds page count %d", page, number)
			}
			break
		}
	}
	return 0 < self.readyCount && !self.failed
}

func (self *pager) skipLine(column *pageColumn, isFirst bool) {
	c := self.read(column)
	if c == '\f' && column.filledPage {
		if c = self.read(column); c == '\n' {
			c = self.read(column)
		}
	}
	column.filledPage = self.skipsLastLine
	onlyFeed := c == '\f'
loop:
	for ; ; c = self.read(column) {
		switch c {
		case '\n':
			break loop
		case '\f':
			if self.skipsLastLine {
				for _, one := range self.columns {
					if one == column || !self.parallel {
						one.filledPage = false
					}
				}
			}
			self.readFeedEnd(column)
			self.hold(column)
			break loop
		case endOfInput:
			self.closeColumn(column)
			break loop
		}
	}
	if !self.skipsNumbers && (!self.parallel || isFirst) && !onlyFeed {
		self.lineNumber += 1
	}
}

// Reads the lines of a page and shares them out among the columns.
func (self *pager) store() {
	self.stored, self.storedLines, self.storedEnds = self.stored[:0], self.storedLines[:0], self.storedEnds[:0]
	begin := 0
	for _, column := range self.columns {
		column.lineCount = 0
	}
	for _, column := range self.columns {
		if self.readyCount == 0 {
			break
		}
		column.line = len(self.storedLines)
		for left := self.bodyLines; 0 < left && 0 < self.readyCount && !self.failed; left-- {
			if column.state != columnOpen {
				continue
			}
			self.inPosition = 0
			if !self.readLine(column) {
				self.dropLine(column)
			}
			if column.state == columnOpen || begin != len(self.stored) {
				column.lineCount += 1
				self.storedLines, self.storedEnds = append(self.storedLines, begin), append(self.storedEnds, self.inPosition)
				begin = len(self.stored)
			}
			if self.call.Settings.HoldByteCount < int64(len(self.stored)+len(self.storedLines)) {
				self.failed = true
				self.status = self.call.FailFile(column.name, errHoldLimit)
			}
		}
	}
	count := len(self.storedLines)
	self.storedLines = append(self.storedLines, begin)
	if !self.balances {
		return
	}
	first := 0
	for i, column := range self.columns {
		column.line, column.lineCount = first, count/len(self.columns)
		if i < count%len(self.columns) {
			column.lineCount += 1
		}
		first += column.lineCount
	}
}

// Writes a page, and answers whether there may be another one.
func (self *pager) writePage() bool {
	if self.stores {
		self.store()
	}
	for _, column := range self.columns {
		switch {
		case self.stores:
			column.leftCount = column.lineCount
		case column.state == columnOpen:
			column.leftCount = self.bodyLines
		default:
			column.leftCount = 0
		}
	}
	if self.ready() == 0 || self.failed {
		return false
	}
	self.printsHeader = self.printsHeader || self.titled
	self.padsDown = false
	padded, left := false, self.bodyLines
	if self.doubles {
		left *= 2
	}
	for 0 < left && 0 < self.ready() && !self.failed {
		self.outPosition, self.spaces, self.separators = 0, 0, 0
		self.padsDown, self.alignsEmpty, self.emptyLine = false, false, true
		for _, column := range self.columns {
			self.inPosition = 0
			if 0 < column.leftCount || column.state == columnFed {
				self.onlyFeed = false
				self.padding = column.begin
				if column.stores {
					self.writeStored(column)
				} else if !self.readLine(column) {
					self.dropLine(column)
				}
				if self.failed {
					return false
				}
				padded = padded || self.padsDown
				column.leftCount -= 1
				if column.leftCount <= 0 && self.ready() == 0 {
					break
				}
				if self.parallel && column.state != columnOpen {
					if self.emptyLine {
						self.alignsEmpty = true
					} else if column.state == columnClosed || column.state == columnHeld && self.onlyFeed {
						self.align(column)
					}
				}
			} else if self.parallel {
				if self.emptyLine {
					self.alignsEmpty = true
				} else {
					self.align(column)
				}
			}
			if self.separates {
				self.separators += 1
			}
		}
		if self.padsDown {
			self.put('\n')
			left -= 1
		}
		if self.ready() == 0 && !self.titled {
			break
		}
		if self.doubles && padded {
			self.put('\n')
			left -= 1
		}
		if self.ctx.Err() != nil {
			self.failed = true
		}
	}
	if left == 0 {
		for _, column := range self.columns {
			if column.state == columnOpen {
				column.filledPage = true
			}
		}
	}
	if self.padsDown = padded; self.padsDown && self.titled {
		if self.feeds {
			self.put('\f')
		} else {
			for range left + footLineCount {
				if self.put('\n'); self.failed {
					break
				}
			}
		}
	} else if self.keepsFeeds && self.printsFeed {
		self.put('\f')
		self.printsFeed = false
	}
	if self.page += 1; self.lastPage < self.page {
		return false
	}
	self.release()
	return !self.failed
}

func (self *pager) writeHeader() {
	number := fmt.Sprintf("Page %d", self.page)
	self.outPosition = 0
	self.padTo(self.margin)
	self.writeSpaces()
	left := max(0, self.lineWidth-self.call.textWidth(self.dateText)-self.call.textWidth(self.fileText)-len(number))
	margin := strings.Repeat(" ", self.margin)
	fmt.Fprintf(self.out, "\n\n%s%s%*s%s%*s%s\n\n\n", margin, self.dateText, left/2, " ", self.fileText, left-left/2, " ", number)
	self.printsHeader = false
	self.outPosition = 0
}

// Makes an empty column's room.
func (self *pager) align(column *pageColumn) {
	self.padding = column.begin
	self.pad()
	if self.separates {
		self.writeSeparators()
	}
	if column.numbered {
		self.writeNumber(column)
	}
}

func (self *pager) pad() {
	if len(self.separator) < self.padding {
		self.padTo(self.padding - len(self.separator))
		self.padding = 0
	}
}

func (self *pager) padTo(position int) {
	if self.tabs {
		self.spaces = position - self.outPosition
		return
	}
	for ; self.outPosition < position; self.outPosition++ {
		self.put(' ')
	}
	self.outPosition = position
}

// Writes the blanks that have been counted, as tabs where they reach that far.
func (self *pager) writeSpaces() {
	goal := self.outPosition + self.spaces
	at := self.outPosition
	for 1 < goal-at {
		next := at + self.outputTabWidth - at%self.outputTabWidth
		if goal < next {
			break
		}
		self.put(self.outputTab)
		at = next
	}
	for ; at < goal; at++ {
		self.put(' ')
	}
	self.outPosition, self.spaces = goal, 0
}

func (self *pager) writeSeparators() {
	if self.separators <= 0 {
		if 0 < self.spaces {
			self.writeSpaces()
		}
		return
	}
	for at := 0; 0 < self.separators; self.separators-- {
		for ; at < len(self.separator); at++ {
			if self.separator[at] == ' ' {
				self.spaces += 1
				continue
			}
			if 0 < self.spaces {
				self.writeSpaces()
			}
			self.put(self.separator[at])
			self.outPosition += 1
		}
		if 0 < self.spaces {
			self.writeSpaces()
		}
	}
}

// Writes a character, or keeps it for a column whose lines are read first.
func (self *pager) writeByte(c byte) {
	if self.tabs {
		if c == ' ' {
			self.spaces += 1
			return
		}
		if 0 < self.spaces {
			self.writeSpaces()
		}
		if 0x20 <= c && c < 0x7f {
			self.outPosition += 1
		} else if c == '\b' {
			self.outPosition -= 1
		}
	}
	self.put(c)
}

func (self *pager) give(column *pageColumn, text string) {
	if column.stores {
		self.stored = append(self.stored, text...)
		return
	}
	for i := range len(text) {
		self.writeByte(text[i])
	}
}

func (self *pager) writeNumber(column *pageColumn) {
	text := fmt.Sprintf("%*d", self.numberDigits, self.lineNumber)
	self.lineNumber += 1
	// the last digits say more than the first
	self.give(column, text[len(text)-self.numberDigits:])
	switch {
	case self.numberSign != '\t':
		self.give(column, string([]byte{self.numberSign}))
	case 1 < self.columnCount:
		self.give(column, strings.Repeat(" ", self.numberWidth-self.numberDigits))
	default:
		self.give(column, "\t")
		self.outPosition += self.outputTabWidth - self.outPosition%self.outputTabWidth
	}
	if self.cuts && !self.parallel {
		self.inPosition += self.numberWidth
	}
}

// A character as it is written, with inPosition moved on by its width.
func (self *pager) shown(c byte) string {
	text, width := string([]byte{c}), 1
	switch {
	case c == self.inputTab || c == '\t':
		if width = tabWidth; c == self.inputTab {
			width = self.inputTabWidth
		}
		if width -= self.inPosition % width; self.untabs {
			text = strings.Repeat(" ", width)
		}
	case 0x20 <= c && c < 0x7f:
	case self.octal || self.carets && 0x80 <= c:
		text, width = fmt.Sprintf(`\%03o`, c), 4
	case self.carets:
		text, width = "^"+string([]byte{c ^ 0x40}), 2
	case c == '\b':
		if width = -1; self.inPosition == 0 {
			text = ""
		}
	default:
		width = 0
	}
	self.inPosition = max(0, self.inPosition+width)
	return text
}

// Reads a line of a column and writes or keeps it. false where it is longer than its column, and its rest is to be
// dropped.
func (self *pager) readLine(column *pageColumn) bool {
	c, before, text := self.read(column), self.inPosition, ""
	if c == '\f' && column.filledPage {
		// the page is full, so that this ends nothing
		if c = self.read(column); c == '\n' {
			c = self.read(column)
		}
	}
	column.filledPage = false
	switch c {
	case '\f':
		self.readFeedEnd(column)
		self.onlyFeed = true
		if self.printsHeader && !self.stores {
			self.padsDown = true
			self.writeHeader()
		} else if self.keepsFeeds {
			self.printsFeed = true
		}
		self.hold(column)
		return true
	case endOfInput:
		self.closeColumn(column)
		return true
	case '\n':
	default:
		text = self.shown(byte(c))
	}
	if self.cuts && self.columnWidth < self.inPosition {
		self.inPosition = before
		return false
	}
	if !column.stores {
		self.padsDown = true
		if self.printsHeader && !self.stores {
			self.writeHeader()
		}
		if self.parallel && self.alignsEmpty {
			count := self.separators
			self.separators = 0
			for _, one := range self.columns[:min(count, len(self.columns))] {
				self.align(one)
				self.separators += 1
			}
			self.padding, self.spaces = column.begin, 0
			if self.cuts {
				self.spaces = self.columnWidth
			}
			self.alignsEmpty = false
		}
		self.pad()
		if self.separates {
			self.writeSeparators()
		}
	}
	if column.numbered {
		self.writeNumber(column)
	}
	self.emptyLine = false
	if c == '\n' {
		return true
	}
	for {
		self.give(column, text)
		switch c = self.read(column); c {
		case '\n':
			return true
		case '\f':
			self.readFeedEnd(column)
			self.printsFeed = self.printsFeed || self.keepsFeeds
			self.hold(column)
			return true
		case endOfInput:
			self.closeColumn(column)
			return true
		}
		before = self.inPosition
		if text = self.shown(byte(c)); self.cuts && self.columnWidth < self.inPosition {
			self.inPosition = before
			return false
		}
		if self.failed {
			return true
		}
	}
}

func (self *pager) dropLine(column *pageColumn) {
	for {
		switch self.read(column) {
		case '\n':
			return
		case '\f':
			self.readFeedEnd(column)
			self.printsFeed = self.printsFeed || self.keepsFeeds
			self.hold(column)
			return
		case endOfInput:
			self.closeColumn(column)
			return
		}
	}
}

func (self *pager) writeStored(column *pageColumn) {
	line := column.line
	column.line += 1
	self.padsDown = true
	if self.printsHeader {
		self.writeHeader()
	}
	if column.state == columnFed {
		for _, one := range self.columns {
			one.state = columnHeld
		}
		if self.columns[0].leftCount <= 0 {
			// a page of a header alone
			self.padsDown = self.titled
			return
		}
	}
	self.pad()
	if self.separates {
		self.writeSeparators()
	}
	if len(self.storedLines) <= line+1 {
		return
	}
	for _, c := range self.stored[self.storedLines[line]:self.storedLines[line+1]] {
		self.writeByte(c)
	}
	if self.spaces == 0 {
		if self.outPosition = column.begin + self.storedEnds[line]; column.begin-len(self.separator) == self.margin {
			self.outPosition -= len(self.separator)
		}
	}
}

// Takes FIRST[:LAST]. taken is false where the text is none, and ok where it says so as a mistake of the option.
func (self *pager) takePages(option string, text string) (taken bool, ok bool) {
	first, last, ranged := strings.Cut(text, ":")
	from, over, err := parseUnits(first, "")
	if rest := strings.TrimLeft(strings.TrimPrefix(first, "+"), "0123456789"); err != nil && rest != first && rest != "" {
		// a number with something after it is a file's name
		return false, true
	}
	to := int64(math.MaxInt64)
	if err == nil && !over && ranged {
		to, over, err = parseUnits(last, "")
	}
	switch {
	case err != nil:
		what := "invalid"
		if rest := strings.TrimLeft(last, "0123456789"); ranged && rest != last && rest != "" {
			what = "invalid suffix in"
		}
		self.call.Fail("%s %s argument %s", what, option, self.call.quoteWord(text))
		return false, false
	case over:
		self.call.Fail("%s argument %s too large", option, self.call.quoteWord(text))
		return false, false
	case from < 1 || to < from:
		return false, true
	}
	self.firstPage, self.lastPage = from, to
	return true, true
}

// Takes a character and a number, either of which may be left out, as -e, -i and -n have them.
func (self *pager) takeSign(option string, text string, sign *byte, count *int) bool {
	rest := text
	if rest != "" && !isDigits(rest[:1]) {
		*sign, rest = rest[0], rest[1:]
	}
	if rest == "" {
		return true
	}
	value, over, err := parseUnits(rest, "")
	if err != nil || value < 1 || math.MaxInt32 < value || over {
		reason := ""
		if err == nil && 0 < value {
			reason = ": " + tooLarge
		}
		self.call.Fail("'-%s' extra characters or invalid number in the argument: %s%s", option, self.call.quoteWord(rest), reason)
		return false
	}
	*count = int(value)
	return true
}

func pages(ctx context.Context, call *Call) int {
	self := &pager{ctx: ctx, call: call, out: bufio.NewWriter(call.Stdout), columnCount: 1, titled: true, numberSign: '\t', numberDigits: numberDigits, firstNumber: 1,
		pageLines: defaultPageLine, lineWidth: defaultLine, inputTab: '\t', inputTabWidth: tabWidth, outputTab: '\t', outputTabWidth: tabWidth, stores: true,
		dateLayout: "%Y-%m-%d %H:%M", lastPage: math.MaxInt64}
	defer self.out.Flush()
	isWrong := false
	parsed, status := call.options(optionSpec{short: "0123456789D:FJN:S::TW:abcde::fh:i::l:mn::o:rs::tvw:",
		order: "pages columns across show-control-chars double-space date-format expand-tabs form-feed header output-tabs join-lines length merge number-lines first-line-number indent no-file-warnings separator sep-string omit-header omit-pagination show-nonprinting width page-width",
		long: map[string]string{"pages=": "pages", "columns=": "columns", "across": "a", "show-control-chars": "c", "double-space": "d", "date-format=": "D", "expand-tabs?": "e", "form-feed": "f",
			"header=": "h", "output-tabs?": "i", "join-lines": "J", "length=": "l", "merge": "m", "number-lines?": "n", "first-line-number=": "N", "indent=": "o", "no-file-warnings": "r",
			"separator?": "s", "sep-string?": "S", "omit-header": "t", "omit-pagination": "T", "show-nonprinting": "v", "width=": "w", "page-width=": "W"},
		operand: func(_ *options, words []string) int {
			text, isRange := strings.CutPrefix(words[0], "+")
			if !isRange || self.firstPage != 0 || isWrong {
				return 0
			}
			taken, ok := self.takePages("+", text)
			if isWrong = !ok; taken || isWrong {
				return 1
			}
			return 0
		}})
	if parsed == nil {
		return status
	}
	if isWrong {
		return 1
	}
	digits, digitsEnd, oldSeparator, oldWidth := "", false, false, false
	takeColumns := func(text string) bool {
		value, ok := call.number("invalid number of columns", text, 1, math.MaxInt32, outOfRange, tooLarge)
		self.columnCount, self.hasColumns = int(value), true
		return ok
	}
	for _, given := range parsed.given {
		if isDigits(given.name) {
			if digitsEnd {
				digits = ""
			}
			digits, digitsEnd = digits+given.name, false
			continue
		}
		digitsEnd = true
		ok, value := true, int64(0)
		switch given.name {
		case "pages":
			taken := false
			if taken, ok = self.takePages("--pages", given.value); ok && !taken {
				return call.Fail("invalid page range %s", call.quoteWord(given.value))
			}
		case "columns":
			ok, digits = takeColumns(given.value), ""
		case "a":
			self.across, self.stores = true, false
		case "b":
			self.balances = true
		case "c":
			self.carets = true
		case "d":
			self.doubles = true
		case "D":
			self.dateLayout = given.value
		case "e":
			self.untabs = true
			ok = self.takeSign("e", given.value, &self.inputTab, &self.inputTabWidth)
		case "f", "F":
			self.feeds = true
		case "h":
			self.header, self.hasHeader = given.value, true
		case "i":
			self.tabs = true
			ok = self.takeSign("i", given.value, &self.outputTab, &self.outputTabWidth)
		case "J":
			self.joins = true
		case "l":
			value, ok = call.number("'-l PAGE_LENGTH' invalid number of lines", given.value, 1, math.MaxInt32, outOfRange, tooLarge)
			self.pageLines = int(value)
		case "m":
			self.parallel, self.stores = true, false
		case "n":
			self.numbers = true
			ok = self.takeSign("n", given.value, &self.numberSign, &self.numberDigits)
		case "N":
			self.skipsNumbers = true
			self.firstNumber, ok = call.number("'-N NUMBER' invalid starting line number", given.value, math.MinInt32, math.MaxInt32, outOfRange, tooLarge)
		case "o":
			value, ok = call.number("'-o MARGIN' invalid line offset", given.value, 0, math.MaxInt32, tooLarge, tooLarge)
			self.margin = int(value)
		case "r":
			self.opensQuietly = true
		case "s":
			if oldSeparator = true; !self.separates && given.value != "" {
				self.separator = given.value
			}
		case "S":
			oldSeparator, self.separates, self.separator = false, true, given.value
		case "t":
			self.titled, self.keepsFeeds = false, true
		case "T":
			self.titled, self.keepsFeeds = false, false
		case "v":
			self.octal = true
		case "w":
			oldWidth = true
			if value, ok = call.number("'-w PAGE_WIDTH' invalid number of characters", given.value, 1, math.MaxInt32, outOfRange, tooLarge); !self.cuts {
				self.lineWidth = int(value)
			}
		case "W":
			oldWidth, self.cuts = false, true
			value, ok = call.number("'-W PAGE_WIDTH' invalid number of characters", given.value, 1, math.MaxInt32, outOfRange, tooLarge)
			self.lineWidth = int(value)
		}
		if !ok {
			return 1
		}
	}
	if digits != "" && !takeColumns(digits) {
		return 1
	}
	self.firstPage = max(1, self.firstPage)
	if most := call.Settings.LineByteCount; most < self.lineWidth || most < self.margin || most < self.numberDigits || most < self.inputTabWidth || call.Settings.CopyByteCount < self.columnCount {
		return call.Fail("%s", errLineLimit)
	}
	if self.parallel && self.hasColumns {
		return call.Fail("cannot specify number of columns when printing in parallel")
	}
	if self.parallel && self.across {
		return call.Fail("cannot specify both printing across and printing in parallel")
	}
	several := self.parallel || self.hasColumns
	switch {
	case oldWidth && several:
		self.cuts = true
		self.separates = self.separates || oldSeparator
	case oldWidth:
		self.joins = true
	case !self.separates && oldSeparator && several:
		if self.cuts {
			self.separates = true
		} else {
			self.joins = true
			self.separates = self.separator != ""
		}
	}
	names := parsed.operands
	switch {
	case len(names) == 0 || self.parallel:
		self.run(names)
	default:
		for _, name := range names {
			if self.failed || ctx.Err() != nil {
				break
			}
			self.run([]string{name})
		}
	}
	if err := self.out.Flush(); err != nil && isPipeClosed(err) {
		return cmp.Or(self.status, 1)
	}
	return self.status
}

func (self *pager) run(names []string) {
	if !self.prepare(len(names)) {
		self.failed = true
		return
	}
	if !self.begin(names) {
		return
	}
	defer func() {
		for _, column := range self.columns {
			if column.state != columnClosed {
				column.close()
			}
		}
	}()
	if 1 < self.firstPage && !self.skipTo(self.firstPage) {
		return
	}
	self.page = self.firstPage
	self.place()
	for self.writePage() && self.ctx.Err() == nil {
	}
}
