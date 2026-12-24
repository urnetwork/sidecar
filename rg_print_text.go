//go:build !ios_extension

// Prints a search's lines with every flag that shapes them, as ripgrep's standard printer does: headings, columns cut
// off, replacements, separators, one line a match. The search settles which lines there are, as it does for --json, and
// this prints each one or each multiline match.

package sidecar

import (
	"bytes"
	"context"
	"strconv"
	"time"
	"unicode"
	"unicode/utf8"
)

// One file's printer that takes lines and multiline matches whole and finds the matches in them itself.
type rgPrintFile interface {
	record(record rgPrintLineRecord) rgPrintLineDecision
	group(text []byte, group rgPatternLine) rgPrintLineDecision
	// Prints a multiline match past a NUL too, in a file that was named.
	printsPastNul() bool
}

// The matches of lines about to be printed, which the search that found the lines did not keep.
type rgLineMatches struct {
	ctx      context.Context
	compiled *rgCompiledPatterns
	machine  *rgPatternMachine
	// The matcher failed, which ends the search.
	err error
}

// The matches that begin inside span, by their places in it.
func (self *rgLineMatches) of(text []byte, span rgPatternSpan) []rgPatternSpan {
	if self.machine == nil {
		self.machine = newRgPatternMachine(self.compiled.program)
	}
	found := []rgPatternSpan{}
	matches := rgPatternMatches{machine: self.machine, text: text, next: span.Start, prevEnd: -1}
	for {
		match, ok, err := matches.take(self.ctx)
		if err != nil {
			self.err = err
			return nil
		}
		if !ok || span.End <= match.Start {
			return found
		}
		found = append(found, rgPatternSpan{Start: match.Start - span.Start, End: min(match.End, span.End) - span.Start})
	}
}

// The replacement of each match in the text searched, for a line that begins at start.
func (self *rgLineMatches) replacements(searched []byte, start int, matches []rgPatternSpan) ([]rgPatternSpan, [][]byte, error) {
	replacement := self.compiled.replacement
	places, texts := []rgPatternSpan{}, [][]byte{}
	for _, match := range matches {
		slots, err := replacement.captures(self.ctx, searched, start+match.Start)
		if err != nil {
			return nil, nil, err
		}
		if slots == nil {
			slots = []int{start + match.Start, start + match.End}
		}
		places = append(places, rgPatternSpan{Start: slots[0], End: slots[1]})
		texts = append(texts, replacement.expand(nil, searched, slots))
	}
	return places, texts, nil
}

// Prints one file's lines as the matcher settles them.
type rgPrintTextFile struct {
	rgLineMatches
	args *rgArgs
	// The file's name as its lines show it, empty where they show none.
	path string
	// The caller's live check over a line that shows in parts.
	redact func(text []byte) ([]byte, error)
	// Takes whole lines of output, and the file's text they are of: as it was read, and as the live check left it.
	emit func(line []byte, read []byte, shown []byte) rgPrintLineDecision
	// Whether this search printed anything before this file.
	printedBefore bool

	started time.Time
	// Something of this file is out.
	printed bool
	matched bool
	stats   rgPrintJsonStats
	line    []byte
}

// Starts a file's clock, the machine's own: the summary says how long the search took. path is empty where its lines show none.
func newRgPrintTextFile(
	ctx context.Context, args *rgArgs, compiled *rgCompiledPatterns, path string, printedBefore bool,
	redact func([]byte) ([]byte, error), emit func([]byte, []byte, []byte) rgPrintLineDecision,
) *rgPrintTextFile {
	return &rgPrintTextFile{
		rgLineMatches: rgLineMatches{ctx: ctx, compiled: compiled}, args: args, path: path, printedBefore: printedBefore,
		redact: redact, emit: emit, started: RealClock{}.Now(),
	}
}

// No: to text output a NUL is binary data, in a file named on the command line too.
func (self *rgPrintTextFile) printsPastNul() bool { return false }

// One line, or one multiline match with every line it touches.
type rgPrintTextLines struct {
	context bool
	text    []byte
	// The text as the file holds it, and as the live check left it, which is the same until the check has seen it.
	read, shown []byte
	checked     bool
	number      uint64
	offset      int
	// The matches in text, which only some flags ask for, and how many there were before a replacement.
	matches       []rgPatternSpan
	originalCount int
	// How many physical lines the file has here.
	lineCount uint64
}

// Lines as the file holds them, before a match is found in them.
func newRgPrintTextLines(text []byte, number uint64, offset int) *rgPrintTextLines {
	return &rgPrintTextLines{text: text, read: text, shown: text, number: number, offset: offset, lineCount: rgPhysicalLineCount(text)}
}

// How many physical lines text holds, its last one with or without an end.
func rgPhysicalLineCount(text []byte) uint64 {
	count := uint64(bytes.Count(text, []byte{'\n'}))
	if len(text) != 0 && text[len(text)-1] != '\n' {
		count += 1
	}
	return count
}

// Whether a line's matches must be found before it is printed.
func (self *rgPrintTextFile) needsMatches() bool {
	args := self.args
	return args.Column || args.Replace != nil || args.Vimgrep || args.OnlyMatching || args.Stats
}

// Prints one physical line, which the line printer has settled as a match or as context.
func (self *rgPrintTextFile) record(record rgPrintLineRecord) rgPrintLineDecision {
	if record.Kind == rgPrintLineBreak {
		return self.contextBreak()
	}
	lines := newRgPrintTextLines(record.contents, record.LineNumber, record.Text.Start)
	lines.context = record.Kind == rgPrintLineContext
	if !lines.context || self.compiled.invertMatch {
		searched := lines.text
		if !self.compiled.multiline {
			searched = searched[:len(searched)-self.terminatorByteCount(searched)]
		}
		if err := self.match(lines, searched, rgPatternSpan{End: len(lines.text)}); err != nil {
			self.err = err
			return rgPrintLineReject
		}
	}
	return self.print(lines)
}

// Prints a multiline match with every line it touches.
func (self *rgPrintTextFile) group(text []byte, group rgPatternLine) rgPrintLineDecision {
	// as far as ripgrep reads past a match to find it again
	const lookAhead = 128
	end := group.text.End + min(lookAhead, len(text)-group.text.End)
	lines := newRgPrintTextLines(text[group.text.Start:group.text.End], group.number, group.text.Start)
	if err := self.match(lines, text[:end], group.text); err != nil {
		self.err = err
		return rgPrintLineReject
	}
	return self.print(lines)
}

// Finds the matches of lines where a flag needs them, and puts the replacement in. searched is the text the pattern may
// look at, with the lines at span.
func (self *rgPrintTextFile) match(lines *rgPrintTextLines, searched []byte, span rgPatternSpan) error {
	if !self.needsMatches() {
		return nil
	}
	lines.matches = self.of(searched, span)
	if self.err != nil {
		return self.err
	}
	lines.originalCount = len(lines.matches)
	if self.compiled.replacement == nil && !self.args.OnlyMatching || len(lines.matches) == 0 {
		return nil
	}
	whole, err := self.showsWhole(lines)
	if err != nil || !whole || self.compiled.replacement == nil {
		return err
	}
	found, texts, err := self.replacements(searched, span.Start, lines.matches)
	if err != nil {
		return err
	}
	replaced := make([]byte, 0, len(lines.text))
	places := make([]rgPatternSpan, 0, len(found))
	last := span.Start
	for index, match := range found {
		replaced = append(replaced, searched[last:match.Start]...)
		begin := len(replaced)
		replaced = append(replaced, texts[index]...)
		places = append(places, rgPatternSpan{Start: begin, End: len(replaced)})
		last = match.End
	}
	if last < span.End {
		replaced = append(replaced, lines.text[last-span.Start:]...)
	}
	lines.text, lines.matches = replaced, places
	return nil
}

// Checks a line that is about to be taken apart for a value the person hid: the check of the whole output could not
// tell a part of one. Such a line shows with its marker, whole and with no match named.
func (self *rgPrintTextFile) showsWhole(lines *rgPrintTextLines) (bool, error) {
	own := lines.text
	if self.args.NullData {
		own = rgSwapLineEnds(own)
	}
	clean, err := self.redact(own)
	if err != nil {
		return false, err
	}
	lines.checked = true
	if bytes.Equal(clean, own) {
		return true, nil
	}
	if self.args.NullData {
		clean = rgSwapLineEnds(clean)
	}
	lines.text, lines.shown, lines.matches = clean, clean, nil
	return false, nil
}

// The line between two groups of a file, where the flags leave one.
func (self *rgPrintTextFile) contextBreak() rgPrintLineDecision {
	separator, ok := self.contextSeparator()
	if !ok {
		return rgPrintLineAccept
	}
	return self.out(append([]byte(separator), self.lineEnd()...), &rgPrintTextLines{})
}

// Text of the command line as this search holds a file's: with --null-data NUL and LF have changed places, and change
// back as a line goes out.
func (self *rgPrintTextFile) own(text string) string {
	if self.args.NullData {
		return string(rgSwapLineEnds([]byte(text)))
	}
	return text
}

// The line between two groups that do not touch, "--" unless a flag names another; false for none.
func (self *rgPrintTextFile) contextSeparator() (string, bool) {
	switch {
	case self.args.NoContextSeparator:
		return "", false
	case self.args.ContextSeparator != nil:
		return self.own(*self.args.ContextSeparator), true
	}
	return "--", true
}

// Admits whole lines, after what stands before a file's first one: the line between two files, and the heading.
func (self *rgPrintTextFile) out(line []byte, lines *rgPrintTextLines) rgPrintLineDecision {
	if !self.printed {
		prelude := []byte{}
		if self.printedBefore {
			separator, ok := "", self.args.Heading
			if !ok && (self.args.BeforeContextLineCount != 0 || self.args.AfterContextLineCount != 0) && !self.args.Passthru {
				separator, ok = self.contextSeparator()
			}
			if ok {
				prelude = append(append(prelude, separator...), self.lineEnd()...)
			}
		}
		if self.args.Heading && self.path != "" {
			prelude = append(prelude, self.path...)
			if self.args.Null {
				prelude = append(prelude, self.nul())
			} else {
				prelude = append(prelude, self.lineEnd()...)
			}
		}
		line = append(prelude, line...)
	}
	read, shown := lines.read, lines.shown
	if self.args.NullData {
		line, read, shown = rgSwapLineEnds(line), rgSwapLineEnds(read), rgSwapLineEnds(shown)
	}
	decision := self.emit(line, read, shown)
	if decision != rgPrintLineReject {
		self.printed = true
		self.stats.printedByteCount += uint64(len(line))
	}
	return decision
}

// The path, line number, column and offset before a line, each with what follows it.
func (self *rgPrintTextFile) prelude(lines *rgPrintTextLines, offset int, number uint64, column int) {
	args := self.args
	separator := ":"
	switch {
	case lines.context && args.FieldContextSeparator != nil:
		separator = self.own(*args.FieldContextSeparator)
	case lines.context:
		separator = "-"
	case args.FieldMatchSeparator != nil:
		separator = self.own(*args.FieldMatchSeparator)
	}
	if self.path != "" && !args.Heading {
		self.line = append(self.line, self.path...)
		if args.Null {
			self.line = append(self.line, self.nul())
		} else {
			self.line = append(self.line, separator...)
		}
	}
	if args.LineNumber {
		self.line = append(strconv.AppendUint(self.line, number, 10), separator...)
	}
	if args.Column && column != 0 {
		self.line = append(strconv.AppendInt(self.line, int64(column), 10), separator...)
	}
	if args.ByteOffset {
		self.line = append(strconv.AppendInt(self.line, int64(offset), 10), separator...)
	}
}

// The byte that comes out as NUL.
func (self *rgPrintTextFile) nul() byte {
	if self.args.NullData {
		return '\n'
	}
	return 0
}

// What ends a line in the text as this search holds it.
func (self *rgPrintTextFile) lineEnd() string {
	if self.args.Crlf {
		return "\r\n"
	}
	return "\n"
}

// How much of a line its end is.
func (self *rgPrintTextFile) terminatorByteCount(line []byte) int {
	switch {
	case self.args.Crlf && bytes.HasSuffix(line, []byte("\r\n")):
		return 2
	case bytes.HasSuffix(line, []byte{'\n'}):
		return 1
	}
	return 0
}

// Prints lines in the one way the flags ask for.
func (self *rgPrintTextFile) print(lines *rgPrintTextLines) rgPrintLineDecision {
	if self.err != nil {
		return rgPrintLineReject
	}
	self.line = self.line[:0]
	args := self.args
	if args.MaxColumnsPreview && args.MaxColumnCount != 0 && !lines.checked {
		if _, err := self.showsWhole(lines); err != nil {
			self.err = err
			return rgPrintLineReject
		}
	}
	if !lines.context {
		self.matched = true
		self.stats.matchedLineCount += lines.lineCount
		self.stats.matchCount += uint64(lines.originalCount)
	}
	multiline := self.compiled.multiline && !lines.context
	physical := func(visit func(line rgPatternSpan, number uint64) bool) {
		number := lines.number
		for start := 0; start < len(lines.text); number++ {
			line := rgPatternLineAt(lines.text, start, number)
			if !visit(line.text, number) {
				return
			}
			start = line.text.End
		}
	}
	switch {
	case len(lines.matches) == 0:
		physical(func(line rgPatternSpan, number uint64) bool {
			if !multiline {
				line = rgPatternSpan{End: len(lines.text)}
			}
			self.prelude(lines, lines.offset+line.Start, number, 0)
			self.write(lines, line, nil, true)
			return multiline
		})
	case args.OnlyMatching && !multiline:
		for _, match := range lines.matches {
			self.prelude(lines, lines.offset+match.Start, lines.number, match.Start+1)
			self.writeMatch(lines, match)
		}
	case args.OnlyMatching:
		index := 0
		physical(func(line rgPatternSpan, number uint64) bool {
			line.End -= self.terminatorByteCount(lines.text[line.Start:line.End])
			line = self.trim(lines.text, line)
			for line.Start < line.End {
				match := lines.matches[index]
				if match.End <= line.Start {
					if index+1 == len(lines.matches) {
						break
					}
					index += 1
					continue
				}
				if line.Start < match.Start {
					line.Start = min(line.End, match.Start)
					continue
				}
				part := rgPatternSpan{Start: line.Start, End: min(line.End, match.End)}
				self.prelude(lines, lines.offset+match.Start, number, match.Start+1)
				self.writeCut(lines, part, lines.matches)
				line.Start = part.End
			}
			return true
		})
	case args.Vimgrep && !multiline:
		for _, match := range lines.matches {
			self.prelude(lines, lines.offset+match.Start, lines.number, match.Start+1)
			self.write(lines, rgPatternSpan{End: len(lines.text)}, lines.matches, true)
		}
	case args.Vimgrep:
		for _, match := range lines.matches {
			physical(func(line rgPatternSpan, number uint64) bool {
				if line.End <= match.Start {
					return true
				}
				self.prelude(lines, lines.offset+line.Start, number, max(0, match.Start-line.Start)+1)
				line.End -= self.terminatorByteCount(lines.text[line.Start:line.End])
				self.write(lines, line, []rgPatternSpan{match}, false)
				return false
			})
		}
	case !multiline:
		self.prelude(lines, lines.offset, lines.number, lines.matches[0].Start+1)
		self.write(lines, rgPatternSpan{End: len(lines.text)}, lines.matches, true)
	default:
		physical(func(line rgPatternSpan, number uint64) bool {
			self.prelude(lines, lines.offset+line.Start, number, lines.matches[0].Start+1)
			self.write(lines, line, lines.matches, false)
			return true
		})
	}
	if len(self.line) == 0 {
		// a multiline match of line ends alone prints nothing with -o
		return rgPrintLineAccept
	}
	return self.out(self.line, lines)
}

// One match alone on its line, as -o prints it.
func (self *rgPrintTextFile) writeMatch(lines *rgPrintTextLines, match rgPatternSpan) {
	match = self.trim(lines.text, match)
	text := lines.text[match.Start:match.End]
	if limit := self.args.MaxColumnCount; limit != 0 && limit < uint64(len(text)) {
		// ripgrep counts the matches left by their places in the line, though it prints from the match's own beginning
		self.exceed(&rgPrintTextLines{context: lines.context, text: text, originalCount: lines.originalCount}, rgPatternSpan{End: len(text)}, lines.matches)
		return
	}
	self.line = append(self.line, text...)
	if self.terminatorByteCount(text) == 0 {
		self.line = append(self.line, self.lineEnd()...)
	}
}

// Leaves a line's leading white space out where --trim asks for it.
func (self *rgPrintTextFile) trim(text []byte, line rgPatternSpan) rgPatternSpan {
	for self.args.Trim && line.Start < line.End {
		switch value := text[line.Start]; {
		case value == '\t' || value == '\v' || value == '\f' || value == ' ' || value == '\r' && !self.args.Crlf || value == 0 && self.args.NullData:
			line.Start++
		default:
			return line
		}
	}
	return line
}

// One physical line, whole or cut. A line keeps its own end where whole asks for it, and gets one where it has none.
func (self *rgPrintTextFile) write(lines *rgPrintTextLines, line rgPatternSpan, matches []rgPatternSpan, whole bool) {
	line = self.trim(lines.text, line)
	if limit := self.args.MaxColumnCount; limit != 0 && limit < uint64(line.End-line.Start) {
		self.exceed(lines, line, matches)
		return
	}
	ended := self.terminatorByteCount(lines.text[line.Start:line.End])
	if whole && ended != 0 {
		self.line = append(self.line, lines.text[line.Start:line.End]...)
		return
	}
	self.line = append(append(self.line, lines.text[line.Start:line.End-ended]...), self.lineEnd()...)
}

// Part of a match on one line, which -o prints with -U.
func (self *rgPrintTextFile) writeCut(lines *rgPrintTextLines, part rgPatternSpan, matches []rgPatternSpan) {
	if limit := self.args.MaxColumnCount; limit != 0 && limit < uint64(part.End-part.Start) {
		self.exceed(lines, part, matches)
		return
	}
	self.line = append(append(self.line, lines.text[part.Start:part.End]...), self.lineEnd()...)
}

// What stands for a line longer than --max-columns: its beginning, or a word on what it was.
func (self *rgPrintTextFile) exceed(lines *rgPrintTextLines, line rgPatternSpan, matches []rgPatternSpan) {
	switch {
	case self.args.MaxColumnsPreview:
		end := line.Start + rgGraphemesByteCount(lines.text[line.Start:line.End], self.args.MaxColumnCount)
		shown := lines.text[line.Start:end]
		self.line = append(self.line, shown[:len(shown)-self.terminatorByteCount(shown)]...)
		if len(matches) == 0 {
			self.line = append(self.line, " [... omitted end of long line]"...)
			break
		}
		remaining := 0
		for _, match := range matches {
			if end <= match.Start && match.Start < line.End {
				remaining += 1
			}
		}
		self.line = strconv.AppendInt(append(self.line, " [... "...), int64(remaining), 10)
		if remaining == 1 {
			self.line = append(self.line, " more match]"...)
		} else {
			self.line = append(self.line, " more matches]"...)
		}
	case lines.originalCount != 0 && !self.args.OnlyMatching:
		self.line = strconv.AppendInt(append(self.line, "[Omitted long line with "...), int64(lines.originalCount), 10)
		self.line = append(self.line, " matches]"...)
	case lines.context:
		self.line = append(self.line, "[Omitted long context line]"...)
	default:
		self.line = append(self.line, "[Omitted long matching line]"...)
	}
	self.line = append(self.line, self.lineEnd()...)
}

// How many bytes the first count characters take, as a person counts characters: a letter with its marks is one, and so
// are the signs a joiner ties together and the two letters of a flag.
func rgGraphemesByteCount(text []byte, count uint64) int {
	const joiner = 0x200d
	regional := func(r rune) bool { return 0x1f1e6 <= r && r <= 0x1f1ff }
	extends := func(r rune) bool {
		return r == joiner || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Mc, r) || 0x1f3fb <= r && r <= 0x1f3ff
	}
	end := 0
	for ; count != 0 && end < len(text); count-- {
		r, width := utf8.DecodeRune(text[end:])
		end += width
		if r == '\r' && end < len(text) && text[end] == '\n' {
			end++
			continue
		}
		if r < ' ' {
			continue
		}
		if next, width := utf8.DecodeRune(text[end:]); regional(r) && regional(next) {
			end += width
		}
		for end < len(text) {
			next, width := utf8.DecodeRune(text[end:])
			if !extends(next) {
				break
			}
			end += width
			if next == joiner && end < len(text) {
				if tied, width := utf8.DecodeRune(text[end:]); unicode.Is(unicode.So, tied) {
					end += width
				}
			}
		}
	}
	return end
}

// Counts a file the search is done with.
func (self *rgPrintTextFile) finish(searchedByteCount int) {
	self.stats.elapsed = RealClock{}.Now().Sub(self.started)
	self.stats.searchCount = 1
	if self.matched {
		self.stats.matchedSearchCount = 1
	}
	self.stats.searchedByteCount = uint64(searchedByteCount)
}

// The lines --stats ends a search with.
func rgPrintStats(stats *rgPrintJsonStats, elapsed time.Duration) string {
	line := []byte{'\n'}
	for _, row := range []struct {
		count uint64
		what  string
	}{
		{count: stats.matchCount, what: " matches\n"}, {count: stats.matchedLineCount, what: " matched lines\n"},
		{count: stats.matchedSearchCount, what: " files contained matches\n"}, {count: stats.searchCount, what: " files searched\n"},
		{count: stats.printedByteCount, what: " bytes printed\n"}, {count: stats.searchedByteCount, what: " bytes searched\n"},
	} {
		line = append(strconv.AppendUint(line, row.count, 10), row.what...)
	}
	line = append(strconv.AppendFloat(line, stats.elapsed.Seconds(), 'f', 6, 64), " seconds spent searching\n"...)
	line = append(strconv.AppendFloat(line, elapsed.Seconds(), 'f', 6, 64), " seconds\n"...)
	return string(line)
}

// NUL for LF and LF for NUL, in a copy: how a search with --null-data holds a file, and back.
func rgSwapLineEnds(text []byte) []byte {
	swapped := bytes.Clone(text)
	for index, value := range swapped {
		switch value {
		case 0:
			swapped[index] = '\n'
		case '\n':
			swapped[index] = 0
		}
	}
	return swapped
}
