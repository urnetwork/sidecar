//go:build !ios_extension

// Streams a file's ordinary rg pipe records from the matcher and the original
// bytes. The caller owns path resolution, trust, binary handling and the
// combined result budget.

package sidecar

import (
	"bytes"
	"context"
	"strconv"
)

// The invocation supplies the display path and decides whether to print it.
type rgPrintLineOptions struct {
	Path       string
	PrefixPath bool
}

// Distinguishes output records for counting and context grouping.
type rgPrintLineKind uint8

const (
	rgPrintLineMatch rgPrintLineKind = iota
	rgPrintLineContext
	rgPrintLineBreak
)

const rgPrintLineContextBreak = "--\n"

// One complete record. Its byte slices are read-only and borrowed for the
// visitor call. Text identifies the original file bytes in the record.
type rgPrintLineRecord struct {
	Kind       rgPrintLineKind
	LineNumber uint64
	Text       rgPatternSpan

	prefix   []byte
	contents []byte
	appendLf bool
	// Text of the same fill of the line buffer stands before the line, which the pattern sees there (rgLineMatches).
	follows bool
}

// Gives the visitor the exact size before it commits any of the record.
func (self rgPrintLineRecord) byteCount() uint64 {
	count := uint64(len(self.prefix)) + uint64(len(self.contents))
	if self.appendLf {
		count++
	}
	return count
}

// Copies the complete pipe record to the caller's output.
func (self rgPrintLineRecord) appendTo(dst []byte) []byte {
	dst = append(dst, self.prefix...)
	dst = append(dst, self.contents...)
	if self.appendLf {
		dst = append(dst, '\n')
	}
	return dst
}

// A visitor can accept the last record that fits and stop immediately.
type rgPrintLineDecision uint8

const (
	rgPrintLineAccept rgPrintLineDecision = iota
	rgPrintLineReject
	rgPrintLineAcceptAndStop
)

// Record counts describe accepted output. Matched also accounts for selections
// that did not print, including newline-only fragments in multiline -o.
type rgPrintLineCounts struct {
	MatchRecordCount   uint64
	ContextRecordCount uint64
	BreakRecordCount   uint64
	Matched            bool
	Stopped            bool
}

// Visits ordinary stdout for one file. The caller decides any separator
// between files. The per-file matcher continues to own selection and -m.
func rgPrintLines(
	ctx context.Context,
	args *rgArgs,
	compiled *rgCompiledPatterns,
	text []byte,
	options rgPrintLineOptions,
	visit func(rgPrintLineRecord) rgPrintLineDecision,
) (rgPrintLineCounts, error) {
	output := rgPrintLineOutput{
		ctx: ctx, args: args, compiled: compiled, text: text, visit: visit,
	}
	if options.PrefixPath {
		output.pathPrefixByteCount = len(options.Path) + 1
		output.prefix = append([]byte(options.Path), 0)
	}
	return output.run()
}

// The last line tracks logical coverage even when a multiline match printed
// no bytes. Before-context can walk back from the next match's absolute offset.
type rgPrintLineOutput struct {
	ctx      context.Context
	args     *rgArgs
	compiled *rgCompiledPatterns
	text     []byte
	visit    func(rgPrintLineRecord) rgPrintLineDecision

	prefix              []byte
	pathPrefixByteCount int
	counts              rgPrintLineCounts
	err                 error
	lastLine            rgPatternLine
	multilineSelection  rgPatternLine
	afterContextLeft    uint64
	// Told of each selected line in the context after the last one -m allows, before it is printed; false stops.
	limitedMatch func(rgPatternLine) bool
	printMachine *rgPatternMachine
}

// Stops immediately on a visitor decision or cancellation and finishes only
// the context still owed by the last selection.
func (self *rgPrintLineOutput) run() (rgPrintLineCounts, error) {
	var unselectedLine func(rgPatternLine) bool
	if self.args.Passthru || 0 < self.args.AfterContextLineCount || self.compiled.multiline && self.args.OnlyMatching {
		unselectedLine = self.unselectedLine
	}
	limited, err := self.compiled.scanWithProgress(self.ctx, self.text, self.hit, unselectedLine)
	if err != nil {
		return self.counts, err
	}
	if self.err == nil && !self.counts.Stopped && self.ctx.Err() == nil && self.flushMultilineSelection() {
		self.afterContext(len(self.text), limited)
	}
	return self.counts, self.scanError()
}

// Returns a secondary matcher error or the context error after the last visit.
func (self *rgPrintLineOutput) scanError() error {
	if self.err != nil {
		return self.err
	}
	return self.ctx.Err()
}

// Consumes the matcher's absolute selection ranges. The part of an overlapping
// multiline selection already visited contributes no duplicate physical lines.
func (self *rgPrintLineOutput) hit(hit rgPatternHit) bool {
	if self.ctx.Err() != nil {
		return false
	}
	if hit.StartsSelection {
		self.counts.Matched = true
	}

	if self.multilineSelection.number != 0 && hit.Text.Start <= self.multilineSelection.text.End {
		self.multilineSelection.text.End = max(self.multilineSelection.text.End, hit.Text.End)
		return true
	}
	if !self.flushMultilineSelection() {
		return false
	}
	if self.lastLine.text.End < hit.Text.Start && !self.gap(hit.Text.Start, hit.LineNumber) {
		return false
	}
	if self.compiled.multiline && self.args.OnlyMatching {
		self.multilineSelection = rgPatternLine{number: hit.LineNumber, text: hit.Text}
		// The positive multiline searcher groups adjacent selections. The
		// inverted searcher sends its selected lines individually.
		return !self.compiled.invertMatch || self.flushMultilineSelection()
	}

	onlyMatch := self.args.OnlyMatching && hit.HasMatch
	if onlyMatch {
		if hit.Match.Start < hit.Text.End {
			if !self.lineAtColumn(rgPrintLineMatch, hit.LineNumber, hit.Match, hit.Match.Start-hit.Text.Start+1) {
				return false
			}
		} else if hit.StartsSelection {
			// The span starts at the end of the printer's range. With no
			// other spans, the printer falls back to the whole line.
			onlyMatch = false
		}
	}

	start, number := hit.Text.Start, hit.LineNumber
	if self.lastLine.text.End > start {
		start, number = self.lastLine.text.End, self.lastLine.number+1
	}
	for start < hit.Text.End {
		if self.ctx.Err() != nil {
			return false
		}
		line := rgPatternLineAt(self.text[:hit.Text.End], start, number)
		column := 1
		if hit.HasMatch && hit.Match.Start > line.text.Start {
			column += hit.Match.Start - line.text.Start
		}
		if !onlyMatch && !self.lineAtColumn(rgPrintLineMatch, line.number, line.text, column) {
			return false
		}
		self.lastLine = line
		self.afterContextLeft = self.args.AfterContextLineCount
		start, number = line.text.End, number+1
	}

	return true
}

// Prints a complete selected multiline region and then opens its after-context
// window. Only the current region's coordinates are held across matcher calls.
func (self *rgPrintLineOutput) flushMultilineSelection() bool {
	if self.multilineSelection.number == 0 {
		return true
	}
	line, keepGoing := self.printMultilineSelection(self.multilineSelection)
	if keepGoing {
		self.multilineSelection = rgPatternLine{}
		self.lastLine = line
		self.afterContextLeft = self.args.AfterContextLineCount
	}
	return keepGoing
}

// Fills the edges of a gap in output order. The still uncovered middle, if
// any, separates two context groups.
func (self *rgPrintLineOutput) gap(upto int, nextNumber uint64) bool {
	if self.args.BeforeContextLineCount == 0 && self.args.AfterContextLineCount == 0 {
		return true
	}
	if !self.afterContext(upto, false) {
		return false
	}
	beforeStart, number := upto, nextNumber
	lower := self.lastLine.text.End
	for left := self.args.BeforeContextLineCount; 0 < left && lower < beforeStart; left-- {
		if self.ctx.Err() != nil {
			return false
		}
		// The byte immediately before a physical line start is its
		// predecessor's LF. Find the boundary before that terminator.
		beforeStart = lower + bytes.LastIndexByte(self.text[lower:beforeStart-1], '\n') + 1
		number--
	}
	if self.lastLine.number != 0 && lower < beforeStart {
		if !self.emit(rgPrintLineRecord{Kind: rgPrintLineBreak, contents: []byte(rgPrintLineContextBreak)}) {
			return false
		}
	}
	for beforeStart < upto {
		line := rgPatternLineAt(self.text[:upto], beforeStart, number)
		if !self.contextLine(line, false) {
			return false
		}
		self.lastLine = line
		beforeStart, number = line.text.End, number+1
	}
	return true
}

// The matcher has settled this line and any preceding multiline selection.
// Offer available records before the search advances to later input.
func (self *rgPrintLineOutput) unselectedLine(line rgPatternLine) bool {
	if !self.flushMultilineSelection() {
		return false
	}
	if self.args.Passthru {
		if !self.contextLine(line, false) {
			return false
		}
		self.lastLine = line
		return true
	}
	return self.afterContextLeft == 0 || self.afterContextLine(line, false)
}

// After reaching -m, matches in the fixed final after-context window retain
// their match formatting. This window never grows or starts another group.
func (self *rgPrintLineOutput) afterContext(upto int, limited bool) bool {
	for 0 < self.afterContextLeft && self.lastLine.text.End < upto {
		line := rgPatternLineAt(self.text[:upto], self.lastLine.text.End, self.lastLine.number+1)
		if !self.afterContextLine(line, limited) {
			return false
		}
	}
	return true
}

// Advances the fixed context window after the visitor accepts the line.
func (self *rgPrintLineOutput) afterContextLine(line rgPatternLine, limited bool) bool {
	if !self.contextLine(line, limited) {
		return false
	}
	self.lastLine = line
	self.afterContextLeft--
	return true
}

// What the pattern sees of a line after the last one -m allows. Like the reference it is without its end, which under --crlf
// is CR LF alone.
func rgLimitedText(line []byte, crlf bool) []byte {
	if crlf {
		return bytes.TrimSuffix(line, []byte("\r\n"))
	}
	return bytes.TrimSuffix(line, []byte{'\n'})
}

// Ordinary context prints its literal line. The separate matcher reclassifies
// the final limited window or finds the inverted -o context spans.
func (self *rgPrintLineOutput) contextLine(line rgPatternLine, limited bool) bool {
	invertedOnlyMatching := self.compiled.invertMatch && self.args.OnlyMatching
	if !limited && !invertedOnlyMatching {
		return self.line(rgPrintLineContext, line.number, line.text)
	}

	content := self.text[line.text.Start:line.text.End]
	matchText := content
	if limited {
		matchText = rgLimitedText(content, self.compiled.crlf)
	} else if !self.compiled.multiline && content[len(content)-1] == '\n' {
		matchText = content[:len(content)-1]
	}
	matches := rgPatternMatches{machine: self.machine(), text: matchText, prevEnd: -1}
	match, found, err := matches.take(self.ctx)
	if err != nil {
		self.err = err
		return false
	}

	kind := rgPrintLineContext
	if limited && found != self.compiled.invertMatch {
		kind = rgPrintLineMatch
		if self.limitedMatch != nil && !self.limitedMatch(line) {
			return false
		}
	}
	if !self.args.OnlyMatching {
		return self.line(kind, line.number, line.text)
	}
	if kind == rgPrintLineMatch {
		if self.compiled.multiline {
			_, keepGoing := self.printMultilineSelection(line)
			return keepGoing
		}
		if self.compiled.invertMatch {
			return self.line(kind, line.number, line.text)
		}
	}
	if self.compiled.multiline && limited && invertedOnlyMatching && len(matchText) < len(content) {
		// The multiline printer can see the LF on a context line
		// even though classification excludes it.
		matches = rgPatternMatches{machine: self.machine(), text: content, prevEnd: -1}
		match, found, err = matches.take(self.ctx)
		if err != nil {
			self.err = err
			return false
		}
	}
	if !found || len(content) <= match.Start {
		return self.line(kind, line.number, line.text)
	}
	for found && match.Start < len(content) {
		span := rgPatternSpan{Start: line.text.Start + match.Start, End: line.text.Start + match.End}
		if !self.lineAtColumn(kind, line.number, span, match.Start+1) {
			return false
		}
		match, found, err = matches.take(self.ctx)
		if err != nil {
			self.err = err
			return false
		}
	}
	return true
}

// Rediscovers spans for one selected group. Matches may see the reference
// printer's fixed lookahead, but only fragments inside the group are printed.
func (self *rgPrintLineOutput) printMultilineSelection(selection rgPatternLine) (rgPatternLine, bool) {
	const rgPrintLineLookAhead = 128
	end := selection.text.End + min(rgPrintLineLookAhead, len(self.text)-selection.text.End)
	matches := rgPatternMatches{
		machine: self.machine(), text: self.text[:end], next: selection.text.Start, prevEnd: -1,
	}
	match, found, err := matches.take(self.ctx)
	if err != nil {
		self.err = err
		return rgPatternLine{}, false
	}
	hasMatches := found && match.Start < selection.text.End
	var line rgPatternLine
	for start, number := selection.text.Start, selection.number; start < selection.text.End; start, number = line.text.End, number+1 {
		if self.ctx.Err() != nil {
			return rgPatternLine{}, false
		}
		line = rgPatternLineAt(self.text[:selection.text.End], start, number)
		if !hasMatches {
			if !self.line(rgPrintLineMatch, number, line.text) {
				return rgPatternLine{}, false
			}
			continue
		}

		for found && match.Start < line.text.End {
			part := rgPatternSpan{Start: max(match.Start, line.text.Start), End: min(match.End, line.text.End)}
			if part.Start < part.End && self.text[part.End-1] == '\n' {
				part.End--
			}
			if part.Start < part.End && !self.lineAtColumn(rgPrintLineMatch, number, part, part.Start-line.text.Start+1) {
				return rgPatternLine{}, false
			}
			if line.text.End < match.End {
				break
			}
			if selection.text.End <= matches.next {
				found = false
				break
			}
			match, found, err = matches.take(self.ctx)
			if err != nil {
				self.err = err
				return rgPatternLine{}, false
			}
		}
	}
	return line, true
}

// Grants rematching code scratch space independent of the active scan.
func (self *rgPrintLineOutput) machine() *rgPatternMachine {
	if self.printMachine == nil {
		self.printMachine = newRgPatternMachine(self.compiled.program)
	}
	return self.printMachine
}

// Formats a physical line or match span without copying the file's bytes.
func (self *rgPrintLineOutput) line(kind rgPrintLineKind, number uint64, span rgPatternSpan) bool {
	return self.lineAtColumn(kind, number, span, 1)
}

// Byte offsets are zero-based within the file. Match columns are
// one-based byte positions on that physical line.
func (self *rgPrintLineOutput) lineAtColumn(kind rgPrintLineKind, number uint64, span rgPatternSpan, column int) bool {
	separator := byte(':')
	if kind == rgPrintLineContext {
		separator = '-'
	}
	prefix := self.prefix[:self.pathPrefixByteCount]
	if self.pathPrefixByteCount != 0 {
		prefix[len(prefix)-1] = separator
	}
	if self.args.LineNumber {
		prefix = strconv.AppendUint(prefix, number, 10)
		prefix = append(prefix, separator)
	}
	if self.args.Column && kind == rgPrintLineMatch {
		prefix = strconv.AppendInt(prefix, int64(column), 10)
		prefix = append(prefix, separator)
	}
	if self.args.ByteOffset {
		prefix = strconv.AppendInt(prefix, int64(span.Start), 10)
		prefix = append(prefix, separator)
	}
	self.prefix = prefix
	contents := self.text[span.Start:span.End]
	return self.emit(rgPrintLineRecord{
		Kind: kind, LineNumber: number, Text: span, prefix: prefix, contents: contents,
		appendLf: len(contents) == 0 || contents[len(contents)-1] != '\n',
	})
}

// Counts only complete accepted records and stops when the visitor asks.
func (self *rgPrintLineOutput) emit(record rgPrintLineRecord) bool {
	if self.ctx.Err() != nil {
		return false
	}
	decision := self.visit(record)
	if decision != rgPrintLineAccept {
		self.counts.Stopped = true
	}
	if decision == rgPrintLineReject {
		return false
	}
	switch record.Kind {
	case rgPrintLineMatch:
		self.counts.MatchRecordCount++
	case rgPrintLineContext:
		self.counts.ContextRecordCount++
	case rgPrintLineBreak:
		self.counts.BreakRecordCount++
	}
	return !self.counts.Stopped && self.ctx.Err() == nil
}
