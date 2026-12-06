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

// The invocation decides whether to print paths. Multiline is the effective
// search strategy, which requires both -U and a matcher that can consume LF.
type rgPrintLineOptions struct {
	Path       string
	PrefixPath bool
	Multiline  bool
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
	// The held compiler stores the requested -U flag. Use the caller's
	// effective strategy for this scan while leaving the compiled set immutable.
	scanner := *compiled
	scanner.multiline = options.Multiline
	output := rgPrintLineOutput{
		ctx: ctx, args: args, compiled: &scanner, text: text, options: options, visit: visit,
	}
	if options.PrefixPath {
		output.pathPrefixByteCount = len(options.Path) + 1
		output.prefix = append([]byte(options.Path), 0)
	}
	return output.run(scanner.scan)
}

// The last line tracks logical coverage even when a multiline match printed
// no bytes. Before-context can walk back from the next match's absolute offset.
type rgPrintLineOutput struct {
	ctx      context.Context
	args     *rgArgs
	compiled *rgCompiledPatterns
	text     []byte
	options  rgPrintLineOptions
	visit    func(rgPrintLineRecord) rgPrintLineDecision

	prefix              []byte
	pathPrefixByteCount int
	counts              rgPrintLineCounts
	err                 error
	lastLine            rgPatternLine
	lastMatch           rgPatternSpan
	afterContextLeft    uint64
	selectionCount      uint64
	printMachine        *rgPatternMachine
}

// Stops immediately on a visitor decision or cancellation and finishes only
// the context still owed by the last selection.
func (self *rgPrintLineOutput) run(
	scan func(context.Context, []byte, func(rgPatternHit) bool) error,
) (rgPrintLineCounts, error) {
	if err := scan(self.ctx, self.text, self.hit); err != nil {
		return self.counts, err
	}
	if self.err == nil && !self.counts.Stopped && self.ctx.Err() == nil {
		limited := self.compiled.hasMaxCount && self.selectionCount == self.compiled.maxCount
		if self.counts.Matched && limited && self.options.Multiline && self.args.OnlyMatching && !self.compiled.invertMatch {
			// A limited scan can stop before other matching text in a line
			// it already selected. The printer can still report that text.
			next := self.lastMatch.End
			if self.lastMatch.Start == next && next < self.lastLine.text.End {
				next++
			}
			_, keepGoing := self.multilineLineMatches(self.lastLine, next, self.lastMatch.End)
			if !keepGoing {
				return self.counts, self.scanError()
			}
		}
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
		self.selectionCount++
	}

	lastEnd := self.lastLine.text.End
	onlyMatch := self.args.OnlyMatching && hit.HasMatch
	if onlyMatch {
		self.lastMatch = hit.Match
	}
	if onlyMatch && hit.Match.Start == hit.Text.End {
		// The printer ignores a span starting at the end of its input
		// range. Without any other spans it prints the selected line.
		onlyMatch = !hit.StartsSelection ||
			self.options.Multiline && self.lastLine.number != 0 && lastEnd == hit.Text.Start
	}
	if lastEnd < hit.Text.Start && !self.gap(hit.Text.Start, hit.LineNumber) {
		return false
	}
	if onlyMatch && !self.onlyMatch(hit) {
		return false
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
		if !onlyMatch && !self.line(rgPrintLineMatch, line.number, line.text) {
			return false
		}
		self.lastLine = line
		self.afterContextLeft = self.args.AfterContextLineCount
		start, number = line.text.End, number+1
	}

	return true
}

// Emits the raw match immediately, splitting a multiline span where each
// fragment needs its own prefix and line terminator.
func (self *rgPrintLineOutput) onlyMatch(hit rgPatternHit) bool {
	if hit.Match.Start == hit.Text.End {
		return true
	}
	if !self.options.Multiline {
		return self.line(rgPrintLineMatch, hit.LineNumber, hit.Match)
	}
	for start, number := hit.Match.Start, hit.LineNumber; start < hit.Match.End; number++ {
		if self.ctx.Err() != nil {
			return false
		}
		part := rgPatternLineAt(self.text[:hit.Match.End], start, number)
		if !self.matchFragment(part.number, part.text) {
			return false
		}
		start = part.text.End
	}
	return true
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

// After reaching -m, matches in the fixed final after-context window retain
// their match formatting. This window never grows or starts another group.
func (self *rgPrintLineOutput) afterContext(upto int, limited bool) bool {
	for 0 < self.afterContextLeft && self.lastLine.text.End < upto {
		line := rgPatternLineAt(self.text[:upto], self.lastLine.text.End, self.lastLine.number+1)
		if !self.contextLine(line, limited) {
			return false
		}
		self.lastLine = line
		self.afterContextLeft--
	}
	return true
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
	if (!self.options.Multiline || limited) && content[len(content)-1] == '\n' {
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
	}
	if !self.args.OnlyMatching || kind == rgPrintLineMatch && self.compiled.invertMatch {
		return self.line(kind, line.number, line.text)
	}
	if self.options.Multiline && limited {
		if kind == rgPrintLineMatch {
			found, keepGoing := self.multilineLineMatches(line, line.text.Start, -1)
			if found || !keepGoing {
				return keepGoing
			}
			return self.line(kind, line.number, line.text)
		}
		if invertedOnlyMatching && len(matchText) < len(content) {
			// The multiline printer can see the LF on a context line
			// even though classification excludes it.
			matches = rgPatternMatches{machine: self.machine(), text: content, prevEnd: -1}
			match, found, err = matches.take(self.ctx)
			if err != nil {
				self.err = err
				return false
			}
		}
	}
	if !found || len(content) <= match.Start {
		return self.line(kind, line.number, line.text)
	}
	for found && match.Start < len(content) {
		span := rgPatternSpan{Start: line.text.Start + match.Start, End: line.text.Start + match.End}
		if !self.line(kind, line.number, span) {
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

// Rediscovers only the target line's remaining match spans. The reference
// printer lets matches see up to 128 bytes past their selected range.
func (self *rgPrintLineOutput) multilineLineMatches(line rgPatternLine, next int, previousEnd int) (found bool, keepGoing bool) {
	if line.text.End <= next {
		return false, true
	}
	const rgPrintLineLookAhead = 128
	end := line.text.End + min(rgPrintLineLookAhead, len(self.text)-line.text.End)
	matches := rgPatternMatches{machine: self.machine(), text: self.text[:end], next: next, prevEnd: previousEnd}
	for matches.next < line.text.End {
		match, ok, err := matches.take(self.ctx)
		if err != nil {
			self.err = err
			return found, false
		}
		if !ok || line.text.End <= match.Start {
			break
		}
		found = true
		match.End = min(match.End, line.text.End)
		if !self.matchFragment(line.number, match) {
			return found, false
		}
	}
	return found, true
}

// A multiline match contributes only nonempty intersections with line bodies.
func (self *rgPrintLineOutput) matchFragment(number uint64, span rgPatternSpan) bool {
	if span.Start < span.End && self.text[span.End-1] == '\n' {
		span.End--
	}
	return span.Start == span.End || self.line(rgPrintLineMatch, number, span)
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
	separator := byte(':')
	if kind == rgPrintLineContext {
		separator = '-'
	}
	prefix := self.prefix[:self.pathPrefixByteCount]
	if self.options.PrefixPath {
		prefix[len(prefix)-1] = separator
	}
	if self.args.LineNumber {
		prefix = strconv.AppendUint(prefix, number, 10)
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
