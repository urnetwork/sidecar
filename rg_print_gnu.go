//go:build !ios_extension

// Streams GNU grep pipe records over the shared byte program. The caller supplies authorized file bodies
// in search order and owns the cap across stdout, stderr, and any Harness status trailer.

package sidecar

import (
	"bytes"
	"context"
	"math"
	"os"
	"strconv"
	"strings"
)

// Classifies GNU pipe records for callers that track accepted output.
type rgPrintGnuKind uint8

const (
	rgPrintGnuMatch rgPrintGnuKind = iota
	rgPrintGnuContext
	rgPrintGnuBreak
	rgPrintGnuCount
	rgPrintGnuFilename
)

// One complete pipe record, borrowed until the visitor returns. Text describes its file bytes,
// excluding the record delimiter. Summary records and group separators have no source span.
type rgPrintGnuRecord struct {
	Kind       rgPrintGnuKind
	LineNumber uint64
	Text       rgPatternSpan

	filename   string
	fields     []byte
	content    []byte
	terminator byte
	// The whole line that content is the first part of, as the file holds it and as the live check left it, with -o.
	read, shown []byte
}

// Gives the visitor the whole byte cost before it commits the record.
func (self rgPrintGnuRecord) byteCount() uint64 {
	return uint64(len(self.filename)) + uint64(len(self.fields)) + uint64(len(self.content)) + 1
}

// Copies the complete record, including its delimiter, to the caller's output.
func (self rgPrintGnuRecord) appendTo(dst []byte) []byte {
	dst = append(dst, self.filename...)
	dst = append(dst, self.fields...)
	dst = append(dst, self.content...)
	return append(dst, self.terminator)
}

// Tracks accepted output, selection and group continuity across files. Selection quotas
// and byte offsets restart for each file.
type rgPrintGnuOutput struct {
	ctx           context.Context
	args          *rgGnuArgs
	machine       *rgPatternMachine
	visit         func(rgPrintGnuRecord) rgPrintLineDecision
	redact        func(text []byte) ([]byte, error)
	delimiter     byte
	contextGroups bool
	groupUsed     bool
	skipOperands  bool
	quietDone     bool
	unlimited     bool
	fillByteCount int
	counts        rgPrintLineCounts
}

// Determines whether GNU exits with no selections before opening its search operands.
// Pattern inputs have already been resolved. A caller can use this before compilation as well.
func rgGnuSkipOperands(args *rgGnuArgs, patterns []string) bool {
	if args.Mode == rgArgsModeFilesWithoutMatch && !args.Quiet {
		return false
	}
	if args.MaxCount != nil && *args.MaxCount == 0 {
		return true
	}
	if len(patterns) == 0 {
		return !args.InvertMatch
	}
	if !args.InvertMatch || args.WordRegexp || args.WholeLine {
		return false
	}
	for _, operand := range patterns {
		if strings.Trim(operand, "\n") != "" {
			return false
		}
	}
	return true
}

// Prepares one printer for an invocation. Explicit zero context still requests separators,
// so the caller supplies whether a context flag was present in addition to the parsed counts. redact is its live check
// over a line that shows in parts.
func newRgPrintGnuOutput(ctx context.Context, args *rgGnuArgs, patterns []string, program *rgPatternProgram, contextRequested bool, gnu rgGnuSettings,
	redact func([]byte) ([]byte, error), visit func(rgPrintGnuRecord) rgPrintLineDecision,
) *rgPrintGnuOutput {
	delimiter := byte('\n')
	if args.NullData {
		delimiter = 0
	}
	skipOperands := rgGnuSkipOperands(args, patterns)
	var machine *rgPatternMachine
	if !skipOperands {
		machine = newRgPatternMachine(program)
	}
	// GNU fills ordinary files in reads of its minimum buffer size rounded up to the system page size.
	pageByteCount := os.Getpagesize()
	return &rgPrintGnuOutput{
		ctx: ctx, args: args, machine: machine, redact: redact, visit: visit, delimiter: delimiter,
		contextGroups: contextRequested || args.BeforeContextLineCount > 0 || args.AfterContextLineCount > 0,
		skipOperands:  skipOperands,
		unlimited:     args.MaxCount == nil || *args.MaxCount >= math.MaxInt64,
		fillByteCount: ((gnu.MinFillByteCount + pageByteCount - 1) / pageByteCount) * pageByteCount,
	}
}

// Indicates whether a file can be offered. Quiet mode settles early when its per-file quota is met.
func (self *rgPrintGnuOutput) continuing() bool {
	return !self.skipOperands && !self.counts.Stopped && !self.quietDone && self.ctx.Err() == nil
}

// Applies GNU status precedence to a caller's file or traversal errors, including suppressed errors.
func (self *rgPrintGnuOutput) exitCode(failed bool) int {
	if self.quietDone {
		return 0
	}
	if failed {
		return 2
	}
	if self.counts.Matched {
		return 0
	}
	return 1
}

// Accepts a complete record before counting it. The visitor can stop on the last record that fits.
func (self *rgPrintGnuOutput) emit(record rgPrintGnuRecord) bool {
	if self.ctx.Err() != nil {
		return false
	}
	decision := self.visit(record)
	self.counts.Stopped = decision != rgPrintLineAccept
	if decision == rgPrintLineReject {
		return false
	}
	switch record.Kind {
	case rgPrintGnuMatch:
		self.counts.MatchRecordCount++
	case rgPrintGnuContext:
		self.counts.ContextRecordCount++
	case rgPrintGnuBreak:
		self.counts.BreakRecordCount++
	}
	return !self.counts.Stopped && self.ctx.Err() == nil
}

// Visits an admitted file and reports the number of selected records settled there. Automatic
// filename prefixes are supplied by the caller, which knows the original operands and traversal.
func (self *rgPrintGnuOutput) printFile(text []byte, options rgPrintLineOptions) (uint64, error) {
	if !self.continuing() {
		return 0, self.ctx.Err()
	}
	file := rgPrintGnuFile{
		output: self, text: text, path: options.Path, prefixPath: options.PrefixPath,
		probeBinary: self.args.Binary == rgGnuBinarySkip && !self.args.NullData,
	}
	switch self.args.Filename {
	case rgGnuFilenameOmit:
		file.prefixPath = false
	case rgGnuFilenameShow:
		file.prefixPath = true
	}
	if self.args.MaxCount != nil && *self.args.MaxCount == 0 {
		if self.args.Mode == rgArgsModeFilesWithoutMatch && !self.args.Quiet {
			file.summary(0)
		}
		return 0, self.ctx.Err()
	}

	count, err := file.scan()
	self.counts.Matched = self.counts.Matched || count != 0
	if err != nil {
		return count, err
	}
	if self.continuing() && !self.args.Quiet {
		file.summary(count)
	}
	return count, self.ctx.Err()
}

// Offsets and context state for the current file. Last output tracks logical
// records even when -o suppresses their bytes.
type rgPrintGnuFile struct {
	output      *rgPrintGnuOutput
	text        []byte
	path        string
	prefixPath  bool
	probeBinary bool
	cleanEnd    int
	lastOut     rgPatternLine
	// One filename separator and two decimal uint64 fields with their separators.
	fields [1 + 2*(20+1)]byte
}

// Scans each file up to its selection quota. After the quota the remaining context window
// is fixed, and its records use context formatting even when their text would match.
func (self *rgPrintGnuFile) scan() (uint64, error) {
	output := self.output
	args := output.args
	var selectedCount, afterLeft uint64
	for start, number := 0, uint64(1); start < len(self.text); number++ {
		if err := output.ctx.Err(); err != nil {
			return selectedCount, err
		}
		canSelect := args.MaxCount == nil || selectedCount < *args.MaxCount
		if !canSelect && afterLeft == 0 {
			break
		}
		line, clean, err := self.nextRecord(start, number)
		if err != nil {
			return selectedCount, err
		}
		if !clean {
			// GNU invalidates this file's selections when a later fill detects a NUL.
			// Records already emitted by earlier fills stay in stdout.
			return 0, nil
		}
		start = line.text.End
		if canSelect {
			span, found, err := output.machine.findGnuLongest(output.ctx, self.body(line), 0)
			if err != nil {
				return selectedCount, err
			}
			if found != args.InvertMatch {
				selectedCount++
				switch {
				case args.Quiet:
					if output.unlimited || selectedCount == *args.MaxCount {
						output.quietDone = true
						return selectedCount, nil
					}
					continue
				case args.Mode == rgArgsModeFilesWithMatches, args.Mode == rgArgsModeFilesWithoutMatch:
					if !output.unlimited {
						// A finite -m leaves GNU reading subsequent fills in file-list mode.
						for self.probeBinary && self.cleanEnd < len(self.text) {
							if clean, err := self.checkFill(); err != nil || !clean {
								return 0, err
							}
						}
					}
					return selectedCount, nil
				case args.Mode == rgArgsModeCount:
					continue
				}
				if keepGoing, err := self.selection(line, span); err != nil || !keepGoing {
					return selectedCount, err
				}
				afterLeft = args.AfterContextLineCount
				continue
			}
		}
		if afterLeft != 0 {
			afterLeft--
			if keepGoing, err := self.contextLine(line); err != nil || !keepGoing {
				return selectedCount, err
			}
		}
	}
	return selectedCount, nil
}

// Inspects only the next GNU fill for NULs, before any newly completed records are searched.
func (self *rgPrintGnuFile) checkFill() (bool, error) {
	if err := self.output.ctx.Err(); err != nil {
		return false, err
	}
	end := self.cleanEnd + min(self.output.fillByteCount, len(self.text)-self.cleanEnd)
	if bytes.IndexByte(self.text[self.cleanEnd:end], 0) >= 0 {
		return false, nil
	}
	self.cleanEnd = end
	return true, nil
}

// Finishes a record from admitted fills, including a record that spans multiple fills.
// Text mode and NUL-delimited mode need no binary probing.
func (self *rgPrintGnuFile) nextRecord(start int, number uint64) (rgPatternLine, bool, error) {
	if !self.probeBinary {
		return self.recordAt(start, number), true, nil
	}
	for from := start; from < len(self.text); from = self.cleanEnd {
		if from == self.cleanEnd {
			if clean, err := self.checkFill(); err != nil || !clean {
				return rgPatternLine{}, false, err
			}
		}
		if lf := bytes.IndexByte(self.text[from:self.cleanEnd], '\n'); lf >= 0 {
			return rgPatternLine{number: number, text: rgPatternSpan{Start: start, End: from + lf + 1}}, true, nil
		}
	}
	return rgPatternLine{number: number, text: rgPatternSpan{Start: start, End: len(self.text)}}, true, nil
}

// Finds one physical record, preserving CR and avoiding an empty record after the final delimiter.
func (self *rgPrintGnuFile) recordAt(start int, number uint64) rgPatternLine {
	if self.output.delimiter == '\n' {
		return rgPatternLineAt(self.text, start, number)
	}
	end := len(self.text)
	if nul := bytes.IndexByte(self.text[start:], 0); nul >= 0 {
		end = start + nul + 1
	}
	return rgPatternLine{number: number, text: rgPatternSpan{Start: start, End: end}}
}

// Gets the original data bytes with the physical terminator removed.
func (self *rgPrintGnuFile) body(line rgPatternLine) []byte {
	content := self.text[line.text.Start:line.text.End]
	if content[len(content)-1] == self.output.delimiter {
		content = content[:len(content)-1]
	}
	return content
}

// Joins overlapping context groups and emits a group break when a preceding group is disjoint.
func (self *rgPrintGnuFile) selection(line rgPatternLine, first rgPatternSpan) (bool, error) {
	output := self.output
	previousEnd := self.lastOut.text.End
	beforeStart, number := line.text.Start, line.number
	for left := output.args.BeforeContextLineCount; 0 < left && previousEnd < beforeStart; left-- {
		if err := output.ctx.Err(); err != nil {
			return false, err
		}
		beforeStart = previousEnd + bytes.LastIndexByte(self.text[previousEnd:beforeStart-1], output.delimiter) + 1
		number--
	}
	if output.contextGroups && output.groupUsed && (self.lastOut.number == 0 || previousEnd != beforeStart) {
		if !output.emit(rgPrintGnuRecord{Kind: rgPrintGnuBreak, content: []byte("--"), terminator: '\n'}) {
			return false, nil
		}
	}
	for beforeStart < line.text.Start {
		previous := self.recordAt(beforeStart, number)
		if keepGoing, err := self.contextLine(previous); err != nil || !keepGoing {
			return false, err
		}
		beforeStart, number = previous.text.End, number+1
	}
	self.lastOut = line
	output.groupUsed = true
	if !output.args.OnlyMatching {
		return self.printRecord(rgPrintGnuMatch, line.number, rgPatternSpan{Start: line.text.Start, End: line.text.Start + len(self.body(line))}), nil
	}
	if output.args.InvertMatch {
		return true, nil
	}
	return self.printMatches(rgPrintGnuMatch, line, first)
}

// In inverse only-matching mode rejected context records can contain spans. Selected nonmatches
// print no spans, and ordinary only-matching mode prints no context records.
func (self *rgPrintGnuFile) contextLine(line rgPatternLine) (bool, error) {
	self.lastOut = line
	output := self.output
	body := self.body(line)
	switch {
	case !output.args.OnlyMatching:
		return self.printRecord(rgPrintGnuContext, line.number, rgPatternSpan{Start: line.text.Start, End: line.text.Start + len(body)}), nil
	case output.args.InvertMatch:
		first, found, err := output.machine.findGnuLongest(output.ctx, body, 0)
		if err != nil || !found {
			return err == nil, err
		}
		return self.printMatches(rgPrintGnuContext, line, first)
	default:
		return true, nil
	}
}

// Visits each nonempty leftmost-longest span. Empty spans still settle selection,
// but advance by one byte in the C locale without printing a record. The check of the whole output could not tell a part
// of a value the person hid, so a line that holds one shows whole, with its marker.
func (self *rgPrintGnuFile) printMatches(kind rgPrintGnuKind, line rgPatternLine, span rgPatternSpan) (bool, error) {
	output := self.output
	body := self.body(line)
	checked, hidden := false, false
	for {
		if span.Start < span.End {
			record := rgPrintGnuRecord{
				Kind: kind, LineNumber: line.number, Text: rgPatternSpan{Start: line.text.Start + span.Start, End: line.text.Start + span.End},
				content: body[span.Start:span.End],
			}
			if !checked {
				shown, err := output.redact(body)
				if err != nil {
					return false, err
				}
				checked, hidden = true, !bytes.Equal(shown, body)
				record.read, record.shown = body, shown
				if hidden {
					record.Text, record.content = rgPatternSpan{Start: line.text.Start, End: line.text.Start + len(body)}, shown
				}
			}
			if keepGoing := self.emitRecord(record); !keepGoing || hidden {
				return keepGoing, nil
			}
		}
		start := max(span.End, span.Start+1)
		if len(body) <= start {
			return true, nil
		}
		next, found, err := output.machine.findGnuLongestNonempty(output.ctx, body, start)
		if err != nil || !found {
			return err == nil, err
		}
		span = next
	}
}

// Prints the file's own bytes at span.
func (self *rgPrintGnuFile) printRecord(kind rgPrintGnuKind, number uint64, span rgPatternSpan) bool {
	return self.emitRecord(rgPrintGnuRecord{Kind: kind, LineNumber: number, Text: span, content: self.text[span.Start:span.End]})
}

// Applies filename, 1-based record number, and 0-based byte offset in GNU's fixed field order.
func (self *rgPrintGnuFile) emitRecord(record rgPrintGnuRecord) bool {
	output := self.output
	separator := byte(':')
	if record.Kind == rgPrintGnuContext {
		separator = '-'
	}
	record.terminator = output.delimiter
	record.fields = self.prefix(self.fields[:0], separator, &record.filename)
	if output.args.LineNumber {
		record.fields = append(strconv.AppendUint(record.fields, record.LineNumber, 10), separator)
	}
	if output.args.ByteOffset {
		record.fields = append(strconv.AppendUint(record.fields, uint64(record.Text.Start), 10), separator)
	}
	return output.emit(record)
}

// Adds the optional filename without copying its bytes into the field buffer.
func (self *rgPrintGnuFile) prefix(fields []byte, separator byte, name *string) []byte {
	if !self.prefixPath {
		return fields
	}
	*name = self.path
	if self.output.args.NullFilename {
		separator = 0
	}
	return append(fields, separator)
}

// Prints the per-file count or name. Count records always end in LF, and names use
// -Z rather than -z to decide their delimiter.
func (self *rgPrintGnuFile) summary(count uint64) {
	output := self.output
	switch output.args.Mode {
	case rgArgsModeCount:
		record := rgPrintGnuRecord{Kind: rgPrintGnuCount, terminator: '\n'}
		record.fields = self.prefix(self.fields[:0], ':', &record.filename)
		record.fields = strconv.AppendUint(record.fields, count, 10)
		output.emit(record)
	case rgArgsModeFilesWithMatches, rgArgsModeFilesWithoutMatch:
		if (count != 0) == (output.args.Mode == rgArgsModeFilesWithMatches) {
			delimiter := byte('\n')
			if output.args.NullFilename {
				delimiter = 0
			}
			output.emit(rgPrintGnuRecord{Kind: rgPrintGnuFilename, filename: self.path, terminator: delimiter})
		}
	}
}
