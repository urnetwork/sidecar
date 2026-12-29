//go:build !ios_extension

// Writes ripgrep's --json: one object on each line. A file with a match has a begin, its matches and context lines and
// an end with its counts, and one summary of all of them ends a finished search. A file without a match prints nothing,
// and the summary counts it among those searched with its bytes, as ripgrep does since 15.0. So it counts one that the
// index ruled out, by the size the tree states (DESIGN-COMPUTE §32.4).

package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"strconv"
	"time"
	"unicode/utf8"
)

// What ripgrep counts of the files it printed, for a file's end and for the summary.
type rgPrintJsonStats struct {
	// How long the searches took.
	elapsed time.Duration
	// Files searched, and those of them with a match.
	searchCount        uint64
	matchedSearchCount uint64
	// Decoded bytes the search passed, and the bytes of every begin, match and context line.
	searchedByteCount uint64
	printedByteCount  uint64
	// Lines inside the printed matches, and the matches inside those lines.
	matchedLineCount uint64
	matchCount       uint64
}

// Counts one file's search into the summary's.
func (self *rgPrintJsonStats) add(file rgPrintJsonStats) {
	self.elapsed += file.elapsed
	self.searchCount += file.searchCount
	self.matchedSearchCount += file.matchedSearchCount
	self.searchedByteCount += file.searchedByteCount
	self.printedByteCount += file.printedByteCount
	self.matchedLineCount += file.matchedLineCount
	self.matchCount += file.matchCount
}

// Counts a file that the index showed to hold no match. Its bytes are those of the tree, which are the ones searched
// except where the text is decoded first or ends at a NUL that the index did not meet.
func (self *rgPrintJsonStats) addRuledOut(byteCount uint64) {
	self.add(rgPrintJsonStats{searchCount: 1, searchedByteCount: byteCount})
}

// Prints one file's lines as the matcher settles them.
type rgPrintJsonFile struct {
	rgLineMatches
	// The file's name as the search shows it.
	path string
	// Line numbers stand beside each line unless -N asked for none.
	lineNumbers bool
	// The text has NUL and LF in each other's place, for --null-data.
	nullData bool
	// The caller's live check over text about to be shown.
	redact func(text []byte) ([]byte, error)
	// Takes one whole object with its newline, and the file's text in it: as it was read, and as the live check left it.
	emit func(line []byte, read []byte, shown []byte) rgPrintLineDecision

	started time.Time
	// The begin line is out, which a file's first match or context line writes.
	began bool
	// A match was found, also where its object found no room.
	matched bool
	stats   rgPrintJsonStats
	// The decoded bytes the search passed, which the caller sets before finish.
	searchedByteCount int
	// The objects of one record, reused by the next.
	line []byte
}

// Starts a file's clock, the machine's own: the summary says how long the search took.
func newRgPrintJsonFile(
	ctx context.Context, args *rgArgs, compiled *rgCompiledPatterns, path string,
	output rgPrintOutput, redact func([]byte) ([]byte, error), emit func([]byte, []byte, []byte) rgPrintLineDecision,
) *rgPrintJsonFile {
	return &rgPrintJsonFile{
		rgLineMatches: rgLineMatches{ctx: ctx, compiled: compiled, output: output, eachPrints: true}, path: path, lineNumbers: args.LineNumber, nullData: args.NullData, redact: redact, emit: emit, started: RealClock{}.Now(),
	}
}

// Prints one physical line, which the line printer has settled as a match or as context.
func (self *rgPrintJsonFile) record(record rgPrintLineRecord) rgPrintLineDecision {
	text := record.contents
	self.follows = record.follows
	switch record.Kind {
	case rgPrintLineBreak:
		// a gap between groups has no object
		return rgPrintLineAccept
	case rgPrintLineContext:
		if !self.compiled.invertMatch {
			return self.print("context", text, record.LineNumber, record.Text.Start, nil, 0)
		}
	}
	searched := text
	if !self.compiled.multiline {
		searched = bytes.TrimSuffix(text, []byte{'\n'})
		if self.compiled.crlf && len(searched) < len(text) {
			searched = bytes.TrimSuffix(searched, []byte{'\r'})
		}
	}
	kind := "match"
	if record.Kind == rgPrintLineContext {
		// -v prints as context the lines the pattern matches, and names where
		kind = "context"
	}
	return self.print(kind, text, record.LineNumber, record.Text.Start, searched, 0)
}

// Yes: --json goes on past a NUL in a file named on the command line.
func (self *rgPrintJsonFile) printsPastNul() bool { return true }

// Nothing to do: no NUL ends the printing.
func (self *rgPrintJsonFile) stopAtNul() {}

// Prints a multiline match with every line it touches as one object.
func (self *rgPrintJsonFile) group(text []byte, group rgPatternLine) rgPrintLineDecision {
	// as far as ripgrep reads past a match to find it again
	const lookAhead = 128
	end := group.text.End + min(lookAhead, len(text)-group.text.End)
	return self.print("match", text[group.text.Start:group.text.End], group.number, group.text.Start, text[:end], group.text.Start)
}

// Writes one line's object, after the file's begin where it is the first. The matches are those in searched from start,
// where text begins; nil searched has none.
func (self *rgPrintJsonFile) print(kind string, text []byte, number uint64, offset int, searched []byte, start int) rgPrintLineDecision {
	var matches []rgPatternSpan
	if searched != nil {
		matches = self.of(searched, rgPatternSpan{Start: start, End: start + len(text)})
	}
	if self.err != nil {
		return rgPrintLineReject
	}
	lineCount := rgPhysicalLineCount(text)
	if self.nullData {
		text = rgSwapLineEnds(text)
	}
	// the check of the whole output could not tell a part of a value in a submatch, nor one in base64 or with escapes, so
	// each line passes it first, and one it changes names no match
	shown, err := self.redact(text)
	if err != nil {
		self.err = err
		return rgPrintLineReject
	}
	self.matched = self.matched || kind == "match"
	var shownMatches []rgPatternSpan
	var replacements [][]byte
	if bytes.Equal(shown, text) {
		shownMatches = matches
		if self.compiled.replacement != nil && searched != nil && !self.cut {
			if _, replacements, self.err = self.replacements(searched, start, matches); self.err != nil {
				return rgPrintLineReject
			}
		}
		if self.cut {
			return self.noRoom()
		}
	}
	self.cut = false
	line := self.line[:0]
	if !self.began {
		line = append(line, `{"type":"begin","data":{"path":`...)
		line = rgPrintJsonData(line, []byte(self.path))
		line = append(line, "}}\n"...)
	}
	line = append(line, `{"type":"`...)
	line = append(line, kind...)
	line = append(line, `","data":{"path":`...)
	line = rgPrintJsonData(line, []byte(self.path))
	line = append(line, `,"lines":`...)
	line = rgPrintJsonData(line, shown)
	line = append(line, `,"line_number":`...)
	if self.lineNumbers {
		line = strconv.AppendUint(line, number, 10)
	} else {
		line = append(line, "null"...)
	}
	line = append(line, `,"absolute_offset":`...)
	line = strconv.AppendInt(line, int64(offset), 10)
	line = append(line, `,"submatches":[`...)
	for index, match := range shownMatches {
		if index != 0 {
			line = append(line, ',')
		}
		line = append(line, `{"match":`...)
		line = rgPrintJsonData(line, shown[match.Start:match.End])
		if replacements != nil {
			line = append(line, `,"replacement":`...)
			replacement := replacements[index]
			if self.nullData {
				replacement = rgSwapLineEnds(replacement)
			}
			line = rgPrintJsonData(line, replacement)
		}
		line = append(line, `,"start":`...)
		line = strconv.AppendInt(line, int64(match.Start), 10)
		line = append(line, `,"end":`...)
		line = strconv.AppendInt(line, int64(match.End), 10)
		line = append(line, '}')
	}
	line = append(line, "]}}\n"...)
	self.line = line

	decision := self.emit(line, text, shown)
	if decision == rgPrintLineReject {
		return decision
	}
	self.began = true
	self.stats.printedByteCount += uint64(len(line))
	if kind == "match" {
		self.stats.matchedLineCount += lineCount
		self.stats.matchCount += uint64(len(matches))
	}
	return decision
}

// Counts the file's search and writes its end where it has a begin. binaryAt is the offset of the first NUL the search
// met, or negative.
func (self *rgPrintJsonFile) finish(binaryAt int) {
	self.stats.elapsed = RealClock{}.Now().Sub(self.started)
	self.stats.searchCount = 1
	if self.stats.matchedLineCount != 0 {
		self.stats.matchedSearchCount = 1
	}
	self.stats.searchedByteCount = uint64(self.searchedByteCount)
	if !self.began {
		return
	}

	line := append(self.line[:0], `{"type":"end","data":{"path":`...)
	line = rgPrintJsonData(line, []byte(self.path))
	line = append(line, `,"binary_offset":`...)
	if 0 <= binaryAt {
		line = strconv.AppendInt(line, int64(binaryAt), 10)
	} else {
		line = append(line, "null"...)
	}
	line = append(line, `,"stats":{"elapsed":{"secs":`...)
	line = strconv.AppendInt(line, int64(self.stats.elapsed/time.Second), 10)
	line = append(line, `,"nanos":`...)
	line = strconv.AppendInt(line, int64(self.stats.elapsed%time.Second), 10)
	line = append(line, `,"human":"`...)
	line = rgPrintJsonSeconds(line, self.stats.elapsed)
	line = append(line, `"},"searches":`...)
	line = strconv.AppendUint(line, self.stats.searchCount, 10)
	line = append(line, `,"searches_with_match":`...)
	line = strconv.AppendUint(line, self.stats.matchedSearchCount, 10)
	line = append(line, `,"bytes_searched":`...)
	line = strconv.AppendUint(line, self.stats.searchedByteCount, 10)
	line = append(line, `,"bytes_printed":`...)
	line = strconv.AppendUint(line, self.stats.printedByteCount, 10)
	line = append(line, `,"matched_lines":`...)
	line = strconv.AppendUint(line, self.stats.matchedLineCount, 10)
	line = append(line, `,"matches":`...)
	line = strconv.AppendUint(line, self.stats.matchCount, 10)
	line = append(line, "}}}\n"...)
	self.line = line
	self.emit(line, nil, nil)
}

// The last line of a finished search, whose keys ripgrep writes in alphabetical order.
func rgPrintJsonSummary(stats *rgPrintJsonStats, elapsed time.Duration) []byte {
	duration := func(line []byte, elapsed time.Duration) []byte {
		line = append(line, `{"human":"`...)
		line = rgPrintJsonSeconds(line, elapsed)
		line = append(line, `","nanos":`...)
		line = strconv.AppendInt(line, int64(elapsed%time.Second), 10)
		line = append(line, `,"secs":`...)
		line = strconv.AppendInt(line, int64(elapsed/time.Second), 10)
		return append(line, '}')
	}
	line := duration([]byte(`{"data":{"elapsed_total":`), elapsed)
	line = append(line, `,"stats":{"bytes_printed":`...)
	line = strconv.AppendUint(line, stats.printedByteCount, 10)
	line = append(line, `,"bytes_searched":`...)
	line = strconv.AppendUint(line, stats.searchedByteCount, 10)
	line = append(line, `,"elapsed":`...)
	line = duration(line, stats.elapsed)
	line = append(line, `,"matched_lines":`...)
	line = strconv.AppendUint(line, stats.matchedLineCount, 10)
	line = append(line, `,"matches":`...)
	line = strconv.AppendUint(line, stats.matchCount, 10)
	line = append(line, `,"searches":`...)
	line = strconv.AppendUint(line, stats.searchCount, 10)
	line = append(line, `,"searches_with_match":`...)
	line = strconv.AppendUint(line, stats.matchedSearchCount, 10)
	return append(line, "}},\"type\":\"summary\"}\n"...)
}

// A duration in seconds as ripgrep shows one to a person.
func rgPrintJsonSeconds(line []byte, elapsed time.Duration) []byte {
	return append(strconv.AppendFloat(line, elapsed.Seconds(), 'f', 6, 64), 's')
}

// Bytes as text where they are UTF-8, and in base64 where they are not.
func rgPrintJsonData(line []byte, data []byte) []byte {
	if utf8.Valid(data) {
		line = append(line, `{"text":`...)
		line = rgPrintJsonString(line, data)
	} else {
		line = append(line, `{"bytes":"`...)
		line = base64.StdEncoding.AppendEncode(line, data)
		line = append(line, '"')
	}
	return append(line, '}')
}

// A JSON string that escapes only what must be, as ripgrep's writer does. Go's own also escapes U+2028 and U+2029.
func rgPrintJsonString(line []byte, text []byte) []byte {
	const digits = "0123456789abcdef"
	line = append(line, '"')
	for _, value := range text {
		switch value {
		case '"', '\\':
			line = append(line, '\\', value)
		case '\b':
			line = append(line, '\\', 'b')
		case '\f':
			line = append(line, '\\', 'f')
		case '\n':
			line = append(line, '\\', 'n')
		case '\r':
			line = append(line, '\\', 'r')
		case '\t':
			line = append(line, '\\', 't')
		default:
			if value < ' ' {
				line = append(line, '\\', 'u', '0', '0', digits[value>>4], digits[value&0xf])
			} else {
				line = append(line, value)
			}
		}
	}
	return append(line, '"')
}
