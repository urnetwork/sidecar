//go:build !ios_extension

// Formats structured errors from ripgrep's default regex engine as pipe stderr.
// The parser supplies the effective pattern and byte spans. The caller owns
// the engine feature selection and command status.

package sidecar

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Selects the spelling of a diagnostic from the default regex engine.
type rgPatternDiagnosticKind uint8

const (
	rgPatternDiagnosticSyntax rgPatternDiagnosticKind = iota
	rgPatternDiagnosticLineTerminator
	rgPatternDiagnosticBannedByte
	rgPatternDiagnosticSizeLimit
	rgPatternDiagnosticPlain
)

// The parser supplies the bounded, effective pattern and half-open byte spans
// for syntax errors. A plain reason can describe a request or local limit
// without claiming an upstream syntax error.
type rgPatternDiagnostic struct {
	kind       rgPatternDiagnosticKind
	pattern    string
	primary    rgPatternSpan
	secondary  *rgPatternSpan
	reason     string
	terminator byte
	sizeLimit  uint64
}

// Formats the default-engine diagnostic as pipe stderr. The optional advice
// reflects the reference build's PCRE2 feature and does not select an engine.
// The caller retains the command status. Invalid diagnostic data returns false.
func rgRenderPatternDiagnostic(diagnostic rgPatternDiagnostic, pcre2Available bool) (stderr string, ok bool) {
	body, ok := diagnostic.body()
	if !ok {
		return "", false
	}
	if diagnostic.kind != rgPatternDiagnosticPlain {
		// Ripgrep checks the rendered message, including the source pattern,
		// when adding advice in hiargs.rs.
		if strings.Contains(body, "the literal") && strings.Contains(body, "not allowed") {
			body += "\n\nConsider enabling multiline mode with the --multiline flag (or -U for short).\n" +
				"When multiline mode is enabled, new line characters can be matched."
		}
		if strings.Contains(body, `pattern contains "\0"`) {
			body += "\n\nConsider enabling text mode with the --text flag (or -a for short). Otherwise,\n" +
				"binary detection is enabled and matching a NUL byte is impossible."
		}
		if pcre2Available && (strings.Contains(body, "backreferences") || strings.Contains(body, "look-around")) {
			body += "\n\nConsider enabling PCRE2 with the --pcre2 flag, which can handle backreferences\n" +
				"and look-around."
		}
	}
	return "rg: " + body + "\n", true
}

// Produces the engine's message before the command adds advice and framing.
func (self rgPatternDiagnostic) body() (string, bool) {
	switch self.kind {
	case rgPatternDiagnosticSyntax:
		return self.syntaxBody()
	case rgPatternDiagnosticLineTerminator:
		var quoted string
		switch self.terminator {
		case 0:
			quoted = `"\0"`
		case '\n':
			quoted = `"\n"`
		case '\r':
			quoted = `"\r"`
		default:
			return "", false
		}
		return "the literal " + quoted + " is not allowed in a regex", true
	case rgPatternDiagnosticBannedByte:
		if self.terminator == 0 {
			return `pattern contains "\0" but it is impossible to match`, true
		}
	case rgPatternDiagnosticSizeLimit:
		return "compiled regex exceeds size limit of " + strconv.FormatUint(self.sizeLimit, 10), true
	case rgPatternDiagnosticPlain:
		return self.reason, self.reason != ""
	}
	return "", false
}

// A one-based source position. Columns count Unicode scalar values.
type rgPatternDiagnosticPosition struct {
	line   int
	column int
}

// The two ends of a diagnostic span in the original, untrimmed source.
type rgPatternDiagnosticLocations struct {
	start rgPatternDiagnosticPosition
	end   rgPatternDiagnosticPosition
}

// Locates a byte offset after its validity and rune boundary are checked.
func rgPatternDiagnosticPositionAt(pattern string, offset int) rgPatternDiagnosticPosition {
	prefix := pattern[:offset]
	lastLine := prefix[strings.LastIndexByte(prefix, '\n')+1:]
	return rgPatternDiagnosticPosition{
		line:   strings.Count(prefix, "\n") + 1,
		column: utf8.RuneCountInString(lastLine) + 1,
	}
}

// Orders and locates the primary span and the optional earlier span.
func (self rgPatternDiagnostic) locations() ([]rgPatternDiagnosticLocations, bool) {
	var spans [2]rgPatternSpan
	spans[0] = self.primary
	count := 1
	if self.secondary != nil {
		spans[1] = *self.secondary
		count++
		if spans[1].Start < spans[0].Start || spans[1].Start == spans[0].Start && spans[1].End < spans[0].End {
			spans[0], spans[1] = spans[1], spans[0]
		}
	}
	locations := make([]rgPatternDiagnosticLocations, count)
	for index, span := range spans[:count] {
		if span.Start < 0 || span.End < span.Start || span.End > len(self.pattern) {
			return nil, false
		}
		if span.Start < len(self.pattern) && !utf8.RuneStart(self.pattern[span.Start]) ||
			span.End < len(self.pattern) && !utf8.RuneStart(self.pattern[span.End]) {
			return nil, false
		}
		locations[index] = rgPatternDiagnosticLocations{
			start: rgPatternDiagnosticPositionAt(self.pattern, span.Start),
			end:   rgPatternDiagnosticPositionAt(self.pattern, span.End),
		}
	}
	return locations, true
}

// Notates source lines according to the regex-syntax 0.8.11 pipe spelling.
func (self rgPatternDiagnostic) syntaxBody() (string, bool) {
	if self.pattern == "" || self.reason == "" || !utf8.ValidString(self.pattern) {
		return "", false
	}
	locations, ok := self.locations()
	if !ok {
		return "", false
	}

	const divider = "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
	var text strings.Builder
	text.WriteString("regex parse error:\n")
	lineFeeds := strings.Count(self.pattern, "\n")
	padding := 4
	lineNumberWidth := 0
	if lineFeeds > 0 {
		text.WriteString(divider + "\n")
		lineNumberWidth = len(strconv.Itoa(lineFeeds + 1))
		padding = lineNumberWidth + 2
	}
	for number, remaining := 1, self.pattern; remaining != ""; number++ {
		line, suffix, hasLineFeed := strings.Cut(remaining, "\n")
		remaining = suffix
		if hasLineFeed {
			line = strings.TrimSuffix(line, "\r")
		}
		if lineNumberWidth > 0 {
			fmt.Fprintf(&text, "%*d: ", lineNumberWidth, number)
		} else {
			text.WriteString("    ")
		}
		text.WriteString(line)
		text.WriteByte('\n')

		column := 1
		for _, span := range locations {
			if span.start.line != number || span.end.line != number {
				continue
			}
			if column == 1 {
				text.WriteString(strings.Repeat(" ", padding))
			}
			gap := max(0, span.start.column-column)
			width := max(1, span.end.column-span.start.column)
			text.WriteString(strings.Repeat(" ", gap))
			text.WriteString(strings.Repeat("^", width))
			column += gap + width
		}
		if column != 1 {
			text.WriteByte('\n')
		}
	}
	if lineNumberWidth > 0 {
		text.WriteString(divider + "\n")
		for _, span := range locations {
			if span.start.line != span.end.line {
				fmt.Fprintf(&text, "on line %d (column %d) through line %d (column %d)\n",
					span.start.line, span.start.column, span.end.line, span.end.column-1)
			}
		}
	}
	text.WriteString("error: ")
	text.WriteString(self.reason)
	return text.String(), true
}
