// Multiline input in the calculator, including incomplete tokens at a read error.
package bash

import (
	"bufio"
	"bytes"
	"io"
	"strings"
	"testing"
)

// Feed one file to the scanner with a caller-selected hold limit.
func calculatorInput(t *testing.T, program string, limit int64, stderr io.Writer) *bcParser {
	t.Helper()
	settings := DefaultSettings()
	settings.HoldByteCount = limit
	call := &Call{Name: "bc", Settings: settings, Stdout: io.Discard, Stderr: stderr}
	machine := &bcMachine{ctx: t.Context(), call: call, out: bufio.NewWriter(io.Discard), inputBase: 10, outputBase: 10}
	return &bcParser{machine: machine, lines: call.lines(strings.NewReader(program), '\n'), line: 1}
}

// Comments are skipped a line at a time. The following token keeps the right position.
func TestBcSkipsLongComments(t *testing.T) {
	const lines = 1024
	var stderr bytes.Buffer
	parser := calculatorInput(t, "/*"+strings.Repeat("comment*\n", lines)+"*/27+3\n", 32, &stderr)
	word := parser.read(t.Context())
	if word.kind != bcNumber || word.text != "27" || parser.line != lines+1 || stderr.Len() != 0 {
		t.Fatalf("word %v on line %d, %q", word, parser.line, stderr.String())
	}
}

// Unlike a comment, the contents of a string must remain available.
func TestBcMultilineText(t *testing.T) {
	var stderr bytes.Buffer
	part := strings.Repeat("pear\n", 100)
	parser := calculatorInput(t, "\""+part+"\";9\n", 1024, &stderr)
	word := parser.read(t.Context())
	if word.kind != bcString || word.text != part || parser.line != 101 || parser.read(t.Context()).text != ";" || parser.read(t.Context()).text != "9" || stderr.Len() != 0 {
		t.Fatalf("wrong string or following tokens on line %d, %q", parser.line, stderr.String())
	}
}

// An incomplete comment gives one diagnostic, even after multiple lines.
func TestBcUnfinishedComment(t *testing.T) {
	var stderr bytes.Buffer
	parser := calculatorInput(t, "/*unfinished\n*\n/", 128, &stderr)
	word := parser.read(t.Context())
	if word.kind != bcEnd || stderr.String() != "EOF encountered in a comment.\n" {
		t.Fatalf("word %v, %q", word, stderr.String())
	}
}

// On an error the scanner clears its input. Never use positions into that old input again.
func TestBcStopsOnMultilineReadError(t *testing.T) {
	for _, program := range []string{"\"first\nsecond\nthird\"\n", ".\\\n\\\n\\\n123456789\n"} {
		var stderr bytes.Buffer
		parser := calculatorInput(t, program, 9, &stderr)
		word := parser.read(t.Context())
		if word.kind != bcEnd || parser.status != 1 || !parser.ended || stderr.Len() == 0 {
			t.Errorf("program %q, word %v, status %d, %q", program, word, parser.status, stderr.String())
		}
	}
}
