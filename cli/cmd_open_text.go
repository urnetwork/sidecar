// A terminal editor works in rune offsets, preserving text outside an
// edit even when a wide character crosses a soft-wrap boundary.
package main

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// One undo action keeps only the changed segment.
type urFileDelta struct {
	at       int
	removed  []rune
	inserted []rune
}

// A retained view belongs to one editing session. Cursor is the rune
// immediately to the right of the insertion point.
type urFileView struct {
	text     []rune
	cursor   int
	undo     []urFileDelta
	redo     []urFileDelta
	find     bool
	query    []rune
	matches  int
	readOnly string
	edited   bool
	waiter   string
}

// Change one region. A new edit starts a fresh redo history.
func (self *urFileView) edit(at, remove int, insert []rune) bool {
	if self.readOnly != "" || remove == 0 && len(insert) == 0 {
		return false
	}
	delta := urFileDelta{at: at, removed: slices.Clone(self.text[at : at+remove]), inserted: slices.Clone(insert)}
	self.text = slices.Replace(self.text, at, at+remove, insert...)
	self.undo = append(self.undo, delta)
	self.redo = nil
	self.cursor = at + len(insert)
	return true
}

// Undo and redo are both reversible and byte-preserving.
func (self *urFileView) history(redo bool) bool {
	from, to := &self.undo, &self.redo
	if redo {
		from, to = to, from
	}
	if len(*from) == 0 || self.readOnly != "" {
		return false
	}
	last := len(*from) - 1
	delta := (*from)[last]
	(*from)[last] = urFileDelta{}
	*from = (*from)[:last]
	*to = append(*to, delta)
	old, replace := delta.inserted, delta.removed
	if redo {
		old, replace = replace, old
	}
	self.text = slices.Replace(self.text, delta.at, delta.at+len(old), replace...)
	self.cursor = delta.at + len(replace)
	return true
}

// Find wraps from the final occurrence to the first one.
func (self *urFileView) locate(next bool) {
	self.matches = 0
	if len(self.query) == 0 {
		return
	}
	first, selected := -1, -1
	for i := 0; i+len(self.query) <= len(self.text); i++ {
		if !slices.Equal(self.text[i:i+len(self.query)], self.query) {
			continue
		}
		if first < 0 {
			first = i
		}
		if selected < 0 && (i > self.cursor || !next && i == self.cursor) {
			selected = i
		}
		self.matches++
		i += len(self.query) - 1
	}
	if selected < 0 {
		selected = first
	}
	if selected >= 0 {
		self.cursor = selected
	}
}

// Vertical movement preserves the logical column where possible.
func (self *urFileView) move(lines int) {
	begin := self.cursor
	for begin > 0 && self.text[begin-1] != '\n' {
		begin--
	}
	column := self.cursor - begin
	for lines > 0 && begin < len(self.text) {
		for begin < len(self.text) && self.text[begin] != '\n' {
			begin++
		}
		if begin < len(self.text) {
			begin++
		}
		lines--
	}
	for lines < 0 && begin > 0 {
		begin--
		for begin > 0 && self.text[begin-1] != '\n' {
			begin--
		}
		lines++
	}
	self.cursor = begin
	for self.cursor < len(self.text) && self.cursor-begin < column && self.text[self.cursor] != '\n' {
		self.cursor++
	}
}

// Data is drawn as printable text only. Line and tab controls have
// their own representations. No file can supply terminal control bytes.
func urFileGlyph(r rune) rune {
	if r == '\t' {
		return '→'
	}
	if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
		return utf8.RuneError
	}
	return r
}

// Keep just the visible range around the current cursor. The display's
// own cell widths apply even to a file containing no newline at all.
func (self *urFileView) frame(columns, rows int, name string) string {
	body := max(1, rows-2)
	digits := len(fmt.Sprint(1 + strings.Count(string(self.text), "\n")))
	width := max(2, columns-digits-2)
	var out strings.Builder
	fmt.Fprintf(&out, "\x1b[H\x1b[2J%s", urHarnessConsoleClip(urSearchSafe(name+"  "+self.readOnly), max(1, columns-1)))
	currentLine, lineStart, currentRow, cursorRow, cursorCol, lastRow := 1, 0, 0, 0, 0, -1
	visible := make([]string, body)
	line := strings.Builder{}
	cells := 0
	publish := func() {
		label := fmt.Sprintf("%*d ", digits, currentLine)
		if lineStart != 0 && self.text[lineStart-1] != '\n' {
			label = strings.Repeat(" ", digits+1)
		}
		visible[currentRow%body] = label + line.String()
		lastRow = currentRow
		currentRow++
		line.Reset()
		cells = 0
	}
	for i := 0; i <= len(self.text); i++ {
		var glyph rune
		if i < len(self.text) && self.text[i] != '\n' {
			glyph = urFileGlyph(self.text[i])
			if cells+urHarnessConsoleRuneColumns(glyph) > width {
				publish()
				lineStart = i
			}
		}
		if i == self.cursor {
			cursorRow, cursorCol = currentRow, cells
		}
		if i > self.cursor && currentRow-cursorRow >= body {
			break
		}
		if i == len(self.text) || self.text[i] == '\n' {
			publish()
			lineStart = i + 1
			currentLine++
			continue
		}
		line.WriteRune(glyph)
		cells += urHarnessConsoleRuneColumns(glyph)
	}
	top := max(0, lastRow-body+1)
	for i := top; i <= lastRow; i++ {
		out.WriteString("\r\n")
		out.WriteString(visible[i%body])
	}
	foot := "Ctrl-S Save  Ctrl-F Find  Ctrl-Z Undo  Ctrl-Y Redo  Ctrl-E Export  Esc Draft"
	if self.waiter != "" {
		foot = urSearchSafe(self.waiter) + " wants to change this file · Ctrl-S Save now"
	}
	if self.find {
		foot = fmt.Sprintf("Find %s  %d matches", urSearchSafe(string(self.query)), self.matches)
	}
	fmt.Fprintf(&out, "\x1b[%d;1H%s\x1b[%d;%dH", rows, urHarnessConsoleClip(foot, max(1, columns-1)), cursorRow-top+2, digits+2+cursorCol)
	return out.String()
}
