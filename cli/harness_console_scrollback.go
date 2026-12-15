// Projects a finite Console transcript and tracks its reading position across layouts.

package main

import (
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar"
)

// One supplied printable snapshot, optionally preceded by the signed full welcome.
type urHarnessConsoleScrollbackDocument struct {
	fullGuide bool
	text      string
}

// Identifies an original byte within one logical entry of the immutable document.
type urHarnessConsoleScrollbackPosition struct {
	entry  int
	offset int
}

// Pairs a physical row with its original position before wrapping.
type urHarnessConsoleScrollbackRow struct {
	position urHarnessConsoleScrollbackPosition
	text     string
}

// One viewport lifetime's position. The zero value follows the tail.
type urHarnessConsoleScrollback struct {
	anchor  urHarnessConsoleScrollbackPosition
	reading bool
}

// Projects the whole document, preserving the frame's final line-feed convention.
func (self urHarnessConsoleScrollbackDocument) rows(columns int) []urHarnessConsoleScrollbackRow {
	var rows []urHarnessConsoleScrollbackRow
	entry := 0
	if self.fullGuide {
		rows = urHarnessConsoleGuideScrollbackRows(columns)
		if self.text == "" {
			return rows
		}
		entry++
	}
	text := sidecar.HarnessSanitize(strings.TrimSuffix(self.text, "\n"))
	urHarnessConsoleForEachWrappedRow(text, columns, func(offset int, row string) {
		rows = append(rows, urHarnessConsoleScrollbackRow{
			position: urHarnessConsoleScrollbackPosition{entry: entry, offset: offset},
			text:     row,
		})
	})
	return rows
}

// Walks the signed source in order through the formatted rows, ignoring column padding.
func urHarnessConsoleGuideScrollbackRows(columns int) []urHarnessConsoleScrollbackRow {
	source := urHarnessConsoleFullGuide
	document := strings.TrimSuffix(urHarnessConsoleGuideDocument(columns), "\n")
	var rows []urHarnessConsoleScrollbackRow
	for row := range strings.SplitSeq(document, "\n") {
		source = strings.TrimLeft(source, " ")
		offset := len(urHarnessConsoleFullGuide) - len(source)
		for _, glyph := range row {
			if glyph != ' ' {
				source = strings.TrimLeft(source, " ")
				_, size := utf8.DecodeRuneInString(source)
				source = source[size:]
			}
		}
		// Only a line feed still present in the source advances its logical line.
		source = strings.TrimPrefix(strings.TrimLeft(source, " "), "\n")
		rows = append(rows, urHarnessConsoleScrollbackRow{
			position: urHarnessConsoleScrollbackPosition{offset: offset},
			text:     row,
		})
	}
	return rows
}

// Rebases a live text anchor when the viewport drops older printable bytes.
func (self *urHarnessConsoleScrollback) discardTextPrefix(count int64) {
	self.anchor.offset = int(max(0, int64(self.anchor.offset)-count))
}

// Finds the row containing the reading anchor, clamped to fill the visible region.
func (self urHarnessConsoleScrollback) firstRow(rows []urHarnessConsoleScrollbackRow, pageRows int) int {
	last := max(0, len(rows)-pageRows)
	if !self.reading {
		return last
	}
	next := sort.Search(len(rows), func(index int) bool {
		position := rows[index].position
		return position.entry > self.anchor.entry ||
			(position.entry == self.anchor.entry && position.offset > self.anchor.offset)
	})
	return min(max(0, next-1), last)
}

// Moves one measured viewport in the supplied page direction.
func (self *urHarnessConsoleScrollback) move(rows []urHarnessConsoleScrollbackRow, pageRows, direction int) {
	if pageRows <= 0 || pageRows >= len(rows) {
		return
	}
	first := self.firstRow(rows, pageRows)
	last := len(rows) - pageRows
	next := min(max(0, first+direction*pageRows), last)
	if next == last {
		*self = urHarnessConsoleScrollback{}
	} else if next != first {
		self.anchor = rows[next].position
		self.reading = true
	}
}

// Paints the requested page into the measured transcript region.
func (self urHarnessConsoleScrollback) paint(layout *urHarnessConsoleLayout, rows []urHarnessConsoleScrollbackRow) {
	first := self.firstRow(rows, layout.transcriptRows)
	end := min(first+layout.transcriptRows, len(rows))
	visible := make([]string, 0, end-first)
	for _, row := range rows[first:end] {
		visible = append(visible, row.text)
	}
	layout.placeTranscript(visible)
}
