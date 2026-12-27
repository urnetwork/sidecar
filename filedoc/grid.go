package filedoc

// grid.go -- what a screen draws of a table: a CSV file, or one sheet of a workbook.

import (
	"strings"
	"unicode/utf8"
)

// A cell that isn't empty, or that another stands over.
type GridCell struct {
	Column int
	// as it is shown, in the cell's own form
	Text string
	// center, right or ""
	Align      string
	IsBold     bool
	IsItalic   bool
	HasFormula bool
	// a result such as #DIV/0!
	IsError bool
	// the result is from before a change, since the formula can't be worked out here
	IsOld bool
	// how many cells it stands over, 1 and 1 for its own; 0 and 0 where another stands over it
	RowCount    int
	ColumnCount int
}

type GridRow struct {
	Row      int
	IsHidden bool
	Cells    []GridCell
}

type GridColumn struct {
	// in letters
	Width    float64
	IsHidden bool
}

const (
	gridWidth     = 9.0
	gridWidthMost = 60.0
	// the most rows and columns that a workbook has
	gridRowMost    = 1048576
	gridColumnMost = 16384
)

// "A" for 0, "AB" for 27.
func ColumnName(column int) string {
	name := ""
	for column += 1; column > 0; column = (column - 1) / 26 {
		name = string(rune('A'+(column-1)%26)) + name
	}
	return name
}

// "B3" for row 2 and column 1.
func CellName(row int, column int) string { return ColumnName(column) + formatInt(row+1) }

// The place of "B3" or "$B$3", false for another text.
func cellPlace(name string) (row int, column int, ok bool) {
	i := 0
	if i < len(name) && name[i] == '$' {
		i += 1
	}
	start := i
	for i < len(name) && (name[i]|0x20) >= 'a' && (name[i]|0x20) <= 'z' {
		column = column*26 + int(name[i]|0x20-'a') + 1
		i += 1
	}
	if i == start || i-start > 3 {
		return 0, 0, false
	}
	if i < len(name) && name[i] == '$' {
		i += 1
	}
	start = i
	for i < len(name) && name[i] >= '0' && name[i] <= '9' {
		row = row*10 + int(name[i]-'0')
		i += 1
	}
	if i == start || i-start > 7 || i < len(name) || row < 1 || row > gridRowMost || column > gridColumnMost {
		return 0, 0, false
	}
	return row - 1, column - 1, true
}

// Lines of cells apart by tabs, as programs copy them: a cell with a tab, a line break or a quote stands in quotes.
func splitCells(text string) [][]string {
	rows := [][]string{}
	row := []string{}
	for at := 0; ; {
		cell := ""
		if at < len(text) && text[at] == '"' {
			end, value, ok := quotedCell(text, at)
			if ok && (end == len(text) || strings.IndexByte("\t\r\n", text[end]) >= 0) {
				cell, at = value, end
			} else {
				end = at + nextOf(text[at:], "\t\r\n")
				cell, at = text[at:end], end
			}
		} else {
			end := at + nextOf(text[at:], "\t\r\n")
			cell, at = text[at:end], end
		}
		row = append(row, cell)
		if at < len(text) && text[at] == '\t' {
			at += 1
			continue
		}
		rows = append(rows, row)
		row = []string{}
		if at >= len(text) {
			return rows
		}
		if text[at] == '\r' && at+1 < len(text) && text[at+1] == '\n' {
			at += 1
		}
		at += 1
		if at >= len(text) {
			return rows
		}
	}
}

func nextOf(text string, letters string) int {
	if at := strings.IndexAny(text, letters); at >= 0 {
		return at
	}
	return len(text)
}

// The value of the quoted cell that begins at at, and where it ends. False where the quote isn't closed.
func quotedCell(text string, at int) (int, string, bool) {
	value := strings.Builder{}
	for i := at + 1; i < len(text); {
		end := strings.IndexByte(text[i:], '"')
		if end < 0 {
			return len(text), "", false
		}
		value.WriteString(text[i : i+end])
		i += end + 1
		if i < len(text) && text[i] == '"' {
			value.WriteByte('"')
			i += 1
			continue
		}
		return i, value.String(), true
	}
	return len(text), "", false
}

// The cells as text for the clipboard, for splitCells and for other programs.
func joinCells(rows [][]string) string {
	text := strings.Builder{}
	for i, row := range rows {
		if i > 0 {
			text.WriteByte('\n')
		}
		for j, cell := range row {
			if j > 0 {
				text.WriteByte('\t')
			}
			if strings.ContainsAny(cell, "\t\r\n") || strings.HasPrefix(cell, `"`) {
				cell = `"` + strings.ReplaceAll(cell, `"`, `""`) + `"`
			}
			text.WriteString(cell)
		}
	}
	return text.String()
}

// How wide a column is that has no width of its own.
func widthOf(text string) float64 {
	width := 0
	for line := range strings.SplitSeq(text, "\n") {
		width = max(width, utf8.RuneCountInString(line))
	}
	return min(max(float64(width)+1, gridWidth), gridWidthMost)
}
