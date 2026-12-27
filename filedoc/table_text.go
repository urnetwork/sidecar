package filedoc

// table_text.go -- a table that is text: CSV and TSV. As Markdown, it holds no copy to save. A change is one replacement
// in the editor's text, and a cell that isn't changed keeps its quotes and spaces.

import (
	"path"
	"strconv"
	"strings"
)

type Table struct {
	limits *Limits
	text   string
	// between two cells
	separator byte
	// how the file ends its lines
	lineBreak string
	// where each row starts, and the end of the text
	starts   []int
	columns  int
	revision int64
	// a quote is opened that nothing closes: another quote anywhere after it would close it
	isOpen bool
}

// The table of a text. name says no more than its ending. An error says that it has too many cells.
func NewTable(name string, text string, limits *Limits) (_ *Table, err error) {
	defer mend(&err)
	table := &Table{limits: limits, separator: ','}
	switch strings.ToLower(path.Ext(name)) {
	case ".tsv", ".tab":
		table.separator = '\t'
	default:
		table.separator = tableSeparator(text)
	}
	if err := table.Read(text); err != nil {
		return nil, err
	}
	return table, nil
}

// The letter that stands between the cells: the one that each of the first lines has as often. A comma, where that says
// nothing.
func tableSeparator(text string) byte {
	best, bestCount := byte(','), 0
	for _, one := range []byte{',', ';', '\t', '|'} {
		held := &Table{separator: one}
		counts := map[int]int{}
		at, rows := 0, 0
		for at < len(text) && rows < 30 && at < 256*1024 {
			spans, next := held.row(text, at)
			counts[len(spans)] += 1
			at, rows = next, rows+1
		}
		count := 0
		for columns, seen := range counts {
			if columns > 1 && seen*10 >= rows*6 {
				count = columns
			}
		}
		if count > bestCount {
			best, bestCount = one, count
		}
	}
	return best
}

type tableSpan struct {
	start int
	end   int
}

// The cells of the row that starts at at, and where the next one starts.
func (self *Table) row(text string, at int) ([]tableSpan, int) {
	spans := []tableSpan{}
	for {
		start := at
		if at < len(text) && text[at] == '"' {
			if end, _, ok := quotedCell(text, at); ok {
				at = end
			} else {
				self.isOpen = true
			}
		}
		for at < len(text) && text[at] != self.separator && text[at] != '\n' && text[at] != '\r' {
			at += 1
		}
		spans = append(spans, tableSpan{start: start, end: at})
		if at < len(text) && text[at] == self.separator {
			at += 1
			continue
		}
		if at < len(text) && text[at] == '\r' {
			at += 1
			if at < len(text) && text[at] == '\n' {
				at += 1
			}
		} else if at < len(text) {
			at += 1
		}
		return spans, at
	}
}

// Takes a text that something else changed: undo, a merge, typing in the text itself.
func (self *Table) Read(text string) error {
	if self.starts != nil && self.text == text {
		return nil
	}
	self.isOpen = false
	starts, columns, cells := []int{0}, 0, 0
	lineBreak := "\n"
	if at := strings.IndexAny(text, "\r\n"); at >= 0 && text[at] == '\r' {
		lineBreak = "\r"
		if strings.HasPrefix(text[at:], "\r\n") {
			lineBreak = "\r\n"
		}
	}
	first := 0
	if strings.HasPrefix(text, "\ufeff") {
		first = len("\ufeff")
		starts[0] = first
	}
	for at := first; at < len(text); {
		spans, next := self.row(text, at)
		cells += len(spans)
		if len(starts) > self.limits.RowCount || cells > 4*self.limits.CellCount || len(spans) > gridColumnMost {
			return openError(ReadOnlyTooLarge)
		}
		columns = max(columns, len(spans))
		at = next
		starts = append(starts, at)
	}
	self.text, self.starts, self.columns, self.lineBreak = text, starts, columns, lineBreak
	self.revision += 1
	return nil
}

func (self *Table) Revision() int64 { return self.revision }

// How many rows and columns are filled.
func (self *Table) Size() (rows int, columns int) { return len(self.starts) - 1, self.columns }

func (self *Table) spans(row int) []tableSpan {
	if row < 0 || row >= len(self.starts)-1 {
		return nil
	}
	spans, _ := self.row(self.text, self.starts[row])
	return spans
}

func (self *Table) value(span tableSpan) string {
	raw := self.text[span.start:span.end]
	if strings.HasPrefix(raw, `"`) {
		if end, value, ok := quotedCell(raw, 0); ok {
			return value + raw[end:]
		}
	}
	return raw
}

// What stands in a cell, "" for one that isn't there.
func (self *Table) Input(row int, column int) string {
	spans := self.spans(row)
	if column < 0 || column >= len(spans) {
		return ""
	}
	return self.value(spans[column])
}

// The rows from row on, with the filled cells of the columns from column on.
func (self *Table) Rows(row int, count int, column int, columnCount int) []GridRow {
	rows := []GridRow{}
	for i := max(row, 0); i < min(row+count, len(self.starts)-1); i += 1 {
		one := GridRow{Row: i}
		spans := self.spans(i)
		for j := max(column, 0); j < min(column+columnCount, len(spans)); j += 1 {
			text := self.value(spans[j])
			if text == "" {
				continue
			}
			cell := GridCell{Column: j, Text: text, RowCount: 1, ColumnCount: 1}
			if isTableNumber(text) {
				cell.Align = "right"
			}
			one.Cells = append(one.Cells, cell)
		}
		rows = append(rows, one)
	}
	return rows
}

func isTableNumber(text string) bool {
	text = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(text), "%"))
	if len(text) == 0 || len(text) > 30 || strings.Trim(text, "0123456789.,+-eE ") != "" {
		return false
	}
	_, err := strconv.ParseFloat(strings.NewReplacer(",", "", " ", "").Replace(text), 64)
	return err == nil
}

// How wide the columns are, from the first rows.
func (self *Table) Columns() []GridColumn {
	columns := make([]GridColumn, self.columns)
	for i := range min(len(self.starts)-1, 200) {
		for j, span := range self.spans(i) {
			columns[j].Width = max(columns[j].Width, widthOf(self.value(span)))
		}
	}
	for i := range columns {
		columns[i].Width = max(columns[i].Width, gridWidth)
	}
	return columns
}

// The cells as text for the clipboard.
func (self *Table) Copy(row int, column int, rows int, columns int) string {
	held := [][]string{}
	for i := row; i < min(row+rows, len(self.starts)-1); i += 1 {
		line := []string{}
		for j := column; j < min(column+columns, max(self.columns, 1)); j += 1 {
			line = append(line, self.Input(i, j))
		}
		held = append(held, line)
	}
	return joinCells(held)
}

// A value as the file writes it. A cell that had quotes keeps them.
func (self *Table) written(value string, isQuoted bool) string {
	if isQuoted || strings.ContainsAny(value, "\"\r\n"+string(self.separator)) || value != strings.TrimSpace(value) {
		return `"` + strings.ReplaceAll(value, `"`, `""`) + `"`
	}
	return value
}

func (self *Table) Do(step *Step) (*TextEdit, error) {
	if !textFits(step.Text) || step.Row < 0 || step.Column < 0 || step.Row > gridRowMost || step.Column >= gridColumnMost {
		return nil, refused(RefusedValue)
	}
	switch step.Op {
	case OpCell:
		return self.put(step.Row, step.Column, [][]string{{step.Text}})
	case OpCells:
		return self.put(step.Row, step.Column, splitCells(step.Text))
	case OpClear:
		rows := min(step.Rows, len(self.starts)-1-step.Row)
		if rows <= 0 || step.Columns <= 0 {
			return nil, nil
		}
		values := make([][]string, rows)
		for i := range values {
			// a row keeps as many cells as it has
			values[i] = make([]string, max(min(step.Columns, len(self.spans(step.Row+i))-step.Column), 0))
		}
		return self.put(step.Row, step.Column, values)
	case OpRows:
		return self.changeRows(step)
	case OpColumns:
		return self.changeColumns(step)
	}
	return nil, refused(RefusedKept)
}

// Writes values from a cell on. Rows and cells that aren't there yet are made.
func (self *Table) put(row int, column int, values [][]string) (*TextEdit, error) {
	count := len(self.starts) - 1
	width := 0
	for _, line := range values {
		width = max(width, len(line))
	}
	if column+width > gridColumnMost || max(count, row+len(values)) > self.limits.RowCount || (row+len(values)-count)*max(self.columns, column+width) > self.limits.CellCount {
		return nil, refused(RefusedTooLarge)
	}
	start, end := len(self.text), len(self.text)
	if row < count {
		start = self.starts[row]
	}
	out := strings.Builder{}
	if row >= count && count > 0 && !strings.HasSuffix(self.text, "\n") && !strings.HasSuffix(self.text, "\r") {
		out.WriteString(self.lineBreak)
	}
	for i := min(row, count); i < row+len(values); i += 1 {
		if i >= count {
			line := make([]string, max(self.columns, 1))
			if i >= row {
				for len(line) < column+len(values[i-row]) {
					line = append(line, "")
				}
				copy(line[column:], values[i-row])
			}
			for j := range line {
				line[j] = self.written(line[j], false)
			}
			out.WriteString(strings.Join(line, string(self.separator)) + self.lineBreak)
			continue
		}
		spans := self.spans(i)
		splices := []splice{}
		base := self.starts[i]
		extra := strings.Builder{}
		last := column + len(values[i-row]) - 1
		for last >= max(len(spans), column) && values[i-row][last-column] == "" {
			last -= 1
		}
		for j := column; j <= last; j += 1 {
			value := values[i-row][j-column]
			if j < len(spans) {
				if self.value(spans[j]) != value {
					splices = append(splices, splice{start: spans[j].start - base, end: spans[j].end - base, text: self.written(value, strings.HasPrefix(self.text[spans[j].start:spans[j].end], `"`))})
				}
				continue
			}
			if extra.Len() == 0 {
				// the cells between the row's last and this one
				extra.WriteString(strings.Repeat(string(self.separator), j-len(spans)))
			}
			extra.WriteString(string(self.separator) + self.written(value, false))
		}
		if extra.Len() > 0 {
			at := spans[len(spans)-1].end - base
			splices = append(splices, splice{start: at, end: at, text: extra.String()})
		}
		out.Write(applySplices([]byte(self.text[base:self.starts[i+1]]), splices))
		end = self.starts[i+1]
	}
	return self.replace(start, max(start, end), out.String())
}

func (self *Table) replace(start int, end int, text string) (*TextEdit, error) {
	if self.isOpen && strings.Contains(text, `"`) {
		return nil, refused(RefusedKept)
	}
	changed := self.text[:start] + text + self.text[end:]
	edit := textEditOf(self.text, changed)
	if err := self.Read(changed); err != nil {
		return nil, refused(RefusedTooLarge)
	}
	return edit, nil
}

func (self *Table) changeRows(step *Step) (*TextEdit, error) {
	count := len(self.starts) - 1
	if step.Rows <= 0 || step.Row > count || step.Rows > gridRowMost {
		return nil, refused(RefusedShape)
	}
	if !step.On {
		end := min(step.Row+step.Rows, count)
		return self.replace(self.starts[min(step.Row, count)], self.starts[end], "")
	}
	if count+step.Rows > self.limits.RowCount {
		return nil, refused(RefusedTooLarge)
	}
	text := strings.Repeat(strings.Repeat(string(self.separator), max(self.columns-1, 0))+self.lineBreak, step.Rows)
	if step.Row == count && count > 0 && !strings.HasSuffix(self.text, "\n") && !strings.HasSuffix(self.text, "\r") {
		text = self.lineBreak + text
	}
	return self.replace(self.starts[step.Row], self.starts[step.Row], text)
}

func (self *Table) changeColumns(step *Step) (*TextEdit, error) {
	if step.Columns <= 0 || step.Column > self.columns || step.On && self.columns+step.Columns > gridColumnMost || !step.On && step.Column == 0 && step.Columns >= self.columns {
		return nil, refused(RefusedShape)
	}
	if step.On && len(self.starts)*(self.columns+step.Columns) > 4*self.limits.CellCount {
		return nil, refused(RefusedTooLarge)
	}
	splices := []splice{}
	separators := strings.Repeat(string(self.separator), max(step.Columns, 0))
	for i := range len(self.starts) - 1 {
		spans := self.spans(i)
		switch {
		case step.On && step.Column < len(spans):
			splices = append(splices, splice{start: spans[step.Column].start, end: spans[step.Column].start, text: separators})
		case step.On && step.Column == len(spans):
			at := spans[len(spans)-1].end
			splices = append(splices, splice{start: at, end: at, text: separators})
		case !step.On && step.Column < len(spans):
			last := min(step.Column+step.Columns, len(spans)) - 1
			start, end := spans[step.Column].start, spans[last].end
			if last+1 < len(spans) {
				end = spans[last+1].start
			} else if step.Column > 0 {
				start = spans[step.Column-1].end
			}
			splices = append(splices, splice{start: start, end: end})
		}
	}
	changed := string(applySplices([]byte(self.text), splices))
	return self.replace(0, len(self.text), changed)
}
