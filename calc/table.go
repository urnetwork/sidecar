package calc

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/ownline"
)

// One file or input as a table. Its rows have the numbers that a spreadsheet gives them, where the header is row 1.
type table struct {
	// Where it is from, as answers name it, "" for the standard input.
	name string
	// How it was read: CSV, TSV and so on.
	format string
	// The header's cells, nil for a table without one.
	header    []string
	headerRow int
	rows      []tableRow
	// The last row's number, those left out among them.
	lastRow int
	// Its content doesn't tell whether its first row is a header.
	unsure bool
	// What was left out as it was read.
	notes []string
}

type tableRow struct {
	number int
	cells  []string
}

// What the caller says of its tables, which else is told by their content.
type tableForm struct {
	// What parts the cells, "" to find out, "none" for lines that are one cell each.
	separator string
	// "." or ",", "" to find out by each column.
	mark string
	// Whether the first row is a header, nil to find out.
	header *bool
	// Finds it out, as Args.HasHeader.
	hasHeader func(rows [][]string) (named bool, told bool)
}

var separatorNames = map[string]string{",": "CSV", "\t": "TSV", ";": "CSV with semicolons", "|": "CSV with bars"}

func readTable(name string, data []byte, form tableForm, settings *Settings) (*table, error) {
	where := ownline.Name(name)
	if where == "" {
		where = "the input"
	}
	switch {
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		return nil, refuse("%s is an Excel workbook, which ur calc doesn't read yet. Save its sheet as a CSV", where)
	case bytes.HasPrefix(data, []byte("\xff\xfe")) || bytes.HasPrefix(data, []byte("\xfe\xff")):
		return nil, refuse("%s is UTF-16. Save it as UTF-8", where)
	case bytes.IndexByte(data, 0) != -1 || !utf8.Valid(data):
		return nil, refuse("%s holds no text that is UTF-8, so it is no table", where)
	}
	text := strings.TrimPrefix(string(data), "\ufeff")
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	made := &table{name: name}
	if form.separator == "" {
		rows, isMarkdown, err := readMarkdown(where, text, settings)
		if err == nil && !isMarkdown && isJson(text) {
			rows, made.format, err = readJson(where, text, settings)
		}
		if err != nil {
			return nil, err
		}
		if isMarkdown || made.format != "" {
			if isMarkdown {
				made.format = "Markdown table"
			}
			if made.rows, made.lastRow = rows, len(rows); form.header == nil || *form.header {
				made.takeHeader()
			}
			made.leaveOut(settings)
			return made, nil
		}
	}
	separator := form.separator
	if separator == "" {
		var err error
		if separator, err = findSeparator(where, text); err != nil {
			return nil, err
		}
	}
	made.format = separatorNames[separator]
	if separator == "none" {
		separator, made.format = "", "lines"
	}
	rows, err := splitRows(text, separator, settings)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", where, err)
	}
	if made.lastRow = 0; 0 < len(rows) {
		made.lastRow = rows[len(rows)-1].number
	}
	made.rows = rows
	if form.header != nil && *form.header && 0 < len(rows) || form.header == nil && made.isHeaded(form.hasHeader) {
		made.takeHeader()
	}
	made.leaveOut(settings)
	return made, nil
}

// Makes the first row the header. Empty cells at its end are columns only where something stands below them.
func (self *table) takeHeader() {
	first := self.rows[0]
	self.header, self.headerRow, self.rows = first.cells, first.number, self.rows[1:]
	widest := 0
	for _, row := range self.rows {
		for i, cell := range row.cells {
			if cell != "" && widest <= i {
				widest = i + 1
			}
		}
	}
	for widest < len(self.header) && self.header[len(self.header)-1] == "" {
		self.header = self.header[:len(self.header)-1]
	}
}

// Leaves out the rows whose cells can't be told apart, those with more of them than the header, and the header where it
// comes again, and says so.
func (self *table) leaveOut(settings *Settings) {
	if self.header == nil {
		return
	}
	kept, again, long := self.rows[:0:0], []string{}, []string{}
	for _, row := range self.rows {
		cells := row.cells
		for len(self.header) < len(cells) && cells[len(cells)-1] == "" {
			cells = cells[:len(cells)-1]
		}
		switch {
		case len(self.header) < len(cells):
			long = append(long, fmt.Sprintf("row %d (%s)", row.number, shorten(strings.Join(cells, " | "), settings)))
		case slices.EqualFunc(cells, self.header, strings.EqualFold):
			again = append(again, fmt.Sprintf("row %d", row.number))
		default:
			kept = append(kept, tableRow{number: row.number, cells: cells})
		}
	}
	self.rows = kept
	if len(again) != 0 {
		self.notes = append(self.notes, fmt.Sprintf("left out %s%s, where the header stands again", named(again, settings), self.in()))
	}
	if len(long) != 0 {
		self.notes = append(self.notes, fmt.Sprintf("left out %s%s: more cells than the header's %d. A comma inside a cell needs quotes around the cell", named(long, settings), self.in(), len(self.header)))
	}
}

func (self *table) in() string {
	if self.name == "" {
		return ""
	}
	return " of " + self.shownName()
}

// The file's name in a sentence.
func (self *table) shownName() string { return ownline.Name(self.name) }

// A list of names, the first few by themselves and the rest by their count.
func named(names []string, settings *Settings) string {
	if len(names) <= settings.NamedCount {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:settings.NamedCount], ", "), len(names)-settings.NamedCount)
}

// A text on one line, cut where it is long.
func shorten(text string, settings *Settings) string {
	text = strings.Join(strings.Fields(text), " ")
	if utf8.RuneCountInString(text) <= settings.TextRuneCount {
		return text
	}
	return string([]rune(text)[:settings.TextRuneCount]) + "..."
}

// How many rows tell how a table is parted.
const separatorRowCount = 200

// What parts a text's cells: what the first line has and nearly all others have as often. "none" for plain lines.
func findSeparator(where string, text string) (string, error) {
	lines := []string{}
	for line := range strings.SplitSeq(text, "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
		if len(lines) == separatorRowCount {
			break
		}
	}
	best, share := "none", 0.0
	sample := strings.Join(lines, "\n")
	for _, separator := range []string{"\t", ";", "|", ","} {
		rows, err := splitRows(sample, separator, nil)
		if err != nil || len(rows) == 0 || len(rows[0].cells) < 2 {
			continue
		}
		same := 0
		for _, row := range rows {
			if len(row.cells) == len(rows[0].cells) {
				same += 1
			}
		}
		if now := float64(same) / float64(len(rows)); share < now {
			best, share = separator, now
		}
	}
	if best == "," && !slices.ContainsFunc(lines, func(line string) bool { _, ok := readCell(line); return !ok }) {
		if share < 1 {
			return "none", nil
		}
		// 214,40 on each line is a number with a comma, or a row of two
		return "", refuse("each line of %s can be one number, as %s, or a row of cells with a comma between them. Say which: --separator none for numbers, --separator , for cells",
			where, strings.TrimSpace(lines[0]))
	}
	if share < 0.5 {
		return "none", nil
	}
	return best, nil
}

// Parts a text into rows of cells, as RFC 4180 has it: a cell in quotes may hold the separator, a line's end and, doubled, a
// quote. An empty line has a number and no row. settings is nil for a sample.
func splitRows(text string, separator string, settings *Settings) ([]tableRow, error) {
	rows, number := []tableRow{}, 0
	for 0 < len(text) {
		number += 1
		if separator == "" {
			line, rest, _ := strings.Cut(text, "\n")
			if text = rest; strings.TrimSpace(line) != "" {
				rows = append(rows, tableRow{number: number, cells: []string{strings.TrimSpace(line)}})
			}
		} else {
			cells, rest, err := splitRow(text, separator[0])
			if err != nil {
				return nil, fmt.Errorf("row %d: %w", number, err)
			}
			if text = rest; 1 < len(cells) || cells[0] != "" {
				rows = append(rows, tableRow{number: number, cells: cells})
			}
		}
		if settings != nil && settings.RowCount < len(rows) {
			return nil, refuse("more than %d rows", settings.RowCount)
		}
	}
	return rows, nil
}

var errQuote = refuse("a quote opens a cell and none closes it")

func splitRow(text string, separator byte) (cells []string, rest string, err error) {
	for {
		start := strings.TrimLeft(text, " ")
		if separator == '\t' || !strings.HasPrefix(start, `"`) {
			start = text
		}
		if !strings.HasPrefix(start, `"`) {
			at := strings.IndexAny(text, string(separator)+"\n")
			if at < 0 {
				return append(cells, strings.TrimSpace(text)), "", nil
			}
			cells = append(cells, strings.TrimSpace(text[:at]))
			if text[at] == '\n' {
				return cells, text[at+1:], nil
			}
			text = text[at+1:]
			continue
		}
		cell := strings.Builder{}
		text = start[1:]
		for {
			at := strings.IndexByte(text, '"')
			if at < 0 {
				return nil, "", errQuote
			}
			cell.WriteString(text[:at])
			if text = text[at+1:]; !strings.HasPrefix(text, `"`) {
				break
			}
			cell.WriteByte('"')
			text = text[1:]
		}
		// what stands between a closing quote and the cell's end belongs to the cell
		at := strings.IndexAny(text, string(separator)+"\n")
		if at < 0 {
			cell.WriteString(text)
			return append(cells, strings.TrimSpace(cell.String())), "", nil
		}
		cell.WriteString(text[:at])
		cells = append(cells, strings.TrimSpace(cell.String()))
		if text[at] == '\n' {
			return cells, text[at+1:], nil
		}
		text = text[at+1:]
	}
}

// Whether the first row is the header. Where the content doesn't tell, a row of words is, as a spreadsheet's first row mostly
// is, one with a number or a day isn't, and the caller is told which it was.
func (self *table) isHeaded(hasHeader func(rows [][]string) (named bool, told bool)) bool {
	if len(self.rows) == 0 {
		return false
	}
	rows := [][]string{}
	for _, row := range self.rows {
		rows = append(rows, row.cells)
	}
	if hasHeader != nil {
		if named, told := hasHeader(rows); told {
			return named
		}
	}
	self.unsure = 1 < len(rows)
	return !slices.ContainsFunc(rows[0], func(cell string) bool { _, ok := readCell(cell); return ok || plainDay(cell) != "" })
}
