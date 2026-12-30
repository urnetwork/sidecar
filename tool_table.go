//go:build !ios_extension && !sidecar_http

// The one reader of a table in a file, for every tool that shows a line of one (DESIGN-COMPUTE §31.5; CO-269): a .csv's or
// a .tsv's, whose first row may name its columns, and one of Markdown, whose head row does.
//
//	header     told by the content: a first row of names over a column whose other cells are numbers, dates or hold digits.
//	           A year is a name over a column that has no years, and a column may have none. Where that can't be told, as in
//	           a table of words alone, there is none, and nothing is said of it
//	headless   a first row that is one like the others: its cell is a number or a date, and so are those below it
//	repeated   a row that holds the header's own word in the header's own column, as where two files were joined
//	dates      of the first column that has a date in every row, as 2026-12-29 or with a time after it. Other ways to write
//	           one have two meanings, and are none here

package sidecar

import (
	"bytes"
	"encoding/csv"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

type ToolTable struct {
	// The first row as it is written, where it names the columns, "" where that can't be told.
	Header  string
	Columns []string
	// The first row is one like the others.
	Headless bool
	// Every row but the header, and the line that each begins on.
	Rows  [][]string
	Lines []int
	// The places in Rows of those that hold the header's own words.
	Repeated []int
	// The earliest and the latest day, "" for none.
	FirstDay, LastDay string
}

const (
	// A cell longer than this names no column.
	toolTableNameLength = 60
	// Of a column's cells that have to be numbers, dates or hold digits, for its first to be told from them.
	toolTableValuedShare = 0.75
)

// What a cell without a value holds, where it isn't empty.
var toolTableNothing = map[string]bool{"": true, "-": true, "–": true, "—": true, "?": true, "n/a": true, "na": true, "null": true, "none": true}

var toolTableNumber = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^[-+−(]?\s*\p{Sc}?\s*[0-9][0-9.,' ]*\s*(\p{Sc}|%|[A-Z]{3})?\)?$`)
})

var toolTableDay = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^([0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01]))(?:$|[T ][0-9]{2}:)`)
})

// The table that a file of this name holds, nil for none.
func ToolTableOf(name string, content []byte) *ToolTable {
	delimiters := []rune{',', ';', '\t'}
	switch strings.ToLower(path.Ext(name)) {
	case ".csv":
	case ".tsv", ".tab":
		delimiters = []rune{'\t'}
	default:
		return nil
	}
	content = bytes.TrimPrefix(content, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(content) {
		return nil
	}
	first, _, _ := strings.Cut(string(content), "\n")
	delimiter := slices.MaxFunc(delimiters, func(a rune, b rune) int { return strings.Count(first, string(a)) - strings.Count(first, string(b)) })
	if !strings.ContainsRune(first, delimiter) {
		return nil
	}
	reader := csv.NewReader(bytes.NewReader(content))
	reader.Comma, reader.FieldsPerRecord, reader.LazyQuotes = delimiter, -1, true
	table := &ToolTable{}
	for {
		row, err := reader.Read()
		if row == nil || err != nil {
			break
		}
		line, _ := reader.FieldPos(0)
		for i := range row {
			row[i] = strings.TrimSpace(row[i])
		}
		table.Rows, table.Lines = append(table.Rows, row), append(table.Lines, line)
	}
	if len(table.Rows) == 0 {
		return nil
	}
	table.readHeader(strings.TrimRight(first, "\r"))
	table.readDays()
	return table
}

// Tells whether the first row names the columns.
func (self *ToolTable) readHeader(first string) {
	named, told := ToolTableHasHeader(self.Rows)
	if self.Headless = told && !named; !named {
		return
	}
	self.Header, self.Columns, self.Rows, self.Lines = first, self.Rows[0], self.Rows[1:], self.Lines[1:]
	for i, row := range self.Rows {
		if slices.ContainsFunc(self.columnsNamed(row), func(named bool) bool { return named }) {
			self.Repeated = append(self.Repeated, i)
		}
	}
}

// Whether the first of a table's rows names the columns, whatever the table was read from. told is false where its content
// doesn't tell.
func ToolTableHasHeader(rows [][]string) (named bool, told bool) {
	if len(rows) == 0 {
		return false, false
	}
	names, rows := rows[0], rows[1:]
	// whether enough of what stands below a name is as is says, and something does
	below := func(column int, is func(cell string) bool) bool {
		count, filled := 0, 0
		for _, row := range rows {
			if len(row) <= column || toolTableNothing[strings.ToLower(row[column])] || strings.EqualFold(row[column], names[column]) {
				continue
			}
			if filled += 1; is(row[column]) {
				count += 1
			}
		}
		return 0 < filled && toolTableValuedShare*float64(filled) <= float64(count)
	}
	holdsDigit := func(cell string) bool { return strings.ContainsFunc(cell, unicode.IsDigit) }
	hasWord, seen, nameYears := false, map[string]bool{}, map[string]bool{}
	for _, name := range names {
		hasWord = hasWord || strings.ContainsFunc(name, unicode.IsLetter)
	}
	isHeader, isUntold := false, false
	for column, name := range names {
		isYear := hasWord && toolTableIsYear(name) && !slices.ContainsFunc(rows, func(row []string) bool { return column < len(row) && toolTableIsYear(row[column]) })
		if !isYear && ToolTableIsValue(name) && below(column, holdsDigit) {
			return false, true
		}
		folded := strings.ToLower(name)
		switch {
		case isUntold || name == "":
			continue
		case toolTableNameLength < utf8.RuneCountInString(name) || seen[folded] || !isYear && !strings.ContainsFunc(name, unicode.IsLetter):
			isUntold = true
			continue
		}
		seen[folded] = true
		if isYear {
			nameYears[name] = true
		}
		// flat 4 over flat 5 may be a row like the others, and q1 over 5 isn't
		isHeader = isHeader || !holdsDigit(name) && below(column, holdsDigit) || holdsDigit(name) && !isYear && below(column, ToolTableIsValue)
	}
	// two years in one row are names. One may be a row's own number
	isHeader = !isUntold && (isHeader || 1 < len(nameYears))
	return isHeader, isHeader
}

func toolTableIsYear(cell string) bool {
	return len(cell) == 4 && (strings.HasPrefix(cell, "19") || strings.HasPrefix(cell, "20")) && !strings.ContainsFunc(cell, func(c rune) bool { return c < '0' || '9' < c })
}

// Which cells of a row hold the name of their own column.
func (self *ToolTable) columnsNamed(row []string) []bool {
	named := []bool{}
	for column, cell := range row {
		named = append(named, cell != "" && column < len(self.Columns) && strings.EqualFold(cell, self.Columns[column]))
	}
	return named
}

func (self *ToolTable) readDays() {
	if len(self.Rows) == 0 {
		return
	}
	for column := range self.Rows[0] {
		first, last := "", ""
		for i, row := range self.Rows {
			if slices.Contains(self.Repeated, i) {
				continue
			}
			day := ""
			if column < len(row) {
				day = ToolTableDay(row[column])
			}
			if day == "" {
				first = ""
				break
			}
			if first == "" || day < first {
				first = day
			}
			last = max(last, day)
		}
		if first != "" {
			self.FirstDay, self.LastDay = first, last
			return
		}
	}
}

// Whether a cell is a number, with its currency or its percent sign too, or a date.
func ToolTableIsValue(cell string) bool {
	return toolTableNumber().MatchString(cell) || ToolTableDay(cell) != ""
}

// The day of a cell that is a date, with a time after it or without, "" for any other.
func ToolTableDay(cell string) string {
	if found := toolTableDay().FindStringSubmatch(cell); found != nil {
		return found[1]
	}
	return ""
}

// The line that names the columns of the table that a line of a file is in, "" for a line of none, for the header itself
// and where there is no telling. Lines count from 1.
func ToolTableHeaderOf(name string, content []byte, line int) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".md", ".markdown":
		lines := strings.Split(string(content), "\n")
		if line < 3 || len(lines) < line || !toolTableIsMarkdownRow(lines[line-1]) {
			return ""
		}
		for at := line - 1; 1 < at && toolTableIsMarkdownRow(lines[at-1]); at-- {
			if strings.Trim(lines[at-1], "|-: \r") == "" && strings.Contains(lines[at-1], "-") {
				return strings.TrimSpace(lines[at-2])
			}
		}
		return ""
	}
	table := ToolTableOf(name, content)
	if table == nil || line < 2 {
		return ""
	}
	return table.Header
}

func toolTableIsMarkdownRow(line string) bool { return strings.HasPrefix(strings.TrimSpace(line), "|") }
