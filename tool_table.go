//go:build !ios_extension && !sidecar_http

// The one reader of a table in a file, for every tool that shows a line of one (DESIGN-COMPUTE §31.5; CO-269): a .csv's or
// a .tsv's, whose first row may name its columns, and one of Markdown, whose head row does.
//
//	header     told by the content: a first row of names over a column whose other cells are numbers, dates or hold digits.
//	           Where that can't be told, as in a table of words alone, there is none, and nothing is said of it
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
	names, rows := self.Rows[0], self.Rows[1:]
	valued := func(column int) bool {
		count, filled := 0, 0
		for _, row := range rows {
			if len(row) <= column || row[column] == "" || strings.EqualFold(row[column], names[column]) {
				continue
			}
			if filled += 1; strings.ContainsFunc(row[column], unicode.IsDigit) {
				count += 1
			}
		}
		return 0 < filled && toolTableValuedShare*float64(filled) <= float64(count)
	}
	isHeader, seen := false, map[string]bool{}
	for column, name := range names {
		folded := strings.ToLower(name)
		if ToolTableIsValue(name) && valued(column) {
			self.Headless = true
			return
		}
		if name == "" || toolTableNameLength < utf8.RuneCountInString(name) || seen[folded] || !strings.ContainsFunc(name, unicode.IsLetter) {
			return
		}
		seen[folded] = true
		isHeader = isHeader || !strings.ContainsFunc(name, unicode.IsDigit) && valued(column)
	}
	if !isHeader {
		return
	}
	self.Header, self.Columns, self.Rows, self.Lines = first, names, rows, self.Lines[1:]
	for i, row := range self.Rows {
		if slices.ContainsFunc(self.columnsNamed(row), func(named bool) bool { return named }) {
			self.Repeated = append(self.Repeated, i)
		}
	}
}

// Which cells of a row hold the name of their own column.
func (self *ToolTable) columnsNamed(row []string) []bool {
	named := []bool{}
	for column, cell := range row {
		named = append(named, column < len(self.Columns) && strings.EqualFold(cell, self.Columns[column]))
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
