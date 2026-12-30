package calc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// Tables that aren't written as cells between separators: Markdown's, and JSON's lists of objects.

// The table of a text in Markdown, ok false for a text that has none. Its head is row 1, as a header is.
func readMarkdown(where string, text string, settings *Settings) (rows []tableRow, ok bool, err error) {
	heads := []string{}
	lines := strings.Split(text, "\n")
	for i := 1; i < len(lines); i++ {
		if !isMarkdownRule(lines[i]) || !isMarkdownRow(lines[i-1]) {
			continue
		}
		heads = append(heads, strings.TrimSpace(lines[i-1]))
		if 1 < len(heads) {
			continue
		}
		rows = append(rows, tableRow{number: 1, cells: markdownCells(lines[i-1])})
		for j := i + 1; j < len(lines) && isMarkdownRow(lines[j]); j++ {
			if settings.RowCount < len(rows) {
				return nil, false, refuse("more than %d rows", settings.RowCount)
			}
			rows = append(rows, tableRow{number: len(rows) + 1, cells: markdownCells(lines[j])})
		}
	}
	if 1 < len(heads) {
		return nil, false, refuse("%s has %d tables: %s. Pipe in the lines of the one you mean", where, len(heads), named(heads, settings))
	}
	return rows, len(heads) == 1, nil
}

func isMarkdownRow(line string) bool { return strings.Contains(line, "|") }

// The line below a table's head, as |---|---:|.
func isMarkdownRule(line string) bool {
	return strings.Contains(line, "-") && strings.Contains(line, "|") && strings.Trim(line, "|-: \t\r") == ""
}

func markdownCells(line string) []string {
	line = strings.TrimSpace(line)
	line = strings.TrimPrefix(line, "|")
	if !strings.HasSuffix(line, `\|`) {
		line = strings.TrimSuffix(line, "|")
	}
	cells, cell := []string{}, strings.Builder{}
	for i := 0; i < len(line); i++ {
		switch {
		case line[i] == '\\' && i+1 < len(line) && line[i+1] == '|':
			cell.WriteByte('|')
			i += 1
		case line[i] == '|':
			cells = append(cells, cell.String())
			cell.Reset()
		default:
			cell.WriteByte(line[i])
		}
	}
	cells = append(cells, cell.String())
	for i, text := range cells {
		text = strings.TrimSpace(text)
		for _, mark := range []string{"**", "__", "`"} {
			if inner, ok := strings.CutPrefix(text, mark); ok && 2*len(mark) < len(text) && strings.HasSuffix(inner, mark) {
				text = strings.TrimSpace(inner[:len(inner)-len(mark)])
			}
		}
		cells[i] = text
	}
	return cells
}

// How a JSON text begins that may be a table.
func isJson(text string) bool {
	text = strings.TrimSpace(text)
	return strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") && strings.HasPrefix(strings.TrimSpace(text[1:]), "{")
}

// The table of a list of objects, one a line or in brackets. Its columns are the objects' names in the order that they come.
func readJson(where string, text string, settings *Settings) (rows []tableRow, format string, err error) {
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	format = "JSON lines"
	if strings.HasPrefix(strings.TrimSpace(text), "[") {
		format = "JSON"
		if _, err := decoder.Token(); err != nil {
			return nil, "", fmt.Errorf("%s: %w", where, err)
		}
	}
	names := []string{}
	rows = []tableRow{{number: 1}}
	for decoder.More() {
		cells := make([]string, len(names))
		if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
			return nil, "", refuse("%s is JSON, and row %d of it is no object with a name for each value", where, len(rows)+1)
		}
		for decoder.More() {
			name, err := decoder.Token()
			if err != nil {
				return nil, "", refuse("%s: row %d is no JSON: %s", where, len(rows)+1, err)
			}
			raw := json.RawMessage{}
			if err := decoder.Decode(&raw); err != nil {
				return nil, "", refuse("%s: row %d is no JSON: %s", where, len(rows)+1, err)
			}
			text := fmt.Sprint(name)
			at := slices.Index(names, text)
			if at < 0 {
				at = len(names)
				names = append(names, text)
				cells = append(cells, "")
			}
			cells[at] = jsonCell(raw)
		}
		if _, err := decoder.Token(); err != nil {
			return nil, "", refuse("%s: row %d is no JSON: %s", where, len(rows)+1, err)
		}
		if rows = append(rows, tableRow{number: len(rows) + 1, cells: cells}); settings.RowCount < len(rows) {
			return nil, "", refuse("more than %d rows", settings.RowCount)
		}
	}
	if _, err := decoder.Token(); err != nil && !errors.Is(err, io.EOF) {
		return nil, "", refuse("%s: row %d is no JSON: %s", where, len(rows)+1, err)
	}
	if len(rows) == 2 && slices.ContainsFunc(rows[1].cells, func(cell string) bool { return strings.HasPrefix(cell, "[") }) {
		return nil, "", refuse("%s is one JSON object with a list inside, and no list of objects. Take the list out first, as with: jq '.<name>[]'", where)
	}
	rows[0].cells = names
	return rows, format, nil
}

func jsonCell(raw json.RawMessage) string {
	text := ""
	if json.Unmarshal(raw, &text) == nil {
		return text
	}
	switch string(raw) {
	case "null":
		return ""
	case "true":
		return "TRUE"
	case "false":
		return "FALSE"
	}
	out := bytes.Buffer{}
	if json.Compact(&out, raw) != nil {
		return string(raw)
	}
	return out.String()
}
