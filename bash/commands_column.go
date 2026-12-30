package bash

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// A column of a table, as column has them.
type tableColumn struct {
	// Its place in a row, whatever order the columns are shown in.
	field  int
	name   string
	right  bool
	hidden bool
	// What doesn't fit in the page is cut off, or goes on below.
	cuts  bool
	wraps bool
	// How JSON has its values: string, number, float, boolean or an array of strings or numbers.
	kind  string
	width int
}

// A row of a table, and those below it in a tree.
type tableRow struct {
	cells    []string
	children []*tableRow
	prefix   string
}

func (self *tableRow) cell(field int) string {
	if field < len(self.cells) {
		return self.cells[field]
	}
	return ""
}

type table struct {
	call    *Call
	out     *bufio.Writer
	columns []*tableColumn
	// Each column in its own place.
	fields []*tableColumn
	rows   []*tableRow
	// The names stand above it.
	hasHead bool
	// The field that a tree's branches are drawn in, -1 for no tree.
	treeField int
}

const (
	defaultPageWidth = 80
	tabWidth         = 8
)

// How many columns a text takes on a terminal: what is no letter takes none, nor what sets a color.
func (self *Call) shownWidth(text string) int {
	width, at := 0, 0
	for at < len(text) {
		if strings.HasPrefix(text[at:], "\x1b[") {
			end := at + 2
			for end < len(text) && (text[end] < 0x40 || 0x7e < text[end]) {
				end += 1
			}
			at = min(len(text), end+1)
			continue
		}
		c, size := utf8.DecodeRuneInString(text[at:])
		width += int(letterWidth(c))
		at += size
	}
	return width
}

// A text with the bytes that are no characters of the locale as \x and their number, as util-linux shows them.
func (self *Call) shownBytes(text string) string {
	if strings.IndexFunc(text, func(c rune) bool { return utf8.RuneSelf <= c }) < 0 {
		return text
	}
	byteLocale := self.isByteLocale()
	if !byteLocale && utf8.ValidString(text) {
		return text
	}
	out := strings.Builder{}
	eachLetter(text, byteLocale, func(letter string, _ bool) {
		if len(letter) == 1 && utf8.RuneSelf <= letter[0] {
			fmt.Fprintf(&out, `\x%02x`, letter[0])
		} else {
			out.WriteString(letter)
		}
	})
	return out.String()
}

func column(ctx context.Context, call *Call) int {
	spec := optionSpec{short: "C:c:dE:eH:hi:Jl:LmN:n:O:o:p:R:r:s:T:tVW:x",
		order: "table table-columns table-column table-columns-limit table-hide table-name table-maxout table-noextreme table-noheadings table-order table-right table-truncate table-wrap table-empty-lines table-header-repeat",
		long: map[string]string{"table": "t", "separator=": "s", "output-separator=": "o", "output-width=": "c", "fillrows": "x", "keep-empty-lines": "L", "json": "J",
			"table-columns=": "N", "table-column=": "C", "table-columns-limit=": "l", "table-hide=": "H", "table-name=": "n", "table-maxout": "m", "table-noextreme=": "E",
			"table-noheadings": "d", "table-order=": "O", "table-right=": "R", "table-truncate=": "T", "table-wrap=": "W", "table-empty-lines": "L", "table-header-repeat": "e",
			"tree=": "r", "tree-id=": "i", "tree-parent=": "p", "help": "h", "version": "V"}}
	parsed, status := call.options(spec)
	if parsed == nil {
		return status
	}
	switch parsed.last("h", "V") {
	case "h":
		return call.about(&options{given: []option{{name: "help"}}}, spec, "\nUsage:\n column [options] [<file>...]\n\nColumnate lists.", "")
	case "V":
		return call.print("column (ur bash), as in util-linux 2.41\n")
	}
	for _, pair := range [][4]string{{"C", "N", "--table-column", "--table-columns"}, {"J", "x", "--json", "--fillrows"}, {"t", "x", "--table", "--fillrows"}} {
		if parsed.has(pair[0]) && parsed.has(pair[1]) {
			return call.Fail("mutually exclusive arguments: %s %s", pair[2], pair[3])
		}
	}
	width := int64(defaultPageWidth)
	if value, over, err := parseUnits(call.Env("COLUMNS"), ""); err == nil && !over && 0 < value {
		width = value
	}
	limit := int64(0)
	for _, given := range parsed.given {
		ok := true
		switch given.name {
		case "c":
			if width = 0; given.value != "unlimited" {
				width, ok = call.number("invalid columns argument", given.value, 0, math.MaxUint32, outOfRange, outOfRange)
			}
		case "l":
			if limit, ok = call.number("invalid columns limit argument", given.value, 0, math.MaxUint32, outOfRange, outOfRange); ok && limit == 0 {
				return call.Fail("columns limit must be greater than zero")
			}
		}
		if !ok {
			return 1
		}
	}
	lays := parsed.has("t", "J")
	if !lays && parsed.has("n", "O", "R", "H", "C", "E", "T", "W", "N") {
		return call.Fail("option --table required for all --table-*")
	}
	if parsed.has("r") && !(parsed.has("i") && parsed.has("p")) {
		return call.Fail("options --tree-id and --tree-parent are required for tree formatting")
	}
	if parsed.has("J") && !parsed.has("N", "C") {
		return call.Fail("option --table-columns or --table-column required for --json")
	}
	lines, heldByteCount, failures := []string{}, int64(0), 0
	names := parsed.operands
	if len(names) == 0 {
		names = []string{""}
	}
	for _, name := range names {
		reader, err := io.ReadCloser(io.NopCloser(call.Stdin)), error(nil)
		if 0 < len(parsed.operands) {
			// "-" is a file's name here
			reader, err = call.openStream(ctx, name, readOnly)
		}
		if err != nil {
			failures += 1
			call.Fail("%s: %s", name, errorText(err))
			continue
		}
		err = call.lines(reader, '\n').each(func(line []byte, _ bool) error {
			if heldByteCount += int64(len(line)) + 1; call.Settings.HoldByteCount < heldByteCount {
				return errHoldLimit
			}
			if isEmpty := len(strings.Trim(string(line), " \t\v\f\r")) == 0; !isEmpty {
				lines = append(lines, call.shownBytes(string(line)))
			} else if parsed.has("L") {
				lines = append(lines, "")
			}
			return nil
		})
		_ = reader.Close()
		if err != nil {
			return call.Fail("read failed: %s", errorText(err))
		}
	}
	if len(lines) == 0 {
		return min(1, failures)
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	if !lays {
		call.fill(out, lines, boundedCount(width), parsed.has("x"))
		return min(1, failures)
	}
	self := &table{call: call, out: out, treeField: -1}
	if !self.read(parsed, lines, boundedCount(limit)) || !self.shape(parsed) {
		return 1
	}
	if parsed.has("J") {
		self.writeJson(cmp.Or(parsed.value("n", ""), "table"))
		return 0
	}
	self.write(ctx, parsed, boundedCount(width))
	return 0
}

// Lines side by side, each as wide as the widest and up to the next tab, down the page or across it.
func (self *Call) fill(out *bufio.Writer, lines []string, width int, across bool) {
	widest := 0
	for _, line := range lines {
		widest = max(widest, self.shownWidth(line))
	}
	if width <= widest {
		for _, line := range lines {
			out.WriteString(line + "\n")
		}
		return
	}
	step := (widest + tabWidth) / tabWidth * tabWidth
	count := max(1, width/step)
	rowCount := (len(lines) + count - 1) / count
	for row := range rowCount {
		for col := range count {
			at, next := col*rowCount+row, (col+1)*rowCount+row
			if across {
				at = row*count + col
				next = at + 1
			}
			if len(lines) <= at {
				break
			}
			out.WriteString(lines[at])
			if col+1 < count && next < len(lines) {
				for filled := self.shownWidth(lines[at]); filled < step; filled = (filled + tabWidth) / tabWidth * tabWidth {
					out.WriteByte('\t')
				}
			}
		}
		out.WriteByte('\n')
	}
}

// Takes the columns that the options name and those that the lines have, and the rows. It says what is wrong with them.
func (self *table) read(parsed *options, lines []string, limit int) bool {
	add := func(name string) *tableColumn {
		one := &tableColumn{field: len(self.fields), name: name}
		self.fields = append(self.fields, one)
		return one
	}
	if parsed.has("N") {
		self.hasHead = true
		names := slices.DeleteFunc(strings.Split(parsed.value("N", ""), ","), func(name string) bool { return name == "" })
		if len(names) == 0 {
			names = []string{""}
		}
		for _, name := range names {
			add(name)
		}
	}
	for _, given := range parsed.given {
		if given.name != "C" {
			continue
		}
		self.hasHead = true
		one := add("")
		for word := range strings.SplitSeq(given.value, ",") {
			switch name, value, _ := strings.Cut(word, "="); name {
			case "name":
				one.name = value
			case "right":
				one.right = true
			case "hidden":
				one.hidden = true
			case "trunc":
				one.cuts = true
			case "wrap":
				one.wraps = true
			case "json":
				one.kind = value
			}
		}
	}
	for number, line := range lines {
		row := &tableRow{cells: self.split(parsed, line, limit)}
		self.rows = append(self.rows, row)
		for len(self.fields) < len(row.cells) {
			if parsed.has("J") {
				// the names are the first line
				self.call.Fail("line %d: for JSON the name of the column %d is required", number+2, len(self.fields)+1)
				return false
			}
			add("")
		}
	}
	self.columns = slices.Clone(self.fields)
	return true
}

// A line's cells: between blanks, or between any of the characters of -s. The last of a limited number has the rest.
func (self *table) split(parsed *options, line string, limit int) []string {
	separators, joins := " \t", true
	if parsed.has("s") {
		separators, joins = parsed.value("s", ""), false
	}
	cells := []string{}
	for {
		if joins {
			if line = strings.TrimLeft(line, separators); line == "" {
				return cells
			}
		}
		at := strings.IndexAny(line, separators)
		if at < 0 || len(cells)+1 == limit {
			return append(cells, line)
		}
		_, size := utf8.DecodeRuneInString(line[at:])
		cells, line = append(cells, line[:at]), line[at+size:]
	}
}

// The column a word means, by its name or its number.
func (self *table) find(word string) *tableColumn {
	for _, one := range self.fields {
		if one.name == word && word != "" {
			return one
		}
	}
	if number, err := strconv.Atoi(word); err == nil && isDigits(word) && 0 < number && number <= len(self.fields) {
		return self.fields[number-1]
	}
	self.call.Fail("undefined column name '%s'", word)
	return nil
}

// Calls visit with each column that a list means: names, numbers, ranges as 1-3, -1 for the last, 0 for all and - for
// those without a name.
func (self *table) each(list string, visit func(one *tableColumn)) bool {
	if list == "0" {
		for _, one := range self.fields {
			visit(one)
		}
		return true
	}
	for word := range strings.SplitSeq(list, ",") {
		from, to, ranged := strings.Cut(word, "-")
		first, firstErr := strconv.Atoi(cmp.Or(from, "0"))
		last, lastErr := strconv.Atoi(cmp.Or(to, "0"))
		switch {
		case word == "":
		case word == "-":
			for _, one := range self.fields {
				if one.name == "" {
					visit(one)
				}
			}
		case ranged && firstErr == nil && lastErr == nil && from == "":
			if at := len(self.fields) - last; 0 <= at && at < len(self.fields) {
				visit(self.fields[at])
			}
		case ranged && firstErr == nil && lastErr == nil:
			for at := max(1, first); at <= min(cmp.Or(last, len(self.fields)), len(self.fields)); at++ {
				visit(self.fields[at-1])
			}
		default:
			one := self.find(word)
			if one == nil {
				return false
			}
			visit(one)
		}
	}
	return true
}

// Gives the columns what the options say of them, and their order, and puts the rows of a tree under each other.
func (self *table) shape(parsed *options) bool {
	if parsed.has("O") {
		first := []*tableColumn{}
		for word := range strings.SplitSeq(parsed.value("O", ""), ",") {
			if word == "" {
				continue
			}
			one := self.find(word)
			if one == nil {
				return false
			}
			if !slices.Contains(first, one) {
				first = append(first, one)
			}
		}
		self.columns = append(first, slices.DeleteFunc(self.columns, func(one *tableColumn) bool { return slices.Contains(first, one) })...)
	}
	for name, set := range map[string]func(one *tableColumn){
		"R": func(one *tableColumn) { one.right = true },
		"H": func(one *tableColumn) { one.hidden = true },
		"T": func(one *tableColumn) { one.cuts = true },
		"W": func(one *tableColumn) { one.wraps = true },
		"E": func(*tableColumn) {},
	} {
		if parsed.has(name) && !self.each(parsed.value(name, ""), set) {
			return false
		}
	}
	if parsed.has("r") {
		id, parent := self.find(parsed.value("i", "")), self.find(parsed.value("p", ""))
		if id == nil || parent == nil {
			return false
		}
		drawn := self.find(parsed.value("r", ""))
		if drawn == nil {
			return false
		}
		self.treeField = drawn.field
		self.grow(id.field, parent.field)
	}
	self.columns = slices.DeleteFunc(self.columns, func(one *tableColumn) bool { return one.hidden })
	return true
}

// Puts each row under the one whose id it names. Rows that lead to each other in a ring stay as they are.
func (self *table) grow(id int, parent int) {
	idRows := map[string]*tableRow{}
	for _, row := range self.rows {
		if idRows[row.cell(id)] == nil {
			idRows[row.cell(id)] = row
		}
	}
	above := func(row *tableRow) *tableRow {
		if name := row.cell(parent); name != "" && name != row.cell(id) {
			return idRows[name]
		}
		return nil
	}
	roots := []*tableRow{}
	for _, row := range self.rows {
		steps, top := 0, above(row)
		for ; top != nil && steps <= len(self.rows); steps++ {
			top = above(top)
		}
		if over := above(row); over != nil && steps <= len(self.rows) {
			over.children = append(over.children, row)
		} else {
			roots = append(roots, row)
		}
	}
	self.rows = roots
}

// Every row in the order it is shown, with the branches before a tree's.
func (self *table) shownRows() []*tableRow {
	if self.treeField < 0 {
		return self.rows
	}
	branch, last, along := "├─", "└─", "│ "
	if self.call.isByteLocale() {
		branch, last, along = "|-", "`-", "| "
	}
	shown := []*tableRow{}
	var add func(rows []*tableRow, before string, isRoot bool)
	add = func(rows []*tableRow, before string, isRoot bool) {
		for i, row := range rows {
			below := before
			switch {
			case isRoot:
			case i+1 == len(rows):
				row.prefix, below = before+last, before+"  "
			default:
				row.prefix, below = before+branch, before+along
			}
			shown = append(shown, row)
			add(row.children, below, false)
		}
	}
	add(self.rows, "", true)
	return shown
}

func (self *table) text(row *tableRow, one *tableColumn) string {
	if one.field == self.treeField {
		return row.prefix + row.cell(one.field)
	}
	return row.cell(one.field)
}

func (self *table) write(ctx context.Context, parsed *options, pageWidth int) {
	between, shown := parsed.value("o", "  "), self.shownRows()
	total := 0
	for i, one := range self.columns {
		if self.hasHead && !parsed.has("d") {
			one.width = self.call.shownWidth(one.name)
		}
		for _, row := range shown {
			one.width = max(one.width, self.call.shownWidth(self.text(row, one)))
		}
		if total += one.width; 0 < i {
			total += self.call.shownWidth(between)
		}
	}
	// columns that may be cut or wrapped give way, the widest first
	for pageWidth < total && 0 < pageWidth {
		var widest *tableColumn
		for _, one := range self.columns {
			if (one.cuts || one.wraps) && max(1, self.call.shownWidth(one.name)) < one.width && (widest == nil || widest.width < one.width) {
				widest = one
			}
		}
		if widest == nil {
			break
		}
		widest.width -= 1
		total -= 1
	}
	if parsed.has("m") && 0 < len(self.columns) {
		// from the second on, as util-linux gives the room away
		for at := 1; total < pageWidth; at++ {
			self.columns[at%len(self.columns)].width += 1
			total += 1
		}
	}
	// the part of a text that fits, and the rest
	part := func(text string, width int) (string, string) {
		filled := 0
		for at, c := range text {
			if filled += int(letterWidth(c)); width < filled && 0 < at {
				return text[:at], text[at:]
			}
		}
		return text, ""
	}
	writeRow := func(cells []string) {
		for more, first := true, true; more; first = false {
			more = false
			for i, one := range self.columns {
				if 0 < i {
					self.out.WriteString(between)
				}
				text := cells[i]
				if cells[i] = ""; one.width < self.call.shownWidth(text) {
					text, cells[i] = part(text, one.width)
					if !one.wraps {
						cells[i] = ""
					}
					more = more || cells[i] != ""
				}
				gap := strings.Repeat(" ", max(0, one.width-self.call.shownWidth(text)))
				switch {
				case text == "" && i+1 == len(self.columns) && !parsed.has("m"):
				case one.right && first:
					self.out.WriteString(gap + text)
				case i+1 < len(self.columns) || parsed.has("m"):
					self.out.WriteString(text + gap)
				default:
					self.out.WriteString(text)
				}
			}
			self.out.WriteByte('\n')
		}
	}
	if self.hasHead && !parsed.has("d") {
		names := []string{}
		for _, one := range self.columns {
			names = append(names, one.name)
		}
		writeRow(names)
	}
	for _, row := range shown {
		if ctx.Err() != nil {
			return
		}
		cells := []string{}
		for _, one := range self.columns {
			cells = append(cells, self.text(row, one))
		}
		writeRow(cells)
	}
}

// The table as util-linux writes JSON, the rows below one in a tree as its children.
func (self *table) writeJson(name string) {
	quote := func(text string) string {
		out := &strings.Builder{}
		encoder := json.NewEncoder(out)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(text); err != nil {
			return `""`
		}
		return strings.TrimSuffix(out.String(), "\n")
	}
	value := func(one *tableColumn, text string, indent string) string {
		switch {
		case text == "":
			return "null"
		case one.kind == "number" || one.kind == "float":
			return text
		case one.kind == "boolean":
			return strconv.FormatBool(text[0] != '0' && text[0] != 'N' && text[0] != 'n')
		case one.kind == "array-string":
			return "[\n" + indent + "    " + quote(text) + "\n" + indent + "]"
		case one.kind == "array-number":
			return "[\n" + indent + "    " + text + "\n" + indent + "]"
		}
		return quote(text)
	}
	const step = "   "
	var write func(name string, rows []*tableRow, indent string)
	write = func(name string, rows []*tableRow, indent string) {
		self.out.WriteString(indent + quote(name) + ": [\n" + indent + step)
		for i, row := range rows {
			if 0 < i {
				self.out.WriteString(",")
			}
			self.out.WriteString("{\n")
			inner := indent + step + step
			for j, one := range self.columns {
				if 0 < j {
					self.out.WriteString(",\n")
				}
				self.out.WriteString(inner + quote(strings.ToLower(one.name)) + ": " + value(one, row.cell(one.field), inner))
			}
			if 0 < len(row.children) {
				self.out.WriteString(",\n")
				write("children", row.children, inner)
			}
			self.out.WriteString("\n" + indent + step + "}")
		}
		self.out.WriteString("\n" + indent + "]")
	}
	self.out.WriteString("{\n")
	write(name, self.rows, step)
	self.out.WriteString("\n}\n")
}
