package filedoc

// filedoc_text.go -- a workbook, a document and a form as lines of text, for whoever works with text: an agent's tools
// for files, a preview, the difference between two versions. What was changed in the lines is made into steps on the
// file, so everything the lines don't show stays.
//
//	a document   a line for each row, written as Markdown; every line is a paragraph, an empty one too. A table is lines
//	             that begin with "|". A picture and what isn't shown have lines that can only go or stay
//	a workbook   "# " and a sheet's name, a line with the columns' letters, then a line for each row that isn't empty:
//	             its number and its cells apart by tabs. "=A1*2 → 84" is a formula and what it gives
//	a form       a line for each field: its name, ": " and what stands in it, [x] or [ ] for a check box
//
// A tab, a line break and a backslash inside a cell or a field are written \t, \n and \\.

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// The longest text of a file. One that is longer isn't made.
const textByteLimit = 4 * 1024 * 1024

// Lines that can't be made into changes of the file. Line counts from 1.
type TextError struct {
	Line int
	// what is wrong there, "" where Err says it
	Words string
	Err   error
}

func (self *TextError) Error() string {
	if self.Words == "" {
		return fmt.Sprintf("line %d: %v", self.Line, self.Err)
	}
	return fmt.Sprintf("line %d: %s", self.Line, self.Words)
}

func (self *TextError) Unwrap() error { return self.Err }

// The lines of a file that is open. ok is false for one that has none, a picture.
func Text(file File) (text string, ok bool, err error) {
	lines := []string{}
	switch file := file.(type) {
	case *Workbook:
		lines = file.textLines()
	case *WordDocument:
		for _, row := range file.Rows() {
			lines = append(lines, rowLines(row)...)
		}
	case *PdfDocument:
		lines = file.textLines()
		if len(lines) == 0 {
			return "", false, nil
		}
	default:
		return "", false, nil
	}
	size := 0
	for _, one := range lines {
		if size += len(one) + 1; size > textByteLimit {
			return "", false, openError(ReadOnlyTooLarge)
		}
	}
	if len(lines) == 0 {
		return "", true, nil
	}
	return strings.Join(lines, "\n") + "\n", true, nil
}

// Changes a file so that its lines are text. All of it is made or, with an error, an unknown part of it: the caller drops
// the file then.
func WithText(file File, text string) error {
	before, ok, err := Text(file)
	if err != nil {
		return err
	}
	if !ok {
		return refused(RefusedKept)
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	if text == before {
		return nil
	}
	if len(text) > textByteLimit {
		return refused(RefusedTooLarge)
	}
	switch file := file.(type) {
	case *Workbook:
		return file.withLines(splitLines(before), splitLines(text))
	case *WordDocument:
		return file.withLines(splitLines(before), splitLines(text))
	case *PdfDocument:
		return file.withLines(splitLines(before), splitLines(text))
	}
	return refused(RefusedKept)
}

func splitLines(text string) []string {
	if text == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

var valueEscapes = strings.NewReplacer(`\`, `\\`, "\n", `\n`, "\t", `\t`)
var valueUnescapes = strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\t`, "\t")

func (self *Workbook) textLines() []string {
	lines := []string{}
	size := 0
	for _, name := range self.Sheets() {
		one := self.sheet(name.Id)
		_, columns := one.size()
		letters := strings.Builder{}
		for i := range columns {
			letters.WriteString("\t" + ColumnName(i))
		}
		lines = append(lines, "# "+name.Name, letters.String())
		if size += letters.Len(); size > textByteLimit {
			// Text refuses these
			return lines
		}
		at := -1
		line := strings.Builder{}
		column := 0
		end := func() {
			if at >= 0 && column > 0 {
				lines = append(lines, formatInt(at+1)+line.String())
				size += line.Len()
			}
			line.Reset()
			column = 0
		}
		one.eachCell(func(row *sheetRow, cell *sheetCell) {
			if size > textByteLimit {
				return
			}
			if int(row.index) != at {
				end()
				at = int(row.index)
			}
			input, result := self.Input(name.Id, at, int(cell.column))
			if input == "" {
				return
			}
			for column <= int(cell.column) {
				line.WriteByte('\t')
				column += 1
			}
			line.WriteString(valueEscapes.Replace(input))
			if strings.HasPrefix(input, "=") && result != "" {
				line.WriteString(" → " + valueEscapes.Replace(result))
			}
		})
		end()
	}
	return lines
}

// What a cell of a line says was typed: a formula without what it gave.
func typedValue(text string) string {
	if at := strings.LastIndex(text, " → "); at > 0 && strings.HasPrefix(text, "=") && strings.Count(text[:at], `"`)%2 == 0 {
		text = text[:at]
	}
	return valueUnescapes.Replace(text)
}

type sheetLines struct {
	line int
	// by row, then by column
	rows map[int]map[int]string
	// the line of each row
	lines map[int]int
}

func readSheetLines(lines []string) (names []string, sheets map[string]*sheetLines, err error) {
	sheets = map[string]*sheetLines{}
	held := (*sheetLines)(nil)
	for i, line := range lines {
		if name, isName := strings.CutPrefix(line, "# "); isName {
			if sheets[name] != nil {
				return nil, nil, &TextError{Line: i + 1, Words: "this sheet is there twice"}
			}
			held = &sheetLines{line: i + 1, rows: map[int]map[int]string{}, lines: map[int]int{}}
			sheets[name] = held
			names = append(names, name)
			continue
		}
		if strings.HasPrefix(line, "\t") || line == "" {
			// the columns' letters
			continue
		}
		parts := strings.Split(line, "\t")
		number, err := strconv.Atoi(parts[0])
		if err != nil || number < 1 || held == nil {
			return nil, nil, &TextError{Line: i + 1, Words: "a row begins with its number and a tab"}
		}
		if _, ok := held.rows[number-1]; ok {
			return nil, nil, &TextError{Line: i + 1, Words: "this row is there twice"}
		}
		cells := map[int]string{}
		for j, part := range parts[1:] {
			if part != "" {
				cells[j] = part
			}
		}
		held.rows[number-1], held.lines[number-1] = cells, i+1
	}
	return names, sheets, nil
}

func (self *Workbook) withLines(before []string, after []string) error {
	_, was, err := readSheetLines(before)
	if err != nil {
		return err
	}
	names, wanted, err := readSheetLines(after)
	if err != nil {
		return err
	}
	for name := range was {
		if wanted[name] == nil {
			return &TextError{Line: 1, Words: fmt.Sprintf("the sheet %q is missing: a sheet isn't renamed or removed by its text", name)}
		}
	}
	for _, name := range names {
		held := wanted[name]
		if was[name] == nil {
			if err := self.Do(&Step{Op: OpAddSheet, Text: name}); err != nil {
				return &TextError{Line: held.line, Err: err}
			}
			was[name] = &sheetLines{}
		}
		sheets := self.Sheets()
		at := slices.IndexFunc(sheets, func(one SheetName) bool { return one.Name == name })
		if at < 0 {
			return &TextError{Line: held.line, Err: refused(RefusedGone)}
		}
		rows := map[int]bool{}
		for row := range was[name].rows {
			rows[row] = true
		}
		for row := range held.rows {
			rows[row] = true
		}
		for _, row := range slices.Sorted(maps.Keys(rows)) {
			columns := map[int]bool{}
			for column := range was[name].rows[row] {
				columns[column] = true
			}
			for column := range held.rows[row] {
				columns[column] = true
			}
			for _, column := range slices.Sorted(maps.Keys(columns)) {
				old, text := was[name].rows[row][column], held.rows[row][column]
				if old == text || typedValue(old) == typedValue(text) {
					continue
				}
				if err := self.Do(&Step{Op: OpCell, Sheet: sheets[at].Id, Row: row, Column: column, Text: typedValue(text)}); err != nil {
					line := held.lines[row]
					return &TextError{Line: max(line, held.line), Words: fmt.Sprintf("%s: %v", CellName(row, column), err), Err: err}
				}
			}
		}
	}
	return nil
}

func (self *PdfDocument) textLines() []string {
	lines := []string{}
	seen := map[string]bool{}
	for _, one := range self.Fields() {
		if seen[one.Name] || one.IsSecret {
			continue
		}
		seen[one.Name] = true
		line := valueEscapes.Replace(one.Name)
		if one.Label != "" && one.Label != one.Name {
			line += " (" + valueEscapes.Replace(one.Label) + ")"
		}
		value := one.Value
		switch one.Kind {
		case PdfFieldCheck:
			if value = "[ ]"; one.Value != "" {
				value = "[x]"
			}
		case PdfFieldRadio:
			options := []string{}
			field := self.names[one.Name]
			for _, place := range field.places {
				options = append(options, place.onValue)
			}
			if held, ok := self.state.filled[one.Name]; ok {
				value = held.text
			} else if value = field.value; value == "Off" {
				value = ""
			}
			line += " {" + valueEscapes.Replace(strings.Join(options, " | ")) + "}"
		case PdfFieldChoice:
			line += " {" + valueEscapes.Replace(strings.Join(one.Options, " | ")) + "}"
		}
		if !one.CanEdit {
			line += " (read only)"
		}
		lines = append(lines, line+": "+valueEscapes.Replace(value))
	}
	return lines
}

func (self *PdfDocument) withLines(before []string, after []string) error {
	if len(before) != len(after) {
		return &TextError{Line: 1, Words: "a form keeps its fields: one line for each"}
	}
	seen := map[string]bool{}
	at := 0
	for _, one := range self.Fields() {
		if seen[one.Name] || one.IsSecret {
			continue
		}
		seen[one.Name] = true
		line, wanted := before[at], after[at]
		at += 1
		if line == wanted {
			continue
		}
		field := self.names[one.Name]
		value := one.Value
		if one.Kind == PdfFieldCheck {
			if value = "[ ]"; one.Value != "" {
				value = "[x]"
			}
		} else if one.Kind == PdfFieldRadio {
			value = strings.TrimPrefix(field.value, "Off")
		}
		head := strings.TrimSuffix(line, valueEscapes.Replace(value))
		text, ok := strings.CutPrefix(wanted, head)
		if !ok {
			// an empty value may have lost the space before it
			if text, ok = strings.CutPrefix(wanted, strings.TrimSuffix(head, " ")); !ok || text != "" {
				return &TextError{Line: at, Words: "only what stands behind a field's name can be changed"}
			}
		}
		text = valueUnescapes.Replace(text)
		if one.Kind == PdfFieldCheck {
			switch strings.ToLower(strings.TrimSpace(text)) {
			case "[x]":
				text = one.OnValue
			case "[ ]", "[]", "":
				text = ""
			default:
				return &TextError{Line: at, Words: "a check box is [x] or [ ]"}
			}
		}
		if err := self.Do(&Step{Op: OpField, Name: one.Name, Text: text}); err != nil {
			return &TextError{Line: at, Err: err}
		}
	}
	return nil
}

var addressUnescapes = strings.NewReplacer(`http\:`, "http:", `https\:`, "https:")

// A row of a document as lines read it.
type lineRow struct {
	kind   string
	level  int
	indent int
	text   styled
	cells  [][]styled
	// of a row that can only stay or go
	raw string
	// from 1
	line int
}

func rowLines(row *PageRow) []string {
	inline := func(text styled) string {
		// a mark for something that has no text is left out, a picture among words too
		pictures := map[string]string{}
		for _, one := range text.marks {
			if one.Kind == MarkPicture {
				pictures[one.Target] = Object
			}
		}
		// an address reads as itself: a bare one is no link here
		return addressUnescapes.Replace(text.markdown(pictures, "<br>"))
	}
	indent := strings.Repeat("  ", row.Indent)
	switch row.Kind {
	case RowText:
		line := inline(row.styled())
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			// it would read as something deeper
			line = `\` + line
		}
		return []string{line}
	case RowHeading:
		return []string{strings.Repeat("#", max(row.Level, 1)) + " " + inline(row.styled())}
	case RowBullet:
		return []string{indent + "- " + inline(row.styled())}
	case RowNumber:
		sign := "1."
		if number := strings.TrimRight(row.Label, ".)"); len(row.Label) == len(number)+1 && number != "" && strings.Trim(number, "0123456789") == "" {
			sign = row.Label
		}
		return []string{indent + sign + " " + inline(row.styled())}
	case RowLine:
		return []string{"---"}
	case RowPicture:
		return []string{"![" + escapeMarkdown(strings.ReplaceAll(row.Words, "\n", " "), false) + "](" + row.Picture + ")"}
	case RowTable:
		lines := []string{}
		for i, cells := range row.Cells {
			line := "|"
			for _, cell := range cells {
				line += " " + inline(styled{text: cell.Text, marks: cell.Marks}) + " |"
			}
			lines = append(lines, line)
			if i == 0 {
				lines = append(lines, "|"+strings.Repeat("---|", len(cells)))
			}
		}
		return lines
	}
	return []string{"![" + row.KeptId + "]()"}
}

func readRowLines(lines []string) []*lineRow {
	inline := func(text string) styled {
		return readMarkdownInline(strings.ReplaceAll(text, "<br>", "\\\n"), nil).styled.loose()
	}
	rows := []*lineRow{}
	for i := 0; i < len(lines); i += 1 {
		line := lines[i]
		row := &lineRow{kind: RowText, line: i + 1}
		rest := strings.TrimLeft(line, " ")
		depth := (len(line) - len(rest) + 1) / 2
		digits := len(rest) - len(strings.TrimLeft(rest, "0123456789"))
		hashes := len(line) - len(strings.TrimLeft(line, "#"))
		switch {
		case strings.HasPrefix(line, "|"):
			row.kind = RowTable
			for ; i < len(lines) && strings.HasPrefix(lines[i], "|"); i += 1 {
				if strings.Contains(lines[i], "-") && strings.Trim(lines[i], "|-: ") == "" {
					continue
				}
				cells := []styled{}
				for _, cell := range markdownCells(lines[i], markdownLine{start: 0, end: len(lines[i])}) {
					cells = append(cells, inline(strings.TrimSpace(lines[i][cell.start:cell.end])))
				}
				row.cells = append(row.cells, cells)
			}
			i -= 1
		case line == "---":
			row.kind = RowLine
		case strings.HasPrefix(line, "![") && strings.HasSuffix(line, ")"):
			row.kind, row.raw = RowKept, line
		case hashes > 0 && hashes < 7 && strings.HasPrefix(line[hashes:], " "):
			row.kind, row.level, row.text = RowHeading, hashes, inline(line[hashes+1:])
		case hashes > 0 && hashes < 7 && line[hashes:] == "":
			row.kind, row.level = RowHeading, hashes
		case strings.HasPrefix(rest, "- ") || rest == "-":
			row.kind, row.indent, row.text = RowBullet, depth, inline(strings.TrimPrefix(rest[1:], " "))
		case digits > 0 && digits < 10 && len(rest) > digits && (rest[digits] == '.' || rest[digits] == ')') && (len(rest) == digits+1 || rest[digits+1] == ' '):
			row.kind, row.indent, row.text = RowNumber, depth, inline(strings.TrimPrefix(rest[digits+1:], " "))
		default:
			if strings.HasPrefix(line, `\ `) || strings.HasPrefix(line, "\\\t") {
				line = line[1:]
			}
			rest = strings.TrimLeft(line, " \t")
			row.text = styled{text: line[:len(line)-len(rest)]}.joined(inline(rest))
		}
		rows = append(rows, row)
	}
	return rows
}

func (self *lineRow) isWritten() bool {
	return self.kind == RowText || self.kind == RowHeading || self.kind == RowBullet || self.kind == RowNumber
}

func (self *lineRow) key() string {
	key := fmt.Sprintf("%s %d %d %s %s %v", self.kind, self.level, self.indent, self.raw, strconv.Quote(self.text.text), self.text.marks)
	for _, cells := range self.cells {
		key += "\n"
		for _, cell := range cells {
			key += fmt.Sprintf("|%q %v", cell.text, cell.marks)
		}
	}
	return key
}

// Which of before's rows stay, as pairs of places in both, in order. What is far apart may be taken for new.
func sameRows(before []string, after []string) [][2]int {
	pairs := [][2]int{}
	start := 0
	for start < len(before) && start < len(after) && before[start] == after[start] {
		pairs = append(pairs, [2]int{start, start})
		start += 1
	}
	ends := 0
	for ends < len(before)-start && ends < len(after)-start && before[len(before)-1-ends] == after[len(after)-1-ends] {
		ends += 1
	}
	one, two := before[start:len(before)-ends], after[start:len(after)-ends]
	if len(one) > 0 && len(two) > 0 && len(one)*len(two) <= 4000000 {
		width := len(two) + 1
		most := make([]int32, (len(one)+1)*width)
		for i := len(one) - 1; i >= 0; i -= 1 {
			for j := len(two) - 1; j >= 0; j -= 1 {
				if one[i] == two[j] {
					most[i*width+j] = most[(i+1)*width+j+1] + 1
				} else {
					most[i*width+j] = max(most[(i+1)*width+j], most[i*width+j+1])
				}
			}
		}
		for i, j := 0, 0; i < len(one) && j < len(two); {
			switch {
			case one[i] == two[j]:
				pairs = append(pairs, [2]int{start + i, start + j})
				i, j = i+1, j+1
			case most[(i+1)*width+j] >= most[i*width+j+1]:
				i += 1
			default:
				j += 1
			}
		}
	}
	for i := ends; i > 0; i -= 1 {
		pairs = append(pairs, [2]int{len(before) - i, len(after) - i})
	}
	return pairs
}

func (self *WordDocument) withLines(before []string, after []string) error {
	was, wanted := readRowLines(before), readRowLines(after)
	if len(was) != len(self.Rows()) {
		// two tables right under each other read as one
		return refused(RefusedKept)
	}
	return self.withRows(was, wanted)
}

// Changes the document's rows, which read as was, so that they read as wanted.
func (self *WordDocument) withRows(was []*lineRow, wanted []*lineRow) error {
	keys := func(rows []*lineRow) []string {
		out := make([]string, len(rows))
		for i, row := range rows {
			out[i] = row.key()
		}
		return out
	}
	rows := slices.Clone(self.Rows())
	pairs := append(sameRows(keys(was), keys(wanted)), [2]int{len(was), len(wanted)})
	i, j := 0, 0
	afterId := int64(0)
	fail := func(row *lineRow, err error) error { return &TextError{Line: row.line, Err: err} }
	for _, pair := range pairs {
		for i < pair[0] || j < pair[1] {
			isOld, isNew := i < pair[0], j < pair[1]
			// a row that became another of its kind is changed, so that what the lines don't show of it stays
			isChanged := isOld && isNew && (was[i].isWritten() && wanted[j].isWritten() || was[i].kind == RowTable && wanted[j].kind == RowTable)
			switch {
			case isChanged:
				id, err := self.changeRow(rows[i].Id, was[i], wanted[j])
				if err != nil {
					return fail(wanted[j], err)
				}
				afterId = id
				i, j = i+1, j+1
			case isOld && (!isNew || !wanted[j].isWritten() || !slices.ContainsFunc(was[i:pair[0]], (*lineRow).isWritten)):
				if err := self.Do(&Step{Op: OpRemoveRow, Id: rows[i].Id}); err != nil {
					return fail(was[i], err)
				}
				i += 1
			case isOld && isNew && !was[i].isWritten():
				if err := self.Do(&Step{Op: OpRemoveRow, Id: rows[i].Id}); err != nil {
					return fail(was[i], err)
				}
				i += 1
			default:
				id, err := self.addLineRow(afterId, wanted[j])
				if err != nil {
					return fail(wanted[j], err)
				}
				afterId = id
				j += 1
			}
		}
		if pair[0] < len(was) {
			afterId = rows[pair[0]].Id
			i, j = pair[0]+1, pair[1]+1
		}
	}
	// what the file says now has to be what the lines say
	lines := []string{}
	for _, row := range self.Rows() {
		lines = append(lines, rowLines(row)...)
	}
	if got := readRowLines(lines); !slices.Equal(keys(got), keys(wanted)) {
		if len(wanted) == 0 && len(got) == 1 && got[0].text.text == "" {
			return nil
		}
		return refused(RefusedKept)
	}
	return nil
}

func (self *WordDocument) addLineRow(afterId int64, wanted *lineRow) (int64, error) {
	if !wanted.isWritten() && wanted.kind != RowTable && wanted.kind != RowLine {
		return 0, refused(RefusedKept)
	}
	if err := self.Do(&Step{Op: OpAddRow, Id: afterId, Kind: wanted.kind, Level: wanted.level}); err != nil {
		return 0, err
	}
	id, _ := self.Focus()
	if wanted.kind == RowLine {
		return id, nil
	}
	row, _ := rowOf(self.Rows(), id)
	if row == nil {
		return 0, refused(RefusedKept)
	}
	held := &lineRow{kind: row.Kind, level: row.Level, indent: row.Indent}
	for _, cells := range row.Cells {
		held.cells = append(held.cells, make([]styled, len(cells)))
	}
	return self.changeRow(id, held, wanted)
}

func (self *WordDocument) changeRow(id int64, was *lineRow, wanted *lineRow) (int64, error) {
	if wanted.kind == RowTable {
		return id, self.changeTableRow(id, was, wanted)
	}
	if was.kind != wanted.kind || was.level != wanted.level {
		if err := self.Do(&Step{Op: OpKind, Id: id, Kind: wanted.kind, Level: wanted.level}); err != nil {
			return id, err
		}
	}
	for range 9 {
		row, _ := rowOf(self.Rows(), id)
		if row == nil || row.Indent == wanted.indent || wanted.kind != RowBullet && wanted.kind != RowNumber {
			break
		}
		if err := self.Do(&Step{Op: OpIndent, Id: id, On: row.Indent < wanted.indent}); err != nil {
			return id, err
		}
	}
	return id, self.changeText(Step{Id: id}, was.text, wanted.text)
}

// Makes the text at a place another, letter by letter only where it differs, then its marks.
func (self *WordDocument) changeText(where Step, was styled, wanted styled) error {
	if was.equal(wanted) {
		return nil
	}
	shown := func() (styled, bool) {
		row, _ := rowOf(self.Rows(), where.Id)
		if row == nil || where.Cell && (where.Row >= len(row.Cells) || where.Column >= len(row.Cells[where.Row])) {
			return styled{}, false
		}
		if where.Cell {
			cell := row.Cells[where.Row][where.Column]
			return styled{text: cell.Text, marks: cell.Marks}, true
		}
		return row.styled(), true
	}
	now, ok := shown()
	if !ok {
		return refused(RefusedGone)
	}
	if was.text != wanted.text {
		// what is there, which may have spaces that the lines don't show
		was = now
		start := 0
		for start < len(was.text) && start < len(wanted.text) && was.text[start] == wanted.text[start] {
			start += 1
		}
		for !was.fits(start, start) || !wanted.fits(start, start) {
			start -= 1
		}
		end := 0
		for end < len(was.text)-start && end < len(wanted.text)-start && was.text[len(was.text)-1-end] == wanted.text[len(wanted.text)-1-end] {
			end += 1
		}
		for !was.fits(len(was.text)-end, len(was.text)-end) || !wanted.fits(len(wanted.text)-end, len(wanted.text)-end) {
			end -= 1
		}
		step := where
		step.Op, step.Start, step.End = OpText, start, len(was.text)-end
		if step.Text = wanted.text[start : len(wanted.text)-end]; !step.Cell {
			step.Text = strings.ReplaceAll(step.Text, "\n", "\u2028")
		}
		if err := self.Do(&step); err != nil {
			return err
		}
	}
	if now, ok = shown(); !ok {
		return refused(RefusedGone)
	}
	isWritten := func(one Mark) bool { return isStyle(one.Kind) && one.Kind != MarkCode || one.Kind == MarkLink }
	for _, one := range now.loose().marks {
		if isWritten(one) && !slices.Contains(wanted.marks, one) {
			step := where
			step.Op, step.Kind, step.Start, step.End = OpStyle, one.Kind, one.Start, one.End
			if one.Kind == MarkLink {
				step.Op, step.Kind = OpLink, ""
			}
			if err := self.Do(&step); err != nil {
				return err
			}
		}
	}
	for _, one := range wanted.marks {
		if isWritten(one) && !slices.Contains(now.loose().marks, one) {
			step := where
			step.Op, step.Kind, step.Start, step.End, step.On = OpStyle, one.Kind, one.Start, one.End, true
			if one.Kind == MarkLink {
				step.Op, step.Kind, step.Text = OpLink, "", one.Target
			}
			if err := self.Do(&step); err != nil {
				return err
			}
		}
	}
	return nil
}

func (self *WordDocument) changeTableRow(id int64, was *lineRow, wanted *lineRow) error {
	if len(wanted.cells) == 0 || len(was.cells) == 0 {
		return refused(RefusedShape)
	}
	columns := len(wanted.cells[0])
	for _, cells := range wanted.cells {
		if len(cells) != columns {
			return refused(RefusedShape)
		}
	}
	held := make([][]styled, len(was.cells))
	for i, cells := range was.cells {
		held[i] = slices.Clone(cells)
	}
	keyOf := func(cells []styled) string { return fmt.Sprintf("%v", cells) }
	// columns first: they go in and out where the first line of the table differs
	for len(held[0]) != columns {
		isAdded := len(held[0]) < columns
		at := 0
		for at < min(len(held[0]), columns) && held[0][at].equal(wanted.cells[0][at]) {
			at += 1
		}
		if !isAdded {
			at = min(at, len(held[0])-1)
		}
		if err := self.Do(&Step{Op: OpTableColumn, Id: id, Column: at, On: isAdded}); err != nil {
			return err
		}
		for i := range held {
			if isAdded {
				held[i] = slices.Insert(held[i], at, styled{})
			} else {
				held[i] = slices.Delete(held[i], at, at+1)
			}
		}
	}
	for len(held) != len(wanted.cells) {
		isAdded := len(held) < len(wanted.cells)
		at := 0
		for at < min(len(held), len(wanted.cells)) && keyOf(held[at]) == keyOf(wanted.cells[at]) {
			at += 1
		}
		if !isAdded {
			at = min(at, len(held)-1)
		}
		if err := self.Do(&Step{Op: OpTableRow, Id: id, Row: at, On: isAdded}); err != nil {
			return err
		}
		if isAdded {
			held = slices.Insert(held, at, make([]styled, columns))
		} else {
			held = slices.Delete(held, at, at+1)
		}
	}
	for i, cells := range wanted.cells {
		for j, cell := range cells {
			if err := self.changeText(Step{Id: id, Cell: true, Row: i, Column: j}, held[i][j], cell); err != nil {
				return err
			}
		}
	}
	return nil
}
