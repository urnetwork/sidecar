package filedoc

// workbook_sheet.go -- one sheet of a workbook: its cells with the places where they stand in the sheet's XML, and the
// XML again with the rows that changed. A row without a change goes back as the bytes it was.

import (
	"bytes"
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type sheet struct {
	id   int
	name string
	// the sheet's line in the workbook, and its part
	relation string
	part     string
	isHidden bool
	// a chart that has a sheet to itself
	isChart bool

	data []byte
	// what stands before the names of its elements, "" or "x:"
	prefix string
	// the element with the rows, what is between its tags, and the value that says how far the sheet goes
	body      xmlSpan
	inner     xmlSpan
	dimension xmlSpan
	// a row or a cell doesn't say where it stands: it is the one after the one before
	isLoose bool
	isDirty bool

	rows         []*sheetRow
	cellCount    int
	formulaCount int
	// how far cells with a content go. Read with size
	filledRows, filledColumns int
	isSizeOld                 bool
	frozenRows, frozenColumns int
	// a column's width where it has none of its own, 0 for the usual one
	width   float64
	columns []sheetColumns
	merges  []gridArea
	// cells that one formula fills, and those of a pivot table
	arrays []gridArea
	pivots []gridArea
	tables []*sheetTable
	// it has a formula that can't be written for another place
	isFixed  bool
	isLocked bool
	kept     map[string]bool
}

// From first to last.
type sheetColumns struct {
	first, last int
	width       float64
	isHidden    bool
	style       int
}

// A table that a person made of a part of the sheet: its columns have names, which formulas use.
type sheetTable struct {
	part    string
	area    gridArea
	headers int
	totals  int
	names   []string
}

type sheetRow struct {
	index int
	// the row in the sheet's data, and where its first tag ends. 0 for a new one
	start, tagEnd, end int32
	// where the last of its cells ends there: what stands after it stays
	tail      int32
	style     int32
	isHidden  bool
	isChanged bool
	cells     []sheetCell
}

type sheetCell struct {
	// the cell in the sheet's data, 0 for a new one
	start, end int32
	column     int32
	style      int32
	// the place of its text among the shared ones, -1 for none
	shared int32
	// the bytes in the sheet's data are no longer what it holds
	isChanged bool
	// the result is from before a change
	isOld   bool
	value   cellValue
	formula *sheetFormula
}

type sheetFormula struct {
	text string
	// the number of the formula that several cells share, -1 for one of its own, and whether this cell has its text
	shared  int
	isFirst bool
	// it fills several cells, or is one that isn't worked out here
	isArray bool
	// the element in the sheet's data, for a cell whose result alone changed
	rawStart, rawEnd int
	// the tree, once it was read, and how much it is, names that weren't read too
	isRead     bool
	node       *formulaNode
	pieceCount int
}

const xmlHead = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\r\n"

// Reads the sheet's part.
func (self *sheet) read(data []byte, book *Workbook) error {
	self.data = data
	self.kept = map[string]bool{}
	scanner := newXmlScanner(data, book.limits.XmlDepth)
	for {
		token, ok := scanner.next()
		if !ok {
			break
		}
		if token.kind != xmlOpen && token.kind != xmlEmpty {
			continue
		}
		tag := data[token.start:token.end]
		switch string(token.name) {
		case "sheetData":
			if self.body.end > 0 {
				return errXml
			}
			if len(token.prefix) > 0 {
				self.prefix = string(token.prefix) + ":"
			}
			self.body = xmlSpan{start: token.start, end: token.end}
			if token.kind == xmlEmpty {
				continue
			}
			end, err := self.readRows(scanner, book)
			if err != nil {
				return err
			}
			self.inner = xmlSpan{start: token.end, end: end.start}
			self.body.end = end.end
		case "dimension":
			if span, ok := xmlAttributeSpan(tag, "ref"); ok {
				self.dimension = xmlSpan{start: token.start + span.start, end: token.start + span.end}
			}
		case "sheetFormatPr":
			self.width, _ = strconv.ParseFloat(xmlAttribute(tag, "defaultColWidth"), 64)
		case "col":
			width, _ := strconv.ParseFloat(xmlAttribute(tag, "width"), 64)
			hidden := xmlAttribute(tag, "hidden")
			span := sheetColumns{first: xmlNumber(tag, "min", 0) - 1, last: xmlNumber(tag, "max", 0) - 1, width: width, isHidden: hidden != "" && xmlIsOn(hidden), style: xmlNumber(tag, "style", 0)}
			if span.first >= 0 && span.first <= span.last {
				self.columns = append(self.columns, span)
			}
		case "pane":
			if state := xmlAttribute(tag, "state"); state == "frozen" || state == "frozenSplit" {
				self.frozenRows, self.frozenColumns = min(max(xmlNumber(tag, "ySplit", 0), 0), 1000), min(max(xmlNumber(tag, "xSplit", 0), 0), 100)
			}
		case "mergeCell":
			if area, ok := areaOf(xmlAttribute(tag, "ref")); ok && area.rowCount()*area.columnCount() > 1 {
				self.merges = append(self.merges, area)
			}
			if len(self.merges) > book.limits.CellCount {
				return openError(ReadOnlyTooLarge)
			}
		case "sheetProtection":
			value := xmlAttribute(tag, "sheet")
			self.isLocked = value != "" && xmlIsOn(value)
		case "conditionalFormatting":
			self.kept[KeptConditional] = true
		case "dataValidation":
			self.kept[KeptValidation] = true
		}
	}
	if scanner.err != nil {
		return scanner.err
	}
	if self.body.end == 0 {
		return errXml
	}
	self.isSizeOld = true
	return nil
}

// "A1" or "A1:B2", and whole columns and rows, "A:B" and "2:3".
func areaOf(text string) (gridArea, bool) {
	from, to, isRange := strings.Cut(text, ":")
	if !isRange {
		to = from
	}
	first, size := lexCell(from)
	last, lastSize := lexCell(to)
	if size == 0 || size != len(from) || lastSize != len(to) || (first.row < 0) != (last.row < 0) || (first.column < 0) != (last.column < 0) || !isRange && (first.row < 0 || first.column < 0) {
		return gridArea{}, false
	}
	area := gridArea{row: min(first.row, last.row), column: min(first.column, last.column), lastRow: max(first.row, last.row), lastColumn: max(first.column, last.column)}
	if area.row < 0 {
		area.row, area.lastRow = 0, gridRowMost-1
	}
	if area.column < 0 {
		area.column, area.lastColumn = 0, gridColumnMost-1
	}
	return area, true
}

func (self *gridArea) String() string {
	if self.row == self.lastRow && self.column == self.lastColumn {
		return CellName(self.row, self.column)
	}
	if self.column == 0 && self.lastColumn == gridColumnMost-1 {
		return formatInt(self.row+1) + ":" + formatInt(self.lastRow+1)
	}
	if self.row == 0 && self.lastRow == gridRowMost-1 {
		return ColumnName(self.column) + ":" + ColumnName(self.lastColumn)
	}
	return CellName(self.row, self.column) + ":" + CellName(self.lastRow, self.lastColumn)
}

// Whether the two have a cell in common.
func (self *gridArea) meets(other gridArea) bool {
	return self.row <= other.lastRow && other.row <= self.lastRow && self.column <= other.lastColumn && other.column <= self.lastColumn
}

type sharedFormula struct {
	text        string
	row, column int
}

// The rows, up to the tag that closes them.
func (self *sheet) readRows(scanner *xmlScanner, book *Workbook) (xmlToken, error) {
	data := self.data
	shared := map[int]sharedFormula{}
	next := 0
	for {
		token, ok := scanner.next()
		if !ok {
			return token, errXml
		}
		if token.kind == xmlClose {
			return token, nil
		}
		if token.kind != xmlOpen && token.kind != xmlEmpty {
			continue
		}
		if string(token.name) != "row" {
			if token.kind == xmlOpen {
				if _, ok := scanner.skip(); !ok {
					return token, errXml
				}
			}
			continue
		}
		tag := data[token.start:token.end]
		index := xmlNumber(tag, "r", 0) - 1
		if index < 0 {
			index = next
			self.isLoose = true
		}
		if index < next || index >= gridRowMost {
			return token, errXml
		}
		next = index + 1
		hidden := xmlAttribute(tag, "hidden")
		row := &sheetRow{index: index, start: int32(token.start), tagEnd: int32(token.end), end: int32(token.end), tail: int32(token.end), isHidden: hidden != "" && xmlIsOn(hidden), style: int32(xmlNumber(tag, "s", 0))}
		self.rows = append(self.rows, row)
		if len(self.rows) > 3*book.limits.CellCount {
			return token, openError(ReadOnlyTooLarge)
		}
		if token.kind == xmlEmpty {
			continue
		}
		nextColumn := 0
		for {
			token, ok := scanner.next()
			if !ok {
				return token, errXml
			}
			if token.kind == xmlClose {
				row.end = int32(token.end)
				break
			}
			if token.kind != xmlOpen && token.kind != xmlEmpty {
				continue
			}
			if string(token.name) != "c" {
				if token.kind == xmlOpen {
					if _, ok := scanner.skip(); !ok {
						return token, errXml
					}
				}
				continue
			}
			cell, err := self.readCell(scanner, token, index, nextColumn, book, shared)
			if err != nil {
				return token, err
			}
			// one text or formula of the file can stand in all of its cells
			book.cellByteCount += int64(len(cell.value.text))
			if cell.formula != nil {
				book.cellByteCount += int64(len(cell.formula.text))
			}
			if book.cellByteCount > book.limits.TotalByteCount {
				return token, openError(ReadOnlyTooLarge)
			}
			nextColumn = int(cell.column) + 1
			row.cells = append(row.cells, cell)
			row.tail = cell.end
			self.cellCount += 1
			if self.cellCount > 3*book.limits.CellCount {
				return token, openError(ReadOnlyTooLarge)
			}
		}
		row.cells = slices.Clip(row.cells)
	}
}

func (self *sheet) readCell(scanner *xmlScanner, opening xmlToken, row int, next int, book *Workbook, shared map[int]sharedFormula) (sheetCell, error) {
	data := self.data
	tag := data[opening.start:opening.end]
	cell := sheetCell{start: int32(opening.start), end: int32(opening.end), column: int32(next), shared: -1}
	kind := ""
	hasName := false
	for at := 0; ; {
		name, value, after, ok := xmlNextAttribute(tag, at)
		if !ok {
			break
		}
		at = after - 1
		switch string(name) {
		case "r":
			cellRow, column, ok := cellPlace(string(tag[value.start:value.end]))
			if !ok || cellRow != row || column < next {
				return cell, errXml
			}
			cell.column = int32(column)
			hasName = true
		case "s":
			style, _ := strconv.Atoi(string(tag[value.start:value.end]))
			cell.style = int32(max(style, 0))
		case "t":
			switch string(tag[value.start:value.end]) {
			case "s":
				kind = "s"
			case "n":
			default:
				kind = string(tag[value.start:value.end])
			}
		}
	}
	if !hasName {
		self.isLoose = true
		if next >= gridColumnMost {
			return cell, errXml
		}
	}
	if opening.kind == xmlEmpty {
		return cell, nil
	}
	hasText := false
	text := strings.Builder{}
	value := ""
	for {
		token, ok := scanner.next()
		if !ok {
			return cell, errXml
		}
		if token.kind == xmlClose {
			cell.end = int32(token.end)
			break
		}
		if token.kind != xmlOpen && token.kind != xmlEmpty {
			continue
		}
		switch string(token.name) {
		case "v":
			if token.kind == xmlOpen {
				closing, ok := scanner.skip()
				if !ok {
					return cell, errXml
				}
				value, hasText = xmlPlain(data[token.end:closing.start]), true
			}
		case "f":
			end := token
			if token.kind == xmlOpen {
				if end, ok = scanner.skip(); !ok {
					return cell, errXml
				}
			}
			self.readFormula(&cell, token, end, row, shared)
			self.formulaCount += 1
		case "is":
			if token.kind == xmlOpen {
				closing, ok := scanner.skip()
				if !ok {
					return cell, errXml
				}
				node, err := xmlTree(data, token.end, closing.start, book.limits.XmlDepth)
				if err != nil {
					return cell, err
				}
				inlineText(node, data, &text)
				value, hasText = officeText(text.String()), true
			}
		default:
			if token.kind == xmlOpen {
				if _, ok := scanner.skip(); !ok {
					return cell, errXml
				}
			}
		}
	}
	if !hasText {
		return cell, nil
	}
	switch kind {
	case "s":
		at, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil || at < 0 || at >= len(book.shared) {
			return cell, errXml
		}
		cell.shared = int32(at)
		cell.value = textValue(book.shared[at])
	case "":
		if number, err := strconv.ParseFloat(strings.TrimSpace(value), 64); err == nil {
			cell.value = numberValue(number)
		} else if strings.TrimSpace(value) != "" {
			cell.value = textValue(value)
		}
	case "b":
		cell.value = boolValue(xmlIsOn(strings.TrimSpace(value)))
	case "e":
		cell.value = errorValue(value)
	case "d":
		cell.value = textValue(value)
		for _, layout := range []string{"2006-01-02T15:04:05.999999999Z07:00", "2006-01-02T15:04:05.999999999", "2006-01-02T15:04", "2006-01-02"} {
			if date, err := time.Parse(layout, value); err == nil {
				cell.value = numberValue(serialOf(date, book.is1904))
				break
			}
		}
	default:
		cell.value = textValue(officeText(value))
	}
	if cell.value.kind == valueText && cell.value.text == "" && cell.formula == nil {
		cell.value = cellValue{}
	}
	return cell, nil
}

// The texts of an inline text without how they are spoken.
func inlineText(node *xmlNode, data []byte, text *strings.Builder) {
	for _, one := range node.children {
		switch {
		case one.name == "t":
			text.WriteString(one.text(data))
		case one.name != "rPh" && !one.isText:
			inlineText(one, data, text)
		}
	}
}

func (self *sheet) readFormula(cell *sheetCell, token xmlToken, closing xmlToken, row int, shared map[int]sharedFormula) {
	tag := self.data[token.start:token.end]
	formula := &sheetFormula{shared: -1, rawStart: token.start, rawEnd: closing.end}
	cell.formula = formula
	if token.kind == xmlOpen {
		formula.text = xmlPlain(self.data[token.end:closing.start])
	}
	switch xmlAttribute(tag, "t") {
	case "shared":
		id := xmlNumber(tag, "si", -1)
		if id < 0 {
			break
		}
		formula.shared = id
		if formula.text != "" {
			formula.isFirst = true
			shared[id] = sharedFormula{text: formula.text, row: row, column: int(cell.column)}
			break
		}
		if first, ok := shared[id]; ok {
			if text, ok := movedFormula(first.text, row-first.row, int(cell.column)-first.column); ok {
				formula.text = text
				break
			}
			formula.text = first.text
		}
		formula.isArray, self.isFixed = true, true
	case "array":
		formula.isArray = true
		if area, ok := areaOf(xmlAttribute(tag, "ref")); ok && area.rowCount()*area.columnCount() > 1 {
			self.arrays = append(self.arrays, area)
		}
	case "dataTable":
		formula.isArray, self.isFixed = true, true
		if area, ok := areaOf(xmlAttribute(tag, "ref")); ok {
			self.arrays = append(self.arrays, area)
		}
	}
}

// What other parts say of the sheet: its tables and pivot tables.
func (self *sheet) readRelations(pack *officePackage) error {
	relations, err := pack.relations(self.part)
	if err != nil {
		return err
	}
	self.tables, self.pivots = nil, nil
	for _, one := range relations {
		if one.isExternal || one.kind != "table" && one.kind != "pivotTable" {
			continue
		}
		data, err := pack.part(one.target)
		if err != nil {
			return err
		}
		scanner := newXmlScanner(data, pack.limits.XmlDepth)
		var table *sheetTable
		for {
			token, ok := scanner.next()
			if !ok {
				break
			}
			if token.kind != xmlOpen && token.kind != xmlEmpty {
				continue
			}
			tag := data[token.start:token.end]
			switch string(token.name) {
			case "location":
				if area, ok := areaOf(xmlAttribute(tag, "ref")); ok && one.kind == "pivotTable" {
					self.pivots = append(self.pivots, area)
				}
			case "table":
				if area, ok := areaOf(xmlAttribute(tag, "ref")); ok && one.kind == "table" && table == nil {
					table = &sheetTable{part: one.target, area: area, headers: max(xmlNumber(tag, "headerRowCount", 1), 0), totals: max(xmlNumber(tag, "totalsRowCount", 0), 0)}
				}
			case "tableColumn":
				if table != nil {
					table.names = append(table.names, officeText(xmlAttribute(tag, "name")))
				}
			}
		}
		if scanner.err != nil {
			return scanner.err
		}
		if table != nil {
			self.tables = append(self.tables, table)
		}
	}
	// a map's order isn't the same twice
	slices.SortFunc(self.tables, func(a *sheetTable, b *sheetTable) int { return cmp.Compare(a.part, b.part) })
	return nil
}

func (self *sheet) eachCell(use func(row *sheetRow, cell *sheetCell)) {
	for _, row := range self.rows {
		for i := range row.cells {
			use(row, &row.cells[i])
		}
	}
}

// Where the row stands among those that the sheet has, or would stand.
func (self *sheet) rowPlace(row int) (int, bool) {
	return slices.BinarySearchFunc(self.rows, row, func(one *sheetRow, row int) int { return one.index - row })
}

func (self *sheetRow) cellPlace(column int) (int, bool) {
	return slices.BinarySearchFunc(self.cells, column, func(one sheetCell, column int) int { return int(one.column) - column })
}

// The row, made where there is none.
func (self *sheet) rowAt(row int) *sheetRow {
	at, ok := self.rowPlace(row)
	if !ok {
		self.rows = slices.Insert(self.rows, at, &sheetRow{index: row, isChanged: true})
	}
	return self.rows[at]
}

// The cell, nil for none.
func (self *sheet) cell(row int, column int) *sheetCell {
	if at, ok := self.rowPlace(row); ok {
		if place, ok := self.rows[at].cellPlace(column); ok {
			return &self.rows[at].cells[place]
		}
	}
	return nil
}

func (self *sheet) isRowHidden(row int) bool {
	at, ok := self.rowPlace(row)
	return ok && self.rows[at].isHidden
}

// The form that a new cell there gets: its row's, else its column's.
func (self *sheet) styleAt(row int, column int) int {
	if at, ok := self.rowPlace(row); ok && self.rows[at].style > 0 {
		return int(self.rows[at].style)
	}
	for _, span := range self.columns {
		if span.first <= column && column <= span.last {
			return span.style
		}
	}
	return 0
}

// Puts a cell in its place, or takes the one there away for one without a place in the data, a content or a form.
func (self *sheet) put(row int, cell sheetCell) {
	line := self.rowAt(row)
	at, ok := line.cellPlace(int(cell.column))
	isFilled := cell.value.kind != valueEmpty || cell.formula != nil
	if ok {
		line.cells[at] = cell
	} else {
		line.cells = slices.Insert(line.cells, at, cell)
		self.cellCount += 1
	}
	line.isChanged, self.isDirty = true, true
	if isFilled && !self.isSizeOld {
		self.filledRows, self.filledColumns = max(self.filledRows, row+1), max(self.filledColumns, int(cell.column)+1)
	} else if !isFilled {
		self.isSizeOld = true
	}
}

// Puts a cell in its place and gives the way back.
func (self *sheet) set(row int, cell sheetCell) func() {
	column := int(cell.column)
	if held := self.cell(row, column); held != nil {
		before := *held
		self.put(row, cell)
		return func() { self.put(row, before) }
	}
	self.put(row, cell)
	return func() {
		line := self.rowAt(row)
		if at, ok := line.cellPlace(column); ok {
			line.cells = slices.Delete(line.cells, at, at+1)
			self.cellCount -= 1
			self.isSizeOld = true
		}
	}
}

// How many rows and columns have something in them.
func (self *sheet) size() (int, int) {
	if self.isSizeOld {
		self.isSizeOld = false
		self.filledRows, self.filledColumns = 0, 0
		self.eachCell(func(row *sheetRow, cell *sheetCell) {
			if cell.value.kind != valueEmpty || cell.formula != nil {
				self.filledRows, self.filledColumns = max(self.filledRows, row.index+1), max(self.filledColumns, int(cell.column)+1)
			}
		})
		for _, area := range self.merges {
			if area.row < self.filledRows && area.column < self.filledColumns {
				self.filledRows, self.filledColumns = max(self.filledRows, area.lastRow+1), max(self.filledColumns, area.lastColumn+1)
			}
		}
	}
	return self.filledRows, self.filledColumns
}

// The sheet's XML. isApart gives each cell of a shared formula its own, so that cells can go elsewhere.
func (self *sheet) written(isApart bool) []byte {
	rows, columns := self.size()
	data := self.data
	out := bytes.Buffer{}
	out.Grow(len(data) + len(data)/16)
	at := 0
	if self.dimension.end > 0 && self.dimension.end < self.body.start {
		area, ok := areaOf(string(data[self.dimension.start:self.dimension.end]))
		if ok && rows > 0 && (area.lastRow < rows-1 || area.lastColumn < columns-1) {
			area.lastRow, area.lastColumn = max(area.lastRow, rows-1), max(area.lastColumn, columns-1)
			out.Write(data[:self.dimension.start])
			out.WriteString(area.String())
			at = self.dimension.end
		}
	}
	isNew := self.inner.end == 0
	place := self.inner.start
	if isNew {
		out.Write(data[at:self.body.start])
		out.WriteString("<" + self.prefix + "sheetData>")
		at, place = self.body.end, self.body.end
	}
	for _, row := range self.rows {
		isApartHere := isApart && slices.ContainsFunc(row.cells, func(cell sheetCell) bool { return cell.formula != nil && cell.formula.shared >= 0 })
		if !row.isChanged && !self.isLoose && !isApartHere {
			place = int(row.end)
			continue
		}
		if row.end == 0 && len(row.cells) == 0 {
			continue
		}
		if !isNew {
			if row.end > 0 {
				place = int(row.start)
			}
			out.Write(data[at:place])
			at = place
		}
		self.writeRow(&out, row, isApart)
		if row.end > 0 {
			at, place = int(row.end), int(row.end)
		}
	}
	if isNew {
		out.WriteString("</" + self.prefix + "sheetData>")
	}
	out.Write(data[at:])
	return out.Bytes()
}

func (self *sheet) writeRow(out *bytes.Buffer, row *sheetRow, isApart bool) {
	data := self.data
	number := formatInt(row.index + 1)
	if row.end == 0 {
		out.WriteString("<" + self.prefix + `row r="` + number + `">`)
	} else {
		tag := xmlWithoutAttribute(xmlWithAttribute(data[row.start:row.tagEnd], "r", number), "spans")
		if bytes.HasSuffix(tag, []byte("/>")) {
			tag = append(bytes.TrimRight(slices.Clone(tag[:len(tag)-2]), " \t\r\n"), '>')
		}
		out.Write(tag)
	}
	for i := range row.cells {
		cell := &row.cells[i]
		name := CellName(row.index, int(cell.column))
		if cell.end > 0 && !cell.isChanged && (!isApart || cell.formula == nil || cell.formula.shared < 0) {
			if self.isLoose {
				tagEnd := int(cell.start) + bytes.IndexByte(data[cell.start:], '>') + 1
				out.Write(xmlWithAttribute(data[cell.start:tagEnd], "r", name))
				out.Write(data[tagEnd:cell.end])
			} else {
				out.Write(data[cell.start:cell.end])
			}
			continue
		}
		self.writeCell(out, cell, name, isApart)
	}
	if row.end > row.tagEnd {
		out.Write(data[row.tail : int(row.tail)+bytes.LastIndex(data[row.tail:row.end], []byte("</"))])
	}
	out.WriteString("</" + self.prefix + "row>")
}

func (self *sheet) writeCell(out *bytes.Buffer, cell *sheetCell, name string, isApart bool) {
	data := self.data
	prefix := self.prefix
	if cell.value.kind == valueEmpty && cell.formula == nil && cell.style == 0 && cell.end == 0 {
		return
	}
	out.WriteString("<" + prefix + `c r="` + name + `"`)
	if cell.style > 0 {
		out.WriteString(` s="` + formatInt(int(cell.style)) + `"`)
	}
	kind := ""
	switch cell.value.kind {
	case valueText:
		kind = "inlineStr"
		if cell.formula != nil {
			kind = "str"
		}
	case valueBool:
		kind = "b"
	case valueError:
		kind = "e"
	}
	if kind != "" {
		out.WriteString(` t="` + kind + `"`)
	}
	isRaw := cell.formula != nil && cell.formula.rawEnd > 0 && !(isApart && cell.formula.shared >= 0)
	if cell.formula != nil && cell.end > 0 {
		// what says that a formula fills the cells around it
		tag := data[cell.start : int(cell.start)+bytes.IndexByte(data[cell.start:], '>')+1]
		for _, one := range []string{"cm", "vm"} {
			if held := xmlAttribute(tag, one); held != "" {
				out.WriteString(" " + one + `="` + xmlEscape(held) + `"`)
			}
		}
	}
	if cell.value.kind == valueEmpty && cell.formula == nil {
		out.WriteString("/>")
		return
	}
	out.WriteString(">")
	switch {
	case isRaw:
		out.Write(data[cell.formula.rawStart:cell.formula.rawEnd])
	case cell.formula != nil:
		out.WriteString("<" + prefix + "f>" + xmlEscape(cell.formula.text) + "</" + prefix + "f>")
	}
	switch cell.value.kind {
	case valueText:
		if cell.formula == nil {
			out.WriteString("<" + prefix + "is><" + prefix + `t xml:space="preserve">` + officeEscape(cell.value.text) + "</" + prefix + "t></" + prefix + "is>")
		} else {
			out.WriteString("<" + prefix + "v>" + officeEscape(cell.value.text) + "</" + prefix + "v>")
		}
	case valueNumber:
		out.WriteString("<" + prefix + "v>" + exactText(cell.value.number) + "</" + prefix + "v>")
	case valueBool:
		out.WriteString("<" + prefix + "v>" + formatInt(int(cell.value.number)) + "</" + prefix + "v>")
	case valueError:
		out.WriteString("<" + prefix + "v>" + xmlEscape(cell.value.text) + "</" + prefix + "v>")
	}
	out.WriteString("</" + prefix + "c>")
}
