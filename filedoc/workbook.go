package filedoc

// workbook.go -- a workbook (XLSX) that is open for changes: its sheets, its texts and its forms, and what a person does in
// its cells. How a sheet is read and written is in workbook_sheet.go, rows and columns that are put in or taken out in
// workbook_shift.go, and what follows from a change in workbook_calculate.go.
//
// Charts, pivot tables, conditional forms, checks of values, drawings, comments and macros aren't shown and stay in the
// file. A macro is never read, and an address in the file never opened.

import (
	"bytes"
	"slices"
	"strings"
	"time"
)

// One sheet, for a list of them.
type SheetName struct {
	Id   int
	Name string
}

type Workbook struct {
	stepLog
	original []byte
	pack     *officePackage
	// the workbook's own part
	main   string
	is1904 bool
	// every sheet of the file, in its order; one that is hidden or a chart isn't listed
	sheets      []*sheet
	nextSheetId int
	isLocked    bool
	// the texts that cells share, and where each stands in its part
	sharedPart  string
	shared      []string
	sharedSpans []xmlSpan
	styles      *workbookStyles
	// formulas by their names, in capitals. One that belongs to a sheet has a tree that isn't calculated
	names map[string]string
	graph *formulaGraph
	// the work of a calculation ran out: no result is known to be the current one
	isLost bool
	// how many pieces the trees of the graph have. Past formulaPieceCount for each formula that a file may have, the rest
	// isn't read, and isCut says so for good
	pieceCount int
	isCut      bool
	// the bytes of all cells' texts and formulas, each as often as cells have it
	cellByteCount int64
	// a calculation read a result that is from before a change
	isOldRead bool
	kept      []string
	now       func() time.Time
}

// The forms of cells: one style is a line of them.
type workbookStyles struct {
	part    string
	formats map[int]string
	fonts   []workbookFont
	styles  []workbookStyle
}

type workbookFont struct{ isBold, isItalic bool }

type workbookStyle struct {
	formatId   int
	fontId     int
	align      string
	isUnlocked bool
}

func OpenWorkbook(content []byte, limits *Limits) (File, error) {
	pack, err := openOffice(content, limits)
	if err != nil {
		return nil, err
	}
	book := &Workbook{stepLog: stepLog{limits: limits}, original: content, pack: pack, names: map[string]string{}, now: time.Now}
	if err := book.read(); err != nil {
		return nil, openErrorOf(err)
	}
	return book, nil
}

func (self *Workbook) read() error {
	main, err := self.pack.mainPart()
	if err != nil {
		return err
	}
	self.main = main
	relations, err := self.pack.relations(main)
	if err != nil {
		return err
	}
	kept := map[string]bool{}
	for _, one := range self.pack.keptIds() {
		kept[one] = true
	}
	for _, one := range relations {
		if one.isExternal {
			continue
		}
		switch one.kind {
		case "sharedStrings":
			self.sharedPart = one.target
		case "styles":
			self.styles = &workbookStyles{part: one.target}
		}
	}
	if err := self.readShared(); err != nil {
		return err
	}
	if self.styles == nil {
		self.styles = &workbookStyles{}
	}
	if err := self.styles.read(self.pack); err != nil {
		return err
	}
	data, err := self.pack.part(main)
	if err != nil {
		return err
	}
	scanner := newXmlScanner(data, self.limits.XmlDepth)
	cells, formulas := 0, 0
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
		case "workbookPr":
			value := xmlAttribute(tag, "date1904")
			self.is1904 = value != "" && xmlIsOn(value)
		case "workbookProtection":
			value := xmlAttribute(tag, "lockStructure")
			self.isLocked = value != "" && xmlIsOn(value)
		case "sheet":
			relation := relations[xmlAttribute(tag, "id")]
			self.nextSheetId += 1
			one := &sheet{id: self.nextSheetId, name: xmlAttribute(tag, "name"), relation: xmlAttribute(tag, "id"), isHidden: xmlAttribute(tag, "state") == "hidden" || xmlAttribute(tag, "state") == "veryHidden"}
			if relation == nil || relation.kind != "worksheet" || relation.isExternal {
				one.isChart = true
				self.sheets = append(self.sheets, one)
				continue
			}
			one.part = relation.target
			sheetData, err := self.pack.part(one.part)
			if err != nil {
				return err
			}
			if sheetData == nil {
				return errXml
			}
			if err := one.read(sheetData, self); err != nil {
				return err
			}
			if err := one.readRelations(self.pack); err != nil {
				return err
			}
			for id := range one.kept {
				kept[id] = true
			}
			cells += one.cellCount
			formulas += one.formulaCount
			if cells > 3*self.limits.CellCount || formulas > self.limits.FormulaCount {
				return openError(ReadOnlyTooLarge)
			}
			self.sheets = append(self.sheets, one)
		}
	}
	if scanner.err != nil {
		return scanner.err
	}
	if len(self.Sheets()) == 0 {
		return errXml
	}
	if err := self.readNames(); err != nil {
		return err
	}
	for id := range kept {
		self.kept = append(self.kept, id)
	}
	slices.Sort(self.kept)
	// a file whose program left the results out
	missing := []cellKey{}
	for _, one := range self.sheets {
		one.eachCell(func(row *sheetRow, cell *sheetCell) {
			if cell.formula != nil && cell.value.kind == valueEmpty {
				missing = append(missing, keyOf(one.id, row.index, int(cell.column)))
			}
		})
	}
	if len(missing) > 0 {
		self.calculate(missing, true, false)
	}
	return nil
}

// Reads what the workbook's names stand for.
func (self *Workbook) readNames() error {
	data, err := self.pack.part(self.main)
	if err != nil {
		return err
	}
	self.names = map[string]string{}
	scanner := newXmlScanner(data, self.limits.XmlDepth)
	for {
		token, ok := scanner.next()
		if !ok {
			return scanner.err
		}
		if token.kind != xmlOpen || string(token.name) != "definedName" {
			continue
		}
		end := bytes.IndexByte(data[token.end:], '<')
		if end < 0 {
			return errXml
		}
		tag := data[token.start:token.end]
		name := strings.ToUpper(xmlAttribute(tag, "name"))
		if xmlAttribute(tag, "localSheetId") == "" {
			self.names[name] = xmlPlain(data[token.end : token.end+end])
		} else if _, ok := self.names[name]; !ok {
			// which one is meant depends on the sheet
			self.names[name] = "[]"
		}
	}
}

func (self *Workbook) readShared() error {
	if self.sharedPart == "" {
		return nil
	}
	data, err := self.pack.part(self.sharedPart)
	if err != nil || data == nil {
		return err
	}
	scanner := newXmlScanner(data, self.limits.XmlDepth)
	text := strings.Builder{}
	start, isText, phonetic := 0, false, 0
	for {
		token, ok := scanner.next()
		if !ok {
			return scanner.err
		}
		switch name := string(token.name); {
		case token.kind == xmlOpen && name == "si":
			start = token.start
			text.Reset()
		case token.kind == xmlEmpty && name == "si", token.kind == xmlClose && name == "si":
			if token.kind == xmlEmpty {
				start = token.start
				text.Reset()
			}
			if len(self.shared) >= 6*self.limits.CellCount {
				return openError(ReadOnlyTooLarge)
			}
			self.shared = append(self.shared, text.String())
			self.sharedSpans = append(self.sharedSpans, xmlSpan{start: start, end: token.end})
		case name == "rPh" && token.kind == xmlOpen:
			// how a name is spoken
			phonetic += 1
		case name == "rPh" && token.kind == xmlClose:
			phonetic -= 1
		case name == "t":
			isText = token.kind == xmlOpen
		case token.kind == xmlText && isText && phonetic == 0:
			text.WriteString(officeText(xmlPlain(data[token.start:token.end])))
		case token.kind == xmlCdata && isText && phonetic == 0:
			text.WriteString(string(data[token.start+len("<![CDATA[") : token.end-len("]]>")]))
		}
	}
}

// _x000D_ and its like stand for letters that XML can't hold.
func officeText(text string) string {
	if !strings.Contains(text, "_x") {
		return strings.ReplaceAll(text, "\r\n", "\n")
	}
	out := strings.Builder{}
	for i := 0; i < len(text); {
		if i+7 <= len(text) && text[i:i+2] == "_x" && text[i+6] == '_' {
			if r, size := xmlEntity([]byte("&#x" + text[i+2:i+6] + ";")); size > 0 {
				if r != '\r' {
					out.WriteRune(r)
				}
				i += 7
				continue
			}
		}
		out.WriteByte(text[i])
		i += 1
	}
	return out.String()
}

// A text as a cell's XML holds it: _x0041_ that a person typed stays that.
func officeEscape(text string) string {
	if strings.Contains(text, "_x") {
		out := strings.Builder{}
		for i := 0; i < len(text); i += 1 {
			if i+7 <= len(text) && text[i:i+2] == "_x" && text[i+6] == '_' {
				out.WriteString("_x005F")
			}
			out.WriteByte(text[i])
		}
		text = out.String()
	}
	return xmlEscape(text)
}

func (self *workbookStyles) read(pack *officePackage) error {
	self.formats, self.fonts, self.styles = map[int]string{}, nil, nil
	if self.part == "" {
		return nil
	}
	data, err := pack.part(self.part)
	if err != nil || data == nil {
		return err
	}
	scanner := newXmlScanner(data, pack.limits.XmlDepth)
	at := []string{}
	for {
		token, ok := scanner.next()
		if !ok {
			return scanner.err
		}
		if token.kind == xmlClose {
			at = at[:len(at)-1]
			continue
		}
		if token.kind != xmlOpen && token.kind != xmlEmpty {
			continue
		}
		name, tag := string(token.name), data[token.start:token.end]
		inside := ""
		if len(at) > 1 {
			inside = at[1]
		}
		switch {
		case inside == "numFmts" && name == "numFmt":
			if format := xmlAttribute(tag, "formatCode"); len(format) <= formatByteCount {
				self.formats[xmlNumber(tag, "numFmtId", 0)] = format
			}
		case inside == "fonts" && name == "font":
			self.fonts = append(self.fonts, workbookFont{})
		case inside == "fonts" && len(self.fonts) > 0 && (name == "b" || name == "i"):
			last := &self.fonts[len(self.fonts)-1]
			if name == "b" {
				last.isBold = xmlIsOn(xmlAttribute(tag, "val"))
			} else {
				last.isItalic = xmlIsOn(xmlAttribute(tag, "val"))
			}
		case inside == "cellXfs" && name == "xf":
			self.styles = append(self.styles, workbookStyle{formatId: xmlNumber(tag, "numFmtId", 0), fontId: xmlNumber(tag, "fontId", 0)})
		case inside == "cellXfs" && len(self.styles) > 0 && name == "alignment":
			if align := xmlAttribute(tag, "horizontal"); align == "center" || align == "right" || align == "left" {
				self.styles[len(self.styles)-1].align = align
			}
		case inside == "cellXfs" && len(self.styles) > 0 && name == "protection":
			value := xmlAttribute(tag, "locked")
			self.styles[len(self.styles)-1].isUnlocked = value != "" && !xmlIsOn(value)
		}
		if token.kind == xmlOpen {
			at = append(at, name)
		}
	}
}

func (self *workbookStyles) style(id int) workbookStyle {
	if id < 0 || id >= len(self.styles) {
		return workbookStyle{}
	}
	return self.styles[id]
}

func (self *workbookStyles) format(style int) string {
	id := self.style(style).formatId
	if format, ok := self.formats[id]; ok {
		return format
	}
	return builtInFormats[id]
}

func (self *workbookStyles) font(style int) workbookFont {
	if id := self.style(style).fontId; id >= 0 && id < len(self.fonts) {
		return self.fonts[id]
	}
	return workbookFont{}
}

// The style that is like style but for its form of numbers, made where there is none.
func (self *Workbook) styleWith(style int, formatId int, undos *[]func()) int {
	styles := self.styles
	if styles.part == "" || len(styles.styles) == 0 {
		return style
	}
	wanted := styles.style(style)
	wanted.formatId = formatId
	data, err := self.pack.part(styles.part)
	if err != nil {
		return style
	}
	// the lines of the part, to copy the whole of the one that is changed
	scanner := newXmlScanner(data, self.limits.XmlDepth)
	spans, end := []xmlSpan{}, 0
	list := xmlSpan{}
	isInside := false
	for {
		token, ok := scanner.next()
		if !ok {
			break
		}
		name := string(token.name)
		if name == "cellXfs" {
			if token.kind == xmlOpen {
				isInside, list = true, xmlSpan{start: token.start, end: token.end}
			} else if token.kind == xmlClose {
				end = token.start
				break
			}
		}
		if isInside && name == "xf" && (token.kind == xmlOpen || token.kind == xmlEmpty) {
			one := xmlSpan{start: token.start, end: token.end}
			if token.kind == xmlOpen {
				closing, ok := scanner.skip()
				if !ok {
					return style
				}
				one.end = closing.end
			}
			spans = append(spans, one)
		}
	}
	if end == 0 || style >= len(spans) || len(spans) != len(styles.styles) || len(spans) >= 60000 {
		return style
	}
	line := string(changedStyle(data[spans[style].start:spans[style].end], formatId))
	for i, one := range spans {
		if string(data[one.start:one.end]) == line {
			return i
		}
	}
	tag := xmlWithAttribute(data[list.start:list.end], "count", formatInt(len(spans)+1))
	changed := applySplices(data, []splice{{start: list.start, end: list.end, text: string(tag)}, {start: end, end: end, text: line}})
	*undos = append(*undos, self.pack.set(styles.part, changed))
	before := styles.styles
	styles.styles = append(slices.Clone(before), wanted)
	*undos = append(*undos, func() { styles.styles = before })
	return len(before)
}

func changedStyle(line []byte, formatId int) []byte {
	end := bytes.IndexByte(line, '>') + 1
	tag := xmlWithAttribute(xmlWithAttribute(line[:end], "numFmtId", formatInt(formatId)), "applyNumberFormat", "1")
	return append(slices.Clone(tag), line[end:]...)
}

func (self *Workbook) Kind() Kind        { return KindWorkbook }
func (self *Workbook) KeptIds() []string { return self.kept }
func (self *Workbook) Redo() bool        { return self.redo(self.Do) }

// The sheets that a person sees, in their order.
func (self *Workbook) Sheets() []SheetName {
	names := []SheetName{}
	for _, one := range self.sheets {
		if !one.isHidden && !one.isChart {
			names = append(names, SheetName{Id: one.id, Name: one.name})
		}
	}
	return names
}

func (self *Workbook) sheet(id int) *sheet {
	for _, one := range self.sheets {
		if one.id == id && !one.isChart {
			return one
		}
	}
	return nil
}

// Whether sheets can be added, named and taken out.
func (self *Workbook) CanChangeSheets() bool { return !self.isLocked }

func (self *Workbook) Do(step *Step) (err error) {
	defer mend(&err)
	if !textFits(step.Text) || step.Row < 0 || step.Column < 0 || step.Row >= gridRowMost || step.Column >= gridColumnMost {
		return refused(RefusedValue)
	}
	if err := self.fits(step); err != nil {
		return err
	}
	undos := []func(){}
	lost, graph := self.isLost, self.graph
	byteCount := 0
	switch step.Op {
	case OpAddSheet:
		err = self.addSheet(step, &undos)
		graph = nil
	case OpRenameSheet, OpRemoveSheet:
		byteCount, err = self.changeSheet(step, &undos)
		graph = nil
	default:
		one := self.sheet(step.Sheet)
		if one == nil {
			return refused(RefusedGone)
		}
		switch step.Op {
		case OpCell:
			byteCount, err = self.put(one, step.Row, step.Column, [][]string{{step.Text}}, &undos)
		case OpCells:
			byteCount, err = self.put(one, step.Row, step.Column, splitCells(step.Text), &undos)
		case OpClear:
			byteCount, err = self.clear(one, step, &undos)
		case OpRows, OpColumns:
			byteCount, err = self.shift(one, step, &undos)
			graph = nil
		default:
			err = refused(RefusedKept)
		}
	}
	undo := func() {
		undoAll(undos)
		self.isLost = lost || self.isCut
		self.graph = graph
	}
	if err != nil {
		undo()
		if RefusedId(err) == "" {
			return refused(RefusedKept)
		}
		return err
	}
	self.push(step, undo, byteCount)
	return nil
}

func (self *Workbook) canWrite(one *sheet, row int, column int) error {
	for _, area := range one.merges {
		if area.has(row, column) && (row != area.row || column != area.column) {
			return refused(RefusedShape)
		}
	}
	for _, area := range one.arrays {
		if area.has(row, column) {
			return refused(RefusedShape)
		}
	}
	for _, area := range one.pivots {
		if area.has(row, column) {
			return refused(RefusedShape)
		}
	}
	if one.isLocked {
		style := one.styleAt(row, column)
		if cell := one.cell(row, column); cell != nil {
			style = int(cell.style)
		}
		if !self.styles.style(style).isUnlocked {
			return refused(RefusedKept)
		}
	}
	return nil
}

// What a person typed as a cell's new content.
func (self *Workbook) typed(one *sheet, row int, column int, typed string, undos *[]func()) (sheetCell, error) {
	cell := sheetCell{column: int32(column), style: int32(one.styleAt(row, column)), shared: -1, isChanged: true}
	if held := one.cell(row, column); held != nil {
		cell.style = held.style
	}
	if !fitsCell(typed) {
		return cell, refused(RefusedTooLarge)
	}
	format := self.styles.format(int(cell.style))
	switch {
	case format == "@" && !strings.HasPrefix(typed, "="):
		if typed != "" {
			cell.value = textValue(typed)
		}
	case strings.HasPrefix(typed, "'"):
		cell.value = textValue(typed[1:])
	case strings.HasPrefix(typed, "=") && len(typed) > 1:
		if _, ok := parseFormula(typed[1:], nil); !ok {
			return cell, refused(RefusedValue)
		}
		cell.formula = &sheetFormula{text: typed[1:], shared: -1}
	default:
		value, formatId := readInput(typed, self.is1904)
		cell.value = value
		if formatId != 0 && self.styles.style(int(cell.style)).formatId == 0 {
			cell.style = int32(self.styleWith(int(cell.style), formatId, undos))
		}
	}
	return cell, nil
}

func (self *Workbook) put(one *sheet, row int, column int, values [][]string, undos *[]func()) (int, error) {
	width := 0
	for _, line := range values {
		width = max(width, len(line))
	}
	if row+len(values) > gridRowMost || column+width > gridColumnMost || len(values)*width+one.cellCount > 3*self.limits.CellCount {
		return 0, refused(RefusedTooLarge)
	}
	seeds := []cellKey{}
	for i, line := range values {
		for j, typed := range line {
			if err := self.canWrite(one, row+i, column+j); err != nil {
				return 0, err
			}
			if one.isTableName(row+i, column+j) && typed != "" && !strings.HasPrefix(typed, "'") {
				typed = "'" + typed
			}
			cell, err := self.typed(one, row+i, column+j, typed, undos)
			if err != nil {
				return 0, err
			}
			if err := self.nameTableColumn(one, row+i, column+j, cell.value, undos); err != nil {
				return 0, err
			}
			self.replace(one, row+i, cell, undos)
			seeds = append(seeds, keyOf(one.id, row+i, column+j))
		}
	}
	if !self.follow(seeds, undos) {
		return 0, refused(RefusedValue)
	}
	return 160 * len(*undos), nil
}

func (self *Workbook) clear(one *sheet, step *Step, undos *[]func()) (int, error) {
	if step.Rows < 1 || step.Columns < 1 {
		return 0, refused(RefusedValue)
	}
	area := gridArea{row: step.Row, column: step.Column, lastRow: step.Row + min(step.Rows, gridRowMost) - 1, lastColumn: step.Column + min(step.Columns, gridColumnMost) - 1}
	seeds := []cellKey{}
	type spot struct{ row, column int }
	spots := []spot{}
	one.eachCell(func(row *sheetRow, cell *sheetCell) {
		if area.has(row.index, int(cell.column)) && (cell.value.kind != valueEmpty || cell.formula != nil) {
			spots = append(spots, spot{row: row.index, column: int(cell.column)})
		}
	})
	for _, at := range spots {
		if err := self.canWrite(one, at.row, at.column); err != nil {
			return 0, err
		}
		if err := self.nameTableColumn(one, at.row, at.column, cellValue{}, undos); err != nil {
			return 0, err
		}
		self.replace(one, at.row, sheetCell{column: int32(at.column), style: one.cell(at.row, at.column).style, shared: -1, isChanged: true}, undos)
		seeds = append(seeds, keyOf(one.id, at.row, at.column))
	}
	if !self.follow(seeds, undos) {
		return 0, refused(RefusedValue)
	}
	return 160 * len(*undos), nil
}

// Puts a cell in the place of the one that stands there.
func (self *Workbook) replace(one *sheet, row int, cell sheetCell, undos *[]func()) {
	column := int(cell.column)
	if held := one.cell(row, column); held != nil && held.formula != nil && held.formula.isFirst {
		self.unshare(one, held.formula.shared, undos)
	}
	*undos = append(*undos, one.set(row, cell))
	if cell.formula != nil && self.graph != nil {
		self.graph.add(self, keyOf(one.id, row, column), cell.formula)
	}
}

// Gives each cell of a shared formula its own.
func (self *Workbook) unshare(one *sheet, shared int, undos *[]func()) {
	type spot struct {
		row  int
		cell sheetCell
	}
	spots := []spot{}
	one.eachCell(func(row *sheetRow, cell *sheetCell) {
		if cell.formula != nil && cell.formula.shared == shared {
			spots = append(spots, spot{row: row.index, cell: *cell})
		}
	})
	for _, at := range spots {
		formula := *at.cell.formula
		formula.shared, formula.isFirst, formula.rawStart, formula.rawEnd = -1, false, 0, 0
		at.cell.formula, at.cell.isChanged = &formula, true
		*undos = append(*undos, one.set(at.row, at.cell))
		if self.graph != nil {
			self.graph.add(self, keyOf(one.id, at.row, int(at.cell.column)), &formula)
		}
	}
}

// How many rows and columns are filled.
func (self *Workbook) Size(id int) (rows int, columns int) {
	if one := self.sheet(id); one != nil {
		return one.size()
	}
	return 0, 0
}

func (self *Workbook) Frozen(id int) (rows int, columns int) {
	if one := self.sheet(id); one != nil {
		return one.frozenRows, one.frozenColumns
	}
	return 0, 0
}

// The first count columns.
func (self *Workbook) Columns(id int, count int) []GridColumn {
	one := self.sheet(id)
	columns := make([]GridColumn, count)
	for i := range columns {
		columns[i].Width = gridWidth
	}
	if one == nil {
		return columns
	}
	for i := range columns {
		if one.width > 0 {
			columns[i].Width = one.width
		}
	}
	for _, span := range one.columns {
		for i := span.first; i <= min(span.last, count-1); i += 1 {
			if span.width > 0 {
				columns[i].Width = span.width
			}
			columns[i].IsHidden = span.isHidden
		}
	}
	return columns
}

// The rows from row on, with what is drawn in the columns from column on. A row with nothing is among them.
func (self *Workbook) Rows(id int, row int, count int, column int, columnCount int) []GridRow {
	one := self.sheet(id)
	rows := []GridRow{}
	if one == nil {
		return rows
	}
	end, endColumn := min(row+count, gridRowMost), min(column+columnCount, gridColumnMost)
	at, _ := one.rowPlace(row)
	for i := max(row, 0); i < end; i += 1 {
		held := GridRow{Row: i}
		if at < len(one.rows) && one.rows[at].index == i {
			line := one.rows[at]
			at += 1
			held.IsHidden = line.isHidden
			for j := range line.cells {
				if cell := &line.cells[j]; int(cell.column) >= column && int(cell.column) < endColumn {
					if shown := self.shown(cell); shown.Text != "" || shown.HasFormula {
						held.Cells = append(held.Cells, shown)
					}
				}
			}
		}
		rows = append(rows, held)
	}
	for _, area := range one.merges {
		if area.lastRow < row || area.row >= end || area.lastColumn < column || area.column >= endColumn {
			continue
		}
		for i := max(area.row, row); i <= min(area.lastRow, end-1); i += 1 {
			cells := &rows[i-row].Cells
			*cells = slices.DeleteFunc(*cells, func(cell GridCell) bool {
				return area.has(i, cell.Column) && (i != area.row || cell.Column != area.column)
			})
			for j := max(area.column, column); j <= min(area.lastColumn, endColumn-1); j += 1 {
				if i != area.row || j != area.column {
					*cells = append(*cells, GridCell{Column: j})
					continue
				}
				place := slices.IndexFunc(*cells, func(cell GridCell) bool { return cell.Column == j })
				if place < 0 {
					*cells = append(*cells, GridCell{Column: j})
					place = len(*cells) - 1
				}
				(*cells)[place].RowCount, (*cells)[place].ColumnCount = area.rowCount(), area.columnCount()
			}
			slices.SortFunc(*cells, func(a GridCell, b GridCell) int { return a.Column - b.Column })
		}
	}
	return rows
}

func (self *Workbook) shown(cell *sheetCell) GridCell {
	style := int(cell.style)
	font := self.styles.font(style)
	shown := GridCell{
		Column: int(cell.column), Text: formattedText(cell.value, self.styles.format(style), self.is1904), IsBold: font.isBold, IsItalic: font.isItalic,
		HasFormula: cell.formula != nil, IsError: cell.value.kind == valueError, IsOld: cell.formula != nil && (cell.isOld || self.isLost), RowCount: 1, ColumnCount: 1,
	}
	switch align := self.styles.style(style).align; {
	case align == "left":
	case align != "":
		shown.Align = align
	case cell.value.kind == valueNumber:
		shown.Align = "right"
	case cell.value.kind == valueBool || cell.value.kind == valueError:
		shown.Align = "center"
	}
	return shown
}

// What stands in a cell as it is typed, and what a formula gives.
func (self *Workbook) Input(id int, row int, column int) (input string, result string) {
	one := self.sheet(id)
	if one == nil {
		return "", ""
	}
	cell := one.cell(row, column)
	if cell == nil {
		return "", ""
	}
	if cell.formula != nil {
		return "=" + cell.formula.text, self.shown(cell).Text
	}
	return inputText(cell.value, self.styles.format(int(cell.style)), self.is1904), ""
}

// The cell that is drawn at a place: the first of a merged one.
func (self *Workbook) Drawn(id int, row int, column int) (int, int) {
	if one := self.sheet(id); one != nil {
		for _, area := range one.merges {
			if area.has(row, column) {
				return area.row, area.column
			}
		}
	}
	return row, column
}

// How many cells the one at a place stands over.
func (self *Workbook) Span(id int, row int, column int) (rows int, columns int) {
	if one := self.sheet(id); one != nil {
		for _, area := range one.merges {
			if area.has(row, column) {
				return area.rowCount(), area.columnCount()
			}
		}
	}
	return 1, 1
}

func (self *Workbook) IsHidden(id int, row int, column int) bool {
	one := self.sheet(id)
	return one != nil && (one.isRowHidden(row) || slices.ContainsFunc(one.columns, func(span sheetColumns) bool {
		return span.isHidden && span.first <= column && column <= span.last
	}))
}

// How many results are from before a change, since they can't be worked out here.
func (self *Workbook) OldCount() int {
	count := 0
	for _, one := range self.sheets {
		one.eachCell(func(row *sheetRow, cell *sheetCell) {
			if cell.formula != nil && (cell.isOld || self.isLost) {
				count += 1
			}
		})
	}
	return count
}

// The cells as text for the clipboard, as they are shown.
func (self *Workbook) Copy(id int, row int, column int, rows int, columns int) string {
	one := self.sheet(id)
	if one == nil {
		return ""
	}
	held := [][]string{}
	filledRows, filledColumns := one.size()
	for i := row; i < min(row+rows, max(filledRows, row+1)); i += 1 {
		line := []string{}
		for j := column; j < min(column+columns, max(filledColumns, column+1)); j += 1 {
			text := ""
			if cell := one.cell(i, j); cell != nil {
				text = self.shown(cell).Text
			}
			line = append(line, text)
		}
		held = append(held, line)
	}
	return joinCells(held)
}

// A cell where a search found something.
type GridPlace struct {
	Sheet, Row, Column int
}

// The cells whose text has words, in the order of the sheets, no more than most.
func (self *Workbook) Search(words string, most int) []GridPlace {
	places := []GridPlace{}
	words = strings.ToLower(words)
	if words == "" {
		return places
	}
	for _, one := range self.sheets {
		if one.isHidden || one.isChart {
			continue
		}
		one.eachCell(func(row *sheetRow, cell *sheetCell) {
			if len(places) < most && (strings.Contains(strings.ToLower(self.shown(cell).Text), words) || cell.formula != nil && strings.Contains(strings.ToLower(cell.formula.text), words)) {
				places = append(places, GridPlace{Sheet: one.id, Row: row.index, Column: int(cell.column)})
			}
		})
	}
	return places
}

func (self *Workbook) Content() (content []byte, err error) {
	defer mend(&err)
	if !self.IsChanged() {
		return self.original, nil
	}
	undos := []func(){}
	defer func() { undoAll(undos) }()
	used := make([]bool, len(self.shared))
	for _, one := range self.sheets {
		one.eachCell(func(row *sheetRow, cell *sheetCell) {
			if cell.shared >= 0 {
				used[cell.shared] = true
			}
		})
		if one.isDirty {
			undos = append(undos, self.pack.set(one.part, one.written(false)))
		}
	}
	if err := self.forgetShared(used, &undos); err != nil {
		return nil, err
	}
	if err := self.forgetCalculation(&undos); err != nil {
		return nil, err
	}
	return self.pack.content()
}

// Empties the shared texts that no cell has any more: what a person deleted isn't left in the file.
func (self *Workbook) forgetShared(used []bool, undos *[]func()) error {
	if self.sharedPart == "" {
		return nil
	}
	data, err := self.pack.part(self.sharedPart)
	if err != nil {
		return err
	}
	splices := []splice{}
	for i, span := range self.sharedSpans {
		if used[i] || self.shared[i] == "" {
			continue
		}
		tag := data[span.start : span.start+bytes.IndexByte(data[span.start:], '>')]
		name := strings.TrimPrefix(string(tag[:len(tag)-len(bytes.TrimPrefix(tag, []byte("<")))+nameEnd(tag[1:])]), "<")
		prefix := strings.TrimSuffix(name, "si")
		splices = append(splices, splice{start: span.start, end: span.end, text: "<" + name + "><" + prefix + "t/></" + name + ">"})
	}
	if len(splices) > 0 {
		*undos = append(*undos, self.pack.set(self.sharedPart, applySplices(data, splices)))
	}
	return nil
}

func nameEnd(tag []byte) int {
	i := 0
	for i < len(tag) && !xmlSpace(tag[i]) && tag[i] != '/' && tag[i] != '>' {
		i += 1
	}
	return i
}

// Lets the next program that opens the file work everything out itself, and drops its list of what to work out.
func (self *Workbook) forgetCalculation(undos *[]func()) error {
	relations, err := self.pack.relations(self.main)
	if err != nil {
		return err
	}
	for _, one := range relations {
		if one.kind != "calcChain" || one.isExternal {
			continue
		}
		undo, err := self.pack.removeContentType(one.target)
		if err != nil {
			return err
		}
		*undos = append(*undos, undo, self.pack.remove(one.target))
	}
	undo, err := self.pack.removeRelations(self.main, func(kind string) bool { return kind == "calcChain" })
	if err != nil {
		return err
	}
	*undos = append(*undos, undo)
	data, err := self.pack.part(self.main)
	if err != nil {
		return err
	}
	scanner := newXmlScanner(data, self.limits.XmlDepth)
	at, prefix := 0, ""
	for {
		token, ok := scanner.next()
		if !ok {
			break
		}
		name := string(token.name)
		if name == "calcPr" && token.kind != xmlClose {
			tag := xmlWithAttribute(data[token.start:token.end], "fullCalcOnLoad", "1")
			*undos = append(*undos, self.pack.set(self.main, applySplices(data, []splice{{start: token.start, end: token.end, text: string(tag)}})))
			return nil
		}
		if len(scanner.open) <= 1 && token.kind != xmlOpen && (name == "sheets" || name == "functionGroups" || name == "externalReferences" || name == "definedNames") {
			at = token.end
			if len(token.prefix) > 0 {
				prefix = string(token.prefix) + ":"
			}
		}
	}
	if at > 0 {
		*undos = append(*undos, self.pack.set(self.main, applySplices(data, []splice{{start: at, end: at, text: "<" + prefix + `calcPr fullCalcOnLoad="1"/>`}})))
	}
	return nil
}
