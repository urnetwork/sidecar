package filedoc

// workbook_shift.go -- changes that move cells or name sheets: rows and columns put in or taken out, and sheets added,
// named and taken out. Everything in the file that says where a cell is goes along: formulas, names, joined cells, forms
// and checks, tables, comments, charts, drawings, and where pivot tables read. What can't go along refuses the change.

import (
	"bytes"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// What a change does to the places that name one sheet. One of shift, newName and isGone.
type placeChange struct {
	sheet   string
	shift   *gridShift
	newName string
	isGone  bool
}

// The formula as it reads after. isOwn says that it stands in the sheet itself. False where that can't be told.
func (self *placeChange) formula(text string, isOwn bool) (string, bool) {
	tokens, ok := lexFormula(text)
	if !ok {
		return text, false
	}
	splices := []splice{}
	for _, token := range tokens {
		raw := text[token.start:token.end]
		written := raw
		switch token.kind {
		case tokenReference:
			hasSheet := token.reference.sheetRaw != ""
			if hasSheet && !strings.EqualFold(token.reference.sheet, self.sheet) || !hasSheet && !isOwn {
				continue
			}
			switch {
			case self.shift != nil:
				written = self.shift.moved(token.reference)
			case hasSheet && self.isGone:
				written = "#REF!"
			case hasSheet:
				moved := *token.reference
				moved.sheetRaw = sheetPrefix(self.newName)
				written = moved.String()
			}
		case tokenKept:
			at := strings.LastIndexByte(raw, '!')
			if at < 0 || strings.Contains(raw, "[") {
				continue
			}
			name := strings.ReplaceAll(strings.Trim(raw[:at], "'"), "''", "'")
			if from, to, isMany := strings.Cut(name, ":"); isMany {
				// the same cells of several sheets
				if self.shift != nil || strings.EqualFold(from, self.sheet) || strings.EqualFold(to, self.sheet) {
					return text, false
				}
				continue
			}
			if strings.EqualFold(name, self.sheet) && self.isGone {
				written = "#REF!"
			} else if strings.EqualFold(name, self.sheet) && self.newName != "" {
				written = sheetPrefix(self.newName) + raw[at+1:]
			}
		}
		if written != raw {
			splices = append(splices, splice{start: token.start, end: token.end, text: written})
		}
	}
	return string(applySplices([]byte(text), splices)), true
}

// A list of cells and ranges apart by spaces, "" where all of them are gone.
func (self *gridShift) areas(text string) string {
	kept := []string{}
	for one := range strings.FieldsSeq(text) {
		area, ok := areaOf(one)
		if !ok {
			kept = append(kept, one)
			continue
		}
		if area, ok = self.area(area); ok {
			kept = append(kept, area.String())
		}
	}
	return strings.Join(kept, " ")
}

func (self *gridShift) area(area gridArea) (gridArea, bool) {
	ok := true
	if self.isColumns {
		if area.column > 0 || area.lastColumn < gridColumnMost-1 {
			area.column, area.lastColumn, ok = self.span(area.column, area.lastColumn)
		}
	} else if area.row > 0 || area.lastRow < gridRowMost-1 {
		area.row, area.lastRow, ok = self.span(area.row, area.lastRow)
	}
	return area, ok
}

// Whether the shift goes through an area rather than beside it or around the whole of it.
func (self *gridShift) cuts(area gridArea) bool {
	from, to := area.row, area.lastRow
	if self.isColumns {
		from, to = area.column, area.lastColumn
	}
	if !self.isOut {
		return from < self.at && self.at <= to
	}
	last := self.at + self.count - 1
	return self.at <= to && from <= last && !(self.at <= from && to <= last)
}

// The elements whose text is a formula, wherever they stand.
func isFormulaElement(name string) bool {
	switch name {
	case "f", "formula", "formula1", "formula2", "definedName", "calculatedColumnFormula", "totalsRowFormula":
		return true
	}
	return false
}

// Lists that a program doesn't take without an item.
var sheetLists = []string{"cols", "mergeCells", "hyperlinks", "dataValidations", "rowBreaks", "colBreaks", "protectedRanges", "ignoredErrors"}

// A part of the workbook with its places changed: a sheet, a table, comments, a drawing or a chart. isOwn says that its
// cells are the changed sheet's. The same bytes come back where nothing changed.
func (self *placeChange) part(data []byte, maxDepth int, isOwn bool) ([]byte, error) {
	scanner := newXmlScanner(data, maxDepth)
	splices := []splice{}
	hasRemoved := false
	// what is filtered, whose columns count from its first
	filtered := gridArea{}
	shift := self.shift
	if !isOwn {
		shift = nil
	}
	for {
		token, ok := scanner.next()
		if !ok {
			break
		}
		if token.kind != xmlOpen && token.kind != xmlEmpty {
			continue
		}
		name := string(token.name)
		tag := data[token.start:token.end]
		newTag := tag
		isGone := false
		// changes an attribute that lists cells, and says what is left of it
		areas := func(attribute string) string {
			held := xmlAttribute(newTag, attribute)
			if held == "" {
				return ""
			}
			moved := shift.areas(held)
			if moved != "" && moved != held {
				newTag = xmlWithAttribute(newTag, attribute, moved)
			}
			return moved
		}
		formula := func(text string) (string, error) {
			written, ok := self.formula(text, isOwn)
			if !ok {
				return "", refused(RefusedShape)
			}
			return written, nil
		}
		switch {
		case isFormulaElement(name) && token.kind == xmlOpen:
			closing, ok := scanner.skip()
			if !ok {
				return nil, errXml
			}
			inner := data[token.end:closing.start]
			if bytes.IndexByte(inner, '<') >= 0 {
				return nil, refused(RefusedShape)
			}
			held := xmlPlain(inner)
			written, err := formula(held)
			if err != nil {
				return nil, err
			}
			if shift != nil && name == "f" {
				areas("ref")
			}
			if !bytes.Equal(newTag, tag) {
				splices = append(splices, splice{start: token.start, end: token.end, text: string(newTag)})
			}
			if written != held {
				splices = append(splices, splice{start: token.end, end: closing.start, text: xmlEscape(written)})
			}
			continue
		case name == "cfvo" && xmlAttribute(tag, "type") == "formula":
			held := xmlAttribute(tag, "val")
			written, err := formula(held)
			if err != nil {
				return nil, err
			}
			if written != held {
				newTag = xmlWithAttribute(newTag, "val", written)
			}
		case name == "hyperlink":
			if shift != nil {
				isGone = areas("ref") == ""
			}
			if location := xmlAttribute(tag, "location"); strings.Contains(location, "!") && !isGone {
				if written, ok := self.formula(location, false); ok && written != location && written != "#REF!" {
					newTag = xmlWithAttribute(newTag, "location", written)
				}
			}
		case shift == nil:
			continue
		case name == "dimension":
			if areas("ref") == "" {
				newTag = xmlWithAttribute(newTag, "ref", "A1")
			}
		case name == "sheetView", name == "customSheetView", name == "pane":
			if areas("topLeftCell") == "" && xmlAttribute(tag, "topLeftCell") != "" {
				newTag = xmlWithoutAttribute(newTag, "topLeftCell")
			}
			if state := xmlAttribute(tag, "state"); name == "pane" && strings.HasPrefix(state, "frozen") {
				attribute := "ySplit"
				if shift.isColumns {
					attribute = "xSplit"
				}
				if split := xmlNumber(tag, attribute, 0); split > shift.at {
					if shift.isOut {
						// one stays: a pane of nothing is damaged to other programs
						split = max(1, split-min(shift.count, split-shift.at))
					} else {
						split += shift.count
					}
					newTag = xmlWithAttribute(newTag, attribute, formatInt(split))
				}
			}
		case name == "selection":
			active := xmlAttribute(tag, "activeCell")
			if active != "" && areas("activeCell") == "" || areas("sqref") == "" && xmlAttribute(tag, "sqref") != "" {
				newTag = xmlWithoutAttribute(xmlWithoutAttribute(xmlWithoutAttribute(newTag, "activeCell"), "sqref"), "activeCellId")
			}
		case name == "col" && len(scanner.open) > 0:
			if shift.isColumns {
				first, last, ok := shift.span(xmlNumber(tag, "min", 1)-1, xmlNumber(tag, "max", 1)-1)
				isGone = !ok
				if ok {
					newTag = xmlWithAttribute(xmlWithAttribute(newTag, "min", formatInt(first+1)), "max", formatInt(last+1))
				}
			}
		case name == "row":
			if !shift.isColumns {
				row, ok := shift.place(xmlNumber(tag, "r", 0) - 1)
				if !ok && !shift.isOut {
					return nil, refused(RefusedTooLarge)
				}
				isGone = !ok
				newTag = xmlWithAttribute(newTag, "r", formatInt(row+1))
			} else {
				newTag = xmlWithoutAttribute(newTag, "spans")
			}
		case name == "c":
			row, column, ok := cellPlace(xmlAttribute(tag, "r"))
			if !ok {
				return nil, errXml
			}
			if shift.isColumns {
				column, ok = shift.place(column)
			} else {
				row, ok = shift.place(row)
			}
			if !ok && !shift.isOut {
				return nil, refused(RefusedTooLarge)
			}
			if isGone = !ok; ok {
				newTag = xmlWithAttribute(newTag, "r", CellName(row, column))
			}
		case name == "mergeCell":
			area, ok := areaOf(xmlAttribute(tag, "ref"))
			if ok {
				area, ok = shift.area(area)
			}
			if isGone = !ok || area.rowCount()*area.columnCount() < 2; !isGone {
				areas("ref")
			}
		case name == "conditionalFormatting", name == "dataValidation", name == "protectedRange", name == "ignoredError":
			if xmlAttribute(tag, "sqref") != "" {
				isGone = areas("sqref") == ""
			}
		case name == "comment", name == "threadedComment":
			isGone = areas("ref") == ""
		case name == "autoFilter", name == "sortState", name == "sortCondition", name == "location", name == "table":
			held := xmlAttribute(tag, "ref")
			if held == "" {
				continue
			}
			if area, ok := areaOf(held); ok && name == "autoFilter" {
				filtered = area
			}
			isGone = areas("ref") == ""
			if isGone && (name == "location" || name == "table") {
				return nil, refused(RefusedShape)
			}
		case name == "filterColumn":
			if shift.isColumns {
				moved, _ := shift.area(filtered)
				column, ok := shift.place(filtered.column + xmlNumber(tag, "colId", 0))
				if !ok {
					// what it hides would stay hidden
					return nil, refused(RefusedShape)
				}
				newTag = xmlWithAttribute(newTag, "colId", formatInt(column-moved.column))
			}
		case name == "brk":
			if at := xmlNumber(tag, "id", 0); scanner.isInside("colBreaks") == shift.isColumns {
				moved, ok := shift.place(at)
				if isGone = !ok; ok {
					newTag = xmlWithAttribute(newTag, "id", formatInt(moved))
				}
			}
		case name == "scenarios":
			return nil, refused(RefusedShape)
		case name == "sqref" && token.kind == xmlOpen:
			closing, ok := scanner.skip()
			if !ok {
				return nil, errXml
			}
			held := xmlPlain(data[token.end:closing.start])
			moved := shift.areas(held)
			if moved == "" {
				// what it belongs to stands around it
				return nil, refused(RefusedShape)
			}
			if moved != held {
				splices = append(splices, splice{start: token.end, end: closing.start, text: moved})
			}
			continue
		case (name == "from" || name == "to") && token.kind == xmlOpen:
			closing, ok := scanner.skip()
			if !ok {
				return nil, errXml
			}
			node, err := xmlTree(data, token.end, closing.start, maxDepth)
			if err != nil {
				return nil, err
			}
			child := "row"
			if shift.isColumns {
				child = "col"
			}
			if one := node.child(child); one != nil {
				at, err := strconv.Atoi(strings.TrimSpace(one.text(data)))
				moved, ok := shift.place(at)
				if !ok {
					moved = shift.at
				}
				if err == nil && moved != at {
					splices = append(splices, splice{start: one.innerStart, end: one.innerEnd, text: formatInt(moved)})
				}
			}
			continue
		}
		if isGone {
			end := token.end
			if token.kind == xmlOpen {
				closing, ok := scanner.skip()
				if !ok {
					return nil, errXml
				}
				end = closing.end
			}
			splices = append(splices, splice{start: token.start, end: end})
			hasRemoved = true
			continue
		}
		if !bytes.Equal(newTag, tag) {
			splices = append(splices, splice{start: token.start, end: token.end, text: string(newTag)})
		}
	}
	if scanner.err != nil {
		return nil, scanner.err
	}
	if len(splices) == 0 {
		return data, nil
	}
	changed := applySplices(data, splices)
	if hasRemoved {
		return withoutEmptyLists(changed, maxDepth)
	}
	return changed, nil
}

// Whether the element that was read last stands in one of that name.
func (self *xmlScanner) isInside(name string) bool {
	return slices.ContainsFunc(self.open, func(span xmlSpan) bool {
		whole := self.data[span.start:span.end]
		return string(whole[bytes.IndexByte(whole, ':')+1:]) == name
	})
}

// Takes the lists out that have nothing left in them, and puts the others' counts right.
func withoutEmptyLists(data []byte, maxDepth int) ([]byte, error) {
	scanner := newXmlScanner(data, maxDepth)
	splices := []splice{}
	for {
		token, ok := scanner.next()
		if !ok {
			return applySplices(data, splices), scanner.err
		}
		if token.kind != xmlOpen || !slices.Contains(sheetLists, string(token.name)) {
			continue
		}
		count := 0
		depth := len(scanner.open)
		var closing xmlToken
		for {
			if closing, ok = scanner.next(); !ok {
				return nil, errXml
			}
			if closing.kind == xmlClose && len(scanner.open) < depth {
				break
			}
			if closing.kind == xmlEmpty && len(scanner.open) == depth || closing.kind == xmlOpen && len(scanner.open) == depth+1 {
				count += 1
			}
		}
		if count == 0 {
			splices = append(splices, splice{start: token.start, end: closing.end})
			continue
		}
		tag := data[token.start:token.end]
		changed := tag
		for _, name := range []string{"count", "manualBreakCount"} {
			if held := xmlAttribute(tag, name); held != "" && held != formatInt(count) {
				changed = xmlWithAttribute(changed, name, formatInt(count))
			}
		}
		if !bytes.Equal(changed, tag) {
			splices = append(splices, splice{start: token.start, end: token.end, text: string(changed)})
		}
	}
}

// The boxes that old programs draw comments in say their cell for themselves.
func (self *gridShift) boxes(data []byte, maxDepth int) ([]byte, error) {
	root, err := xmlTree(data, 0, len(data), maxDepth)
	if err != nil {
		// VML needn't be XML
		return nil, refused(RefusedShape)
	}
	splices := []splice{}
	child := "Row"
	if self.isColumns {
		child = "Column"
	}
	var walk func(node *xmlNode)
	walk = func(node *xmlNode) {
		for _, one := range node.children {
			if one.name != "shape" {
				walk(one)
				continue
			}
			held := one.find("ClientData")
			if held == nil || held.attribute(data, "ObjectType") != "Note" {
				continue
			}
			place := held.child(child)
			at, err := strconv.Atoi(strings.TrimSpace(place.textOf(data)))
			if place == nil || err != nil {
				continue
			}
			moved, ok := self.place(at)
			if !ok {
				splices = append(splices, splice{start: one.start, end: one.end})
			} else if moved != at {
				splices = append(splices, splice{start: place.innerStart, end: place.innerEnd, text: formatInt(moved)})
			}
		}
	}
	walk(root)
	if len(splices) == 0 {
		return data, nil
	}
	return applySplices(data, splices), nil
}

func (self *xmlNode) textOf(data []byte) string {
	if self == nil {
		return ""
	}
	return self.text(data)
}

// The rows or columns of step put in or taken out.
func (self *Workbook) shift(one *sheet, step *Step, undos *[]func()) (int, error) {
	shift := &gridShift{isColumns: step.Op == OpColumns, at: step.Row, count: step.Rows, isOut: !step.On}
	if shift.isColumns {
		shift.at, shift.count = step.Column, step.Columns
	}
	if shift.count < 1 || shift.at+shift.count > shift.most() || !shift.isOut && shift.count > 10000 {
		return 0, refused(RefusedValue)
	}
	if one.isLocked {
		return 0, refused(RefusedKept)
	}
	if one.isFixed {
		return 0, refused(RefusedShape)
	}
	last := shift.at + shift.count - 1
	for _, area := range slices.Concat(one.arrays, one.pivots) {
		if shift.cuts(area) {
			return 0, refused(RefusedShape)
		}
	}
	for _, area := range one.pivots {
		if _, ok := shift.area(area); !ok {
			return 0, refused(RefusedShape)
		}
	}
	for _, table := range one.tables {
		area := table.area
		if shift.isColumns {
			if _, ok := shift.area(area); !ok || shift.cuts(area) {
				return 0, refused(RefusedShape)
			}
			continue
		}
		if !shift.isOut {
			// between two rows of names or two of sums
			if shift.at > area.row && shift.at < area.row+table.headers || shift.at > area.lastRow-table.totals+1 && shift.at <= area.lastRow {
				return 0, refused(RefusedShape)
			}
			continue
		}
		body := gridArea{row: area.row + table.headers, lastRow: area.lastRow - table.totals}
		takesHeader := table.headers > 0 && shift.at < body.row && last >= area.row
		takesTotals := table.totals > 0 && shift.at <= area.lastRow && last > body.lastRow
		if takesHeader || takesTotals || shift.at <= body.row && last >= body.lastRow {
			return 0, refused(RefusedShape)
		}
	}
	if rows, columns := one.size(); !shift.isOut && (!shift.isColumns && rows+shift.count > gridRowMost || shift.isColumns && columns+shift.count > gridColumnMost) {
		return 0, refused(RefusedTooLarge)
	}
	return self.changePlaces(one, &placeChange{sheet: one.name, shift: shift}, undos)
}

// Goes through everything that names the sheet.
func (self *Workbook) changePlaces(changed *sheet, change *placeChange, undos *[]func()) (int, error) {
	byteCount := 0
	depth := self.limits.XmlDepth
	set := func(part string, data []byte, before []byte) {
		if !bytes.Equal(data, before) {
			byteCount += len(before)
			*undos = append(*undos, self.pack.set(part, data))
		}
	}
	mentions := mentioned(change.sheet)
	// the parts that belong to the sheet
	if changed != nil && change.shift != nil {
		relations, err := self.pack.relations(changed.part)
		if err != nil {
			return 0, err
		}
		for _, one := range relations {
			if one.isExternal {
				continue
			}
			switch one.kind {
			case "table", "comments", "threadedComment", "drawing", "pivotTable", "vmlDrawing":
			default:
				continue
			}
			data, err := self.pack.part(one.target)
			if err != nil {
				return 0, err
			}
			if data == nil {
				continue
			}
			var moved []byte
			if one.kind == "vmlDrawing" {
				moved, err = change.shift.boxes(data, depth)
			} else {
				moved, err = change.part(data, depth, true)
			}
			if err != nil {
				return 0, err
			}
			set(one.target, moved, data)
		}
	}
	// the parts that may name any sheet
	for _, name := range self.pack.names() {
		key := partKey(name)
		isChart := strings.HasPrefix(key, "xl/charts/") && strings.HasSuffix(key, ".xml") && strings.HasPrefix(path.Base(key), "chart")
		isCache := strings.HasPrefix(key, "xl/pivotcache/pivotcachedefinition")
		if !isChart && !isCache {
			continue
		}
		data, err := self.pack.part(name)
		if err != nil {
			return 0, err
		}
		var moved []byte
		if isChart {
			moved, err = change.part(data, depth, false)
		} else {
			moved, err = change.source(data, depth)
		}
		if err != nil {
			return 0, err
		}
		set(name, moved, data)
	}
	data, err := self.pack.part(self.main)
	if err != nil {
		return 0, err
	}
	moved, err := change.names(data, depth)
	if err != nil {
		return 0, err
	}
	set(self.main, moved, data)
	// the sheets themselves
	for i, one := range self.sheets {
		if one.isChart || one == changed && change.isGone {
			continue
		}
		isOwn := one == changed && change.shift != nil
		if !isOwn {
			raw := one.data
			if one.isDirty {
				raw = one.written(false)
			}
			if !mentions(raw) {
				continue
			}
		}
		if one.isFixed {
			return 0, refused(RefusedShape)
		}
		raw := one.written(true)
		moved, err := change.part(raw, depth, isOwn)
		if err != nil {
			return 0, err
		}
		if bytes.Equal(moved, raw) && !isOwn {
			continue
		}
		fresh := &sheet{id: one.id, name: one.name, relation: one.relation, part: one.part, isHidden: one.isHidden}
		if err := fresh.read(moved, self); err != nil {
			return 0, err
		}
		if err := fresh.readRelations(self.pack); err != nil {
			return 0, err
		}
		one.eachCell(func(row *sheetRow, cell *sheetCell) {
			if !cell.isOld || cell.formula == nil {
				return
			}
			at, column, ok := row.index, int(cell.column), true
			if isOwn && change.shift.isColumns {
				column, ok = change.shift.place(column)
			} else if isOwn {
				at, ok = change.shift.place(at)
			}
			if held := fresh.cell(at, column); ok && held != nil {
				held.isOld = true
			}
		})
		byteCount += len(one.data) + 96*one.cellCount
		*undos = append(*undos, self.pack.set(one.part, moved))
		self.sheets[i] = fresh
		*undos = append(*undos, func() { self.sheets[i] = one })
	}
	return byteCount, self.placesChanged(undos)
}

// Reads the names again and works the formulas out again, now and when the change is taken back.
func (self *Workbook) placesChanged(undos *[]func()) error {
	names := self.names
	forget := func() {
		self.graph = nil
		for _, one := range self.sheets {
			one.eachCell(func(row *sheetRow, cell *sheetCell) {
				if cell.formula != nil {
					cell.formula.isRead, cell.formula.node = false, nil
				}
			})
		}
	}
	// it runs after the sheets are back: first in, last out
	*undos = slices.Insert(*undos, 0, func() {
		self.names = names
		forget()
	})
	if err := self.readNames(); err != nil {
		return err
	}
	forget()
	self.calculateAll(undos)
	return nil
}

// Says whether an XML text may have a sheet's name in it: whether it has the longest piece of it that no program writes
// in another way.
func mentioned(name string) func(data []byte) bool {
	longest := ""
	for _, piece := range strings.FieldsFunc(name, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if len(piece) > len(longest) {
			longest = piece
		}
	}
	wanted := []byte(strings.ToLower(longest))
	return func(data []byte) bool { return len(wanted) == 0 || bytes.Contains(bytes.ToLower(data), wanted) }
}

// The workbook's own part with its names changed.
func (self *placeChange) names(data []byte, maxDepth int) ([]byte, error) {
	scanner := newXmlScanner(data, maxDepth)
	splices := []splice{}
	for {
		token, ok := scanner.next()
		if !ok {
			break
		}
		if token.kind != xmlOpen || string(token.name) != "definedName" {
			continue
		}
		closing, ok := scanner.skip()
		if !ok {
			return nil, errXml
		}
		held := xmlPlain(data[token.end:closing.start])
		written, ok := self.formula(held, false)
		if !ok {
			if !mentioned(self.sheet)([]byte(held)) {
				continue
			}
			return nil, refused(RefusedShape)
		}
		if written == held {
			continue
		}
		if strings.HasPrefix(xmlAttribute(data[token.start:token.end], "name"), "_xlnm.") && strings.Contains(written, "#REF!") {
			// what is printed or filtered is gone
			splices = append(splices, splice{start: token.start, end: closing.end})
			continue
		}
		splices = append(splices, splice{start: token.end, end: closing.start, text: xmlEscape(written)})
	}
	if scanner.err != nil || len(splices) == 0 {
		return data, scanner.err
	}
	return applySplices(data, splices), nil
}

// Where a pivot table reads.
func (self *placeChange) source(data []byte, maxDepth int) ([]byte, error) {
	isRefused := false
	changed, err := xmlRewrite(data, maxDepth, func(token *xmlToken, tag []byte, inner []byte) ([]byte, []byte) {
		if string(token.name) != "worksheetSource" || !strings.EqualFold(xmlAttribute(tag, "sheet"), self.sheet) || xmlAttribute(tag, "id") != "" {
			return nil, nil
		}
		switch {
		case self.newName != "":
			return xmlWithAttribute(tag, "sheet", self.newName), nil
		case self.shift != nil && xmlAttribute(tag, "ref") != "":
			area, ok := areaOf(xmlAttribute(tag, "ref"))
			if !ok {
				return nil, nil
			}
			moved, ok := self.shift.area(area)
			if !ok || self.shift.isColumns && self.shift.cuts(area) {
				isRefused = true
				return nil, nil
			}
			return xmlWithAttribute(tag, "ref", moved.String()), nil
		}
		return nil, nil
	})
	if isRefused {
		return nil, refused(RefusedShape)
	}
	return changed, err
}

// The names of the parts that are there, in the file's order.
func (self *officePackage) names() []string {
	names := []string{}
	for _, file := range self.reader.File {
		if key := partKey(file.Name); self.files[key] == file && !self.removed[key] {
			names = append(names, file.Name)
		}
	}
	for _, name := range self.added {
		if !self.removed[partKey(name)] {
			names = append(names, name)
		}
	}
	return names
}

// Whether the name can be a sheet's.
func (self *Workbook) sheetNameFits(name string, own int) bool {
	if count := utf8.RuneCountInString(name); count < 1 || count > 31 || strings.ContainsAny(name, "[]:*?/\\\n\t") || strings.HasPrefix(name, "'") || strings.HasSuffix(name, "'") || strings.TrimSpace(name) == "" || strings.EqualFold(name, "History") {
		return false
	}
	return !slices.ContainsFunc(self.sheets, func(one *sheet) bool { return one.id != own && strings.EqualFold(one.name, name) })
}

func (self *Workbook) addSheet(step *Step, undos *[]func()) error {
	if self.isLocked {
		return refused(RefusedKept)
	}
	if !self.sheetNameFits(step.Text, 0) {
		return refused(RefusedName)
	}
	if len(self.sheets) >= 1000 {
		return refused(RefusedTooLarge)
	}
	folder := path.Dir(self.main)
	name := ""
	for i := len(self.sheets) + 1; ; i += 1 {
		if name = path.Join(folder, "worksheets", "sheet"+formatInt(i)+".xml"); !self.pack.has(name) && self.pack.files[partKey(name)] == nil {
			break
		}
	}
	data := []byte(xmlHead + `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData/></worksheet>`)
	id, undo, err := self.pack.addRelation(self.main, "worksheet", strings.TrimPrefix(name, folder+"/"), false)
	if err != nil {
		return err
	}
	*undos = append(*undos, undo)
	if undo, err = self.pack.addContentType(name, "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"); err != nil {
		return err
	}
	*undos = append(*undos, undo, self.pack.set(name, data))
	main, err := self.pack.part(self.main)
	if err != nil {
		return err
	}
	scanner := newXmlScanner(main, self.limits.XmlDepth)
	most, at, prefix := 0, 0, ""
	relationPrefix := "r"
	hasSpace := false
	for {
		token, ok := scanner.next()
		if !ok {
			break
		}
		tag := main[token.start:token.end]
		if string(token.name) == "workbook" && token.kind == xmlOpen {
			for at := 0; ; {
				whole, value, next, ok := xmlNextAttribute(tag, at)
				if !ok {
					break
				}
				if string(tag[value.start:value.end]) == strings.TrimSuffix(relationKinds, "/") && bytes.HasPrefix(whole, []byte("xmlns:")) {
					relationPrefix, hasSpace = string(whole[len("xmlns:"):]), true
				}
				at = next - 1
			}
		}
		if string(token.name) == "sheet" && token.kind != xmlClose {
			most = max(most, xmlNumber(tag, "sheetId", 0))
		}
		if string(token.name) == "sheets" && token.kind == xmlClose {
			at = token.start
			if len(token.prefix) > 0 {
				prefix = string(token.prefix) + ":"
			}
		}
	}
	if at == 0 {
		return errXml
	}
	space := ""
	if !hasSpace {
		space = ` xmlns:` + relationPrefix + `="` + strings.TrimSuffix(relationKinds, "/") + `"`
	}
	line := "<" + prefix + `sheet name="` + xmlEscape(step.Text) + `" sheetId="` + formatInt(most+1) + `"` + space + ` ` + relationPrefix + `:id="` + id + `"/>`
	*undos = append(*undos, self.pack.set(self.main, applySplices(main, []splice{{start: at, end: at, text: line}})))
	fresh := &sheet{id: self.nextSheetId + 1, name: step.Text, relation: id, part: name}
	if err := fresh.read(data, self); err != nil {
		return err
	}
	self.nextSheetId += 1
	sheets := self.sheets
	self.sheets = append(slices.Clone(sheets), fresh)
	*undos = append(*undos, func() { self.sheets, self.nextSheetId = sheets, self.nextSheetId-1 })
	return nil
}

var sheetTitles = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?s)<(TitlesOfParts|HeadingPairs)>.*?</(TitlesOfParts|HeadingPairs)>`)
})

// Names a sheet or takes it out.
func (self *Workbook) changeSheet(step *Step, undos *[]func()) (int, error) {
	one := self.sheet(step.Sheet)
	if one == nil {
		return 0, refused(RefusedGone)
	}
	if self.isLocked {
		return 0, refused(RefusedKept)
	}
	place := slices.Index(self.sheets, one)
	change := &placeChange{sheet: one.name, newName: step.Text}
	if step.Op == OpRemoveSheet {
		if len(self.Sheets()) == 1 && !one.isHidden {
			return 0, refused(RefusedShape)
		}
		change = &placeChange{sheet: one.name, isGone: true}
	} else if !self.sheetNameFits(step.Text, one.id) {
		return 0, refused(RefusedName)
	} else if step.Text == one.name {
		return 0, nil
	}
	// another program shows the names of the sheets from there
	for _, name := range self.pack.names() {
		if partKey(name) == "docprops/app.xml" {
			data, err := self.pack.part(name)
			if err != nil {
				return 0, err
			}
			if changed := sheetTitles().ReplaceAll(data, nil); !bytes.Equal(changed, data) && xmlIsWhole(changed, self.limits.XmlDepth) {
				*undos = append(*undos, self.pack.set(name, changed))
			}
		}
	}
	before := self.pack.reachable()
	main, err := self.pack.part(self.main)
	if err != nil {
		return 0, err
	}
	at := -1
	splices := []splice{}
	scanner := newXmlScanner(main, self.limits.XmlDepth)
	for {
		token, ok := scanner.next()
		if !ok {
			break
		}
		if token.kind != xmlOpen && token.kind != xmlEmpty {
			continue
		}
		tag := main[token.start:token.end]
		switch string(token.name) {
		case "sheet":
			at += 1
			if at != place {
				continue
			}
			if !change.isGone {
				splices = append(splices, splice{start: token.start, end: token.end, text: string(xmlWithAttribute(tag, "name", step.Text))})
			} else if token.kind == xmlEmpty {
				splices = append(splices, splice{start: token.start, end: token.end})
			} else {
				return 0, errXml
			}
		case "workbookView":
			if !change.isGone {
				continue
			}
			changed := tag
			for _, name := range []string{"activeTab", "firstSheet"} {
				if held := xmlNumber(tag, name, 0); held > 0 && held >= place {
					changed = xmlWithAttribute(changed, name, formatInt(held-1))
				}
			}
			if !bytes.Equal(changed, tag) {
				splices = append(splices, splice{start: token.start, end: token.end, text: string(changed)})
			}
		case "definedName":
			held := xmlNumber(tag, "localSheetId", -1)
			if !change.isGone || held < place || token.kind != xmlOpen {
				continue
			}
			if held > place {
				splices = append(splices, splice{start: token.start, end: token.end, text: string(xmlWithAttribute(tag, "localSheetId", formatInt(held-1)))})
				continue
			}
			closing, ok := scanner.skip()
			if !ok {
				return 0, errXml
			}
			splices = append(splices, splice{start: token.start, end: closing.end})
		}
	}
	if at < place || scanner.err != nil {
		return 0, errXml
	}
	*undos = append(*undos, self.pack.set(self.main, applySplices(main, splices)))
	byteCount := len(main)
	if !change.isGone {
		held := one.name
		one.name = step.Text
		*undos = append(*undos, func() { one.name = held })
	} else {
		undo, err := self.pack.removeRelation(self.main, one.relation)
		if err != nil {
			return 0, err
		}
		*undos = append(*undos, undo)
		sheets := self.sheets
		self.sheets = slices.Delete(slices.Clone(sheets), place, place+1)
		*undos = append(*undos, func() { self.sheets = sheets })
		byteCount += len(one.data) + 96*one.cellCount
		// what only that sheet had goes with it
		after := self.pack.reachable()
		for _, name := range self.pack.names() {
			if key := partKey(name); before[key] && !after[key] {
				undo, err := self.pack.removeContentType(name)
				if err != nil {
					return 0, err
				}
				*undos = append(*undos, undo, self.pack.remove(name))
			}
		}
	}
	more, err := self.changePlaces(nil, change, undos)
	return byteCount + more, err
}

// The parts that the file's relations lead to, with the relations themselves.
func (self *officePackage) reachable() map[string]bool {
	reached := map[string]bool{}
	waiting := []string{""}
	for len(waiting) > 0 {
		part := waiting[len(waiting)-1]
		waiting = waiting[:len(waiting)-1]
		if part != "" && !self.has(relationsName(part)) {
			continue
		}
		if part != "" {
			reached[partKey(relationsName(part))] = true
		}
		relations, err := self.relations(part)
		if err != nil {
			continue
		}
		for _, one := range relations {
			if key := partKey(one.target); !one.isExternal && !reached[key] && self.has(one.target) {
				reached[key] = true
				waiting = append(waiting, one.target)
			}
		}
	}
	return reached
}

// Takes the relation of that id out, and gives the way back.
func (self *officePackage) removeRelation(part string, id string) (func(), error) {
	name := relationsName(part)
	data, err := self.part(name)
	if err != nil {
		return nil, err
	}
	scanner := newXmlScanner(data, self.limits.XmlDepth)
	for {
		token, ok := scanner.next()
		if !ok {
			return nil, errXml
		}
		if string(token.name) == "Relationship" && token.kind == xmlEmpty && xmlAttribute(data[token.start:token.end], "Id") == id {
			return self.set(name, applySplices(data, []splice{{start: token.start, end: token.end}})), nil
		}
	}
}

// Whether the cell has the name of a table's column.
func (self *sheet) isTableName(row int, column int) bool {
	return slices.ContainsFunc(self.tables, func(table *sheetTable) bool {
		return table.area.has(row, column) && row == table.area.row+table.headers-1 && table.headers > 0
	})
}

// Gives a table's column the name that its first cell gets: a table whose cells and names differ is damaged to other
// programs.
func (self *Workbook) nameTableColumn(one *sheet, row int, column int, value cellValue, undos *[]func()) error {
	for _, table := range one.tables {
		if !table.area.has(row, column) {
			continue
		}
		if table.totals > 0 && row > table.area.lastRow-table.totals {
			return refused(RefusedShape)
		}
		at := column - table.area.column
		if !one.isTableName(row, column) || at >= len(table.names) || table.names[at] == value.text {
			return nil
		}
		if value.kind != valueText || len(value.text) > 255 || slices.ContainsFunc(table.names, func(name string) bool { return strings.EqualFold(name, value.text) }) {
			return refused(RefusedName)
		}
		// a formula that names the column
		held := table.names[at]
		isNamed := func(text string) bool {
			return strings.Contains(text, "["+held) || strings.Contains(text, "@"+held)
		}
		for _, other := range self.sheets {
			found := false
			other.eachCell(func(row *sheetRow, cell *sheetCell) {
				found = found || cell.formula != nil && isNamed(cell.formula.text)
			})
			if found {
				return refused(RefusedShape)
			}
		}
		data, err := self.pack.part(table.part)
		if err != nil {
			return err
		}
		if isNamed(xmlPlain(data)) {
			return refused(RefusedShape)
		}
		place := -1
		changed, err := xmlRewrite(data, self.limits.XmlDepth, func(token *xmlToken, tag []byte, inner []byte) ([]byte, []byte) {
			if string(token.name) != "tableColumn" {
				return nil, nil
			}
			if place += 1; place != at {
				return nil, nil
			}
			written := xmlWithAttribute(tag, "name", "?")
			span, _ := xmlAttributeSpan(written, "name")
			return applySplices(written, []splice{{start: span.start, end: span.end, text: strings.ReplaceAll(officeEscape(value.text), "\n", "_x000a_")}}), nil
		})
		if err != nil {
			return err
		}
		names := table.names
		table.names = slices.Clone(names)
		table.names[at] = value.text
		*undos = append(*undos, self.pack.set(table.part, changed), func() { table.names = names })
		return nil
	}
	return nil
}
