package filedoc

// workbook_calculate.go -- what follows from a change: the formulas that read a changed cell are worked out again, and
// those that read them. A result that can't be worked out here stays what the file has and is shown as old.

import (
	"slices"
	"strings"
)

// A sheet, a row and a column in one number.
type cellKey uint64

func keyOf(sheet int, row int, column int) cellKey {
	return cellKey(sheet)<<34 | cellKey(row)<<14 | cellKey(column)
}

func (self cellKey) place() (sheet int, row int, column int) {
	return int(self >> 34), int(self >> 14 & (1<<20 - 1)), int(self & (1<<14 - 1))
}

func (self *gridArea) has(row int, column int) bool {
	return self.row <= row && row <= self.lastRow && self.column <= column && column <= self.lastColumn
}

// Which formulas read which cells.
type formulaGraph struct {
	cells map[cellKey][]formulaReader
	areas map[gridArea]*areaReaders
	// by a sheet and a column, what reads a range that has it. A range over many columns is in wide
	columns map[cellKey][]*areaReaders
	wide    []*areaReaders
	// how many places columns has. Past wideLinkCount every range is in wide
	linkCount int
}

const wideLinkCount = 4000000

// How many pieces a formula's tree has where every formula that a file may have is there. A piece takes some 150 bytes.
const formulaPieceCount = 12

type areaReaders struct {
	area    gridArea
	readers []formulaReader
}

// A cell that read with a formula. It still does while the formula stands in it.
type formulaReader struct {
	key     cellKey
	formula *sheetFormula
}

func (self *Workbook) isReading(reader formulaReader) bool {
	sheet, row, column := reader.key.place()
	if one := self.sheet(sheet); one != nil {
		cell := one.cell(row, column)
		return cell != nil && cell.formula == reader.formula
	}
	return false
}

func (self *Workbook) sheetByName(name string) (int, bool) {
	for _, one := range self.sheets {
		if !one.isChart && strings.EqualFold(one.name, name) {
			return one.id, true
		}
	}
	return 0, false
}

func (self *Workbook) valueAt(sheet int, row int, column int) cellValue {
	if one := self.sheet(sheet); one != nil {
		if cell := one.cell(row, column); cell != nil {
			self.isOldRead = self.isOldRead || cell.isOld
			return cell.value
		}
	}
	return cellValue{}
}

func (self *Workbook) walkArea(area *gridArea, rows int, columns int, use func(value cellValue) bool) {
	one := self.sheet(area.sheet)
	if one == nil {
		return
	}
	at, _ := one.rowPlace(area.row)
	for i := range rows {
		cells := []sheetCell{}
		if at < len(one.rows) && one.rows[at].index == area.row+i {
			cells = one.rows[at].cells
			at += 1
		}
		place := 0
		if len(cells) > 4 {
			place, _ = slices.BinarySearchFunc(cells, area.column, func(one sheetCell, column int) int { return int(one.column) - column })
		}
		for j := range columns {
			value := cellValue{}
			for place < len(cells) && int(cells[place].column) < area.column+j {
				place += 1
			}
			if place < len(cells) && int(cells[place].column) == area.column+j {
				value = cells[place].value
				self.isOldRead = self.isOldRead || cells[place].isOld
			}
			if !use(value) {
				return
			}
		}
	}
}

func (self *Workbook) filled(sheet int) (int, int) { return self.Size(sheet) }

func (self *Workbook) isRowHidden(sheet int, row int) bool {
	one := self.sheet(sheet)
	return one != nil && one.isRowHidden(row)
}

// The tree of a formula, nil for one that can't be worked out here.
func (self *Workbook) tree(formula *sheetFormula) *formulaNode {
	if formula.isRead {
		return formula.node
	}
	if formula.isArray {
		formula.isRead = true
		return nil
	}
	if self.pieceCount > formulaPieceCount*self.limits.FormulaCount {
		self.isCut, self.isLost = true, true
		return nil
	}
	formula.isRead = true
	depth, nameByteCount := 0, 0
	var names func(name string) *formulaNode
	names = func(name string) *formulaNode {
		text, ok := self.names[name]
		if !ok {
			return nil
		}
		// names that each have the next many times would grow without an end
		if nameByteCount+len(text) > 2*formulaByteCount {
			return &formulaNode{kind: nodeKept}
		}
		nameByteCount += len(text) + 1
		if depth += 1; depth > 8 {
			depth -= 1
			return &formulaNode{kind: nodeKept}
		}
		defer func() { depth -= 1 }()
		node, ok := parseFormula(text, names)
		if !ok {
			return &formulaNode{kind: nodeKept}
		}
		node.references(func(reference *formulaReference) {
			for _, cell := range []formulaCell{reference.from, reference.to} {
				if cell.row >= 0 && !cell.isRowFixed || cell.column >= 0 && !cell.isColFixed || reference.sheetRaw == "" {
					// it moves with the cell that uses the name
					ok = false
				}
			}
		})
		if !ok {
			return &formulaNode{kind: nodeKept}
		}
		return node
	}
	if node, ok := parseFormula(formula.text, names); ok {
		formula.node = node
		formula.pieceCount = node.count()
	}
	formula.pieceCount += nameByteCount / 4
	return formula.node
}

func (self *formulaGraph) add(book *Workbook, key cellKey, formula *sheetFormula) {
	reader := formulaReader{key: key, formula: formula}
	node := book.tree(formula)
	book.pieceCount += formula.pieceCount
	if node == nil {
		// what it reads is still known where its pieces are
		if formula.isArray {
			node, _ = parseFormula(formula.text, nil)
		}
		if node == nil {
			return
		}
	}
	own, _, _ := key.place()
	node.references(func(reference *formulaReference) {
		sheet := own
		if reference.sheetRaw != "" {
			id, ok := book.sheetByName(reference.sheet)
			if !ok {
				return
			}
			sheet = id
		}
		area := gridArea{sheet: sheet, row: max(reference.from.row, 0), column: max(reference.from.column, 0), lastRow: reference.to.row, lastColumn: reference.to.column}
		if area.lastRow < 0 {
			area.lastRow = gridRowMost - 1
		}
		if area.lastColumn < 0 {
			area.lastColumn = gridColumnMost - 1
		}
		if area.rowCount() == 1 && area.columnCount() == 1 {
			key := keyOf(sheet, area.row, area.column)
			self.cells[key] = append(self.cells[key], reader)
			return
		}
		readers := self.areas[area]
		if readers == nil {
			readers = &areaReaders{area: area}
			self.areas[area] = readers
			if area.columnCount() > 64 || self.linkCount > wideLinkCount {
				self.wide = append(self.wide, readers)
			} else {
				self.linkCount += area.columnCount()
				for column := area.column; column <= area.lastColumn; column += 1 {
					key := keyOf(sheet, 0, column)
					self.columns[key] = append(self.columns[key], readers)
				}
			}
		}
		readers.readers = append(readers.readers, reader)
	})
}

// Gives each cell whose formula reads another to use, and what looking cost.
func (self *formulaGraph) readers(book *Workbook, key cellKey, use func(reader cellKey)) int {
	sheet, row, column := key.place()
	cost := 1 + len(self.wide)
	for _, one := range self.cells[key] {
		if book.isReading(one) {
			use(one.key)
		}
		cost += 1
	}
	each := func(held []*areaReaders) {
		for _, one := range held {
			cost += 1
			if one.area.sheet == sheet && one.area.has(row, column) {
				for _, reader := range one.readers {
					if book.isReading(reader) {
						use(reader.key)
					}
					cost += 1
				}
			}
		}
	}
	each(self.columns[keyOf(sheet, 0, column)])
	each(self.wide)
	return cost
}

func (self *Workbook) graphOf() *formulaGraph {
	if self.graph != nil {
		return self.graph
	}
	self.pieceCount = 0
	self.graph = &formulaGraph{cells: map[cellKey][]formulaReader{}, areas: map[gridArea]*areaReaders{}, columns: map[cellKey][]*areaReaders{}}
	for _, one := range self.sheets {
		one.eachCell(func(row *sheetRow, cell *sheetCell) {
			if cell.formula != nil {
				self.graph.add(self, keyOf(one.id, row.index, int(cell.column)), cell.formula)
			}
		})
	}
	return self.graph
}

// Works out what follows from cells that a person changed. False where one of them now reads itself.
func (self *Workbook) follow(seeds []cellKey, undos *[]func()) bool {
	before, circles := self.calculate(seeds, true, true)
	*undos = append(*undos, self.wayBack(before))
	for _, seed := range seeds {
		if circles[seed] {
			return false
		}
	}
	return true
}

func (self *Workbook) wayBack(before []cellBefore) func() {
	return func() {
		for _, one := range slices.Backward(before) {
			sheet, row, _ := one.key.place()
			if held := self.sheet(sheet); held != nil {
				held.put(row, one.cell)
			}
		}
	}
}

type cellBefore struct {
	key  cellKey
	cell sheetCell
}

// Works out the seeds that are formulas, and all that reads what is another value then. isTouched says that the seeds are
// new, and not only asked again; isWritten that the results go in the file, and not only on the screen. Answers the cells
// as they were, and those that read themselves.
func (self *Workbook) calculate(seeds []cellKey, isTouched bool, isWritten bool) ([]cellBefore, map[cellKey]bool) {
	graph := self.graphOf()
	before := []cellBefore{}
	// how many of those that a cell reads are still to be worked out
	waiting := map[cellKey]int{}
	order := []cellKey{}
	asked, touched := map[cellKey]bool{}, map[cellKey]bool{}
	for _, seed := range seeds {
		if _, ok := waiting[seed]; !ok {
			waiting[seed] = 0
			order = append(order, seed)
			asked[seed], touched[seed] = true, isTouched
		}
	}
	work := self.limits.WorkCount
	for i := 0; i < len(order) && work > 0; i += 1 {
		work -= graph.readers(self, order[i], func(reader cellKey) {
			if _, ok := waiting[reader]; !ok {
				order = append(order, reader)
			}
			waiting[reader] += 1
		})
	}
	if work <= 0 {
		self.isLost = true
		return before, nil
	}
	ready := []cellKey{}
	for _, key := range order {
		if waiting[key] == 0 {
			ready = append(ready, key)
		}
	}
	now := self.now()
	for i := 0; i < len(ready); i += 1 {
		key := ready[i]
		id, row, column := key.place()
		one := self.sheet(id)
		isOther := asked[key] && isTouched
		var cell *sheetCell
		if one != nil {
			cell = one.cell(row, column)
		}
		if cell != nil && cell.formula != nil && (asked[key] || touched[key]) {
			value, isOld := cell.value, cell.isOld || touched[key]
			if node := self.tree(cell.formula); node != nil && !node.isKept() && work > 0 {
				self.isOldRead = false
				run := &evaluation{source: self, sheet: id, row: row, column: column, now: now, is1904: self.is1904, work: work}
				if result, ok := run.result(node); ok {
					value, isOld = result, self.isOldRead
				}
				work = run.work
			}
			if value != cell.value || isOld != cell.isOld {
				isOther = true
				before = append(before, cellBefore{key: key, cell: *cell})
				if value != cell.value {
					cell.shared = -1
					if isWritten {
						cell.isChanged, one.isDirty = true, true
						one.rowAt(row).isChanged = true
					}
				}
				cell.value, cell.isOld = value, isOld
			}
		}
		work -= graph.readers(self, key, func(reader cellKey) {
			touched[reader] = touched[reader] || isOther
			if waiting[reader] -= 1; waiting[reader] == 0 {
				ready = append(ready, reader)
			}
		})
	}
	if work <= 0 {
		self.isLost = true
	}
	if len(ready) == len(order) {
		return before, nil
	}
	circles := map[cellKey]bool{}
	for _, key := range order {
		if waiting[key] <= 0 {
			continue
		}
		circles[key] = true
		id, row, column := key.place()
		if one := self.sheet(id); one != nil {
			if cell := one.cell(row, column); cell != nil && !cell.isOld {
				before = append(before, cellBefore{key: key, cell: *cell})
				cell.isOld = true
			}
		}
	}
	return before, circles
}

// Works out all formulas again, after rows, columns or a sheet came or went.
func (self *Workbook) calculateAll(undos *[]func()) {
	seeds := []cellKey{}
	for _, one := range self.sheets {
		one.eachCell(func(row *sheetRow, cell *sheetCell) {
			if cell.formula != nil {
				seeds = append(seeds, keyOf(one.id, row.index, int(cell.column)))
			}
		})
	}
	before, _ := self.calculate(seeds, false, true)
	*undos = append(*undos, self.wayBack(before))
}
