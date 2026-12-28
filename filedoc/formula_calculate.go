package filedoc

// formula_calculate.go -- a formula's tree worked out. What can't be worked out here says so, and the workbook keeps the
// result that the file has. Nothing reaches outside of the workbook, and the work of one calculation is bounded.

import (
	"math"
	"strings"
	"time"
)

// What a calculation reads.
type formulaSource interface {
	// a sheet's id by its name, whatever its capitals
	sheetByName(name string) (int, bool)
	valueAt(sheet int, row int, column int) cellValue
	// gives each cell of the first rows and columns of an area to use, row by row, until it says no
	walkArea(area *gridArea, rows int, columns int, use func(value cellValue) bool)
	// how far the sheet is filled
	filled(sheet int) (rows int, columns int)
	isRowHidden(sheet int, row int) bool
}

type gridArea struct {
	sheet                            int
	row, column, lastRow, lastColumn int
}

func (self *gridArea) rowCount() int    { return self.lastRow - self.row + 1 }
func (self *gridArea) columnCount() int { return self.lastColumn - self.column + 1 }

// One value, cells of a sheet, or a table of values.
type formulaValue struct {
	value cellValue
	area  *gridArea
	rows  [][]cellValue
}

func single(value cellValue) formulaValue { return formulaValue{value: value} }

// As many letters as a cell can hold, counted as UTF-16 has them. Other programs take a file with a longer one for damaged.
const cellLetterCount = 32767

// No text of that many letters takes more bytes.
const cellByteCount = 3 * cellLetterCount

func fitsCell(text string) bool {
	if len(text) <= cellLetterCount {
		return true
	}
	if len(text) > cellByteCount {
		return false
	}
	count := 0
	for _, r := range text {
		if count += 1; r > 0xffff {
			count += 1
		}
	}
	return count <= cellLetterCount
}

// How many bytes of a text one step of the work makes, and how many it reads. So what a calculation can make is less than
// 100 MB, in one table or in all cells together.
const (
	madeByteCount = 16
	readByteCount = 64
)

type evaluation struct {
	source formulaSource
	// where the formula stands
	sheet, row, column int
	now                time.Time
	is1904             bool
	// what is left of the work
	work int
	// a part of the formula can't be calculated here
	isKept bool
	// the first error that a function's arguments had
	failed cellValue
	// inside of a function that takes tables: a range stands for all of its cells
	isTable bool
	depth   int
}

// The formula's result. False where it can't be worked out here.
func (self *evaluation) result(node *formulaNode) (cellValue, bool) {
	value := self.single(self.eval(node))
	if value.kind == valueEmpty {
		value = numberValue(0)
	}
	if value.kind == valueNumber {
		value = numberValue(value.number)
	}
	return value, !self.isKept && self.work > 0
}

func (self *evaluation) spend(count int) bool {
	self.work -= count
	return self.work > 0
}

// The work of a table before it is filled. Whoever fills it also ends once the work runs out, since its texts cost more.
func (self *evaluation) spendTable(rows int, columns int) bool {
	if int64(rows)*int64(columns) >= int64(self.work) {
		self.work = min(self.work, 0)
		return false
	}
	return self.spend(rows * columns)
}

// A text that the formula makes: a value where a cell can hold it.
func (self *evaluation) made(text string) cellValue {
	self.work -= len(text) / madeByteCount
	if !fitsCell(text) {
		return errorValue("#VALUE!")
	}
	return textValue(text)
}

// A cell's value, whose text costs by its length.
func (self *evaluation) read(value cellValue) cellValue {
	self.work -= len(value.text) / readByteCount
	return value
}

func (self *evaluation) compared(left cellValue, right cellValue) int {
	self.work -= (len(left.text) + len(right.text)) / readByteCount
	return compareValues(left, right)
}

func (self *evaluation) keep() formulaValue {
	self.isKept = true
	return single(errorValue("#NAME?"))
}

// Remembers the first error of a function's arguments, which is then its result.
func (self *evaluation) fail(name string) {
	if self.failed.kind != valueError {
		self.failed = errorValue(name)
	}
}

func (self *evaluation) eval(node *formulaNode) formulaValue {
	if !self.spend(1) || self.isKept {
		return single(errorValue("#N/A"))
	}
	switch node.kind {
	case nodeValue:
		return single(node.value)
	case nodeReference:
		return self.area(node.reference)
	case nodeCall:
		return self.call(node)
	case nodeMinus:
		return self.each(self.eval(node.args[0]), func(value cellValue) cellValue {
			return self.calculated("-", numberValue(0), value)
		})
	case nodePercent:
		return self.each(self.eval(node.args[0]), func(value cellValue) cellValue {
			return self.calculated("/", value, numberValue(100))
		})
	case nodeBinary:
		return self.binary(node.name, self.eval(node.args[0]), self.eval(node.args[1]))
	case nodeArray:
		self.spend(len(node.args))
		rows := [][]cellValue{}
		for i := 0; i < len(node.args); i += node.width {
			row := []cellValue{}
			for _, one := range node.args[i : i+node.width] {
				row = append(row, one.value)
			}
			rows = append(rows, row)
		}
		return formulaValue{rows: rows}
	case nodeMissing:
		return single(cellValue{})
	}
	return self.keep()
}

func (self *evaluation) area(reference *formulaReference) formulaValue {
	area := &gridArea{sheet: self.sheet, row: reference.from.row, column: reference.from.column, lastRow: reference.to.row, lastColumn: reference.to.column}
	if reference.sheetRaw != "" {
		id, ok := self.source.sheetByName(reference.sheet)
		if !ok {
			return single(errorValue("#REF!"))
		}
		area.sheet = id
	}
	if area.row < 0 {
		area.row, area.lastRow = 0, gridRowMost-1
	}
	if area.column < 0 {
		area.column, area.lastColumn = 0, gridColumnMost-1
	}
	return formulaValue{area: area}
}

func (self *evaluation) call(node *formulaNode) formulaValue {
	function := formulaFunctions[node.name]
	if function == nil {
		return self.keep()
	}
	if len(node.args) < function.least || len(node.args) > function.most {
		return single(errorValue("#VALUE!"))
	}
	if self.depth += 1; self.depth > formulaDepth {
		self.depth -= 1
		return self.keep()
	}
	before, wasTable := self.failed, self.isTable
	self.failed = cellValue{}
	if function.isTable {
		self.isTable = true
	}
	result := function.run(self, node.args)
	if self.failed.kind == valueError {
		result = single(self.failed)
	}
	self.failed, self.isTable = before, wasTable
	self.depth -= 1
	return result
}

// One value of what may be a range: its only cell, or the one beside the formula.
func (self *evaluation) single(value formulaValue) cellValue {
	if value.rows != nil {
		return value.rows[0][0]
	}
	area := value.area
	if area == nil {
		return value.value
	}
	if area.rowCount() == 1 && area.columnCount() == 1 {
		return self.read(self.source.valueAt(area.sheet, area.row, area.column))
	}
	if area.columnCount() == 1 && area.row <= self.row && self.row <= area.lastRow {
		return self.read(self.source.valueAt(area.sheet, self.row, area.column))
	}
	if area.rowCount() == 1 && area.column <= self.column && self.column <= area.lastColumn {
		return self.read(self.source.valueAt(area.sheet, area.row, self.column))
	}
	return errorValue("#VALUE!")
}

// How large a value is, a range as far as its sheet is filled.
func (self *evaluation) size(value formulaValue) (rows int, columns int) {
	switch {
	case value.rows != nil:
		return len(value.rows), len(value.rows[0])
	case value.area != nil:
		filledRows, filledColumns := self.source.filled(value.area.sheet)
		return max(min(value.area.rowCount(), filledRows-value.area.row), 1), max(min(value.area.columnCount(), filledColumns-value.area.column), 1)
	}
	return 1, 1
}

func (self *evaluation) at(value formulaValue, row int, column int) cellValue {
	switch {
	case value.rows != nil:
		return value.rows[row][column]
	case value.area != nil:
		self.work -= 1
		return self.read(self.source.valueAt(value.area.sheet, value.area.row+row, value.area.column+column))
	}
	return value.value
}

// Gives each value of a range or a table to use, row by row, until it says no.
func (self *evaluation) walk(value formulaValue, use func(value cellValue) bool) {
	rows, columns := self.size(value)
	if value.area != nil && value.rows == nil {
		self.source.walkArea(value.area, rows, columns, func(held cellValue) bool {
			self.work -= 1
			return self.work > 0 && use(self.read(held))
		})
		return
	}
	for i := range rows {
		for j := range columns {
			if self.work <= 0 || !use(self.at(value, i, j)) {
				return
			}
		}
	}
}

func (self *evaluation) isMany(value formulaValue) bool {
	return value.rows != nil || self.isTable && value.area != nil && (value.area.rowCount() > 1 || value.area.columnCount() > 1)
}

func (self *evaluation) each(value formulaValue, change func(cellValue) cellValue) formulaValue {
	if !self.isMany(value) {
		return single(change(self.single(value)))
	}
	rows, columns := self.size(value)
	if !self.spendTable(rows, columns) {
		return single(errorValue("#N/A"))
	}
	out := make([][]cellValue, rows)
	for i := range out {
		out[i] = make([]cellValue, columns)
		for j := range out[i] {
			if out[i][j] = change(self.at(value, i, j)); self.work <= 0 {
				return single(errorValue("#N/A"))
			}
		}
	}
	return formulaValue{rows: out}
}

func (self *evaluation) binary(sign string, left formulaValue, right formulaValue) formulaValue {
	if !self.isMany(left) && !self.isMany(right) {
		return single(self.calculated(sign, self.single(left), self.single(right)))
	}
	if !self.isMany(left) {
		left = single(self.single(left))
	}
	if !self.isMany(right) {
		right = single(self.single(right))
	}
	leftRows, leftColumns := self.size(left)
	rightRows, rightColumns := self.size(right)
	rows, columns := max(leftRows, rightRows), max(leftColumns, rightColumns)
	if !self.spendTable(rows, columns) {
		return single(errorValue("#N/A"))
	}
	pick := func(value formulaValue, rows int, columns int, row int, column int) cellValue {
		// one row or column stands for all
		if rows == 1 {
			row = 0
		}
		if columns == 1 {
			column = 0
		}
		if row >= rows || column >= columns {
			return errorValue("#N/A")
		}
		return self.at(value, row, column)
	}
	out := make([][]cellValue, rows)
	for i := range out {
		out[i] = make([]cellValue, columns)
		for j := range out[i] {
			out[i][j] = self.calculated(sign, pick(left, leftRows, leftColumns, i, j), pick(right, rightRows, rightColumns, i, j))
			if self.work <= 0 {
				return single(errorValue("#N/A"))
			}
		}
	}
	return formulaValue{rows: out}
}

// A value as a number, with the error of one that isn't.
func (self *evaluation) numberOf(value cellValue) (float64, cellValue) {
	switch value.kind {
	case valueNumber, valueBool:
		return value.number, cellValue{}
	case valueError:
		return 0, value
	case valueText:
		if len(value.text) > 255 {
			// too long for a number or a day
			return 0, errorValue("#VALUE!")
		}
		if held, _ := readInput(value.text, self.is1904); held.kind == valueNumber {
			return held.number, cellValue{}
		}
		return 0, errorValue("#VALUE!")
	}
	return 0, cellValue{}
}

func (self *evaluation) calculated(sign string, left cellValue, right cellValue) cellValue {
	if left.kind == valueError {
		return left
	}
	if right.kind == valueError {
		return right
	}
	switch sign {
	case "&":
		one, two := plainText(left), plainText(right)
		if len(one)+len(two) > cellByteCount {
			return errorValue("#VALUE!")
		}
		return self.made(one + two)
	case "=", "<>", "<", ">", "<=", ">=":
		order := self.compared(left, right)
		switch sign {
		case "=":
			return boolValue(order == 0)
		case "<>":
			return boolValue(order != 0)
		case "<":
			return boolValue(order < 0)
		case ">":
			return boolValue(order > 0)
		case "<=":
			return boolValue(order <= 0)
		}
		return boolValue(order >= 0)
	}
	one, failed := self.numberOf(left)
	if failed.kind == valueError {
		return failed
	}
	two, failed := self.numberOf(right)
	if failed.kind == valueError {
		return failed
	}
	switch sign {
	case "+", "-":
		if sign == "-" {
			two = -two
		}
		sum := one + two
		if math.Abs(sum) < 1e-15*math.Max(math.Abs(one), math.Abs(two)) {
			// what is left of 0.3-0.1-0.2
			sum = 0
		}
		return numberValue(sum)
	case "*":
		return numberValue(one * two)
	case "/":
		if two == 0 {
			return errorValue("#DIV/0!")
		}
		return numberValue(one / two)
	case "^":
		if one == 0 && two == 0 {
			return errorValue("#NUM!")
		}
		return numberValue(math.Pow(one, two))
	}
	return errorValue("#VALUE!")
}

// A value inside of a text.
func plainText(value cellValue) string {
	if value.kind == valueNumber {
		return exactText(value.number)
	}
	return formattedText(value, "", false)
}

// Numbers stand before texts, and those before truths. An empty cell equals 0 and "".
func compareValues(left cellValue, right cellValue) int {
	fill := func(value cellValue, other cellValue) cellValue {
		if value.kind != valueEmpty {
			return value
		}
		switch other.kind {
		case valueText:
			return textValue("")
		case valueBool:
			return boolValue(false)
		}
		return numberValue(0)
	}
	left, right = fill(left, right), fill(right, left)
	if left.kind != right.kind {
		return int(left.kind) - int(right.kind)
	}
	if left.kind == valueText {
		return strings.Compare(strings.ToLower(left.text), strings.ToLower(right.text))
	}
	one, two := left.number, right.number
	if one == two || math.Abs(one-two) <= 1e-15*math.Max(math.Abs(one), math.Abs(two)) {
		return 0
	}
	if one < two {
		return -1
	}
	return 1
}

// The values that a function's arguments give, each reduced to one.
func (self *evaluation) value(node *formulaNode) cellValue { return self.single(self.eval(node)) }

func (self *evaluation) number(node *formulaNode) float64 {
	number, failed := self.numberOf(self.value(node))
	if failed.kind == valueError {
		self.fail(failed.text)
	}
	return number
}

// The argument at at, or other where it is left out.
func (self *evaluation) numberOr(args []*formulaNode, at int, other float64) float64 {
	if at >= len(args) || args[at].kind == nodeMissing {
		return other
	}
	return self.number(args[at])
}

func (self *evaluation) whole(node *formulaNode) int {
	number := math.Floor(self.number(node))
	return int(math.Max(math.Min(number, 1e9), -1e9))
}

func (self *evaluation) text(node *formulaNode) string {
	value := self.value(node)
	if value.kind == valueError {
		self.fail(value.text)
	}
	return plainText(value)
}

func (self *evaluation) isTrue(value cellValue) bool {
	switch value.kind {
	case valueText:
		if strings.EqualFold(value.text, "true") {
			return true
		}
		if !strings.EqualFold(value.text, "false") {
			self.fail("#VALUE!")
		}
		return false
	case valueError:
		self.fail(value.text)
		return false
	}
	return value.number != 0
}

// The numbers of all arguments: of a range the cells that hold one, of a value what it means.
func (self *evaluation) numbers(args []*formulaNode) []float64 {
	numbers := []float64{}
	for _, one := range args {
		value := self.eval(one)
		if value.area == nil && value.rows == nil {
			if one.kind == nodeMissing {
				continue
			}
			number, failed := self.numberOf(value.value)
			if failed.kind == valueError {
				self.fail(failed.text)
			}
			numbers = append(numbers, number)
			continue
		}
		self.walk(value, func(held cellValue) bool {
			switch held.kind {
			case valueNumber:
				numbers = append(numbers, held.number)
			case valueError:
				self.fail(held.text)
				return false
			}
			return true
		})
	}
	return numbers
}

// Whether a value is what a condition such as ">5", "<>x" or "a*" asks for.
func (self *evaluation) condition(value cellValue) func(value cellValue) bool {
	if value.kind == valueError {
		return func(held cellValue) bool { return held.kind == valueError && held.text == value.text }
	}
	if value.kind != valueText {
		return func(held cellValue) bool {
			return held.kind != valueEmpty && held.kind != valueError && self.compared(held, value) == 0
		}
	}
	sign, text := "=", value.text
	for _, one := range []string{"<=", ">=", "<>", "<", ">", "="} {
		if rest, ok := strings.CutPrefix(text, one); ok {
			sign, text = one, rest
			break
		}
	}
	wanted, _ := readInput(text, self.is1904)
	if wanted.kind != valueText && wanted.kind != valueEmpty {
		return func(held cellValue) bool {
			if held.kind == valueText {
				if number, _ := readInput(held.text, self.is1904); number.kind == wanted.kind && (sign == "=" || sign == "<>") {
					held = number
				}
			}
			if held.kind != wanted.kind {
				return sign == "<>"
			}
			return self.calculated(sign, held, wanted).number != 0
		}
	}
	if sign == "=" || sign == "<>" {
		pattern := []rune(strings.ToLower(text))
		return func(held cellValue) bool {
			matches := false
			if text == "" {
				matches = held.kind == valueEmpty || held.kind == valueText && held.text == "" && value.text == ""
			} else if held.kind == valueText {
				matches = self.matches([]rune(strings.ToLower(held.text)), pattern)
			}
			return matches == (sign == "=")
		}
	}
	return func(held cellValue) bool {
		return held.kind == valueText && self.calculated(sign, held, textValue(text)).number != 0
	}
}

// * is any letters, ? is one, and ~ takes the meaning of the next. False too where the work runs out: stars and letters
// that are nearly the same can take as many steps as both have letters, one by the other.
func (self *evaluation) matches(letters []rune, signs []rune) bool {
	at, sign := 0, 0
	star, from := -1, 0
	for steps := 1; at < len(letters); steps += 1 {
		if steps%readByteCount == 0 && !self.spend(1) {
			return false
		}
		switch {
		case sign < len(signs) && signs[sign] == '*':
			star, from = sign, at
			sign += 1
			continue
		case sign < len(signs) && signs[sign] == '~' && sign+1 < len(signs) && signs[sign+1] == letters[at]:
			sign += 2
			at += 1
			continue
		case sign < len(signs) && (signs[sign] == '?' || signs[sign] == letters[at] && signs[sign] != '~'):
			sign += 1
			at += 1
			continue
		}
		if star < 0 {
			return false
		}
		from += 1
		at, sign = from, star+1
	}
	for sign < len(signs) && signs[sign] == '*' {
		sign += 1
	}
	return sign == len(signs)
}
