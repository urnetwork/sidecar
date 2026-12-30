package calc

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/decimal"
)

// What a part of an expression comes to: one value, or the values of cells.
type operand struct {
	value
	cells *cells
}

type cells struct {
	values []value
	width  int
	// It is one cell of the table, which counts as its value and in a function as a range of one.
	isCell bool
	// Which cells of the table they are, nil for values that were reckoned.
	columns []int
	rows    []int
}

// The column and the row of the sheet that a value is from.
func (self *cells) place(at int) (column int, row int, ok bool) {
	if self.columns == nil || len(self.rows) <= at/self.width {
		return 0, 0, false
	}
	return self.columns[at%self.width], self.rows[at/self.width], true
}

// Reckons parsed statements over one set of the table's rows. Not safe for concurrent use.
type evaluator struct {
	ctx      context.Context
	text     string
	settings *Settings
	sheet    *sheet
	// The sheet's rows that count, by their place.
	rows []int
	// bc's scale, -1 where the expression sets none: the places that a division is cut off at.
	scale     int
	variables map[string]operand
	facts     *facts
	// The time now, in the zone whose day it is.
	now func() time.Time
	// Args.ZoneText.
	zoneText func() string
	// It asks which rows count.
	inWhere bool
}

// What the caller should know of what was reckoned, once however often it came up.
type facts struct {
	// Cells that hold no number, which a function passed over, in the order of the table.
	leftOut map[[2]int]bool
	// Columns without any number that a range took in.
	wordColumns map[int]bool
	// Ranges that a header or the end of the table cut, and those with nothing in them.
	cut     []string
	empties []string
	// The columns that were read, by their place.
	columns map[int]bool
	// What the where says and what came of it, the cells that it asked to be more or less than a number and that hold a text,
	// and what functions tell: a condition of SUMIF that no cell meets, texts that differ by their case.
	wheres []string
	unlike int
	told   []string
}

func newFacts() *facts {
	return &facts{leftOut: map[[2]int]bool{}, wordColumns: map[int]bool{}, columns: map[int]bool{}}
}

func addOnce(texts *[]string, text string) {
	if !slices.Contains(*texts, text) {
		*texts = append(*texts, text)
	}
}

func (self *evaluator) source(one *node) string {
	if one.from < 0 || len(self.text) < one.to || one.to < one.from {
		return ""
	}
	return self.text[one.from:one.to]
}

func (self *evaluator) stopped() bool { return self.ctx.Err() != nil }

func scalar(one value) operand { return operand{value: one} }

func (self *evaluator) evaluate(one *node) operand {
	if self.stopped() {
		return scalar(fail(failureNumber, "it takes longer than %s", self.settings.Timeout))
	}
	switch one.kind {
	case nodeValue:
		if one.operator != "" {
			return self.variables[one.operator]
		}
		return scalar(one.value)
	case nodeRegion:
		return self.region(one)
	case nodeNegate:
		return self.each(one, func(values []value) value {
			made := values[0]
			made.number = made.number.Negate()
			return made
		}, self.evaluate(one.parts[0]))
	case nodePercent:
		return self.each(one, func(values []value) value {
			made := values[0]
			made.number, made.places = decimal.Number{Value: made.number.Value, Scale: made.number.Scale + 2}, 0
			return made
		}, self.evaluate(one.parts[0]))
	case nodeFactorial:
		return self.each(one, func(values []value) value { return self.factorial(values[0]) }, self.evaluate(one.parts[0]))
	case nodeBinary:
		return self.binary(one)
	case nodePowers:
		return self.powers(one)
	case nodeCall:
		return self.call(one)
	}
	return operand{}
}

// The cells of a region that this evaluator's rows hold.
func (self *evaluator) region(one *node) operand {
	region := one.region
	for _, column := range region.columns {
		self.facts.columns[column] = true
	}
	if region.isCell {
		return self.cell(one)
	}
	made := &cells{width: len(region.columns), columns: region.columns}
	lastRow, headerRow := 0, 0
	for _, table := range self.sheet.tables {
		lastRow, headerRow = max(lastRow, table.lastRow), max(headerRow, table.headerRow)
	}
	if region.first != 0 && region.first <= headerRow {
		addOnce(&self.facts.cut, "the header in row 1 isn't part of "+self.source(one))
	}
	if region.last != 0 && lastRow < region.last {
		addOnce(&self.facts.cut, self.source(one)+" ends with the table, at row "+wholeValue(int64(lastRow)).show(self.settings))
	}
	for _, row := range self.rows {
		number := self.sheet.rows[row].number
		if number < region.first || region.last != 0 && region.last < number {
			continue
		}
		made.rows = append(made.rows, row)
		for _, column := range region.columns {
			made.values = append(made.values, self.sheet.load(column).values[row])
		}
	}
	if len(made.values) == 0 {
		if len(self.rows) != 0 {
			addOnce(&self.facts.empties, self.source(one))
		}
	}
	for _, at := range region.columns {
		if signs := self.sheet.columns[at].moneySigns; signs != nil {
			first := ""
			for _, row := range made.rows {
				if sign := signs[row]; first == "" {
					first = sign
				} else if sign != "" && sign != first {
					return scalar(fail(failureUnclear, "%s has amounts in %s and in %s, as in %s. Reckon with each by itself", self.sheet.title(at), first, sign, self.sheet.cellName(at, row)))
				}
			}
		}
	}
	return operand{cells: made}
}

// One cell. In several tables it would be one of each.
func (self *evaluator) cell(one *node) operand {
	at, number := one.region.columns[0], one.region.first
	if 1 < len(self.sheet.tables) {
		return scalar(fail(failureUnclear, "%s is a cell of each of the %d files. Name one file, or a column", self.source(one), len(self.sheet.tables)))
	}
	table := self.sheet.tables[0]
	if number == table.headerRow {
		return scalar(textValue(self.sheet.columns[at].name))
	}
	if table.lastRow < number {
		return scalar(fail(failureMissing, "%s is below the table, which ends at row %d", self.source(one), table.lastRow))
	}
	made := &cells{width: 1, isCell: true, columns: []int{at}}
	found := operand{cells: made}
	for _, row := range self.rows {
		if self.sheet.rows[row].number == number {
			made.rows, made.values = []int{row}, []value{self.sheet.load(at).values[row]}
			found.value = made.values[0]
		}
	}
	return found
}

// What a function of one value of each operand takes.
type wanted uint8

const (
	wantsAll wanted = iota
	// It never sees a text, and an empty cell is 0.
	wantsNumbers
	// Days too, as they are written, and empty cells.
	wantsNumbersAndDays
)

// Reckons one value of each value of the operands, a cell at a time.
func (self *evaluator) each(one *node, reckon func(values []value) value, operands ...operand) operand {
	return self.eachOf(one, wantsNumbers, reckon, operands...)
}

func (self *evaluator) eachOf(one *node, wanted wanted, reckon func(values []value) value, operands ...operand) operand {
	var widest *cells
	for _, operand := range operands {
		if operand.cells == nil || operand.cells.isCell {
			continue
		}
		if widest != nil && (len(widest.values) != len(operand.cells.values) || widest.width != operand.cells.width) {
			return scalar(fail(failureMissing, "%s: one part has %d cells and the other %d", self.source(one), len(widest.values), len(operand.cells.values)))
		}
		widest = operand.cells
	}
	values := make([]value, len(operands))
	at := func(i int) value {
		for j, operand := range operands {
			from, place := operand.cells, i
			if values[j] = operand.value; from != nil {
				if from.isCell {
					place = 0
				}
				if place < len(from.values) {
					values[j] = from.values[place]
				}
			}
			if wanted == wantsAll {
				continue
			}
			if values[j].kind == valueFailure {
				return values[j]
			}
			column, row, isPlaced := 0, 0, false
			if from != nil {
				column, row, isPlaced = from.place(place)
			}
			if wanted == wantsNumbersAndDays {
				if values[j].kind == valueBlank {
					// also of a cell that isn't among a group's rows
					values[j].isDay = values[j].isDay || from != nil && from.columns != nil && self.sheet.load(from.columns[place%from.width]).hasDays
					continue
				}
				if _, _, ok := partDay(values[j].text); ok {
					continue
				}
			}
			number, ok := values[j].asNumber()
			if !ok {
				kind := "no number"
				if wanted == wantsNumbersAndDays {
					kind = "neither a number nor a day"
				}
				if isPlaced {
					return fail(failureValue, "%s holds %q, which is %s", self.sheet.cellName(column, row), shorten(values[j].text, self.settings), kind)
				}
				return fail(failureValue, "%q is %s%s", shorten(values[j].text, self.settings), kind, self.hintOf(one, values[j]))
			}
			values[j] = number
		}
		return self.settled(reckon(values))
	}
	if widest == nil {
		return scalar(at(0))
	}
	made := &cells{width: widest.width, values: make([]value, len(widest.values))}
	for i := range made.values {
		if i%1024 == 0 && self.stopped() {
			return scalar(fail(failureNumber, "it takes longer than %s", self.settings.Timeout))
		}
		made.values[i] = at(i)
	}
	return operand{cells: made}
}

// Keeps a number that can't be exact to the digits that are reckoned with, and refuses one that is too large.
func (self *evaluator) settled(one value) value {
	if one.kind != valueNumber {
		return one
	}
	if self.settings.DigitCount < digitCount(one.number)-one.number.Scale {
		return fail(failureNumber, "a number of more than %d digits", self.settings.DigitCount)
	}
	if !one.about && self.settings.DigitCount < one.number.Scale {
		if one.number = trimmed(one.number, 0); self.settings.DigitCount < one.number.Scale {
			one.about = true
		}
	}
	if one.about {
		one.number = trimmed(significant(one.number, self.settings.WorkDigitCount), 0)
	}
	return one
}

// The number as it is meant: one that a third made 0.99...9 is 1. For what looks at the last digit.
func (self *evaluator) meant(one value) value {
	if one.about {
		one.number = trimmed(significant(one.number, self.settings.WorkDigitCount-10), 0)
	}
	return one
}

func (self *evaluator) binary(one *node) operand {
	if one.operator == "not" {
		return scalar(fail(failureUnclear, "not stands only in a where"))
	}
	left, right := self.evaluate(one.parts[0]), self.evaluate(one.parts[1])
	switch one.operator {
	case "and", "or":
		return scalar(fail(failureUnclear, "%s stands only in a where", one.operator))
	case "&":
		return self.eachOf(one, wantsAll, func(values []value) value {
			text := ""
			for _, one := range values {
				if one.kind == valueFailure {
					return one
				}
				// a number is joined without the zeros that a column shows it with
				one.places = 0
				text += one.show(self.settings)
			}
			return textValue(text)
		}, left, right)
	case "like":
		return self.eachOf(one, wantsAll, func(values []value) value {
			if values[0].kind == valueFailure {
				return values[0]
			}
			// % is * in a database
			return truthValue(matches(strings.ReplaceAll(values[1].text, "%", "*"), values[0].show(self.settings)))
		}, left, right)
	case "=", "<>", "<", "<=", ">", ">=":
		return self.eachOf(one, wantsAll, func(values []value) value { return self.compare(one, values[0], values[1]) }, left, right)
	}
	if (one.operator == "+" || one.operator == "-") && one.parts[1].kind == nodePercent && !one.parts[1].inBrackets && one.parts[0].kind != nodePercent {
		return self.each(one, func(values []value) value { return self.withPercent(one, values[0], values[1]) }, left, right)
	}
	if one.operator == "+" || one.operator == "-" {
		return self.eachOf(one, wantsNumbersAndDays, func(values []value) value { return self.operateDays(one, values[0], values[1]) }, left, right)
	}
	return self.each(one, func(values []value) value { return self.operate(one, one.operator, values[0], values[1]) }, left, right)
}

// 80 + 15% is 80.15 in Excel and 92 on a calculator.
func (self *evaluator) withPercent(one *node, left value, right value) value {
	excel := self.operate(one, one.operator, left, right)
	calculator := self.operate(one, "*", left, self.operate(one, one.operator, wholeValue(1), right))
	if excel.kind == valueNumber && calculator.kind == valueNumber && excel.number.Compare(calculator.number) == 0 {
		return excel
	}
	percent := self.source(one.parts[1])
	before := self.source(one.parts[0])
	return fail(failureUnclear, "%s is %s in Excel and %s on a calculator. Write %s %s (%s) or %s * (1 %s %s)", self.source(one), excel.show(self.settings),
		calculator.show(self.settings), before, one.operator, percent, before, one.operator, percent)
}

func (self *evaluator) operate(one *node, operator string, left value, right value) value {
	made := value{kind: valueNumber, places: max(left.places, right.places), about: left.about || right.about}
	switch operator {
	case "+":
		made.number = left.number.Add(right.number)
	case "-":
		made.number = left.number.Add(right.number.Negate())
	case "*":
		if self.settings.DigitCount < digitCount(left.number)+digitCount(right.number)-left.number.Scale-right.number.Scale-1 {
			return fail(failureNumber, "%s is a number of more than %d digits", self.source(one), self.settings.DigitCount)
		}
		if 0 <= self.scale {
			made.number = left.number.Multiply(right.number, self.scale)
			made.places = made.number.Scale
		} else {
			made.places = min(made.places, factorPlaces)
			made.number = trimmed(left.number.Multiply(right.number, left.number.Scale+right.number.Scale), made.places)
		}
	case "/":
		return self.divide(one, left, right)
	case "%":
		return self.rest(one, left, right)
	case "^":
		return self.power(one, left, right)
	}
	return made
}

func (self *evaluator) divide(one *node, left value, right value) value {
	if right.number.Sign() == 0 {
		return fail(failureDivision, "division by zero in %s", self.source(one))
	}
	if 0 <= self.scale {
		return numberValue(left.number.Divide(right.number, self.scale), self.scale)
	}
	made := self.quotient(left.number, right.number)
	made.places, made.about = min(max(left.places, right.places), factorPlaces), made.about || left.about || right.about
	return made
}

// A sum has as many places as the numbers added. A product and a quotient show no more zeros than an amount of money has.
const factorPlaces = 2

// The quotient, exact where its decimals end.
func (self *evaluator) quotient(left decimal.Number, right decimal.Number) value {
	above, below := new(big.Int).Mul(left.Value, decimal.Power10(right.Scale)), new(big.Int).Mul(right.Value, decimal.Power10(left.Scale))
	if below.Sign() < 0 {
		above.Neg(above)
		below.Neg(below)
	}
	if above.Sign() == 0 {
		return wholeValue(0)
	}
	common := new(big.Int).GCD(nil, nil, new(big.Int).Abs(above), below)
	above.Quo(above, common)
	below.Quo(below, common)
	// the decimals end where the divisor is of twos and fives alone
	twos, fives := int(below.TrailingZeroBits()), 0
	left5, five, rest := new(big.Int).Rsh(below, uint(twos)), big.NewInt(5), new(big.Int)
	for next := new(big.Int); fives <= self.settings.WorkDigitCount && left5.BitLen() != 1; fives++ {
		if next.QuoRem(left5, five, rest); rest.Sign() != 0 {
			break
		}
		left5, next = next, left5
	}
	if places := max(twos, fives); left5.BitLen() == 1 && places <= self.settings.WorkDigitCount {
		above.Mul(above, decimal.Power10(places))
		return value{kind: valueNumber, number: decimal.Number{Value: above.Quo(above, below), Scale: places}}
	}
	size := func(number *big.Int) int { return len(new(big.Int).Abs(number).String()) }
	scale := max(0, self.settings.WorkDigitCount+1-size(above)+size(below))
	return value{kind: valueNumber, about: true, number: decimal.Number{Value: above, Scale: 0}.Divide(decimal.Number{Value: below}, scale)}
}

// 7 % 3 is MOD(7, 3). Where the signs differ, every language has it in one of two ways, so it is asked.
func (self *evaluator) rest(one *node, left value, right value) value {
	made := self.modulo(one, left, right)
	if made.kind != valueNumber || made.number.Sign() == 0 || left.number.Sign() == right.number.Sign() {
		return made
	}
	x, y := self.source(one.parts[0]), self.source(one.parts[1])
	return fail(failureUnclear, "%s is MOD(%s, %s), which is %s, or %s, as many programs have it. Write MOD(%s, %s) for the first", self.source(one), x, y, made.show(self.settings),
		self.operate(one, "-", made, right).show(self.settings), x, y)
}

// x - y*INT(x/y), with y's sign.
func (self *evaluator) modulo(one *node, left value, right value) value {
	if right.number.Sign() == 0 {
		return fail(failureDivision, "division by zero in %s", self.source(one))
	}
	left, right = self.meant(left), self.meant(right)
	scale := max(left.number.Scale, right.number.Scale)
	rest := new(big.Int).Mod(left.number.To(scale).Value, new(big.Int).Abs(right.number.To(scale).Value))
	if right.number.Sign() < 0 && rest.Sign() != 0 {
		rest.Add(rest, right.number.To(scale).Value)
	}
	return value{kind: valueNumber, number: decimal.Number{Value: rest, Scale: scale}, places: max(left.places, right.places), about: left.about || right.about}
}

func (self *evaluator) power(one *node, base value, exponent value) value {
	base, exponent = self.meant(base), self.meant(exponent)
	exponent.number = trimmed(exponent.number, 0)
	switch {
	case base.number.Sign() == 0 && exponent.number.Sign() == 0:
		return fail(failureNumber, "%s is 0^0, which has no value", self.source(one))
	case base.number.Sign() == 0 && exponent.number.Sign() < 0:
		return fail(failureDivision, "division by zero in %s", self.source(one))
	case base.number.Sign() == 0:
		return wholeValue(0)
	}
	if exponent.number.Scale != 0 {
		if base.number.Sign() < 0 {
			return fail(failureNumber, "%s is a root of a number below 0", self.source(one))
		}
		if exponent.number.Compare(decimal.Number{Value: big.NewInt(5), Scale: 1}) == 0 {
			return self.root(one, base)
		}
		logarithm := self.logarithm(one, base)
		if logarithm.kind != valueNumber {
			return logarithm
		}
		made := self.exponential(one, self.operate(one, "*", exponent, logarithm))
		return self.whole(one, made, base, exponent)
	}
	times := new(big.Int).Abs(exponent.number.Value)
	if whole := trimmed(base.number, 0); whole.Scale == 0 && whole.Value.CmpAbs(big.NewInt(1)) == 0 {
		// 1 and -1 stay as they are, however often
		times = new(big.Int).SetUint64(2 - uint64(times.Bit(0)))
	} else if most := float64(self.settings.DigitCount); !times.IsInt64() || most < math.Abs(logarithm10(base.number))*float64(times.Int64()) {
		return fail(failureNumber, "%s is too large or too small", self.source(one))
	}
	made := value{kind: valueNumber, places: base.places, about: base.about, number: decimal.Whole(1)}
	exactDigits := new(big.Int).Mul(times, big.NewInt(int64(digitCount(base.number))))
	if exactDigits.Cmp(big.NewInt(4*int64(self.settings.DigitCount))) <= 0 {
		made.number = decimal.Number{Value: new(big.Int).Exp(base.number.Value, times, nil), Scale: base.number.Scale * int(times.Int64())}
	} else {
		// more digits than an exact number may have: squared, and cut off each time
		made.about = true
		square := base.number
		for at := range times.BitLen() {
			if times.Bit(at) == 1 {
				made.number = significant(made.number.Multiply(square, made.number.Scale+square.Scale), self.settings.WorkDigitCount+10)
			}
			square = significant(square.Multiply(square, 2*square.Scale), self.settings.WorkDigitCount+10)
		}
	}
	if 0 <= self.scale {
		if exponent.number.Sign() < 0 {
			return numberValue(decimal.Whole(1).Divide(made.number, self.scale), self.scale)
		}
		made.number = made.number.To(min(made.number.Scale, max(self.scale, base.number.Scale)))
		made.places = made.number.Scale
		return made
	}
	made = self.settled(made)
	if exponent.number.Sign() < 0 && made.kind == valueNumber {
		if made.number.Sign() == 0 {
			return fail(failureNumber, "%s is too large", self.source(one))
		}
		about := made.about
		made = self.quotient(decimal.Whole(1), made.number)
		made.about = made.about || about
	}
	return made
}

// -2^2 is 4 in Excel and -4 nearly everywhere else, and 2^3^2 is 64 there and 512 elsewhere.
func (self *evaluator) powers(one *node) operand {
	operands := []operand{}
	for _, part := range one.parts {
		operands = append(operands, self.evaluate(part))
	}
	return self.each(one, func(values []value) value {
		excel := values[0]
		for _, next := range values[1:] {
			if excel = self.settled(self.power(one, excel, next)); excel.kind != valueNumber {
				break
			}
		}
		base, negated := values[0], one.parts[0].kind == nodeNegate && !one.parts[0].inBrackets
		if negated {
			base.number = base.number.Negate()
		}
		other := values[len(values)-1]
		for i := len(values) - 2; 0 <= i && other.kind == valueNumber; i-- {
			next := values[i]
			if i == 0 {
				next = base
			}
			other = self.settled(self.power(one, next, other))
		}
		if negated && other.kind == valueNumber {
			other.number = other.number.Negate()
		}
		if excel.kind == valueNumber && other.kind == valueNumber && excel.number.Compare(other.number) == 0 {
			return excel
		}
		texts := []string{}
		for _, part := range one.parts {
			texts = append(texts, self.source(part))
		}
		first, rest := texts[0], strings.Join(texts[1:], "^")
		if len(texts) == 2 {
			inner := self.source(one.parts[0].parts[0])
			return fail(failureUnclear, "%s is %s in Excel and %s nearly everywhere else. Write (%s)^%s or -(%s^%s)", self.source(one), excel.show(self.settings), other.show(self.settings),
				first, rest, inner, rest)
		}
		return fail(failureUnclear, "%s reads from the left in Excel and from the right nearly everywhere else. Write (%s^%s)^%s or %s^(%s)", self.source(one), first, texts[1],
			strings.Join(texts[2:], "^"), first, rest)
	}, operands...)
}

// The functions of package decimal, to as many places as leave WorkDigitCount digits of x's.
func (self *evaluator) functions(x value) *decimal.Functions {
	if 0 <= self.scale {
		return &decimal.Functions{Scale: self.scale, DigitCount: self.settings.DigitCount * 10}
	}
	return &decimal.Functions{Scale: self.settings.WorkDigitCount + x.number.Scale, DigitCount: self.settings.DigitCount * 10}
}

type decimalFunction func(self *decimal.Functions, ctx context.Context, x decimal.Number) (decimal.Number, error)

func (self *evaluator) apply(one *node, function decimalFunction, x value) value {
	x = self.settled(x)
	functions := self.functions(x)
	number, err := function(functions, self.ctx, x.number)
	switch {
	case err == decimal.ErrNotPositive:
		return fail(failureNumber, "%s is a logarithm of 0 or less", self.source(one))
	case err == decimal.ErrTooLarge:
		return fail(failureNumber, "%s is too large or too small", self.source(one))
	case err != nil:
		return fail(failureNumber, "it takes longer than %s", self.settings.Timeout)
	}
	if 0 <= self.scale {
		return numberValue(number, self.scale)
	}
	return value{kind: valueNumber, number: number, about: true}
}

// The root that a power with decimals is, exact where it is: 27^(1/3) is 3.
func (self *evaluator) whole(one *node, made value, base value, exponent value) value {
	if made.kind != valueNumber || base.about {
		return made
	}
	root := rounded(made.number, base.number.Scale)
	inverse := self.meant(self.quotient(decimal.Whole(1), exponent.number))
	if inverse.number.Scale != 0 || root.Sign() == 0 || decimal.Whole(100).Compare(inverse.number) < 0 {
		return made
	}
	if back := self.power(one, value{kind: valueNumber, number: root}, inverse); back.kind == valueNumber && back.number.Compare(base.number) == 0 {
		return value{kind: valueNumber, number: root}
	}
	return made
}

// About how many digits a number has before its point, or zeros after it.
func logarithm10(number decimal.Number) float64 {
	digits := new(big.Int).Abs(number.Value).String()
	first, _ := strconv.ParseFloat("0."+digits[:min(len(digits), 17)], 64)
	return math.Log10(first) + float64(len(digits)-number.Scale)
}

func (self *evaluator) exponential(one *node, x value) value {
	if x.kind != valueNumber {
		return x
	}
	if x.number.Sign() == 0 {
		return wholeValue(1)
	}
	if whole := x.number.To(0).Value; whole.CmpAbs(big.NewInt(3*int64(self.settings.DigitCount))) > 0 {
		return fail(failureNumber, "%s is too large or too small", self.source(one))
	} else if x.number.Sign() < 0 && self.scale < 0 {
		// 1 over a large number keeps its digits
		x.number = x.number.Negate()
		made := self.apply(one, (*decimal.Functions).Exponential, x)
		if made.kind == valueNumber {
			made = self.quotient(decimal.Whole(1), made.number)
			made.about = true
		}
		return made
	}
	return self.apply(one, (*decimal.Functions).Exponential, x)
}

func (self *evaluator) logarithm(one *node, x value) value {
	x = self.meant(x)
	if x.number.Compare(decimal.Whole(1)) == 0 {
		return wholeValue(0)
	}
	return self.apply(one, (*decimal.Functions).Logarithm, x)
}

// The logarithm of x to a base, exact where it is a whole number.
func (self *evaluator) logarithmTo(one *node, x value, base value) value {
	above, below := self.logarithm(one, x), self.logarithm(one, base)
	if above.kind != valueNumber {
		return above
	}
	if below.kind != valueNumber {
		return below
	}
	if below.number.Sign() == 0 {
		return fail(failureDivision, "%s is a logarithm to the base 1", self.source(one))
	}
	made := self.quotient(above.number, below.number)
	made.about = true
	if whole := rounded(made.number, 0); whole.Value.IsInt64() && max(whole.Value.Int64(), -whole.Value.Int64()) <= int64(self.settings.DigitCount) && !x.about && !base.about {
		if power := self.power(one, base, value{kind: valueNumber, number: whole}); power.kind == valueNumber && power.number.Compare(x.number) == 0 {
			return value{kind: valueNumber, number: whole}
		}
	}
	return made
}

func (self *evaluator) root(one *node, x value) value {
	if x.number.Sign() < 0 {
		return fail(failureNumber, "%s is the root of a number below 0", self.source(one))
	}
	if 0 <= self.scale {
		scale := max(self.scale, x.number.Scale)
		return numberValue(decimal.Number{Value: new(big.Int).Sqrt(x.number.To(2 * scale).Value), Scale: scale}, scale)
	}
	scale := x.number.Scale + self.settings.WorkDigitCount
	square := x.number.To(2 * scale).Value
	root := new(big.Int).Sqrt(square)
	exact := new(big.Int).Mul(root, root).Cmp(square) == 0
	return value{kind: valueNumber, number: trimmed(decimal.Number{Value: root, Scale: scale}, 0), about: x.about || !exact}
}

func (self *evaluator) factorial(x value) value {
	number := self.meant(x).number.To(0).Value
	if x.number.Sign() < 0 {
		return fail(failureNumber, "a factorial of a number below 0")
	}
	if !number.IsInt64() || int64(self.settings.DigitCount) < number.Int64() {
		return fail(failureNumber, "a factorial of more than %d digits", self.settings.DigitCount)
	}
	return self.settled(value{kind: valueNumber, number: decimal.Number{Value: new(big.Int).MulRange(1, max(1, number.Int64()))}})
}

// Compares two values: numbers by their size, texts without letter case, as Excel does. A number is below any text.
func (self *evaluator) compare(one *node, left value, right value) value {
	for _, value := range []value{left, right} {
		if value.kind == valueFailure {
			return value
		}
	}
	if left.isDay || right.isDay {
		return self.compareDays(one, left, right)
	}
	order := 0
	x, isNumber := left.asNumber()
	y, isOther := right.asNumber()
	if self.inWhere && one.operator != "=" && one.operator != "<>" && (left.kind == valueNumber) != (right.kind == valueNumber) {
		// as for COUNTIF, only a number is more or less than a number
		if left.kind != valueBlank && right.kind != valueBlank {
			self.facts.unlike += 1
		}
		return truthValue(false)
	}
	switch {
	case left.kind == valueBlank && right.kind == valueText:
		order = compareTexts("", right.text)
	case left.kind == valueText && right.kind == valueBlank:
		order = compareTexts(left.text, "")
	case isNumber && isOther:
		x, y = self.meant(x), self.meant(y)
		if order = x.number.Compare(y.number); order != 0 && (x.about || y.about) {
			// the same to as many digits as are shown
			if significant(x.number, self.settings.ShownDigitCount).Compare(significant(y.number, self.settings.ShownDigitCount)) == 0 {
				order = 0
			}
		}
	case isNumber:
		order = -1
	case isOther:
		order = 1
	default:
		if plainDay(left.text) != "" && plainDay(right.text) != "" && !(isDay(left.text) && isDay(right.text)) {
			return self.compareDays(one, left, right)
		}
		order = compareTexts(left.text, right.text)
	}
	return truthValue(compared(one.operator, order))
}

func compared(operator string, order int) bool {
	return map[string]bool{"=": order == 0, "<>": order != 0, "<": order < 0, "<=": order <= 0, ">": 0 < order, ">=": 0 <= order}[operator]
}

// Compares a cell with a day of the expression, by the day alone where one of the two has no time. An empty cell is no day,
// so it is before none.
func (self *evaluator) compareDays(one *node, left value, right value) value {
	for _, value := range []value{left, right} {
		if value.kind == valueBlank || value.kind == valueText && nothings[strings.ToLower(value.text)] {
			return truthValue(one.operator == "<>")
		}
		if value.kind != valueText || plainDay(value.text) == "" {
			return fail(failureUnclear, "%s: %q isn't written as a day is, 2025-03-14", self.source(one), shorten(value.show(self.settings), self.settings))
		}
	}
	x, y := strings.Replace(plainDay(left.text), " ", "T", 1), strings.Replace(plainDay(right.text), " ", "T", 1)
	if length := min(len(x), len(y)); length == 10 {
		x, y = x[:10], y[:10]
	}
	return truthValue(compared(one.operator, strings.Compare(x, y)))
}

// What a cell without a value holds, where it isn't empty.
var nothings = map[string]bool{"": true, "-": true, "–": true, "—": true, "?": true, "n/a": true, "na": true, "null": true, "none": true}

// Leaves the rows that a statement's where holds for, and notes how many there are.
func (self *evaluator) keep(one *statement, all []int) error {
	self.rows = all
	if one.where == nil {
		return nil
	}
	self.inWhere = true
	made, failed := self.holds(one.where)
	if self.inWhere = false; failed != nil {
		return failed
	}
	kept := []int{}
	for i, row := range all {
		if made[i] {
			kept = append(kept, row)
		}
	}
	self.rows = kept
	for _, word := range one.words {
		if !self.isText(word) {
			return &problem{text: fmt.Sprintf("there is no column %q, and no row with that text%s", word, self.held(one.where)), listsColumns: true}
		}
	}
	text := fmt.Sprintf("%d of %s: %s", len(kept), counted(len(all), "row"), self.source(one.where))
	if len(kept) == 0 {
		text += self.held(one.where)
	}
	addOnce(&self.facts.wheres, text)
	return nil
}

// Whether some cell of the table is a text.
func (self *evaluator) isText(text string) bool {
	for _, row := range self.sheet.rows {
		if slices.ContainsFunc(row.cells, func(cell string) bool { return alike(cell, text) }) {
			return true
		}
	}
	return false
}

// What the columns hold that a where without any row compares with a text, the nearest to it first.
func (self *evaluator) held(one *node) string {
	made := ""
	for _, part := range one.parts {
		made += self.held(part)
	}
	if one.kind != nodeBinary || one.operator != "=" || one.parts[0].kind != nodeRegion || len(one.parts[0].region.columns) != 1 ||
		one.parts[1].kind != nodeValue || one.parts[1].operator != "" || one.parts[1].value.kind != valueText {
		return made
	}
	at, wanted, texts := one.parts[0].region.columns[0], strings.ToLower(one.parts[1].value.text), []string{}
	for _, row := range self.sheet.rows {
		if cell := self.sheet.cell(self.sheet.columns[at], row); cell != "" && !slices.Contains(texts, cell) {
			if texts = append(texts, cell); 1000 < len(texts) {
				break
			}
		}
	}
	slices.SortStableFunc(texts, func(x string, y string) int {
		return editDistance(wanted, strings.ToLower(x)) - editDistance(wanted, strings.ToLower(y))
	})
	for i, text := range texts {
		texts[i] = shorten(text, self.settings)
	}
	return made + ". " + self.sheet.title(at) + " holds " + named(texts, self.settings)
}

// Which of the evaluator's rows a condition holds for.
func (self *evaluator) holds(one *node) ([]bool, *failure) {
	inner := func(parts []*node, combine func(made bool, next bool) bool) ([]bool, *failure) {
		made, failed := self.holds(parts[0])
		for _, part := range parts[1:] {
			next, wrong := self.holds(part)
			if failed = cmp.Or(failed, wrong); failed != nil {
				return nil, failed
			}
			for i := range made {
				made[i] = combine(made[i], next[i])
			}
		}
		return made, failed
	}
	operator := one.operator
	if one.kind == nodeCall && len(one.parts) != 0 && slices.Contains([]string{"and", "or", "not"}, one.function.name) {
		// here they are asked of each row, and not of all together
		operator = one.function.name
	}
	switch operator {
	case "and":
		return inner(one.parts, func(made bool, next bool) bool { return made && next })
	case "or":
		return inner(one.parts, func(made bool, next bool) bool { return made || next })
	case "not":
		made, failed := self.holds(one.parts[0])
		for i := range made {
			made[i] = !made[i]
		}
		return made, failed
	}
	found := self.evaluate(one)
	made := make([]bool, len(self.rows))
	if found.cells != nil && !found.cells.isCell && len(found.cells.values) != len(made) {
		return nil, &failure{code: failureUnclear, text: self.source(one) + " isn't one condition for each row"}
	}
	for i := range made {
		value := found.value
		if found.cells != nil && !found.cells.isCell {
			value = found.cells.values[i]
		}
		if value.kind == valueFailure {
			return nil, value.failure
		}
		truth, ok := value.asNumber()
		if !ok && !strings.EqualFold(value.text, "true") && !strings.EqualFold(value.text, "false") {
			return nil, &failure{code: failureUnclear, text: fmt.Sprintf("%s is neither true nor false: %q", self.source(one), shorten(value.text, self.settings))}
		}
		made[i] = ok && truth.number.Sign() != 0 || !ok && strings.EqualFold(value.text, "true")
	}
	return made, nil
}
