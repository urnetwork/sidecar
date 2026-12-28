package filedoc

// formula_functions.go -- the functions that are worked out here. A formula with any other keeps the result that the file
// has, and so does one with a range that is only known when it is worked out (OFFSET, INDIRECT) or that is another each
// time (RAND).

import (
	"math"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type formulaFunction struct {
	// how many arguments it takes
	least, most int
	// a range among its arguments stands for all of its cells
	isTable bool
	run     func(self *evaluation, args []*formulaNode) formulaValue
}

var formulaFunctions map[string]*formulaFunction

func isFormulaFunction(name string) bool { return formulaFunctions[name] != nil }

const manyArguments = 255

// Made at the start and not in the variable: its functions call back into it.
func init() {
	formulaFunctions = map[string]*formulaFunction{}
	add := func(least int, most int, run func(self *evaluation, args []*formulaNode) formulaValue, names ...string) {
		for _, name := range names {
			formulaFunctions[name] = &formulaFunction{least: least, most: most, run: run}
		}
	}
	number := func(least int, most int, run func(self *evaluation, args []*formulaNode) float64, names ...string) {
		add(least, most, func(self *evaluation, args []*formulaNode) formulaValue {
			return single(numberValue(run(self, args)))
		}, names...)
	}
	// of all numbers of its arguments
	total := func(run func(self *evaluation, numbers []float64) float64, names ...string) {
		number(1, manyArguments, func(self *evaluation, args []*formulaNode) float64 { return run(self, self.numbers(args)) }, names...)
	}
	of := func(run func(x float64) float64, names ...string) {
		add(1, 1, func(self *evaluation, args []*formulaNode) formulaValue {
			return self.each(self.eval(args[0]), func(value cellValue) cellValue {
				x, failed := self.numberOf(value)
				if failed.kind == valueError {
					return failed
				}
				return numberValue(run(x))
			})
		}, names...)
	}
	text := func(least int, most int, run func(self *evaluation, args []*formulaNode) string, names ...string) {
		add(least, most, func(self *evaluation, args []*formulaNode) formulaValue {
			return single(self.made(run(self, args)))
		}, names...)
	}
	is := func(run func(value cellValue) bool, names ...string) {
		add(1, 1, func(self *evaluation, args []*formulaNode) formulaValue {
			return self.each(self.eval(args[0]), func(value cellValue) cellValue { return boolValue(run(value)) })
		}, names...)
	}

	// sums
	total(func(self *evaluation, numbers []float64) float64 { return sumOf(numbers) }, "SUM")
	total(func(self *evaluation, numbers []float64) float64 {
		if len(numbers) == 0 {
			return 0
		}
		product := 1.0
		for _, one := range numbers {
			product *= one
		}
		return product
	}, "PRODUCT")
	total(func(self *evaluation, numbers []float64) float64 {
		sum := 0.0
		for _, one := range numbers {
			sum += one * one
		}
		return sum
	}, "SUMSQ")
	total(func(self *evaluation, numbers []float64) float64 {
		if len(numbers) == 0 {
			self.fail("#DIV/0!")
			return 0
		}
		return sumOf(numbers) / float64(len(numbers))
	}, "AVERAGE")
	total(func(self *evaluation, numbers []float64) float64 {
		if len(numbers) == 0 {
			return 0
		}
		return slices.Min(numbers)
	}, "MIN")
	total(func(self *evaluation, numbers []float64) float64 {
		if len(numbers) == 0 {
			return 0
		}
		return slices.Max(numbers)
	}, "MAX")
	total(func(self *evaluation, numbers []float64) float64 { return self.percentile(numbers, 0.5) }, "MEDIAN")
	total(func(self *evaluation, numbers []float64) float64 {
		counts, best := map[float64]int{}, 1
		mode := 0.0
		for _, one := range numbers {
			if counts[one] += 1; counts[one] > best {
				best, mode = counts[one], one
			}
		}
		if best == 1 {
			self.fail("#N/A")
		}
		return mode
	}, "MODE", "MODE.SNGL")
	total(func(self *evaluation, numbers []float64) float64 { return self.variance(numbers, 1) }, "VAR", "VAR.S")
	total(func(self *evaluation, numbers []float64) float64 { return self.variance(numbers, 0) }, "VARP", "VAR.P")
	total(func(self *evaluation, numbers []float64) float64 { return math.Sqrt(self.variance(numbers, 1)) }, "STDEV", "STDEV.S")
	total(func(self *evaluation, numbers []float64) float64 { return math.Sqrt(self.variance(numbers, 0)) }, "STDEVP", "STDEV.P")
	total(func(self *evaluation, numbers []float64) float64 {
		held := 0.0
		for _, one := range numbers {
			held = greatestDivisor(held, math.Floor(math.Abs(one)))
		}
		return held
	}, "GCD")
	total(func(self *evaluation, numbers []float64) float64 {
		held := 1.0
		for _, one := range numbers {
			one = math.Floor(math.Abs(one))
			if one == 0 {
				return 0
			}
			held = held / greatestDivisor(held, one) * one
		}
		return held
	}, "LCM")
	number(1, manyArguments, func(self *evaluation, args []*formulaNode) float64 {
		count := 0
		for _, one := range args {
			value := self.eval(one)
			isRange := value.area != nil || value.rows != nil
			self.walk(value, func(held cellValue) bool {
				if held.kind == valueNumber || !isRange && held.kind == valueBool {
					count += 1
				} else if !isRange && held.kind == valueText {
					if _, failed := self.numberOf(held); failed.kind != valueError {
						count += 1
					}
				}
				return true
			})
		}
		return float64(count)
	}, "COUNT")
	number(1, manyArguments, func(self *evaluation, args []*formulaNode) float64 {
		count := 0
		for _, one := range args {
			self.walk(self.eval(one), func(held cellValue) bool {
				if held.kind != valueEmpty {
					count += 1
				}
				return true
			})
		}
		return float64(count)
	}, "COUNTA")
	number(1, 1, func(self *evaluation, args []*formulaNode) float64 {
		value := self.eval(args[0])
		filled, rows, columns := 0, 1, 1
		if value.area != nil {
			rows, columns = value.area.rowCount(), value.area.columnCount()
		}
		self.walk(value, func(held cellValue) bool {
			if held.kind != valueEmpty && !(held.kind == valueText && held.text == "") {
				filled += 1
			}
			return true
		})
		return float64(rows)*float64(columns) - float64(filled)
	}, "COUNTBLANK")
	number(2, manyArguments, func(self *evaluation, args []*formulaNode) float64 {
		kind := self.whole(args[0])
		isVisible := kind > 100
		numbers := []float64{}
		filled := 0
		for _, one := range args[1:] {
			area := self.eval(one).area
			if area == nil {
				self.fail("#VALUE!")
				return 0
			}
			rows, columns := self.size(formulaValue{area: area})
			for i := range rows {
				if self.source.isRowHidden(area.sheet, area.row+i) {
					// whether a filter or a person hid it counts for some kinds, and the file doesn't say which
					self.isKept = true
				}
				for j := range columns {
					if self.work <= 0 {
						return 0
					}
					value := self.at(formulaValue{area: area}, i, j)
					if value.kind == valueError {
						self.fail(value.text)
					}
					if value.kind != valueEmpty {
						filled += 1
					}
					if value.kind == valueNumber {
						numbers = append(numbers, value.number)
					}
				}
			}
		}
		if isVisible {
			kind -= 100
		}
		count := float64(len(numbers))
		switch kind {
		case 1:
			if count == 0 {
				self.fail("#DIV/0!")
				return 0
			}
			return sumOf(numbers) / count
		case 2:
			return count
		case 3:
			return float64(filled)
		case 4, 5:
			if count == 0 {
				return 0
			}
			if kind == 4 {
				return slices.Max(numbers)
			}
			return slices.Min(numbers)
		case 7:
			return math.Sqrt(self.variance(numbers, 1))
		case 9:
			return sumOf(numbers)
		}
		self.isKept = true
		return 0
	}, "SUBTOTAL")
	number(1, manyArguments, func(self *evaluation, args []*formulaNode) float64 {
		tables := []formulaValue{}
		rows, columns := 0, 0
		for i, one := range args {
			held := self.eval(one)
			heldRows, heldColumns := self.size(held)
			if held.area != nil {
				// a range past what is filled is as large as the others
				heldRows, heldColumns = held.area.rowCount(), held.area.columnCount()
			}
			if i > 0 && (heldRows != rows || heldColumns != columns) {
				self.fail("#VALUE!")
				return 0
			}
			rows, columns = heldRows, heldColumns
			tables = append(tables, held)
		}
		for _, one := range tables {
			if one.area != nil {
				heldRows, heldColumns := self.size(one)
				rows, columns = min(rows, heldRows), min(columns, heldColumns)
			}
		}
		sum := 0.0
		for i := range rows {
			for j := range columns {
				product := 1.0
				for _, one := range tables {
					value := self.at(one, i, j)
					if value.kind == valueError {
						self.fail(value.text)
					}
					if value.kind == valueNumber {
						product *= value.number
					} else {
						product = 0
					}
				}
				if sum += product; self.work <= 0 {
					return 0
				}
			}
		}
		return sum
	}, "SUMPRODUCT")
	formulaFunctions["SUMPRODUCT"].isTable = true

	// where a condition holds
	number(2, 3, func(self *evaluation, args []*formulaNode) float64 {
		held := args[0]
		if len(args) > 2 {
			held = args[2]
		}
		numbers := self.where(held, args[:2])
		return sumOf(numbers)
	}, "SUMIF")
	number(3, manyArguments, func(self *evaluation, args []*formulaNode) float64 { return sumOf(self.where(args[0], args[1:])) }, "SUMIFS")
	number(2, 3, func(self *evaluation, args []*formulaNode) float64 {
		held := args[0]
		if len(args) > 2 {
			held = args[2]
		}
		return self.average(self.where(held, args[:2]))
	}, "AVERAGEIF")
	number(3, manyArguments, func(self *evaluation, args []*formulaNode) float64 {
		return self.average(self.where(args[0], args[1:]))
	}, "AVERAGEIFS")
	number(3, manyArguments, func(self *evaluation, args []*formulaNode) float64 {
		if numbers := self.where(args[0], args[1:]); len(numbers) > 0 {
			return slices.Min(numbers)
		}
		return 0
	}, "MINIFS")
	number(3, manyArguments, func(self *evaluation, args []*formulaNode) float64 {
		if numbers := self.where(args[0], args[1:]); len(numbers) > 0 {
			return slices.Max(numbers)
		}
		return 0
	}, "MAXIFS")
	number(2, manyArguments, func(self *evaluation, args []*formulaNode) float64 {
		count := 0
		self.matching(args, func(row int, column int) { count += 1 })
		return float64(count)
	}, "COUNTIF", "COUNTIFS")

	// places in an order
	number(2, 2, func(self *evaluation, args []*formulaNode) float64 { return self.nth(args, true) }, "LARGE")
	number(2, 2, func(self *evaluation, args []*formulaNode) float64 { return self.nth(args, false) }, "SMALL")
	number(2, 3, func(self *evaluation, args []*formulaNode) float64 {
		held, isUp := self.number(args[0]), self.numberOr(args, 2, 0) != 0
		rank, isThere := 1, false
		for _, one := range self.numbers(args[1:2]) {
			isThere = isThere || one == held
			if isUp && one < held || !isUp && one > held {
				rank += 1
			}
		}
		if !isThere {
			self.fail("#N/A")
		}
		return float64(rank)
	}, "RANK", "RANK.EQ")
	number(2, 2, func(self *evaluation, args []*formulaNode) float64 {
		return self.percentile(self.numbers(args[:1]), self.number(args[1]))
	}, "PERCENTILE", "PERCENTILE.INC")
	number(2, 2, func(self *evaluation, args []*formulaNode) float64 {
		return self.percentile(self.numbers(args[:1]), math.Floor(self.number(args[1]))/4)
	}, "QUARTILE", "QUARTILE.INC")

	// numbers
	of(math.Abs, "ABS")
	of(math.Exp, "EXP")
	of(math.Sin, "SIN")
	of(math.Cos, "COS")
	of(math.Tan, "TAN")
	of(math.Asin, "ASIN")
	of(math.Acos, "ACOS")
	of(math.Atan, "ATAN")
	of(math.Sqrt, "SQRT")
	of(func(x float64) float64 {
		if x <= 0 {
			return math.NaN()
		}
		return math.Log(x)
	}, "LN")
	of(func(x float64) float64 {
		if x <= 0 {
			return math.NaN()
		}
		return math.Log10(x)
	}, "LOG10")
	of(func(x float64) float64 { return math.Floor(nearWhole(x)) }, "INT")
	of(func(x float64) float64 { return x * math.Pi / 180 }, "RADIANS")
	of(func(x float64) float64 { return x * 180 / math.Pi }, "DEGREES")
	of(func(x float64) float64 {
		if x > 0 {
			return 1
		} else if x < 0 {
			return -1
		}
		return 0
	}, "SIGN")
	of(func(x float64) float64 { return awayFromZero(x/2) * 2 }, "EVEN")
	of(func(x float64) float64 {
		size := math.Ceil((math.Abs(x)-1)/2)*2 + 1
		if x < 0 {
			return -math.Max(size, 1)
		}
		return math.Max(size, 1)
	}, "ODD")
	of(func(x float64) float64 {
		if x < 0 || x > 170 {
			return math.NaN()
		}
		return math.Round(math.Gamma(math.Floor(x) + 1))
	}, "FACT")
	number(0, 0, func(self *evaluation, args []*formulaNode) float64 { return math.Pi }, "PI")
	number(2, 2, func(self *evaluation, args []*formulaNode) float64 {
		return math.Atan2(self.number(args[1]), self.number(args[0]))
	}, "ATAN2")
	number(1, 2, func(self *evaluation, args []*formulaNode) float64 {
		x, base := self.number(args[0]), self.numberOr(args, 1, 10)
		if x <= 0 || base <= 0 || base == 1 {
			self.fail("#NUM!")
			return 0
		}
		return nearWhole(math.Log(x) / math.Log(base))
	}, "LOG")
	number(2, 2, func(self *evaluation, args []*formulaNode) float64 {
		return math.Pow(self.number(args[0]), self.number(args[1]))
	}, "POWER")
	number(2, 2, func(self *evaluation, args []*formulaNode) float64 {
		one, two := self.number(args[0]), self.number(args[1])
		if two == 0 {
			self.fail("#DIV/0!")
			return 0
		}
		return one - two*math.Floor(nearWhole(one/two))
	}, "MOD")
	number(2, 2, func(self *evaluation, args []*formulaNode) float64 {
		one, two := self.number(args[0]), self.number(args[1])
		if two == 0 {
			self.fail("#DIV/0!")
			return 0
		}
		return math.Trunc(one / two)
	}, "QUOTIENT")
	number(2, 2, func(self *evaluation, args []*formulaNode) float64 {
		n, k := math.Floor(self.number(args[0])), math.Floor(self.number(args[1]))
		if n < 0 || k < 0 || k > n || k > 10000 {
			self.fail("#NUM!")
			return 0
		}
		held := 1.0
		self.spend(int(math.Min(k, n-k)) / 16)
		for i := 1.0; i <= math.Min(k, n-k); i += 1 {
			held = held * (n - i + 1) / i
		}
		return math.Round(held)
	}, "COMBIN")
	rounding := func(change func(x float64) float64) func(self *evaluation, args []*formulaNode) float64 {
		return func(self *evaluation, args []*formulaNode) float64 {
			x, places := self.number(args[0]), self.numberOr(args, 1, 0)
			power := math.Pow(10, math.Max(math.Min(math.Trunc(places), 300), -300))
			if held := x * power; !math.IsInf(held, 0) && power > 0 {
				return change(nearWhole(held)) / power
			}
			return x
		}
	}
	number(1, 2, func(self *evaluation, args []*formulaNode) float64 {
		x, places := self.number(args[0]), int(math.Max(math.Min(math.Trunc(self.numberOr(args, 1, 0)), 20), -300))
		if places < 0 {
			power := math.Pow(10, float64(-places))
			return math.Round(x/power) * power
		}
		if math.Abs(x) >= 1e15 {
			return x
		}
		whole, fraction := decimalText(x, places)
		held, _ := readInput(whole+"."+fraction+"0", false)
		return math.Copysign(held.number, x)
	}, "ROUND")
	number(2, 2, rounding(awayFromZero), "ROUNDUP")
	number(1, 2, rounding(math.Trunc), "ROUNDDOWN", "TRUNC")
	multiple := func(change func(x float64) float64) func(self *evaluation, args []*formulaNode) float64 {
		return func(self *evaluation, args []*formulaNode) float64 {
			x, step := self.number(args[0]), self.numberOr(args, 1, 1)
			if step == 0 {
				return 0
			}
			if x > 0 && step < 0 {
				self.fail("#NUM!")
				return 0
			}
			held := change(nearWhole(x/math.Abs(step))) * math.Abs(step)
			return nearDecimal(held)
		}
	}
	number(1, 2, multiple(math.Ceil), "CEILING", "CEILING.MATH")
	number(1, 2, multiple(math.Floor), "FLOOR", "FLOOR.MATH")
	number(2, 2, multiple(func(x float64) float64 { return math.Round(x) }), "MROUND")

	// truths
	add(1, 3, func(self *evaluation, args []*formulaNode) formulaValue {
		if self.isTrue(self.value(args[0])) {
			if len(args) < 2 {
				return single(boolValue(true))
			}
			return self.eval(args[1])
		}
		if self.failed.kind == valueError {
			return single(self.failed)
		}
		if len(args) < 3 {
			return single(boolValue(false))
		}
		return self.eval(args[2])
	}, "IF")
	add(2, manyArguments, func(self *evaluation, args []*formulaNode) formulaValue {
		for i := 0; i+1 < len(args); i += 2 {
			if self.isTrue(self.value(args[i])) {
				return self.eval(args[i+1])
			}
			if self.failed.kind == valueError {
				break
			}
		}
		self.fail("#N/A")
		return formulaValue{}
	}, "IFS")
	add(3, manyArguments, func(self *evaluation, args []*formulaNode) formulaValue {
		held := self.value(args[0])
		if held.kind == valueError {
			return single(held)
		}
		i := 1
		for ; i+1 < len(args); i += 2 {
			if self.compared(held, self.value(args[i])) == 0 {
				return self.eval(args[i+1])
			}
		}
		if i < len(args) {
			return self.eval(args[i])
		}
		self.fail("#N/A")
		return formulaValue{}
	}, "SWITCH")
	add(2, manyArguments, func(self *evaluation, args []*formulaNode) formulaValue {
		if i := self.whole(args[0]); i >= 1 && i < len(args) {
			return self.eval(args[i])
		}
		self.fail("#VALUE!")
		return formulaValue{}
	}, "CHOOSE")
	add(2, 2, func(self *evaluation, args []*formulaNode) formulaValue {
		held := self.eval(args[0])
		if self.single(held).kind == valueError {
			return self.eval(args[1])
		}
		return held
	}, "IFERROR")
	add(2, 2, func(self *evaluation, args []*formulaNode) formulaValue {
		held := self.eval(args[0])
		if self.single(held) == errorValue("#N/A") {
			return self.eval(args[1])
		}
		return held
	}, "IFNA")
	truths := func(join func(count int, all int) bool, names ...string) {
		add(1, manyArguments, func(self *evaluation, args []*formulaNode) formulaValue {
			count, all := 0, 0
			for _, one := range args {
				value := self.eval(one)
				isRange := value.area != nil || value.rows != nil
				self.walk(value, func(held cellValue) bool {
					if isRange && (held.kind == valueText || held.kind == valueEmpty) {
						return true
					}
					all += 1
					if self.isTrue(held) {
						count += 1
					}
					return true
				})
			}
			if all == 0 {
				self.fail("#VALUE!")
			}
			return single(boolValue(join(count, all)))
		}, names...)
	}
	truths(func(count int, all int) bool { return count == all }, "AND")
	truths(func(count int, all int) bool { return count > 0 }, "OR")
	truths(func(count int, all int) bool { return count%2 == 1 }, "XOR")
	add(1, 1, func(self *evaluation, args []*formulaNode) formulaValue {
		return single(boolValue(!self.isTrue(self.value(args[0]))))
	}, "NOT")
	add(0, 0, func(self *evaluation, args []*formulaNode) formulaValue { return single(boolValue(true)) }, "TRUE")
	add(0, 0, func(self *evaluation, args []*formulaNode) formulaValue { return single(boolValue(false)) }, "FALSE")
	add(0, 0, func(self *evaluation, args []*formulaNode) formulaValue { return single(errorValue("#N/A")) }, "NA")
	is(func(value cellValue) bool { return value.kind == valueEmpty }, "ISBLANK")
	is(func(value cellValue) bool { return value.kind == valueNumber }, "ISNUMBER")
	is(func(value cellValue) bool { return value.kind == valueText }, "ISTEXT")
	is(func(value cellValue) bool { return value.kind != valueText }, "ISNONTEXT")
	is(func(value cellValue) bool { return value.kind == valueBool }, "ISLOGICAL")
	is(func(value cellValue) bool { return value.kind == valueError }, "ISERROR")
	is(func(value cellValue) bool { return value.kind == valueError && value.text != "#N/A" }, "ISERR")
	is(func(value cellValue) bool { return value == errorValue("#N/A") }, "ISNA")
	is(func(value cellValue) bool { return math.Mod(math.Trunc(value.number), 2) == 0 }, "ISEVEN")
	is(func(value cellValue) bool { return math.Mod(math.Trunc(value.number), 2) != 0 }, "ISODD")
	add(1, 1, func(self *evaluation, args []*formulaNode) formulaValue {
		value := self.value(args[0])
		if value.kind == valueText {
			return single(numberValue(0))
		}
		if value.kind == valueError {
			return single(value)
		}
		return single(numberValue(value.number))
	}, "N")
	add(1, 1, func(self *evaluation, args []*formulaNode) formulaValue {
		if value := self.value(args[0]); value.kind == valueText || value.kind == valueError {
			return single(value)
		}
		return single(textValue(""))
	}, "T")

	// texts
	number(1, 1, func(self *evaluation, args []*formulaNode) float64 { return float64(len([]rune(self.text(args[0])))) }, "LEN")
	text(1, 2, func(self *evaluation, args []*formulaNode) string {
		return partOf([]rune(self.text(args[0])), 0, self.numberOr(args, 1, 1), self)
	}, "LEFT")
	text(1, 2, func(self *evaluation, args []*formulaNode) string {
		letters, count := []rune(self.text(args[0])), self.numberOr(args, 1, 1)
		return partOf(letters, max(0, len(letters)-int(math.Max(0, math.Min(count, 1e6)))), count, self)
	}, "RIGHT")
	text(3, 3, func(self *evaluation, args []*formulaNode) string {
		letters, start := []rune(self.text(args[0])), self.whole(args[1])
		if start < 1 {
			self.fail("#VALUE!")
			return ""
		}
		return partOf(letters, min(start-1, len(letters)), self.number(args[2]), self)
	}, "MID")
	text(1, 1, func(self *evaluation, args []*formulaNode) string { return strings.ToUpper(self.text(args[0])) }, "UPPER")
	text(1, 1, func(self *evaluation, args []*formulaNode) string { return strings.ToLower(self.text(args[0])) }, "LOWER")
	text(1, 1, func(self *evaluation, args []*formulaNode) string {
		before := ' '
		return strings.Map(func(r rune) rune {
			held := unicode.ToLower(r)
			if !unicode.IsLetter(before) {
				held = unicode.ToUpper(r)
			}
			before = r
			return held
		}, self.text(args[0]))
	}, "PROPER")
	text(1, 1, func(self *evaluation, args []*formulaNode) string {
		return strings.Join(strings.FieldsFunc(self.text(args[0]), func(r rune) bool { return r == ' ' }), " ")
	}, "TRIM")
	text(1, 1, func(self *evaluation, args []*formulaNode) string {
		return strings.Map(func(r rune) rune {
			if r < ' ' {
				return -1
			}
			return r
		}, self.text(args[0]))
	}, "CLEAN")
	text(1, manyArguments, func(self *evaluation, args []*formulaNode) string {
		return self.joined(args, "", true)
	}, "CONCAT", "CONCATENATE")
	text(3, manyArguments, func(self *evaluation, args []*formulaNode) string {
		return self.joined(args[2:], self.text(args[0]), self.isTrue(self.value(args[1])))
	}, "TEXTJOIN")
	text(2, 2, func(self *evaluation, args []*formulaNode) string {
		held, count := self.text(args[0]), self.whole(args[1])
		if count < 0 || int64(count)*int64(len(held)) > cellByteCount {
			self.fail("#VALUE!")
			return ""
		}
		return strings.Repeat(held, count)
	}, "REPT")
	text(3, 4, func(self *evaluation, args []*formulaNode) string {
		held, from, to := self.text(args[0]), self.text(args[1]), self.text(args[2])
		if from == "" {
			return held
		}
		if len(args) < 4 {
			if int64(len(to))*int64(strings.Count(held, from)) > cellByteCount {
				self.fail("#VALUE!")
				return ""
			}
			return strings.ReplaceAll(held, from, to)
		}
		at := 0
		for count := self.whole(args[3]); count > 0; count -= 1 {
			next := strings.Index(held[at:], from)
			if next < 0 {
				return held
			}
			if at += next; count == 1 {
				return held[:at] + to + held[at+len(from):]
			}
			at += len(from)
		}
		self.fail("#VALUE!")
		return ""
	}, "SUBSTITUTE")
	text(4, 4, func(self *evaluation, args []*formulaNode) string {
		letters, start, count := []rune(self.text(args[0])), self.whole(args[1]), self.whole(args[2])
		if start < 1 || count < 0 {
			self.fail("#VALUE!")
			return ""
		}
		from := min(start-1, len(letters))
		return string(letters[:from]) + self.text(args[3]) + string(letters[min(from+count, len(letters)):])
	}, "REPLACE")
	find := func(isExact bool) func(self *evaluation, args []*formulaNode) float64 {
		return func(self *evaluation, args []*formulaNode) float64 {
			wanted, held, start := self.text(args[0]), []rune(self.text(args[1])), int(self.numberOr(args, 2, 1))
			if start < 1 || start > len(held)+1 {
				self.fail("#VALUE!")
				return 0
			}
			rest := string(held[start-1:])
			if isExact {
				if at := strings.Index(rest, wanted); at >= 0 {
					return float64(start + utf8.RuneCountInString(rest[:at]))
				}
			} else {
				letters, pattern := []rune(strings.ToLower(rest)), []rune(strings.ToLower(wanted)+"*")
				for i := range len(letters) + 1 {
					if !self.spend(1) {
						break
					}
					if self.matches(letters[i:], pattern) {
						return float64(start + i)
					}
				}
			}
			self.fail("#VALUE!")
			return 0
		}
	}
	number(2, 3, find(true), "FIND")
	number(2, 3, find(false), "SEARCH")
	add(2, 2, func(self *evaluation, args []*formulaNode) formulaValue {
		return single(boolValue(self.text(args[0]) == self.text(args[1])))
	}, "EXACT")
	text(2, 2, func(self *evaluation, args []*formulaNode) string {
		value, format := self.value(args[0]), self.text(args[1])
		if len(format) > formatByteCount {
			self.fail("#VALUE!")
			return ""
		}
		if value.kind == valueError {
			self.fail(value.text)
			return ""
		}
		if value.kind == valueText {
			if held, failed := self.numberOf(value); failed.kind != valueError {
				value = numberValue(held)
			}
		}
		if value.kind == valueEmpty {
			value = numberValue(0)
		}
		return formattedText(value, format, self.is1904)
	}, "TEXT")
	number(1, 1, func(self *evaluation, args []*formulaNode) float64 { return self.number(args[0]) }, "VALUE")
	text(1, 1, func(self *evaluation, args []*formulaNode) string {
		code := self.whole(args[0])
		if code < 1 || code > utf8.MaxRune || !utf8.ValidRune(rune(code)) || code < ' ' && code != '\n' && code != '\t' {
			self.fail("#VALUE!")
			return ""
		}
		return string(rune(code))
	}, "CHAR", "UNICHAR")
	number(1, 1, func(self *evaluation, args []*formulaNode) float64 {
		for _, r := range self.text(args[0]) {
			return float64(r)
		}
		self.fail("#VALUE!")
		return 0
	}, "CODE", "UNICODE")

	addDateFunctions(number)
	addLookupFunctions(add, number)

	// money
	number(3, 5, func(self *evaluation, args []*formulaNode) float64 {
		rate, count, present := self.number(args[0]), self.number(args[1]), self.number(args[2])
		future, isStart := self.numberOr(args, 3, 0), self.numberOr(args, 4, 0)
		if count == 0 {
			self.fail("#NUM!")
			return 0
		}
		if rate == 0 {
			return -(present + future) / count
		}
		power := math.Pow(1+rate, count)
		return -(present*power + future) * rate / ((1 + rate*isStart) * (power - 1))
	}, "PMT")
	number(3, 5, func(self *evaluation, args []*formulaNode) float64 {
		rate, count, payment := self.number(args[0]), self.number(args[1]), self.number(args[2])
		present, isStart := self.numberOr(args, 3, 0), self.numberOr(args, 4, 0)
		if rate == 0 {
			return -(present + payment*count)
		}
		power := math.Pow(1+rate, count)
		return -(present*power + payment*(1+rate*isStart)*(power-1)/rate)
	}, "FV")
	number(3, 5, func(self *evaluation, args []*formulaNode) float64 {
		rate, count, payment := self.number(args[0]), self.number(args[1]), self.number(args[2])
		future, isStart := self.numberOr(args, 3, 0), self.numberOr(args, 4, 0)
		if rate == 0 {
			return -(future + payment*count)
		}
		power := math.Pow(1+rate, count)
		return -(future + payment*(1+rate*isStart)*(power-1)/rate) / power
	}, "PV")
	number(2, manyArguments, func(self *evaluation, args []*formulaNode) float64 {
		rate, sum := self.number(args[0]), 0.0
		for i, one := range self.numbers(args[1:]) {
			sum += one / math.Pow(1+rate, float64(i+1))
		}
		return sum
	}, "NPV")
}

func sumOf(numbers []float64) float64 {
	// with what is lost at each step, so that 0.1 ten times is 1
	sum, lost := 0.0, 0.0
	for _, one := range numbers {
		next := sum + one
		if math.Abs(sum) >= math.Abs(one) {
			lost += sum - next + one
		} else {
			lost += one - next + sum
		}
		sum = next
	}
	return sum + lost
}

func greatestDivisor(one float64, two float64) float64 {
	for two > 0 {
		one, two = two, math.Mod(one, two)
	}
	return one
}

// The whole number that a number is but for its last digits: 2.9999999999999996 is 3.
func nearWhole(x float64) float64 {
	if whole := math.Round(x); math.Abs(x-whole) < 1e-9 && math.Abs(x-whole) <= 4e-15*math.Abs(x) {
		return whole
	}
	return x
}

func nearDecimal(x float64) float64 {
	held, _ := readInput(exactText(x), false)
	if held.kind == valueNumber && math.Abs(held.number-x) <= 1e-14*math.Abs(x) {
		return held.number
	}
	return x
}

func awayFromZero(x float64) float64 {
	if x < 0 {
		return math.Floor(x)
	}
	return math.Ceil(x)
}

func partOf(letters []rune, start int, count float64, self *evaluation) string {
	if count < 0 {
		self.fail("#VALUE!")
		return ""
	}
	return string(letters[start:min(len(letters), start+int(math.Min(count, 1e6)))])
}

func (self *evaluation) joined(args []*formulaNode, between string, skipsEmpty bool) string {
	parts := []string{}
	size := 0
	for _, one := range args {
		self.walk(self.eval(one), func(value cellValue) bool {
			if value.kind == valueError {
				self.fail(value.text)
				return false
			}
			if held := plainText(value); held != "" || !skipsEmpty {
				parts = append(parts, held)
				size += len(held) + len(between)
			}
			return size <= cellByteCount
		})
	}
	if size > cellByteCount {
		self.fail("#VALUE!")
		return ""
	}
	return strings.Join(parts, between)
}

func (self *evaluation) variance(numbers []float64, less int) float64 {
	count := len(numbers) - less
	if count <= 0 {
		self.fail("#DIV/0!")
		return 0
	}
	mean, sum := sumOf(numbers)/float64(len(numbers)), 0.0
	for _, one := range numbers {
		sum += (one - mean) * (one - mean)
	}
	return sum / float64(count)
}

func (self *evaluation) percentile(numbers []float64, part float64) float64 {
	if len(numbers) == 0 || part < 0 || part > 1 {
		self.fail("#NUM!")
		return 0
	}
	slices.Sort(numbers)
	at := part * float64(len(numbers)-1)
	low := int(math.Floor(at))
	high := min(low+1, len(numbers)-1)
	return numbers[low] + (at-float64(low))*(numbers[high]-numbers[low])
}

func (self *evaluation) nth(args []*formulaNode, isLarge bool) float64 {
	numbers, at := self.numbers(args[:1]), self.whole(args[1])
	if at < 1 || at > len(numbers) {
		self.fail("#NUM!")
		return 0
	}
	slices.Sort(numbers)
	if isLarge {
		return numbers[len(numbers)-at]
	}
	return numbers[at-1]
}

func (self *evaluation) average(numbers []float64) float64 {
	if len(numbers) == 0 {
		self.fail("#DIV/0!")
		return 0
	}
	return sumOf(numbers) / float64(len(numbers))
}

// Gives the places where each range of pairs meets its condition. An empty cell past what is filled counts for none.
func (self *evaluation) matching(pairs []*formulaNode, use func(row int, column int)) {
	if len(pairs)%2 != 0 {
		self.fail("#VALUE!")
		return
	}
	tables, conditions := []formulaValue{}, []func(cellValue) bool{}
	rows, columns := 0, 0
	for i := 0; i < len(pairs); i += 2 {
		table := self.eval(pairs[i])
		if table.area == nil {
			self.fail("#VALUE!")
			return
		}
		if i > 0 && (table.area.rowCount() != tables[0].area.rowCount() || table.area.columnCount() != tables[0].area.columnCount()) {
			self.fail("#VALUE!")
			return
		}
		tables = append(tables, table)
		conditions = append(conditions, self.condition(self.value(pairs[i+1])))
		heldRows, heldColumns := self.size(table)
		rows, columns = max(rows, heldRows), max(columns, heldColumns)
	}
	for i := range rows {
		for j := range columns {
			isMatch := true
			for at, table := range tables {
				if !conditions[at](self.at(table, i, j)) {
					isMatch = false
					break
				}
			}
			if isMatch {
				use(i, j)
			}
			if self.work <= 0 {
				return
			}
		}
	}
}

// The numbers of values that stand where the conditions hold.
func (self *evaluation) where(values *formulaNode, pairs []*formulaNode) []float64 {
	area := self.eval(values).area
	if area == nil {
		self.fail("#VALUE!")
		return nil
	}
	numbers := []float64{}
	self.matching(pairs, func(row int, column int) {
		value := self.source.valueAt(area.sheet, area.row+row, area.column+column)
		if value.kind == valueNumber {
			numbers = append(numbers, value.number)
		} else if value.kind == valueError {
			self.fail(value.text)
		}
	})
	return numbers
}

type addNumberFunction func(least int, most int, run func(self *evaluation, args []*formulaNode) float64, names ...string)

func (self *evaluation) date(node *formulaNode) time.Time {
	date, ok := dateOf(self.number(node), self.is1904)
	if !ok {
		self.fail("#NUM!")
		return time.Unix(0, 0).UTC()
	}
	return date
}

func (self *evaluation) serial(date time.Time) float64 {
	serial := serialOf(date, self.is1904)
	if serial < 0 || date.Year() > 9999 {
		self.fail("#NUM!")
		return 0
	}
	return serial
}

// A day so many months on, the last of the month where it has no such day.
func monthsOn(date time.Time, months int) time.Time {
	first := time.Date(date.Year(), date.Month()+time.Month(months), 1, 0, 0, 0, 0, time.UTC)
	return first.AddDate(0, 0, min(date.Day(), first.AddDate(0, 1, -1).Day())-1)
}

func addDateFunctions(number addNumberFunction) {
	part := func(of func(date time.Time) int, names ...string) {
		number(1, 1, func(self *evaluation, args []*formulaNode) float64 { return float64(of(self.date(args[0]))) }, names...)
	}
	part(time.Time.Year, "YEAR")
	part(func(date time.Time) int { return int(date.Month()) }, "MONTH")
	part(time.Time.Day, "DAY")
	part(func(date time.Time) int { return date.Add(500 * time.Millisecond).Hour() }, "HOUR")
	part(func(date time.Time) int { return date.Add(500 * time.Millisecond).Minute() }, "MINUTE")
	part(func(date time.Time) int { return date.Add(500 * time.Millisecond).Second() }, "SECOND")
	part(func(date time.Time) int { _, week := date.ISOWeek(); return week }, "ISOWEEKNUM")
	number(3, 3, func(self *evaluation, args []*formulaNode) float64 {
		year, month, day := self.whole(args[0]), self.whole(args[1]), self.whole(args[2])
		if year < 0 || year > 9999 || max(month, -month, day, -day) > 100000 {
			self.fail("#NUM!")
			return 0
		}
		if year < 1900 {
			year += 1900
		}
		return self.serial(time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC))
	}, "DATE")
	number(3, 3, func(self *evaluation, args []*formulaNode) float64 {
		_, held := math.Modf((self.number(args[0])*3600 + self.number(args[1])*60 + self.number(args[2])) / 86400)
		if held < 0 {
			self.fail("#NUM!")
		}
		return held
	}, "TIME")
	number(0, 0, func(self *evaluation, args []*formulaNode) float64 {
		return math.Floor(serialOf(self.now, self.is1904))
	}, "TODAY")
	number(0, 0, func(self *evaluation, args []*formulaNode) float64 { return serialOf(self.now, self.is1904) }, "NOW")
	number(1, 2, func(self *evaluation, args []*formulaNode) float64 {
		day := int(self.date(args[0]).Weekday())
		switch self.numberOr(args, 1, 1) {
		case 1:
			return float64(day + 1)
		case 2:
			return float64((day+6)%7 + 1)
		case 3:
			return float64((day + 6) % 7)
		}
		self.isKept = true
		return 0
	}, "WEEKDAY")
	number(1, 2, func(self *evaluation, args []*formulaNode) float64 {
		date, first := self.date(args[0]), 0
		switch self.numberOr(args, 1, 1) {
		case 1:
		case 2:
			first = 1
		case 21:
			_, week := date.ISOWeek()
			return float64(week)
		default:
			self.isKept = true
		}
		start := int(time.Date(date.Year(), 1, 1, 0, 0, 0, 0, time.UTC).Weekday())
		return float64((date.YearDay()-1+(start-first+7)%7)/7 + 1)
	}, "WEEKNUM")
	number(2, 2, func(self *evaluation, args []*formulaNode) float64 {
		return self.serial(monthsOn(self.date(args[0]), max(-20000, min(20000, self.whole(args[1])))))
	}, "EDATE")
	number(2, 2, func(self *evaluation, args []*formulaNode) float64 {
		date := self.date(args[0])
		return self.serial(time.Date(date.Year(), date.Month()+time.Month(max(-20000, min(20000, self.whole(args[1])))+1), 0, 0, 0, 0, 0, time.UTC))
	}, "EOMONTH")
	number(2, 2, func(self *evaluation, args []*formulaNode) float64 {
		return math.Floor(self.number(args[0])) - math.Floor(self.number(args[1]))
	}, "DAYS")
	number(1, 1, func(self *evaluation, args []*formulaNode) float64 {
		return math.Floor(self.number(args[0]))
	}, "DATEVALUE")
	number(1, 1, func(self *evaluation, args []*formulaNode) float64 {
		_, held := math.Modf(self.number(args[0]))
		return held
	}, "TIMEVALUE")
	number(3, 3, func(self *evaluation, args []*formulaNode) float64 {
		from, to := self.date(args[0]), self.date(args[1])
		if to.Before(from) {
			self.fail("#NUM!")
			return 0
		}
		months := (to.Year()-from.Year())*12 + int(to.Month()) - int(from.Month())
		if to.Day() < from.Day() {
			months -= 1
		}
		switch strings.ToUpper(self.text(args[2])) {
		case "Y":
			return float64(months / 12)
		case "M":
			return float64(months)
		case "D":
			return math.Floor(to.Sub(from).Hours() / 24)
		case "YM":
			return float64(months % 12)
		case "YD":
			return math.Floor(to.Sub(from.AddDate(months/12, 0, 0)).Hours() / 24)
		case "MD":
			return math.Floor(to.Sub(monthsOn(from, months)).Hours() / 24)
		}
		self.fail("#NUM!")
		return 0
	}, "DATEDIF")
	isWorkday := func(date time.Time, holidays map[float64]bool, serial float64) bool {
		return date.Weekday() != time.Saturday && date.Weekday() != time.Sunday && !holidays[serial]
	}
	holidays := func(self *evaluation, args []*formulaNode) map[float64]bool {
		held := map[float64]bool{}
		if len(args) > 2 {
			for _, one := range self.numbers(args[2:3]) {
				held[math.Floor(one)] = true
			}
		}
		return held
	}
	number(2, 3, func(self *evaluation, args []*formulaNode) float64 {
		from, to, free := math.Floor(self.number(args[0])), math.Floor(self.number(args[1])), holidays(self, args)
		sign := 1.0
		if from > to {
			from, to, sign = to, from, -1
		}
		count := 0.0
		for day := from; day <= to && self.spend(1); day += 1 {
			date, ok := dateOf(day, self.is1904)
			if !ok {
				self.fail("#NUM!")
				return 0
			}
			if isWorkday(date, free, day) {
				count += 1
			}
		}
		return sign * count
	}, "NETWORKDAYS")
	number(2, 3, func(self *evaluation, args []*formulaNode) float64 {
		day, left, free := math.Floor(self.number(args[0])), self.whole(args[1]), holidays(self, args)
		step := 1.0
		if left < 0 {
			left, step = -left, -1
		}
		for left > 0 && self.spend(1) {
			day += step
			date, ok := dateOf(day, self.is1904)
			if !ok {
				self.fail("#NUM!")
				return 0
			}
			if isWorkday(date, free, day) {
				left -= 1
			}
		}
		return day
	}, "WORKDAY")
}

func addLookupFunctions(add func(least int, most int, run func(self *evaluation, args []*formulaNode) formulaValue, names ...string), number addNumberFunction) {
	// Where wanted stands among count values, -1 for nowhere. kind 0 is the same, 1 the largest that isn't more, -1 the
	// smallest that isn't less
	place := func(self *evaluation, wanted cellValue, count int, at func(i int) cellValue, kind int, hasPatterns bool, isFromEnd bool) int {
		if wanted.kind == valueEmpty {
			wanted = numberValue(0)
		}
		best := -1
		pattern := []rune(nil)
		if hasPatterns && strings.ContainsAny(wanted.text, "*?~") {
			pattern = []rune(strings.ToLower(wanted.text))
		}
		for step := range count {
			i := step
			if isFromEnd {
				i = count - 1 - step
			}
			if self.work <= 0 {
				return -1
			}
			held := at(i)
			if held.kind == valueEmpty || held.kind != wanted.kind {
				continue
			}
			if pattern != nil && held.kind == valueText {
				if self.matches([]rune(strings.ToLower(held.text)), pattern) {
					return i
				}
				continue
			}
			order := self.compared(held, wanted)
			if order == 0 {
				return i
			}
			if kind != 0 && order == -kind*max(order, -order) && (best < 0 || self.compared(held, at(best))*kind > 0) {
				best = i
			}
		}
		return best
	}
	table := func(isRows bool) func(self *evaluation, args []*formulaNode) formulaValue {
		return func(self *evaluation, args []*formulaNode) formulaValue {
			wanted, held, at := self.value(args[0]), self.eval(args[1]), self.whole(args[2])
			if wanted.kind == valueError {
				return single(wanted)
			}
			rows, columns := self.size(held)
			widest := columns
			if held.area != nil {
				widest = held.area.columnCount()
			}
			if !isRows {
				rows, columns = columns, rows
				if widest = columns; held.area != nil {
					widest = held.area.rowCount()
				}
			}
			if at < 1 {
				self.fail("#VALUE!")
				return formulaValue{}
			}
			if at > widest {
				self.fail("#REF!")
				return formulaValue{}
			}
			pick := func(i int, j int) cellValue {
				if isRows {
					return self.at(held, i, j)
				}
				return self.at(held, j, i)
			}
			kind := 1
			if len(args) > 3 && !self.isTrue(self.value(args[3])) {
				kind = 0
			}
			found := place(self, wanted, rows, func(i int) cellValue { return pick(i, 0) }, kind, kind == 0, false)
			if found < 0 {
				self.fail("#N/A")
				return formulaValue{}
			}
			if held.area != nil || at <= columns {
				return single(pick(found, at-1))
			}
			return single(cellValue{})
		}
	}
	add(3, 4, table(true), "VLOOKUP")
	add(3, 4, table(false), "HLOOKUP")
	line := func(self *evaluation, value formulaValue) (int, func(i int) cellValue, bool) {
		rows, columns := self.size(value)
		isRow := rows == 1 && columns > 1
		if value.area != nil {
			isRow = value.area.rowCount() == 1 && value.area.columnCount() > 1
			if value.area.rowCount() > 1 && value.area.columnCount() > 1 {
				return 0, nil, false
			}
		}
		if isRow {
			return columns, func(i int) cellValue { return self.at(value, 0, i) }, true
		}
		return rows, func(i int) cellValue { return self.at(value, i, 0) }, columns == 1
	}
	number(2, 3, func(self *evaluation, args []*formulaNode) float64 {
		wanted := self.value(args[0])
		if wanted.kind == valueError {
			self.fail(wanted.text)
			return 0
		}
		count, at, ok := line(self, self.eval(args[1]))
		if !ok {
			self.fail("#N/A")
			return 0
		}
		kind := self.numberOr(args, 2, 1)
		found := place(self, wanted, count, at, int(math.Max(-1, math.Min(1, kind))), kind == 0, false)
		if found < 0 {
			self.fail("#N/A")
		}
		return float64(found + 1)
	}, "MATCH")
	add(3, 6, func(self *evaluation, args []*formulaNode) formulaValue {
		wanted := self.value(args[0])
		if wanted.kind == valueError {
			return single(wanted)
		}
		count, at, ok := line(self, self.eval(args[1]))
		result := self.eval(args[2])
		resultCount, resultAt, resultOk := line(self, result)
		if !ok || !resultOk {
			// several cells are the answer
			return self.keep()
		}
		kind, order := self.numberOr(args, 4, 0), self.numberOr(args, 5, 1)
		found := place(self, wanted, count, at, int(math.Max(-1, math.Min(1, -math.Mod(kind, 2)))), kind == 2, order < 0)
		if found < 0 {
			if len(args) > 3 && args[3].kind != nodeMissing {
				return self.eval(args[3])
			}
			self.fail("#N/A")
			return formulaValue{}
		}
		if result.area != nil || found < resultCount {
			return single(resultAt(found))
		}
		return single(cellValue{})
	}, "XLOOKUP")
	add(2, 3, func(self *evaluation, args []*formulaNode) formulaValue {
		held := self.eval(args[0])
		row, column := self.whole(args[1]), int(self.numberOr(args, 2, 0))
		rows, columns := self.size(held)
		if held.area != nil {
			rows, columns = held.area.rowCount(), held.area.columnCount()
		}
		if len(args) == 2 && rows == 1 {
			row, column = 1, row
		} else if len(args) == 2 {
			column = 1
		}
		if row < 0 || column < 0 || row > rows || column > columns {
			self.fail("#REF!")
			return formulaValue{}
		}
		if held.area == nil {
			if row == 0 || column == 0 {
				return self.keep()
			}
			return single(self.at(held, row-1, column-1))
		}
		area := *held.area
		if row > 0 {
			area.row += row - 1
			area.lastRow = area.row
		}
		if column > 0 {
			area.column += column - 1
			area.lastColumn = area.column
		}
		return formulaValue{area: &area}
	}, "INDEX")
	number(0, 1, func(self *evaluation, args []*formulaNode) float64 {
		if len(args) == 0 {
			return float64(self.row + 1)
		}
		if area := self.eval(args[0]).area; area != nil {
			return float64(area.row + 1)
		}
		self.fail("#VALUE!")
		return 0
	}, "ROW")
	number(0, 1, func(self *evaluation, args []*formulaNode) float64 {
		if len(args) == 0 {
			return float64(self.column + 1)
		}
		if area := self.eval(args[0]).area; area != nil {
			return float64(area.column + 1)
		}
		self.fail("#VALUE!")
		return 0
	}, "COLUMN")
	number(1, 1, func(self *evaluation, args []*formulaNode) float64 {
		held := self.eval(args[0])
		if held.area != nil {
			return float64(held.area.rowCount())
		}
		rows, _ := self.size(held)
		return float64(rows)
	}, "ROWS")
	number(1, 1, func(self *evaluation, args []*formulaNode) float64 {
		held := self.eval(args[0])
		if held.area != nil {
			return float64(held.area.columnCount())
		}
		_, columns := self.size(held)
		return float64(columns)
	}, "COLUMNS")
}
