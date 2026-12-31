package calc

import (
	"cmp"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/decimal"
	"github.com/urnetwork/sidecar/ownline"
)

// One function. The table below is all that ur calc has: what it reckons, what its answers list, and what its tests walk
// through. Where Excel has one of the name, it takes its arguments in Excel's order and answers what Excel does.
type function struct {
	name string
	// Other names of it: Excel's own, and those that people write without a second meaning.
	aliases []string
	kind    string
	// Its arguments, as a list shows them where they need saying.
	usage string
	least int
	most  int
	// Excel has none of the name.
	isOurs bool
	// Reckons one value from one of each argument, so that over a column it gives a column.
	each func(self *evaluator, one *node, values []value) value
	// Reckons one value from all the values of its arguments.
	all func(self *call) value
	// Its arguments are a range and what its cells have to be, as SUMIF's.
	hasCriteria bool
	// It takes texts and what went wrong, and not only numbers.
	takesAll bool
	// An example of it with its answer.
	example string
	answer  string
}

const anyCount = 1 << 30

const (
	kindMath        = "math"
	kindStatistical = "statistical"
	kindLookup      = "lookup"
	kindLogical     = "logical"
	kindDate        = "date"
	kindOurs        = "beyond Excel"
)

// The kinds in the order that a list has them.
var functionKinds = []string{kindMath, kindStatistical, kindLookup, kindLogical, kindDate, kindOurs}

var functions = sync.OnceValue(func() []*function {
	return []*function{
		{name: "abs", kind: kindMath, usage: "abs(x)", least: 1, most: 1, each: eachAbs, example: "abs(-4)", answer: "4"},
		{name: "ceiling", aliases: []string{"ceil", "ceiling.math"}, kind: kindMath, usage: "ceiling(x, step)", least: 1, most: 2, each: eachCeiling, example: "ceiling(2.5, 1)", answer: "3"},
		{name: "combin", kind: kindMath, usage: "combin(n, k)", least: 2, most: 2, each: eachCombin, example: "combin(8, 2)", answer: "28"},
		{name: "exp", kind: kindMath, usage: "exp(x)", least: 1, most: 1, each: eachExp, example: "exp(1)", answer: "2.71828182845905"},
		{name: "fact", aliases: []string{"factorial"}, kind: kindMath, usage: "fact(n)", least: 1, most: 1, each: eachFact, example: "fact(5)", answer: "120"},
		{name: "floor", aliases: []string{"floor.math"}, kind: kindMath, usage: "floor(x, step)", least: 1, most: 2, each: eachFloor, example: "floor(3.7, 2)", answer: "2"},
		{name: "gcd", kind: kindMath, usage: "gcd(a, b, ...)", least: 1, most: anyCount, all: allGcd, example: "gcd(24, 36)", answer: "12"},
		{name: "int", kind: kindMath, usage: "int(x)", least: 1, most: 1, each: eachInt, example: "int(-8.9)", answer: "-9"},
		{name: "lcm", kind: kindMath, usage: "lcm(a, b, ...)", least: 1, most: anyCount, all: allLcm, example: "lcm(24, 36)", answer: "72"},
		{name: "ln", kind: kindMath, usage: "ln(x)", least: 1, most: 1, each: eachLn, example: "ln(86)", answer: "4.45434729625351"},
		{name: "log", kind: kindMath, usage: "log(x, base)", least: 1, most: 2, each: eachLog, example: "log(8, 2)", answer: "3"},
		{name: "log10", kind: kindMath, usage: "log10(x)", least: 1, most: 1, each: eachLog10, example: "log10(1000)", answer: "3"},
		{name: "mod", kind: kindMath, usage: "mod(x, y)", least: 2, most: 2, each: eachMod, example: "mod(-3, 2)", answer: "1"},
		{name: "mround", kind: kindMath, usage: "mround(x, step)", least: 2, most: 2, each: eachMround, example: "mround(10, 3)", answer: "9"},
		{name: "pi", kind: kindMath, usage: "pi()", least: 0, most: 0, each: eachPi, example: "pi()", answer: "3.14159265358979"},
		{name: "power", aliases: []string{"pow"}, kind: kindMath, usage: "power(x, y)", least: 2, most: 2, each: eachPower, example: "power(5, 2)", answer: "25"},
		{name: "product", kind: kindMath, usage: "product(range)", least: 1, most: anyCount, all: allProduct, example: "product(5, 15, 30, 2)", answer: "4500"},
		{name: "quotient", kind: kindMath, usage: "quotient(x, y)", least: 2, most: 2, each: eachQuotient, example: "quotient(-10, 3)", answer: "-3"},
		{name: "round", kind: kindMath, usage: "round(x, places)", least: 1, most: 2, each: eachRound, example: "round(-1.475, 2)", answer: "-1.48"},
		{name: "rounddown", kind: kindMath, usage: "rounddown(x, places)", least: 1, most: 2, each: eachRoundDown, example: "rounddown(76.9, 0)", answer: "76"},
		{name: "roundup", kind: kindMath, usage: "roundup(x, places)", least: 1, most: 2, each: eachRoundUp, example: "roundup(3.2, 0)", answer: "4"},
		{name: "sign", kind: kindMath, usage: "sign(x)", least: 1, most: 1, each: eachSign, example: "sign(-0.00001)", answer: "-1"},
		{name: "sqrt", kind: kindMath, usage: "sqrt(x)", least: 1, most: 1, each: eachSqrt, example: "sqrt(16)", answer: "4"},
		{name: "sum", kind: kindMath, usage: "sum(range)", least: 1, most: anyCount, all: allSum, example: "sum(8.40, 21.60, 7.25)", answer: "37.25"},
		{name: "sumif", kind: kindMath, usage: "sumif(range, \">100\", sum_range)", least: 2, most: 3, all: allSumIf, hasCriteria: true, takesAll: true, example: "sumif(7, \">5\")", answer: "7"},
		{name: "sumifs", kind: kindMath, usage: "sumifs(sum_range, range, \">100\", ...)", least: 3, most: anyCount, all: allSumIfs, hasCriteria: true, takesAll: true, example: "sumifs(7, 3, \"3\")", answer: "7"},
		{name: "sumproduct", kind: kindMath, usage: "sumproduct(range, range, ...)", least: 1, most: anyCount, all: allSumProduct, takesAll: true, example: "sumproduct(3, 4)", answer: "12"},
		{name: "sumsq", kind: kindMath, usage: "sumsq(range)", least: 1, most: anyCount, all: allSumSquares, example: "sumsq(3, 4)", answer: "25"},
		{name: "trunc", kind: kindMath, usage: "trunc(x, places)", least: 1, most: 2, each: eachRoundDown, example: "trunc(-8.9)", answer: "-8"},
		{name: "sin", kind: kindMath, usage: "sin(x)", least: 1, most: 1, each: eachSin, example: "sin(pi()/2)", answer: "1"},
		{name: "cos", kind: kindMath, usage: "cos(x)", least: 1, most: 1, each: eachCos, example: "cos(1.047)", answer: "0.50017107459707"},
		{name: "tan", kind: kindMath, usage: "tan(x)", least: 1, most: 1, each: eachTan, example: "tan(0.785)", answer: "0.999203990105043"},
		{name: "asin", kind: kindMath, usage: "asin(x)", least: 1, most: 1, each: eachAsin, example: "asin(-0.5)", answer: "-0.523598775598299"},
		{name: "acos", kind: kindMath, usage: "acos(x)", least: 1, most: 1, each: eachAcos, example: "acos(-0.5)", answer: "2.0943951023932"},
		{name: "atan", kind: kindMath, usage: "atan(x)", least: 1, most: 1, each: eachAtan, example: "atan(1)", answer: "0.785398163397448"},
		{name: "atan2", kind: kindMath, usage: "atan2(x, y)", least: 2, most: 2, each: eachAtan2, example: "atan2(-1, -1)", answer: "-2.35619449019234"},
		{name: "degrees", kind: kindMath, usage: "degrees(x)", least: 1, most: 1, each: eachDegrees, example: "degrees(pi())", answer: "180"},
		{name: "radians", kind: kindMath, usage: "radians(x)", least: 1, most: 1, each: eachRadians, example: "radians(270)", answer: "4.71238898038469"},

		{name: "average", aliases: []string{"mean", "avg"}, kind: kindStatistical, usage: "average(range)", least: 1, most: anyCount, all: allAverage, example: "average(10, 7, 9, 27, 2)", answer: "11"},
		{name: "averageif", kind: kindStatistical, usage: "averageif(range, \">100\", average_range)", least: 2, most: 3, all: allAverageIf, hasCriteria: true, takesAll: true, example: "averageif(7, \">5\")", answer: "7"},
		{name: "averageifs", kind: kindStatistical, usage: "averageifs(average_range, range, \">100\", ...)", least: 3, most: anyCount, all: allAverageIfs, hasCriteria: true, takesAll: true, example: "averageifs(7, 3, \"3\")", answer: "7"},
		{name: "count", kind: kindStatistical, usage: "count(range)", least: 1, most: anyCount, all: allCount, example: "count(4, 5, 6)", answer: "3"},
		{name: "counta", kind: kindStatistical, usage: "counta(range)", least: 1, most: anyCount, all: allCountAll, takesAll: true, example: "counta(4, \"a\")", answer: "2"},
		{name: "countblank", kind: kindStatistical, usage: "countblank(range)", least: 1, most: 1, all: allCountBlank, takesAll: true, example: "countblank(4)", answer: "0"},
		{name: "countif", kind: kindStatistical, usage: "countif(range, \">100\")", least: 2, most: 2, all: allCountIfs, hasCriteria: true, takesAll: true, example: "countif(7, \">5\")", answer: "1"},
		{name: "countifs", kind: kindStatistical, usage: "countifs(range, \">100\", ...)", least: 2, most: anyCount, all: allCountIfs, hasCriteria: true, takesAll: true, example: "countifs(7, \">5\", 3, \"3\")", answer: "1"},
		{name: "large", kind: kindStatistical, usage: "large(range, k)", least: 2, most: 2, all: allLarge, example: "large(7, 1)", answer: "7"},
		{name: "max", aliases: []string{"maximum"}, kind: kindStatistical, usage: "max(range)", least: 1, most: anyCount, all: allMax, example: "max(10, 7, 9, 27, 2)", answer: "27"},
		{name: "maxifs", kind: kindStatistical, usage: "maxifs(max_range, range, \">100\", ...)", least: 3, most: anyCount, all: allMaxIfs, hasCriteria: true, takesAll: true, example: "maxifs(7, 3, \"3\")", answer: "7"},
		{name: "median", kind: kindStatistical, usage: "median(range)", least: 1, most: anyCount, all: allMedian, example: "median(1, 2, 3, 4, 5, 6)", answer: "3.5"},
		{name: "min", aliases: []string{"minimum"}, kind: kindStatistical, usage: "min(range)", least: 1, most: anyCount, all: allMin, example: "min(10, 7, 9, 27, 2)", answer: "2"},
		{name: "minifs", kind: kindStatistical, usage: "minifs(min_range, range, \">100\", ...)", least: 3, most: anyCount, all: allMinIfs, hasCriteria: true, takesAll: true, example: "minifs(7, 3, \"3\")", answer: "7"},
		{name: "mode", aliases: []string{"mode.sngl"}, kind: kindStatistical, usage: "mode(range)", least: 1, most: anyCount, all: allMode, example: "mode(5.6, 4, 4, 3, 2, 4)", answer: "4"},
		{name: "percentile", aliases: []string{"percentile.inc"}, kind: kindStatistical, usage: "percentile(range, k)", least: 2, most: 2, all: allPercentile, example: "percentile(7, 0.3)", answer: "7"},
		{name: "quartile", aliases: []string{"quartile.inc"}, kind: kindStatistical, usage: "quartile(range, k)", least: 2, most: 2, all: allQuartile, example: "quartile(7, 1)", answer: "7"},
		{name: "small", kind: kindStatistical, usage: "small(range, k)", least: 2, most: 2, all: allSmall, example: "small(7, 1)", answer: "7"},
		{name: "stdev", aliases: []string{"stdev.s", "stddev", "std"}, kind: kindStatistical, usage: "stdev(range)", least: 1, most: anyCount, all: allStdev, example: "stdev(2, 4)", answer: "1.4142135623731"},
		{name: "stdevp", aliases: []string{"stdev.p"}, kind: kindStatistical, usage: "stdevp(range)", least: 1, most: anyCount, all: allStdevAll, example: "stdevp(2, 4)", answer: "1"},
		{name: "var", aliases: []string{"var.s", "variance"}, kind: kindStatistical, usage: "var(range)", least: 1, most: anyCount, all: allVar, example: "var(2, 4)", answer: "2"},
		{name: "varp", aliases: []string{"var.p"}, kind: kindStatistical, usage: "varp(range)", least: 1, most: anyCount, all: allVarAll, example: "varp(2, 4)", answer: "1"},

		{name: "rows", kind: kindLookup, usage: "rows(range)", least: 1, most: 1, all: allRows, takesAll: true, example: "rows(4)", answer: "1"},

		{name: "and", kind: kindLogical, usage: "and(a, b, ...)", least: 1, most: anyCount, all: allAnd, takesAll: true, example: "and(2 > 1, 3 > 2)", answer: "TRUE"},
		{name: "false", kind: kindLogical, usage: "false()", least: 0, most: 0, each: eachFalse, example: "false()", answer: "FALSE"},
		{name: "if", kind: kindLogical, usage: "if(test, then, else)", least: 2, most: 3, each: eachIf, takesAll: true, example: "if(3 > 2, 10, 20)", answer: "10"},
		{name: "iferror", kind: kindLogical, usage: "iferror(x, else)", least: 2, most: 2, each: eachIfError, takesAll: true, example: "iferror(55/0, 0)", answer: "0"},
		{name: "not", kind: kindLogical, usage: "not(a)", least: 1, most: 1, each: eachNot, takesAll: true, example: "not(1 > 2)", answer: "TRUE"},
		{name: "or", kind: kindLogical, usage: "or(a, b, ...)", least: 1, most: anyCount, all: allOr, takesAll: true, example: "or(1 > 2, 3 > 2)", answer: "TRUE"},
		{name: "true", kind: kindLogical, usage: "true()", least: 0, most: 0, each: eachTrue, example: "true()", answer: "TRUE"},

		{name: "today", kind: kindDate, usage: "today()", least: 0, most: 0, each: eachToday, example: "today()", answer: "2025-03-14"},
		{name: "date", kind: kindDate, usage: "date(year, month, day)", least: 3, most: 3, each: eachDate, takesAll: true, example: "date(2025, 3, 14)", answer: "2025-03-14"},
		{name: "edate", kind: kindDate, usage: "edate(start, months)", least: 2, most: 2, each: eachEdate, takesAll: true, example: "edate(2025-01-31, 1)", answer: "2025-02-28"},
		{name: "eomonth", kind: kindDate, usage: "eomonth(start, months)", least: 2, most: 2, each: eachEomonth, takesAll: true, example: "eomonth(2025-03-14, 0)", answer: "2025-03-31"},
		{name: "year", kind: kindDate, usage: "year(day)", least: 1, most: 1, each: eachYear, takesAll: true, example: "year(\"2025-03-14\")", answer: "2025"},
		{name: "month", kind: kindDate, usage: "month(day)", least: 1, most: 1, each: eachMonth, takesAll: true, example: "month(\"2025-03-14\")", answer: "3"},
		{name: "day", kind: kindDate, usage: "day(day)", least: 1, most: 1, each: eachDay, takesAll: true, example: "day(\"2025-03-14\")", answer: "14"},
		{name: "days", kind: kindDate, usage: "days(end, start)", least: 2, most: 2, each: eachDays, takesAll: true, example: "days(\"2021-03-15\", \"2021-02-01\")", answer: "42"},

		{name: "log2", kind: kindOurs, isOurs: true, usage: "log2(x)", least: 1, most: 1, each: eachLog2, example: "log2(1024)", answer: "10"},
		{name: "countunique", kind: kindOurs, isOurs: true, usage: "countunique(range), how many different ones", least: 1, most: anyCount, all: allCountUnique, takesAll: true, example: "countunique(4, 7, 4)", answer: "2"},
		{name: "range", kind: kindOurs, isOurs: true, usage: "range(range), the largest less the smallest", least: 1, most: anyCount, all: allRange, example: "range(10, 7, 9, 27, 2)", answer: "25"},
		{name: "l", kind: kindOurs, isOurs: true, usage: "l(x)", least: 1, most: 1, each: eachLn, example: "l(1)", answer: "0"},
		{name: "e", kind: kindOurs, isOurs: true, usage: "e(x)", least: 1, most: 1, each: eachExp, example: "e(1)", answer: "2.71828182845905"},
		{name: "s", kind: kindOurs, isOurs: true, usage: "s(x)", least: 1, most: 1, each: eachSin, example: "s(0)", answer: "0"},
		{name: "c", kind: kindOurs, isOurs: true, usage: "c(x)", least: 1, most: 1, each: eachCos, example: "c(0)", answer: "1"},
		{name: "a", kind: kindOurs, isOurs: true, usage: "a(x)", least: 1, most: 1, each: eachAtan, example: "a(1)*4", answer: "3.14159265358979"},
	}
})

var nameFunctions = sync.OnceValue(func() map[string]*function {
	made := map[string]*function{}
	for _, one := range functions() {
		made[one.name] = one
		for _, alias := range one.aliases {
			made[alias] = one
		}
	}
	return made
})

func functionNamed(name string) *function { return nameFunctions()[strings.ToLower(name)] }

// A call of a function of ranges.
type call struct {
	*evaluator
	node      *node
	arguments []operand
	// Which of a range's cells count, nil for all.
	only []bool
}

func (self *evaluator) call(one *node) operand {
	function := one.function
	arguments := []operand{}
	for _, part := range one.parts {
		argument := self.evaluate(part)
		if argument.cells == nil && argument.kind == valueFailure && !function.takesAll {
			return argument
		}
		arguments = append(arguments, argument)
	}
	if function.each != nil {
		if len(arguments) == 0 {
			return scalar(self.settled(function.each(self, one, nil)))
		}
		wanted := wantsNumbers
		if function.takesAll {
			wanted = wantsAll
		}
		return self.eachOf(one, wanted, func(values []value) value { return function.each(self, one, values) }, arguments...)
	}
	return scalar(self.settled(function.all(&call{evaluator: self, node: one, arguments: arguments})))
}

func (self *call) fail(code string, format string, values ...any) value {
	return fail(code, self.source(self.node)+": "+format, values...)
}

// The numbers of the arguments from one on. A range's texts and empty cells are passed over, as Excel does, and told to the
// caller. A column of texts alone was hardly meant, so it is refused.
func (self *call) numbers(from int) ([]value, *value) {
	found := []value{}
	for _, argument := range self.arguments[from:] {
		if argument.cells == nil {
			number, ok := argument.asNumber()
			if !ok {
				failed := self.fail(failureValue, "%q is no number, and no column", shorten(argument.text, self.settings))
				return nil, &failed
			}
			found = append(found, number)
			continue
		}
		cells := argument.cells
		if cells.columns != nil && len(cells.values) != 0 && !cells.isCell {
			words := []int{}
			for _, column := range cells.columns {
				if one := self.sheet.columns[column]; one.numberCount == 0 && one.textCount != 0 {
					words = append(words, column)
				}
			}
			if len(words) == len(cells.columns) {
				failed := self.wordsOnly(words[0])
				return nil, &failed
			}
			for _, column := range words {
				self.facts.wordColumns[column] = true
			}
		}
		for i, one := range cells.values {
			if i%4096 == 0 && self.stopped() {
				failed := fail(failureNumber, "it takes longer than %s", self.settings.Timeout)
				return nil, &failed
			}
			if self.only != nil && !self.only[i] {
				continue
			}
			switch one.kind {
			case valueNumber:
				found = append(found, one)
			case valueFailure:
				return nil, &one
			default:
				if one.isDay && one.kind == valueText {
					failed := self.fail(failureUnclear, "it takes numbers, and %s is a day", one.text)
					return nil, &failed
				}
				if column, row, ok := cells.place(i); ok && !self.facts.wordColumns[column] {
					self.facts.leftOut[[2]int{row, column}] = true
				}
			}
		}
	}
	return found, nil
}

// Refuses a range of texts alone. Excel's sum of it is 0, which nobody asks for.
func (self *call) wordsOnly(column int) value {
	one := self.sheet.columns[column]
	example := ""
	for row, cell := range one.values {
		if cell.kind == valueText {
			example = self.sheet.cellName(column, row) + " is " + quoted(shorten(cell.text, self.settings))
			break
		}
	}
	title := self.sheet.title(column)
	if self.node.function.name == "count" {
		return self.fail(failureUnclear, "count counts numbers, and %s has none: %s. counta(%s) counts its %d cells", title, example, title, one.textCount)
	}
	return self.fail(failureUnclear, "%s has no numbers: %s", title, example)
}

func quoted(text string) string { return `"` + text + `"` }

// A column in a sentence, as the caller may name it.
func (self *sheet) title(at int) string { return ownline.Name(self.heading(at)) }

// A column over the rows of an answer, with its name as the table has it.
func (self *sheet) heading(at int) string {
	return cmp.Or(self.columns[at].name, "column "+letterOf(at))
}

// One argument that is a single number, as k is.
func (self *call) number(at int) (value, *value) {
	argument := self.arguments[at]
	if argument.cells != nil && !argument.cells.isCell {
		failed := self.fail(failureValue, "it takes %s", self.node.function.usage)
		return value{}, &failed
	}
	number, ok := argument.asNumber()
	if !ok {
		failed := self.fail(failureValue, "%q is no number", shorten(argument.text, self.settings))
		return value{}, &failed
	}
	return self.meant(number), nil
}

// The most places and whether any of some numbers isn't exact, as a sum of them has it.
func gathered(values []value) value {
	made := value{kind: valueNumber, number: decimal.Whole(0)}
	for _, one := range values {
		made.places, made.about = max(made.places, one.places), made.about || one.about
	}
	return made
}

// The sum, reckoned in whole numbers of the smallest place.
func total(values []value) value {
	made := gathered(values)
	scaleSums := map[int]*big.Int{}
	for _, one := range values {
		sum := scaleSums[one.number.Scale]
		if sum == nil {
			sum = new(big.Int)
			scaleSums[one.number.Scale] = sum
		}
		sum.Add(sum, one.number.Value)
	}
	for scale, sum := range scaleSums {
		made.number = made.number.Add(decimal.Number{Value: sum, Scale: scale})
	}
	return made
}

func allSum(self *call) value {
	numbers, failed := self.numbers(0)
	if failed != nil {
		return *failed
	}
	return total(numbers)
}

func allAverage(self *call) value {
	numbers, failed := self.numbers(0)
	if failed != nil {
		return *failed
	}
	return self.average(numbers)
}

func (self *call) average(numbers []value) value {
	if len(numbers) == 0 {
		return self.fail(failureDivision, "there is no number to average")
	}
	sum := total(numbers)
	made := self.quotient(sum.number, decimal.Whole(int64(len(numbers))))
	made.places, made.about = sum.places, made.about || sum.about
	return made
}

func allProduct(self *call) value {
	numbers, failed := self.numbers(0)
	if failed != nil || len(numbers) == 0 {
		if failed != nil {
			return *failed
		}
		return wholeValue(0)
	}
	made := numbers[0]
	for _, one := range numbers[1:] {
		if made = self.settled(self.operate(self.node, "*", made, one)); made.kind != valueNumber || self.stopped() {
			break
		}
	}
	return made
}

func allSumSquares(self *call) value {
	numbers, failed := self.numbers(0)
	if failed != nil {
		return *failed
	}
	squares := []value{}
	for _, one := range numbers {
		square := self.settled(self.operate(self.node, "*", one, one))
		if square.kind != valueNumber {
			return square
		}
		squares = append(squares, square)
	}
	return total(squares)
}

// Excel takes a text in one of its ranges for 0. Here it is told, as in a sum.
func allSumProduct(self *call) value {
	products, count := []value{}, -1
	for i, argument := range self.arguments {
		values := []value{argument.value}
		if argument.cells != nil {
			values = argument.cells.values
		}
		if count != -1 && count != len(values) {
			return self.fail(failureValue, "one range has %d cells and another %d", count, len(values))
		}
		count = len(values)
		for at, one := range values {
			if one.kind == valueFailure {
				return one
			}
			if one.kind != valueNumber {
				if argument.cells != nil {
					if column, row, ok := argument.cells.place(at); ok {
						self.facts.leftOut[[2]int{row, column}] = true
					}
				}
				one = wholeValue(0)
			}
			if i == 0 {
				products = append(products, one)
			} else if products[at] = self.settled(self.operate(self.node, "*", products[at], one)); products[at].kind != valueNumber {
				return products[at]
			}
		}
	}
	return total(products)
}

func allGcd(self *call) value {
	return self.wholes(func(made *big.Int, next *big.Int) *big.Int { return new(big.Int).GCD(nil, nil, made, next) })
}

func allLcm(self *call) value {
	return self.wholes(func(made *big.Int, next *big.Int) *big.Int {
		if made.Sign() == 0 || next.Sign() == 0 {
			return new(big.Int)
		}
		common := new(big.Int).GCD(nil, nil, made, next)
		return common.Mul(made, new(big.Int).Quo(next, common))
	})
}

func (self *call) wholes(reckon func(made *big.Int, next *big.Int) *big.Int) value {
	numbers, failed := self.numbers(0)
	if failed != nil {
		return *failed
	}
	var made *big.Int
	for _, one := range numbers {
		next := self.meant(one).number.To(0).Value
		if next.Sign() < 0 {
			return self.fail(failureNumber, "%s is below 0", one.show(self.settings))
		}
		if made == nil {
			made = next
		} else if made = reckon(made, next); self.settings.DigitCount*4 < made.BitLen() {
			return self.fail(failureNumber, "a number of more than %d digits", self.settings.DigitCount)
		}
	}
	if made == nil {
		return self.fail(failureValue, "there is no number")
	}
	return value{kind: valueNumber, number: decimal.Number{Value: made}}
}

func allCount(self *call) value {
	numbers, failed := self.numbers(0)
	if failed != nil {
		return *failed
	}
	return wholeValue(int64(len(numbers)))
}

func (self *call) countOf(counts func(one value) bool) value {
	count := 0
	for _, argument := range self.arguments {
		values := []value{argument.value}
		if argument.cells != nil {
			values = argument.cells.values
		}
		for _, one := range values {
			if counts(one) {
				count += 1
			}
		}
	}
	return wholeValue(int64(count))
}

func allRows(self *call) value {
	if cells := self.arguments[0].cells; cells != nil {
		return wholeValue(int64(len(cells.values) / max(cells.width, 1)))
	}
	return wholeValue(1)
}

func allCountAll(self *call) value {
	return self.countOf(func(one value) bool { return one.kind != valueBlank })
}

// How many different cells there are, which is as many as --by has groups.
func allCountUnique(self *call) value {
	seen, spellings := map[string]bool{}, map[string]string{}
	return self.countOf(func(one value) bool {
		text := one.show(self.evaluator.settings)
		if one.kind == valueNumber {
			text = plainNumber(numberReading{number: one.number})
		}
		if one.kind == valueBlank || seen[text] {
			return false
		}
		lower := strings.ToLower(text)
		if other, ok := spellings[lower]; ok {
			addOnce(&self.facts.told, fmt.Sprintf("%q and %q count as two", other, text))
		}
		seen[text], spellings[lower] = true, text
		return true
	})
}

func allCountBlank(self *call) value {
	return self.countOf(func(one value) bool { return one.kind == valueBlank })
}

func allMin(self *call) value { return self.outermost(-1) }
func allMax(self *call) value { return self.outermost(1) }

// The smallest or the largest number, and 0 for none, as Excel has it.
func (self *call) outermost(sign int) value {
	if day := self.outermostDay(sign); day != "" {
		return dayValue(day)
	}
	numbers, failed := self.numbers(0)
	if failed != nil {
		return *failed
	}
	if len(numbers) == 0 {
		return wholeValue(0)
	}
	made := numbers[0]
	for _, one := range numbers[1:] {
		if 0 < one.number.Compare(made.number)*sign {
			made = one
		}
	}
	return made
}

// The first or the last of days alone, "" where there is anything else. In Excel a day is a number.
func (self *call) outermostDay(sign int) string {
	made := ""
	for _, argument := range self.arguments {
		values := []value{argument.value}
		if argument.cells != nil {
			values = argument.cells.values
		}
		for i, one := range values {
			if one.kind == valueBlank || self.only != nil && !self.only[i] {
				continue
			}
			day := plainDay(one.text)
			if one.kind != valueText || day == "" {
				return ""
			}
			if made == "" || 0 < strings.Compare(day, made)*sign {
				made = day
			}
		}
	}
	return made
}

func allRange(self *call) value {
	numbers, failed := self.numbers(0)
	if failed != nil {
		return *failed
	}
	if len(numbers) == 0 {
		return self.fail(failureNumber, "there is no number")
	}
	order(numbers)
	return self.operate(self.node, "-", numbers[len(numbers)-1], numbers[0])
}

func order(numbers []value) {
	slices.SortStableFunc(numbers, func(x value, y value) int { return x.number.Compare(y.number) })
}

func (self *call) ordered(from int) ([]value, *value) {
	numbers, failed := self.numbers(from)
	if failed != nil {
		return nil, failed
	}
	if len(numbers) == 0 {
		failed := self.fail(failureNumber, "there is no number")
		return nil, &failed
	}
	numbers = slices.Clone(numbers)
	order(numbers)
	return numbers, nil
}

func allMedian(self *call) value {
	numbers, failed := self.ordered(0)
	if failed != nil {
		return *failed
	}
	return self.average(numbers[(len(numbers)-1)/2 : len(numbers)/2+1])
}

func allMode(self *call) value {
	numbers, failed := self.numbers(0)
	if failed != nil {
		return *failed
	}
	numberCounts, best := map[string]int{}, 1
	key := func(one value) string {
		number := trimmed(self.meant(one).number, 0)
		return value{kind: valueNumber, number: number}.show(self.settings)
	}
	for _, one := range numbers {
		numberCounts[key(one)] += 1
		best = max(best, numberCounts[key(one)])
	}
	for _, one := range numbers {
		if 1 < best && numberCounts[key(one)] == best {
			return one
		}
	}
	return self.fail(failureMissing, "no number stands there twice")
}

func allLarge(self *call) value { return self.placed(true) }
func allSmall(self *call) value { return self.placed(false) }

// The number that is the kth from an end.
func (self *call) placed(largest bool) value {
	k, failed := self.number(1)
	if failed != nil {
		return *failed
	}
	numbers, failed := self.first()
	if failed != nil {
		return *failed
	}
	at := rounded(k.number, 0).Value
	if at.Sign() <= 0 || big.NewInt(int64(len(numbers))).Cmp(at) < 0 {
		return self.fail(failureNumber, "k is %s, and there are %d numbers", k.show(self.settings), len(numbers))
	}
	if largest {
		return numbers[len(numbers)-int(at.Int64())]
	}
	return numbers[at.Int64()-1]
}

// The numbers of the first argument alone, in order.
func (self *call) first() ([]value, *value) {
	one := *self
	one.arguments = self.arguments[:1]
	return one.ordered(0)
}

func allPercentile(self *call) value {
	k, failed := self.number(1)
	if failed != nil {
		if argument := self.arguments[0]; argument.cells == nil && self.arguments[1].cells != nil {
			return self.fail(failureValue, "the range comes first, as in Excel: percentile(range, k), with k from 0 to 1")
		}
		return *failed
	}
	return self.percentile(k)
}

func (self *call) percentile(k value) value {
	if k.number.Sign() < 0 || 0 < k.number.Compare(decimal.Whole(1)) {
		return self.fail(failureNumber, "k is from 0 to 1, as in Excel: 0.9 for the 90th percentile")
	}
	numbers, failed := self.first()
	if failed != nil {
		return *failed
	}
	// between the two numbers that it falls between
	at := self.operate(self.node, "*", k, wholeValue(int64(len(numbers)-1)))
	low := int(at.number.To(0).Value.Int64())
	if low == len(numbers)-1 {
		return numbers[low]
	}
	part := self.operate(self.node, "-", at, wholeValue(int64(low)))
	made := self.operate(self.node, "+", numbers[low], self.operate(self.node, "*", part, self.operate(self.node, "-", numbers[low+1], numbers[low])))
	made.places = max(numbers[low].places, numbers[low+1].places)
	return made
}

func allQuartile(self *call) value {
	k, failed := self.number(1)
	if failed != nil {
		return *failed
	}
	quarter := k.number.To(0)
	if quarter.Sign() < 0 || 0 < quarter.Compare(decimal.Whole(4)) {
		return self.fail(failureNumber, "a quartile is one of 0 to 4")
	}
	return self.percentile(self.quotient(quarter, decimal.Whole(4)))
}

func allVar(self *call) value      { return self.variance(1) }
func allVarAll(self *call) value   { return self.variance(0) }
func allStdev(self *call) value    { return self.deviation(1) }
func allStdevAll(self *call) value { return self.deviation(0) }

// The mean square of what the numbers are off their mean, over their count less one for a sample.
func (self *call) variance(less int64) value {
	numbers, failed := self.numbers(0)
	if failed != nil {
		return *failed
	}
	count := int64(len(numbers))
	if count <= less {
		return self.fail(failureDivision, "%d numbers are too few", count)
	}
	squares := []value{}
	for _, one := range numbers {
		squares = append(squares, value{kind: valueNumber, number: one.number.Multiply(one.number, 2*one.number.Scale), about: one.about})
	}
	sum, square := total(numbers), total(squares)
	above := square.number.Multiply(decimal.Whole(count), square.number.Scale).Add(sum.number.Multiply(sum.number, 2*sum.number.Scale).Negate())
	made := self.quotient(above, decimal.Whole(count*(count-less)))
	made.about = made.about || sum.about
	return made
}

func (self *call) deviation(less int64) value {
	made := self.variance(less)
	if made.kind != valueNumber {
		return made
	}
	return self.root(self.node, made)
}

func allAnd(self *call) value { return self.logical(true) }
func allOr(self *call) value  { return self.logical(false) }

// Whether all are true, or any is. Texts in a range are passed over.
func (self *call) logical(all bool) value {
	made, found := all, false
	for _, argument := range self.arguments {
		values := []value{argument.value}
		if argument.cells != nil {
			values = argument.cells.values
		}
		for _, one := range values {
			if one.kind == valueFailure {
				return one
			}
			if one.kind == valueBlank || one.kind == valueText {
				continue
			}
			truth, _ := one.asNumber()
			found = true
			if is := truth.number.Sign() != 0; is != all {
				made = is
			}
		}
	}
	if !found {
		return self.fail(failureValue, "there is nothing true or false")
	}
	return truthValue(made)
}
