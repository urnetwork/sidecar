package calc

import (
	"strings"
	"unicode"
)

// SUMIF and its kin. What a cell has to be is a value, or a text as Excel takes it: ">100", "<>", "Il*".

type criterion struct {
	operator string
	number   value
	isNumber bool
	isDay    bool
	text     string
}

func criterionOf(one value) (criterion, *failure) {
	made := criterion{operator: "=", text: one.text}
	if one.kind != valueText {
		made.number, made.isNumber = one.asNumber()
		return made, nil
	}
	for _, operator := range []string{"<>", "<=", ">=", "=", "<", ">"} {
		if rest, ok := strings.CutPrefix(one.text, operator); ok {
			made.operator, made.text = operator, strings.TrimSpace(rest)
			break
		}
	}
	if reading, ok := readCell(made.text); ok && reading.point.ok {
		made.isNumber, made.number = true, numberValue(reading.point.number, reading.point.places)
	}
	if day := plainDay(made.text); day != "" {
		made.text, made.isDay = day, true
	} else if made.text != "" && dayLength(made.text) == len(made.text) {
		return made, &failure{code: failureUnclear, text: made.text + " can be two days. Write the year first, as in 2025-03-14"}
	}
	return made, nil
}

func (self criterion) holds(evaluator *evaluator, one value) bool {
	isEqual, order := false, 0
	switch {
	case self.isNumber && one.kind == valueNumber:
		order = evaluator.meant(one).number.Compare(self.number.number)
		return compared(self.operator, order)
	case self.isNumber:
	case one.kind == valueText && self.isDay && plainDay(one.text) != "":
		x := plainDay(one.text)
		if len(self.text) == 10 {
			x = x[:10]
		}
		return compared(self.operator, strings.Compare(x, self.text))
	case self.operator == "=" || self.operator == "<>":
		isEqual = one.kind == valueText && self.text != "" && matches(self.text, one.text) || one.kind == valueBlank && self.text == "" ||
			one.kind == valueTruth && strings.EqualFold(self.text, one.show(evaluator.settings))
	case one.kind == valueText && !self.isDay:
		return compared(self.operator, compareTexts(one.text, self.text))
	}
	return isEqual == (self.operator == "=") && (self.operator == "=" || self.operator == "<>")
}

// Whether a whole text is as a pattern has it, without letter case: * is any part of it, ? any letter, and ~ takes the next as it
// is.
func matches(pattern string, text string) bool {
	parts, literal := []rune{}, []bool{}
	escaped := false
	for _, c := range pattern {
		if c == '~' && !escaped {
			escaped = true
			continue
		}
		parts, literal = append(parts, unicode.ToLower(c)), append(literal, escaped)
		escaped = false
	}
	letters := []rune(text)
	at, star, mark := 0, -1, 0
	for i := 0; i < len(letters); {
		switch {
		case at < len(parts) && parts[at] == '*' && !literal[at]:
			star, mark = at, i
			at += 1
		case at < len(parts) && (parts[at] == '?' && !literal[at] || parts[at] == unicode.ToLower(letters[i])):
			at, i = at+1, i+1
		case star != -1:
			mark += 1
			at, i = star+1, mark
		default:
			return false
		}
	}
	for at < len(parts) && parts[at] == '*' && !literal[at] {
		at += 1
	}
	return at == len(parts)
}

func valuesOf(argument operand) []value {
	if argument.cells != nil {
		return argument.cells.values
	}
	return []value{argument.value}
}

// Which cells meet all of the conditions, ranges and criteria in turn from an argument on.
func (self *call) meeting(from int, count int) ([]bool, *value) {
	made := make([]bool, count)
	for i := range made {
		made[i] = true
	}
	for at := from; at+1 < len(self.arguments); at += 2 {
		values, wanted := valuesOf(self.arguments[at]), self.arguments[at+1]
		if len(values) != count {
			failed := self.fail(failureValue, "one range has %d cells and another %d", count, len(values))
			return nil, &failed
		}
		if wanted.cells != nil && !wanted.cells.isCell {
			failed := self.fail(failureValue, "it takes %s", self.node.function.usage)
			return nil, &failed
		}
		if wanted.kind == valueFailure {
			return nil, &wanted.value
		}
		criterion, unclear := criterionOf(wanted.value)
		if unclear != nil {
			return nil, &value{kind: valueFailure, failure: unclear}
		}
		found := false
		for i, one := range values {
			if one.kind == valueFailure && one.failure.code == failureUnclear {
				return nil, &one
			}
			holds := criterion.holds(self.evaluator, one)
			made[i], found = made[i] && holds, found || holds
		}
		if !found {
			addOnce(&self.facts.told, self.source(self.node.parts[at])+" has no cell that is "+self.source(self.node.parts[at+1]))
		}
	}
	return made, nil
}

// Reckons with the cells of one range where others meet their conditions.
func (self *call) ofThose(range_ int, from int, reckon func(self *call) value) value {
	only, failed := self.meeting(from, len(valuesOf(self.arguments[range_])))
	if failed != nil {
		return *failed
	}
	one := *self
	one.arguments, one.only = []operand{self.arguments[range_]}, only
	if one.arguments[0].cells == nil && !only[0] {
		one.arguments = nil
	}
	return reckon(&one)
}

// SUMIF(range, criterion, range to add) has the range to add last, and without it adds the first.
func (self *call) ofThoseIf(reckon func(self *call) value) value {
	if len(self.arguments) < 3 {
		return self.ofThose(0, 0, reckon)
	}
	one := *self
	one.arguments = self.arguments[:2]
	only, failed := one.meeting(0, len(valuesOf(self.arguments[2])))
	if failed != nil {
		return *failed
	}
	one.arguments, one.only = self.arguments[2:], only
	if one.arguments[0].cells == nil && !only[0] {
		one.arguments = nil
	}
	return reckon(&one)
}

func allSumIf(self *call) value      { return self.ofThoseIf(allSum) }
func allAverageIf(self *call) value  { return self.ofThoseIf(allAverage) }
func allSumIfs(self *call) value     { return self.ofThose(0, 1, allSum) }
func allAverageIfs(self *call) value { return self.ofThose(0, 1, allAverage) }
func allMaxIfs(self *call) value     { return self.ofThose(0, 1, allMax) }
func allMinIfs(self *call) value     { return self.ofThose(0, 1, allMin) }

func allCountIfs(self *call) value {
	only, failed := self.meeting(0, len(valuesOf(self.arguments[0])))
	if failed != nil {
		return *failed
	}
	count := 0
	for _, one := range only {
		if one {
			count += 1
		}
	}
	return wholeValue(int64(count))
}
