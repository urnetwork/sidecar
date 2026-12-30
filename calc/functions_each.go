package calc

import (
	"math/big"
	"time"

	"github.com/urnetwork/sidecar/decimal"
)

// The functions of one value. Each gets numbers, but for those that take all.

func eachAbs(_ *evaluator, _ *node, values []value) value {
	made := values[0]
	if made.number.Sign() < 0 {
		made.number = made.number.Negate()
	}
	return made
}

func eachSign(_ *evaluator, _ *node, values []value) value {
	return wholeValue(int64(values[0].number.Sign()))
}

func eachInt(self *evaluator, _ *node, values []value) value {
	return value{kind: valueNumber, number: floored(self.meant(values[0]).number)}
}

// The next whole number that isn't above it.
func floored(number decimal.Number) decimal.Number {
	return decimal.Number{Value: new(big.Int).Div(number.Value, decimal.Power10(number.Scale))}
}

// How many places a rounding is to, 0 where the call says none.
func (self *evaluator) places(values []value) (int, *value) {
	if len(values) < 2 {
		return 0, nil
	}
	places := self.meant(values[1]).number.To(0).Value
	if most := int64(self.settings.DigitCount); !places.IsInt64() || most < max(places.Int64(), -places.Int64()) {
		failed := fail(failureNumber, "%s places are too many", values[1].show(self.settings))
		return 0, &failed
	}
	return int(places.Int64()), nil
}

func eachRound(self *evaluator, _ *node, values []value) value {
	places, failed := self.places(values)
	if failed != nil {
		return *failed
	}
	return numberValue(rounded(self.meant(values[0]).number, places), max(places, 0))
}

func eachRoundDown(self *evaluator, _ *node, values []value) value {
	places, failed := self.places(values)
	if failed != nil {
		return *failed
	}
	number := self.meant(values[0]).number
	if number.Scale <= places {
		return numberValue(number, max(places, 0))
	}
	return numberValue(atPlaces(new(big.Int).Quo(number.Value, decimal.Power10(number.Scale-places)), places), max(places, 0))
}

func eachRoundUp(self *evaluator, one *node, values []value) value {
	made := eachRoundDown(self, one, values)
	if made.kind != valueNumber {
		return made
	}
	number := self.meant(values[0]).number
	if order := number.Compare(made.number); order != 0 {
		places, _ := self.places(values)
		made.number = made.number.Add(atPlaces(big.NewInt(int64(order)), places))
	}
	return made
}

func eachCeiling(self *evaluator, one *node, values []value) value {
	return self.stepped(one, values, true)
}
func eachFloor(self *evaluator, one *node, values []value) value {
	return self.stepped(one, values, false)
}

// The next multiple of a step, up or down. With both below 0 it goes the other way, as in Excel.
func (self *evaluator) stepped(one *node, values []value, up bool) value {
	number, step := self.meant(values[0]), wholeValue(1)
	if 1 < len(values) {
		step = self.meant(values[1])
	}
	switch {
	case number.number.Sign() == 0:
		return wholeValue(0)
	case step.number.Sign() == 0 && up:
		return wholeValue(0)
	case step.number.Sign() == 0:
		return fail(failureDivision, "%s: the step is 0", self.source(one))
	case step.number.Sign() < 0 && 0 < number.number.Sign():
		return fail(failureNumber, "%s: the step is below 0 and the number isn't", self.source(one))
	}
	scale := max(number.number.Scale, step.number.Scale)
	above, below := number.number.To(scale).Value, step.number.To(scale).Value
	times, rest := new(big.Int).DivMod(above, new(big.Int).Abs(below), new(big.Int))
	// DivMod goes down
	if rest.Sign() != 0 && (up != (below.Sign() < 0)) {
		times.Add(times, big.NewInt(1))
	}
	return numberValue(decimal.Number{Value: times.Mul(times, new(big.Int).Abs(below)), Scale: scale}, step.places)
}

func eachMround(self *evaluator, one *node, values []value) value {
	number, step := self.meant(values[0]), self.meant(values[1])
	if number.number.Sign() == 0 || step.number.Sign() == 0 {
		return wholeValue(0)
	}
	if number.number.Sign() != step.number.Sign() {
		return fail(failureNumber, "%s: one is below 0 and the other isn't", self.source(one))
	}
	times := self.quotient(number.number, step.number)
	return numberValue(rounded(times.number, 0).Multiply(step.number, step.number.Scale), step.places)
}

func eachMod(self *evaluator, one *node, values []value) value {
	return self.modulo(one, values[0], values[1])
}

func eachQuotient(self *evaluator, one *node, values []value) value {
	if values[1].number.Sign() == 0 {
		return fail(failureDivision, "division by zero in %s", self.source(one))
	}
	made := self.meant(self.quotient(values[0].number, values[1].number))
	return value{kind: valueNumber, number: made.number.To(0)}
}

func eachPower(self *evaluator, one *node, values []value) value {
	return self.power(one, values[0], values[1])
}

func eachSqrt(self *evaluator, one *node, values []value) value { return self.root(one, values[0]) }

func eachFact(self *evaluator, _ *node, values []value) value { return self.factorial(values[0]) }

func eachCombin(self *evaluator, one *node, values []value) value {
	n, k := self.meant(values[0]).number.To(0).Value, self.meant(values[1]).number.To(0).Value
	if n.Sign() < 0 || k.Sign() < 0 || n.Cmp(k) < 0 {
		return fail(failureNumber, "%s: there is no such choice", self.source(one))
	}
	if other := new(big.Int).Sub(n, k); other.Cmp(k) < 0 {
		k = other
	}
	if !n.IsInt64() || !k.IsInt64() || int64(4*self.settings.DigitCount) < k.Int64() {
		return fail(failureNumber, "%s is a number of more than %d digits", self.source(one), self.settings.DigitCount)
	}
	return value{kind: valueNumber, number: decimal.Number{Value: new(big.Int).Binomial(n.Int64(), k.Int64())}}
}

func eachExp(self *evaluator, one *node, values []value) value {
	return self.exponential(one, values[0])
}

func eachLn(self *evaluator, one *node, values []value) value { return self.logarithm(one, values[0]) }

func eachLog(self *evaluator, one *node, values []value) value {
	base := wholeValue(10)
	if 1 < len(values) {
		base = values[1]
	}
	return self.logarithmTo(one, values[0], base)
}

func eachLog10(self *evaluator, one *node, values []value) value {
	return self.logarithmTo(one, values[0], wholeValue(10))
}

func eachLog2(self *evaluator, one *node, values []value) value {
	return self.logarithmTo(one, values[0], wholeValue(2))
}

func (self *evaluator) pi() value {
	number, err := self.functions(wholeValue(0)).Pi(self.ctx)
	if err != nil {
		return fail(failureNumber, "it takes longer than %s", self.settings.Timeout)
	}
	if 0 <= self.scale {
		return numberValue(number, self.scale)
	}
	return value{kind: valueNumber, number: number, about: true}
}

func eachPi(self *evaluator, _ *node, _ []value) value { return self.pi() }

func eachSin(self *evaluator, one *node, values []value) value {
	return self.apply(one, (*decimal.Functions).Sine, values[0])
}

func eachCos(self *evaluator, one *node, values []value) value {
	return self.apply(one, (*decimal.Functions).Cosine, values[0])
}

func eachTan(self *evaluator, one *node, values []value) value {
	above, below := eachSin(self, one, values), eachCos(self, one, values)
	if above.kind != valueNumber {
		return above
	}
	if below.kind != valueNumber {
		return below
	}
	return self.divide(one, above, below)
}

func eachAtan(self *evaluator, one *node, values []value) value {
	return self.apply(one, (*decimal.Functions).Arctangent, values[0])
}

func eachAsin(self *evaluator, one *node, values []value) value {
	x := self.meant(values[0])
	inside := self.operate(one, "-", wholeValue(1), self.operate(one, "*", x, x))
	switch {
	case inside.number.Sign() < 0:
		return fail(failureNumber, "%s: only a number from -1 to 1 has one", self.source(one))
	case inside.number.Sign() == 0:
		quarter := self.divide(one, self.pi(), wholeValue(2))
		if x.number.Sign() < 0 {
			quarter.number = quarter.number.Negate()
		}
		return quarter
	}
	return eachAtan(self, one, []value{self.divide(one, x, self.root(one, inside))})
}

func eachAcos(self *evaluator, one *node, values []value) value {
	made := eachAsin(self, one, values)
	if made.kind != valueNumber {
		return made
	}
	made = self.operate(one, "-", self.divide(one, self.pi(), wholeValue(2)), made)
	made.about = made.number.Sign() != 0
	return made
}

// The angle of a point, whose x comes first, as in Excel.
func eachAtan2(self *evaluator, one *node, values []value) value {
	x, y := self.meant(values[0]), self.meant(values[1])
	if x.number.Sign() == 0 && y.number.Sign() == 0 {
		return fail(failureDivision, "%s: the point 0, 0 has no angle", self.source(one))
	}
	if x.number.Sign() == 0 {
		return eachAsin(self, one, []value{wholeValue(int64(y.number.Sign()))})
	}
	made := eachAtan(self, one, []value{self.divide(one, y, x)})
	if made.kind != valueNumber || 0 < x.number.Sign() {
		return made
	}
	if y.number.Sign() < 0 {
		return self.operate(one, "-", made, self.pi())
	}
	return self.operate(one, "+", made, self.pi())
}

func eachDegrees(self *evaluator, one *node, values []value) value {
	return self.divide(one, self.operate(one, "*", values[0], wholeValue(180)), self.pi())
}

func eachRadians(self *evaluator, one *node, values []value) value {
	return self.divide(one, self.operate(one, "*", values[0], self.pi()), wholeValue(180))
}

func eachTrue(*evaluator, *node, []value) value  { return truthValue(true) }
func eachFalse(*evaluator, *node, []value) value { return truthValue(false) }

func eachIf(self *evaluator, one *node, values []value) value {
	test := values[0]
	if test.kind == valueFailure {
		return test
	}
	number, ok := test.asNumber()
	switch {
	case !ok:
		return fail(failureValue, "%s: %q is neither true nor false", self.source(one), shorten(test.text, self.settings))
	case number.number.Sign() != 0:
		return values[1]
	case len(values) < 3:
		return truthValue(false)
	}
	return values[2]
}

func eachIfError(_ *evaluator, _ *node, values []value) value {
	if values[0].kind == valueFailure {
		return values[1]
	}
	return values[0]
}

func eachNot(self *evaluator, one *node, values []value) value {
	if values[0].kind == valueFailure {
		return values[0]
	}
	number, ok := values[0].asNumber()
	if !ok {
		return fail(failureValue, "%s: %q is neither true nor false", self.source(one), shorten(values[0].text, self.settings))
	}
	return truthValue(number.number.Sign() == 0)
}

func eachYear(self *evaluator, one *node, values []value) value {
	return self.dayPart(one, values[0], func(day time.Time) int { return day.Year() })
}

func eachMonth(self *evaluator, one *node, values []value) value {
	return self.dayPart(one, values[0], func(day time.Time) int { return int(day.Month()) })
}

func eachDay(self *evaluator, one *node, values []value) value {
	return self.dayPart(one, values[0], func(day time.Time) int { return day.Day() })
}

// How many days there are from the second to the first, as in Excel.
func eachDays(self *evaluator, one *node, values []value) value {
	end, failed := self.dayOf(one, values[0])
	if failed != nil {
		return *failed
	}
	start, failed := self.dayOf(one, values[1])
	if failed != nil {
		return *failed
	}
	return wholeValue(int64(end.Sub(start) / (24 * time.Hour)))
}

func (self *evaluator) dayPart(one *node, day value, part func(day time.Time) int) value {
	if day.kind == valueBlank {
		// Excel has the empty cell for a day of 1900
		return value{}
	}
	found, failed := self.dayOf(one, day)
	if failed != nil {
		return *failed
	}
	return wholeValue(int64(part(found)))
}

func (self *evaluator) dayOf(one *node, day value) (time.Time, *value) {
	if day.kind == valueFailure {
		return time.Time{}, &day
	}
	if day.kind == valueText && isDay(day.text) {
		if found, err := time.Parse(time.DateOnly, day.text[:10]); err == nil {
			return found, nil
		}
	}
	failed := fail(failureValue, "%s: %q isn't written as a day is, 2025-03-14", self.source(one), shorten(day.show(self.settings), self.settings))
	return time.Time{}, &failed
}
