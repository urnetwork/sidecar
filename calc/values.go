package calc

import (
	"fmt"
	"math/big"
	"strings"

	"github.com/urnetwork/sidecar/decimal"
)

type valueKind uint8

const (
	// A cell with nothing in it, which counts as 0 in a sum and is passed over in a range, as in Excel.
	valueBlank valueKind = iota
	valueNumber
	valueText
	valueTruth
	// One of Excel's errors, which goes through whatever is reckoned with it.
	valueFailure
)

// One value: a number, a text, TRUE or FALSE, nothing, or what went wrong.
type value struct {
	kind   valueKind
	number decimal.Number
	// The fewest places that it is shown with: the most that the numbers it came from were written with.
	places int
	// It couldn't be exact.
	about bool
	truth bool
	text  string
	// It is a day that the expression names or reckons, which only another day compares with, or the place of one that is empty.
	isDay bool
	// What went wrong, whose code is Excel's name for it.
	failure *failure
}

type failure struct {
	code string
	text string
}

func (self *failure) Error() string { return self.text }

const (
	// Not Excel's: a call with two meanings, which ends it wherever it stands.
	failureUnclear = ""

	failureDivision = "#DIV/0!"
	failureNumber   = "#NUM!"
	failureValue    = "#VALUE!"
	failureMissing  = "#N/A"
)

func fail(code string, format string, values ...any) value {
	return value{kind: valueFailure, failure: &failure{code: code, text: fmt.Sprintf(format, values...)}}
}

func wholeValue(number int64) value { return value{kind: valueNumber, number: decimal.Whole(number)} }

func numberValue(number decimal.Number, places int) value {
	return value{kind: valueNumber, number: number, places: places}
}

func textValue(text string) value { return value{kind: valueText, text: text} }

func truthValue(truth bool) value { return value{kind: valueTruth, truth: truth} }

// The value as a number, as an operator takes it: TRUE is 1 and an empty cell is 0. A text is none.
func (self value) asNumber() (value, bool) {
	switch self.kind {
	case valueNumber:
		return self, true
	case valueBlank:
		return wholeValue(0), true
	case valueTruth:
		if self.truth {
			return wholeValue(1), true
		}
		return wholeValue(0), true
	}
	return value{}, false
}

// The number with no more places than it needs, but for as many as least.
func trimmed(number decimal.Number, least int) decimal.Number {
	if number.Scale <= least {
		return number
	}
	if number.Sign() == 0 {
		return decimal.Number{Value: new(big.Int), Scale: least}
	}
	digits, ten, rest := new(big.Int).Set(number.Value), big.NewInt(10), new(big.Int)
	scale := number.Scale
	for next := new(big.Int); least < scale; scale-- {
		if next.QuoRem(digits, ten, rest); rest.Sign() != 0 {
			break
		}
		digits, next = next, digits
	}
	return decimal.Number{Value: digits, Scale: scale}
}

// The number to so many places, a half away from 0, as Excel's ROUND. places may be below 0.
func rounded(number decimal.Number, places int) decimal.Number {
	if number.Scale <= places {
		return number
	}
	unit := decimal.Power10(number.Scale - places)
	half := new(big.Int).Rsh(unit, 1)
	if number.Sign() < 0 {
		half.Neg(half)
	}
	digits := new(big.Int).Add(number.Value, half)
	digits.Quo(digits, unit)
	return atPlaces(digits, places)
}

// So many units of 10^-places.
func atPlaces(units *big.Int, places int) decimal.Number {
	if places < 0 {
		return decimal.Number{Value: new(big.Int).Mul(units, decimal.Power10(-places))}
	}
	return decimal.Number{Value: units, Scale: places}
}

// How many digits a number has, from its first that isn't 0.
func digitCount(number decimal.Number) int {
	return len(new(big.Int).Abs(number.Value).String())
}

// The number to so many digits from its first that isn't 0.
func significant(number decimal.Number, count int) decimal.Number {
	if over := digitCount(number) - count; 0 < over {
		return rounded(number, number.Scale-over)
	}
	return number
}

// The value as an answer has it: a number alone, with a 0 before its point and no sign for thousands.
func (self value) show(settings *Settings) string {
	switch self.kind {
	case valueNumber:
		return self.showNumber(settings)
	case valueText:
		return self.text
	case valueTruth:
		if self.truth {
			return "TRUE"
		}
		return "FALSE"
	case valueFailure:
		return self.failure.code
	}
	return ""
}

func (self value) showNumber(settings *Settings) string {
	number := self.number
	if self.about {
		number = trimmed(significant(number, settings.ShownDigitCount), 0)
		// a number that isn't exact has no digits to fill so many places with
		before := digitCount(number) - number.Scale
		if number.Sign() != 0 && (settings.ShownDigitCount+6 < before || before < -settings.ShownDigitCount) {
			digits := strings.TrimRight(new(big.Int).Abs(number.Value).String(), "0")
			text := digits[:1]
			if 1 < len(digits) {
				text += "." + digits[1:]
			}
			if number.Sign() < 0 {
				text = "-" + text
			}
			return fmt.Sprintf("%se%+d", text, before-1)
		}
	}
	number = trimmed(number, 0)
	if number.Scale < self.places {
		number = number.To(self.places)
	}
	digits, sign := number.Digits(), ""
	if number.Sign() < 0 {
		sign = "-"
	}
	whole, fraction := digits[:len(digits)-number.Scale], digits[len(digits)-number.Scale:]
	if fraction == "" {
		return sign + whole
	}
	return sign + whole + "." + fraction
}
