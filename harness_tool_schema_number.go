//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"cmp"
	"encoding/json"
	"math"
	"strconv"
	"strings"
)

// An exact JSON decimal with its leading and trailing zeros removed. Position is the number of places before
// the decimal point, counting from the first significant digit. Even a large exponent never expands the digits.
type harnessToolSchemaNumber struct {
	sign     int
	digits   string
	position int64
}

// Numbers have already passed encoding/json's grammar. A constrained number whose decimal position is outside
// int64 is refused. Leading zeros on an exponent do not use its range. Unconstrained values need no comparison.
func readHarnessToolSchemaNumber(value json.Number) (harnessToolSchemaNumber, bool) {
	text, negative := strings.CutPrefix(string(value), "-")
	expText := ""
	if i := strings.IndexAny(text, "eE"); i >= 0 {
		text, expText = text[:i], text[i+1:]
	}
	whole, fraction, _ := strings.Cut(text, ".")
	coefficient := whole + fraction
	significant := strings.TrimLeft(coefficient, "0")
	if significant == "" {
		return harnessToolSchemaNumber{}, true
	}
	shift := int64(len(whole) - (len(coefficient) - len(significant)))
	position, ok := harnessToolSchemaPosition(expText, shift)
	if !ok {
		return harnessToolSchemaNumber{}, false
	}
	sign := 1
	if negative {
		sign = -1
	}
	return harnessToolSchemaNumber{sign: sign, digits: strings.TrimRight(significant, "0"), position: position}, true
}

// Applies the mantissa shift before checking the signed position range. An exponent magnitude greater than
// uint64 cannot fit after any int64 shift. Combining magnitudes needs no expansion of the decimal.
func harnessToolSchemaPosition(exponent string, shift int64) (int64, bool) {
	exponent, negative := strings.CutPrefix(exponent, "-")
	exponent = strings.TrimLeft(strings.TrimPrefix(exponent, "+"), "0")
	var magnitude uint64
	if exponent != "" {
		var err error
		magnitude, err = strconv.ParseUint(exponent, 10, 64)
		if err != nil {
			return 0, false
		}
	}
	shiftNegative := shift < 0
	shiftMagnitude := uint64(shift)
	if shiftNegative {
		shiftMagnitude = uint64(-(shift + 1)) + 1
	}
	switch {
	case negative == shiftNegative:
		if math.MaxUint64-magnitude < shiftMagnitude {
			return 0, false
		}
		magnitude += shiftMagnitude
	case magnitude >= shiftMagnitude:
		magnitude -= shiftMagnitude
	default:
		magnitude = shiftMagnitude - magnitude
		negative = shiftNegative
	}
	if magnitude > math.MaxInt64 {
		if negative && magnitude == uint64(math.MaxInt64)+1 {
			return math.MinInt64, true
		}
		return 0, false
	}
	position := int64(magnitude)
	if negative {
		position = -position
	}
	return position, true
}

// Whether the number has no fractional part.
func (self harnessToolSchemaNumber) integer() bool {
	return self.sign == 0 || int64(len(self.digits)) <= self.position
}

// -1, 0 or 1 as the number is less than, equal to or greater than other.
func (self harnessToolSchemaNumber) compare(other harnessToolSchemaNumber) int {
	if self.sign != other.sign {
		return cmp.Compare(self.sign, other.sign)
	}
	if self.sign == 0 {
		return 0
	}
	if self.position != other.position {
		return self.sign * cmp.Compare(self.position, other.position)
	}
	// Where the prefixes are equal, the longer coefficient has another nonzero digit and is larger.
	return self.sign * strings.Compare(self.digits, other.digits)
}
