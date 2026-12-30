// Package decimal has exact decimal numbers of any length, and the functions of bc -l to any number of places. bc of ur bash
// (package bash) and ur calc (package calc) both reckon with it. A Number is never changed once it is made, so it is safe for
// concurrent use.
package decimal

import (
	"errors"
	"math"
	"math/big"
	"strings"
)

var (
	ErrTooLarge = errors.New("too large to hold in memory")
	// A logarithm of 0 or less.
	ErrNotPositive = errors.New("not above 0")
)

// Value over 10^Scale: with as many places as it was written with, or as it was reckoned to.
type Number struct {
	Value *big.Int
	Scale int
}

func Power10(count int) *big.Int {
	return new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(count)), nil)
}

func Whole(value int64) Number { return Number{Value: big.NewInt(value)} }

// The number with so many places, those past them cut off.
func (self Number) To(scale int) Number {
	if self.Scale == scale {
		return self
	}
	if self.Scale < scale {
		return Number{Value: new(big.Int).Mul(self.Value, Power10(scale-self.Scale)), Scale: scale}
	}
	return Number{Value: new(big.Int).Quo(self.Value, Power10(self.Scale-scale)), Scale: scale}
}

func (self Number) Sign() int { return self.Value.Sign() }

func (self Number) Compare(other Number) int {
	scale := max(self.Scale, other.Scale)
	return self.To(scale).Value.Cmp(other.To(scale).Value)
}

func (self Number) Add(other Number) Number {
	scale := max(self.Scale, other.Scale)
	return Number{Value: new(big.Int).Add(self.To(scale).Value, other.To(scale).Value), Scale: scale}
}

func (self Number) Negate() Number {
	return Number{Value: new(big.Int).Neg(self.Value), Scale: self.Scale}
}

// The product with all its places, cut off past the most of scale and those that either has.
func (self Number) Multiply(other Number, scale int) Number {
	whole := Number{Value: new(big.Int).Mul(self.Value, other.Value), Scale: self.Scale + other.Scale}
	return whole.To(min(whole.Scale, max(scale, self.Scale, other.Scale)))
}

// The quotient with so many places. other isn't 0.
func (self Number) Divide(other Number, scale int) Number {
	above, below := self.Value, other.Value
	if places := scale + other.Scale - self.Scale; 0 <= places {
		above = new(big.Int).Mul(above, Power10(places))
	} else {
		below = new(big.Int).Mul(below, Power10(-places))
	}
	return Number{Value: new(big.Int).Quo(above, below), Scale: scale}
}

// What is left of a division to so many places, as bc has it.
func (self Number) Remainder(other Number, scale int) Number {
	places := max(self.Scale, other.Scale+scale)
	return self.Add(self.Divide(other, scale).Multiply(other, places).Negate()).To(places)
}

// How many digits it has before the point, 1 for none.
func (self Number) WholeDigitCount() int {
	return len(self.Digits()) - self.Scale
}

// Its digits without a sign and a point, one at least before the point.
func (self Number) Digits() string {
	digits := new(big.Int).Abs(self.Value).String()
	if len(digits) <= self.Scale {
		digits = strings.Repeat("0", self.Scale-len(digits)+1) + digits
	}
	return digits
}

// How many digits it has, near enough.
func (self Number) Size() int64 {
	return max(int64(float64(self.Value.BitLen())*math.Log10(2)), int64(self.Scale)) + 1
}
