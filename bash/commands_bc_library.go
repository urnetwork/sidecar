package bash

import (
	"math"
	"math/big"
)

// The functions of bc -l to any number of places: sine s, cosine c, arctangent a, logarithm l, exponential e and Bessel's
// j(n,x). Each is reckoned in whole numbers of 2^-bits, with bits past the wanted places, and cut off as bc cuts off.
type bcLibrary struct {
	machine *bcMachine
	bits    uint
	err     error
}

// Bits past those of the result, more than any of the sums below loses.
const bcGuardBits = 64

func (self *bcMachine) library(name string, values []decimal) (decimal, error) {
	x := values[len(values)-1]
	whole := x.to(0).value
	if int64(self.call.Settings.DigitCount) < int64(whole.BitLen())+int64(self.scale) {
		return decimal{}, errHoldLimit
	}
	scaleBits := uint(float64(self.scale)*math.Log2(10)) + bcGuardBits
	library := &bcLibrary{machine: self, bits: scaleBits + uint(whole.BitLen())}
	zero, one := decimal{value: new(big.Int), scale: self.scale}, wholeDecimal(1).to(self.scale)
	if x.value.Sign() == 0 {
		// these have no last places to cut off
		switch name {
		case "s", "a":
			return zero, nil
		case "c", "e":
			return one, nil
		}
	}
	var result *big.Int
	switch name {
	case "e":
		// how many bits the result has before its point
		most := new(big.Int).Div(new(big.Int).Mul(new(big.Int).Abs(whole), big.NewInt(1443)), big.NewInt(1000))
		if x.value.Sign() < 0 {
			if most.Cmp(big.NewInt(int64(scaleBits))) > 0 {
				return zero, nil
			}
		} else if most.Cmp(big.NewInt(3*int64(self.call.Settings.DigitCount))) > 0 {
			return decimal{}, errHoldLimit
		}
		library.bits += uint(most.Int64())
		result = library.exponential(library.fixed(x))
	case "l":
		if x.value.Sign() <= 0 {
			// GNU's answers its least number
			return decimal{value: new(big.Int).Mul(new(big.Int).Sub(big.NewInt(1), power10(self.scale)), power10(self.scale)), scale: self.scale}, nil
		}
		if x.compare(wholeDecimal(1)) == 0 {
			return zero, nil
		}
		library.bits += uint(4 * x.scale)
		result = library.logarithm(library.fixed(x))
	case "s", "c":
		result = library.wave(library.fixed(x), name == "c")
	case "a":
		result = library.arctangent(library.fixed(x))
	case "j":
		order := values[0].to(0).value
		if !order.IsInt64() || int64(self.call.Settings.DigitCount) < new(big.Int).Abs(order).Int64() {
			return decimal{}, errHoldLimit
		}
		result = library.bessel(order.Int64(), x)
	}
	if library.err != nil {
		return decimal{}, library.err
	}
	result = new(big.Int).Mul(result, power10(self.scale))
	return decimal{value: result.Quo(result, new(big.Int).Lsh(big.NewInt(1), library.bits)), scale: self.scale}, nil
}

func (self *bcLibrary) unit() *big.Int { return new(big.Int).Lsh(big.NewInt(1), self.bits) }

func (self *bcLibrary) fixed(x decimal) *big.Int {
	value := new(big.Int).Lsh(x.value, self.bits)
	return value.Quo(value, power10(x.scale))
}

func (self *bcLibrary) times(x *big.Int, y *big.Int) *big.Int {
	value := new(big.Int).Mul(x, y)
	return value.Rsh(value, self.bits)
}

func (self *bcLibrary) over(x *big.Int, y *big.Int) *big.Int {
	value := new(big.Int).Lsh(x, self.bits)
	return value.Quo(value, y)
}

// Adds up the terms that next answers until one is too small to count.
func (self *bcLibrary) sum(first *big.Int, next func(term *big.Int, number int64) *big.Int) *big.Int {
	total, term := new(big.Int).Set(first), first
	for number := int64(1); self.err == nil; number++ {
		if self.err = self.machine.ctx.Err(); self.err != nil {
			break
		}
		if term = next(term, number); term.BitLen() <= 1 {
			break
		}
		total.Add(total, term)
	}
	return total
}

func (self *bcLibrary) exponential(x *big.Int) *big.Int {
	size := new(big.Int).Abs(x)
	// e^x is (e^(x/2^halves))^(2^halves), each squaring of which loses a bit
	halves := uint(max(0, size.BitLen()-int(self.bits)+8))
	self.bits += 2 * halves
	size.Lsh(size, 2*halves)
	size.Rsh(size, halves)
	result := self.sum(self.unit(), func(term *big.Int, number int64) *big.Int {
		term = self.times(term, size)
		return term.Quo(term, big.NewInt(number))
	})
	for range halves {
		if self.err != nil || self.machine.ctx.Err() != nil {
			return result
		}
		result = self.times(result, result)
	}
	if x.Sign() < 0 {
		result = self.over(self.unit(), result)
	}
	self.bits -= 2 * halves
	return result.Rsh(result, 2*halves)
}

// Twice the inverse hyperbolic tangent, the logarithm of (1+y)/(1-y).
func (self *bcLibrary) doubled(y *big.Int) *big.Int {
	square, power := self.times(y, y), y
	total := self.sum(y, func(_ *big.Int, number int64) *big.Int {
		power = self.times(power, square)
		return new(big.Int).Quo(power, big.NewInt(2*number+1))
	})
	return total.Lsh(total, 1)
}

func (self *bcLibrary) logarithm(x *big.Int) *big.Int {
	// x is m * 2^shift, m between 1 and 2
	shift := x.BitLen() - 1 - int(self.bits)
	m := new(big.Int)
	if 0 <= shift {
		m.Rsh(x, uint(shift))
	} else {
		m.Lsh(x, uint(-shift))
	}
	unit := self.unit()
	result := self.doubled(self.over(new(big.Int).Sub(m, unit), new(big.Int).Add(m, unit)))
	if shift != 0 {
		two := self.doubled(new(big.Int).Quo(unit, big.NewInt(3)))
		result.Add(result, two.Mul(two, big.NewInt(int64(shift))))
	}
	return result
}

// The arctangent of 1/number.
func (self *bcLibrary) inverse(number int64) *big.Int {
	power, square := new(big.Int).Quo(self.unit(), big.NewInt(number)), big.NewInt(number*number)
	return self.sum(power, func(_ *big.Int, count int64) *big.Int {
		power = new(big.Int).Quo(power, square)
		power.Neg(power)
		return new(big.Int).Quo(power, big.NewInt(2*count+1))
	})
}

func (self *bcLibrary) pi() *big.Int {
	x, y := self.inverse(5), self.inverse(239)
	x.Sub(x.Mul(x, big.NewInt(4)), y)
	return x.Mul(x, big.NewInt(4))
}

func (self *bcLibrary) wave(x *big.Int, cosine bool) *big.Int {
	turn := self.pi()
	turn.Lsh(turn, 1)
	if x = new(big.Int).Rem(x, turn); cosine {
		x.Abs(x)
	}
	square, first, offset := self.times(x, x), x, int64(0)
	if cosine {
		first, offset = self.unit(), -1
	}
	return self.sum(first, func(term *big.Int, number int64) *big.Int {
		term = self.times(term, square)
		term.Neg(term)
		return term.Quo(term, big.NewInt((2*number+offset)*(2*number+offset+1)))
	})
}

func (self *bcLibrary) arctangent(x *big.Int) *big.Int {
	unit, size := self.unit(), new(big.Int).Abs(x)
	large := 0 < size.Cmp(unit)
	if large {
		size = self.over(unit, size)
	}
	// the half of an angle has the tangent t/(1+sqrt(1+t^2))
	const halves = 3
	for range halves {
		root := new(big.Int).Add(unit, self.times(size, size))
		root.Sqrt(root.Lsh(root, self.bits))
		size = self.over(size, root.Add(root, unit))
	}
	square, power := self.times(size, size), size
	result := self.sum(size, func(_ *big.Int, number int64) *big.Int {
		power = self.times(power, square)
		power.Neg(power)
		return new(big.Int).Quo(power, big.NewInt(2*number+1))
	})
	if result.Lsh(result, halves); large {
		half := self.pi()
		result.Sub(half.Rsh(half, 1), result)
	}
	if x.Sign() < 0 {
		result.Neg(result)
	}
	return result
}

func (self *bcLibrary) bessel(order int64, x decimal) *big.Int {
	negative := order < 0 && order%2 != 0
	order = max(order, -order)
	// its terms grow to about e^|x| before they shrink
	self.bits += uint(min(4*new(big.Int).Abs(x.to(0).value).Int64(), int64(4*self.machine.call.Settings.DigitCount)))
	half := self.fixed(x)
	half.Rsh(half, 1)
	first := self.unit()
	for i := int64(1); i <= order && first.Sign() != 0; i++ {
		if self.err = self.machine.ctx.Err(); self.err != nil {
			return first
		}
		first = self.times(first, half)
		first.Quo(first, big.NewInt(i))
	}
	square := self.times(half, half)
	result := self.sum(first, func(term *big.Int, number int64) *big.Int {
		term = self.times(term, square)
		term.Neg(term)
		return term.Quo(term, new(big.Int).Mul(big.NewInt(number), big.NewInt(number+order)))
	})
	if negative {
		result.Neg(result)
	}
	return result
}
