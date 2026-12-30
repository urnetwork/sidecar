package decimal

import (
	"context"
	"math"
	"math/big"
)

// The functions of bc -l to Scale places, those past them cut off as bc cuts them off. An argument or a result of more than
// DigitCount digits is ErrTooLarge.
type Functions struct {
	Scale      int
	DigitCount int
}

func (self *Functions) Exponential(ctx context.Context, x Number) (Number, error) {
	series, whole, err := self.series(ctx, x)
	if err != nil || x.Sign() == 0 {
		return Whole(1).To(self.Scale), err
	}
	// how many bits the result has before its point
	most := new(big.Int).Div(new(big.Int).Mul(new(big.Int).Abs(whole), big.NewInt(1443)), big.NewInt(1000))
	if x.Sign() < 0 {
		if most.Cmp(big.NewInt(int64(series.bits)-int64(whole.BitLen()))) > 0 {
			return Whole(0).To(self.Scale), nil
		}
	} else if most.Cmp(big.NewInt(3*int64(self.DigitCount))) > 0 {
		return Number{}, ErrTooLarge
	}
	series.bits += uint(most.Int64())
	return self.result(series, series.exponential(series.fixed(x)))
}

// The natural logarithm, ErrNotPositive for 0 and less.
func (self *Functions) Logarithm(ctx context.Context, x Number) (Number, error) {
	series, _, err := self.series(ctx, x)
	switch {
	case err != nil:
		return Number{}, err
	case x.Sign() <= 0:
		return Number{}, ErrNotPositive
	case x.Compare(Whole(1)) == 0:
		return Whole(0).To(self.Scale), nil
	}
	series.bits += uint(4 * x.Scale)
	return self.result(series, series.logarithm(series.fixed(x)))
}

func (self *Functions) Sine(ctx context.Context, x Number) (Number, error) {
	series, _, err := self.series(ctx, x)
	if err != nil || x.Sign() == 0 {
		return Whole(0).To(self.Scale), err
	}
	return self.result(series, series.wave(series.fixed(x), false))
}

func (self *Functions) Cosine(ctx context.Context, x Number) (Number, error) {
	series, _, err := self.series(ctx, x)
	if err != nil || x.Sign() == 0 {
		return Whole(1).To(self.Scale), err
	}
	return self.result(series, series.wave(series.fixed(x), true))
}

func (self *Functions) Arctangent(ctx context.Context, x Number) (Number, error) {
	series, _, err := self.series(ctx, x)
	if err != nil || x.Sign() == 0 {
		return Whole(0).To(self.Scale), err
	}
	return self.result(series, series.arctangent(series.fixed(x)))
}

// Bessel's function of the first kind, of a whole order.
func (self *Functions) Bessel(ctx context.Context, order Number, x Number) (Number, error) {
	series, size, err := self.series(ctx, x)
	if err != nil {
		return Number{}, err
	}
	// a sum of as many terms as x is large would never end
	whole, most := order.To(0).Value, big.NewInt(int64(self.DigitCount))
	if 0 < whole.CmpAbs(most) || 0 < size.CmpAbs(most) {
		return Number{}, ErrTooLarge
	}
	return self.result(series, series.bessel(whole.Int64(), x))
}

func (self *Functions) Pi(ctx context.Context) (Number, error) {
	series, _, err := self.series(ctx, Whole(0))
	if err != nil {
		return Number{}, err
	}
	return self.result(series, series.pi())
}

// Bits past those of the result, more than any of the sums below loses.
const guardBits = 64

// A sum with the bits that the places and x's whole part, which it answers too, need.
func (self *Functions) series(ctx context.Context, x Number) (*series, *big.Int, error) {
	whole := x.To(0).Value
	if self.DigitCount < whole.BitLen()+self.Scale {
		return nil, nil, ErrTooLarge
	}
	return &series{ctx: ctx, bits: uint(float64(self.Scale)*math.Log2(10)) + guardBits + uint(whole.BitLen())}, whole, nil
}

func (self *Functions) result(series *series, value *big.Int) (Number, error) {
	if series.err != nil {
		return Number{}, series.err
	}
	value = new(big.Int).Mul(value, Power10(self.Scale))
	return Number{Value: value.Quo(value, series.unit()), Scale: self.Scale}, nil
}

// Reckons in whole numbers of 2^-bits. Not safe for concurrent use.
type series struct {
	ctx  context.Context
	bits uint
	err  error
}

func (self *series) unit() *big.Int { return new(big.Int).Lsh(big.NewInt(1), self.bits) }

func (self *series) fixed(x Number) *big.Int {
	value := new(big.Int).Lsh(x.Value, self.bits)
	return value.Quo(value, Power10(x.Scale))
}

func (self *series) times(x *big.Int, y *big.Int) *big.Int {
	value := new(big.Int).Mul(x, y)
	return value.Rsh(value, self.bits)
}

func (self *series) over(x *big.Int, y *big.Int) *big.Int {
	value := new(big.Int).Lsh(x, self.bits)
	return value.Quo(value, y)
}

// Adds up the terms that next answers until one is too small to count.
func (self *series) sum(first *big.Int, next func(term *big.Int, number int64) *big.Int) *big.Int {
	total, term := new(big.Int).Set(first), first
	for number := int64(1); self.err == nil; number++ {
		if self.err = self.ctx.Err(); self.err != nil {
			break
		}
		if term = next(term, number); term.BitLen() <= 1 {
			break
		}
		total.Add(total, term)
	}
	return total
}

func (self *series) exponential(x *big.Int) *big.Int {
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
		if self.err != nil || self.ctx.Err() != nil {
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
func (self *series) doubled(y *big.Int) *big.Int {
	square, power := self.times(y, y), y
	total := self.sum(y, func(_ *big.Int, number int64) *big.Int {
		power = self.times(power, square)
		return new(big.Int).Quo(power, big.NewInt(2*number+1))
	})
	return total.Lsh(total, 1)
}

func (self *series) logarithm(x *big.Int) *big.Int {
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
func (self *series) inverse(number int64) *big.Int {
	power, square := new(big.Int).Quo(self.unit(), big.NewInt(number)), big.NewInt(number*number)
	return self.sum(power, func(_ *big.Int, count int64) *big.Int {
		power = new(big.Int).Quo(power, square)
		power.Neg(power)
		return new(big.Int).Quo(power, big.NewInt(2*count+1))
	})
}

func (self *series) pi() *big.Int {
	x, y := self.inverse(5), self.inverse(239)
	x.Sub(x.Mul(x, big.NewInt(4)), y)
	return x.Mul(x, big.NewInt(4))
}

func (self *series) wave(x *big.Int, cosine bool) *big.Int {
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

func (self *series) arctangent(x *big.Int) *big.Int {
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

func (self *series) bessel(order int64, x Number) *big.Int {
	negative := order < 0 && order%2 != 0
	order = max(order, -order)
	// its terms grow to about e^|x| before they shrink
	self.bits += uint(4 * new(big.Int).Abs(x.To(0).Value).Int64())
	half := self.fixed(x)
	half.Rsh(half, 1)
	first := self.unit()
	for i := int64(1); i <= order && first.Sign() != 0; i++ {
		if self.err = self.ctx.Err(); self.err != nil {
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
