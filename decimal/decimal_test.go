package decimal

import (
	"context"
	"math"
	"math/big"
	"strconv"
	"testing"
	"time"
)

func testNumber(t *testing.T, text string) Number {
	t.Helper()
	number, ok := new(big.Rat).SetString(text)
	if !ok {
		t.Fatalf("%q is no number", text)
	}
	const scale = 30
	value := new(big.Int).Mul(number.Num(), Power10(scale))
	return Number{Value: value.Quo(value, number.Denom()), Scale: scale}
}

func testFloat(number Number) float64 {
	value, _ := new(big.Rat).SetFrac(number.Value, Power10(number.Scale)).Float64()
	return value
}

// Each function is math's, as far as a float64 has it.
func TestFunctionsAreThoseOfMath(t *testing.T) {
	functions := &Functions{Scale: 40, DigitCount: 1000}
	for _, one := range []struct {
		name string
		ours func(ctx context.Context, x Number) (Number, error)
		real func(x float64) float64
		from float64
	}{
		{name: "e", ours: functions.Exponential, real: math.Exp, from: -20},
		{name: "l", ours: functions.Logarithm, real: math.Log, from: 0.25},
		{name: "s", ours: functions.Sine, real: math.Sin, from: -20},
		{name: "c", ours: functions.Cosine, real: math.Cos, from: -20},
		{name: "a", ours: functions.Arctangent, real: math.Atan, from: -20},
	} {
		for x := one.from; x < 20; x += 0.75 {
			got, err := one.ours(t.Context(), testNumber(t, strconv.FormatFloat(x, 'f', -1, 64)))
			if want := one.real(x); err != nil || 1e-13*max(1, math.Abs(want)) < math.Abs(testFloat(got)-want) {
				t.Errorf("%s(%v) is %v, %v and not %v", one.name, x, testFloat(got), err, want)
			}
		}
	}
	for order := range 4 {
		got, err := functions.Bessel(t.Context(), Whole(int64(order)), testNumber(t, "2.5"))
		if want := math.Jn(order, 2.5); err != nil || 1e-13 < math.Abs(testFloat(got)-want) {
			t.Errorf("j(%d, 2.5) is %v, %v and not %v", order, testFloat(got), err, want)
		}
	}
}

// An argument or a result that is too large is refused at once. Bessel's took an x past 64 bits for a small or a negative
// one, and died of it.
func TestFunctionsRefuseWhatIsTooLarge(t *testing.T) {
	functions := &Functions{Scale: 20, DigitCount: 1000}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	huge := Number{Value: new(big.Int).Lsh(big.NewInt(-3), 63)}
	for name, call := range map[string]func() (Number, error){
		"j of a large x":       func() (Number, error) { return functions.Bessel(ctx, Whole(2), huge.Negate()) },
		"j of a large -x":      func() (Number, error) { return functions.Bessel(ctx, Whole(2), huge) },
		"j of a large order":   func() (Number, error) { return functions.Bessel(ctx, huge, Whole(1)) },
		"e of a large x":       func() (Number, error) { return functions.Exponential(ctx, huge.Negate()) },
		"s of too many digits": func() (Number, error) { return functions.Sine(ctx, Number{Value: Power10(2000)}) },
	} {
		if got, err := call(); err != ErrTooLarge {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
	if _, err := functions.Logarithm(ctx, Whole(0)); err != ErrNotPositive {
		t.Errorf("l(0): %v", err)
	}
	if got, err := functions.Exponential(ctx, huge); err != nil || got.Sign() != 0 {
		t.Errorf("e of a large -x is %v, %v", got, err)
	}
}
