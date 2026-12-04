package sidecartest

import (
	"math"
	"strings"
	"testing"
	"time"
)

// An unset variable and an empty one both mean a wait as long as it is written, and a factor may have a fraction.
func TestParseTimeFactorTakesANumberFromOne(t *testing.T) {
	for _, c := range []struct {
		text string
		want float64
	}{
		{text: "", want: 1},
		{text: "1", want: 1},
		{text: "1.0", want: 1},
		{text: "2.5", want: 2.5},
		{text: "8", want: 8},
		{text: "100", want: 100},
	} {
		factor, err := ParseTimeFactor(c.text, DefaultTimeFactorSettings())
		if err != nil || factor != c.want {
			t.Errorf("%q reads as %v, %v, want %v", c.text, factor, err, c.want)
		}
	}
}

// A factor only lengthens a wait, and a mistake in one is refused by name rather than read as 1.
func TestParseTimeFactorRefusesAnythingElse(t *testing.T) {
	for _, text := range []string{"0", "0.99", "-3", "NaN", "Inf", "+Inf", "100.5", "1e9", "three", "3x", " 3", "3 ", "3s"} {
		factor, err := ParseTimeFactor(text, DefaultTimeFactorSettings())
		if err == nil || factor != 0 || !strings.Contains(err.Error(), TimeFactorVariable) {
			t.Errorf("%q reads as %v, %v", text, factor, err)
		}
	}
	// the most is the settings' own
	if factor, err := ParseTimeFactor("4", &TimeFactorSettings{MaxFactor: 3}); err == nil {
		t.Errorf("past its most, a factor reads as %v", factor)
	}
}

func TestABoundIsLengthenedByTheFactor(t *testing.T) {
	for _, c := range []struct {
		bound  time.Duration
		factor float64
		want   time.Duration
	}{
		{bound: 30 * time.Second, factor: 1, want: 30 * time.Second},
		{bound: 30 * time.Second, factor: 3, want: 90 * time.Second},
		{bound: 30 * time.Second, factor: 2.5, want: 75 * time.Second},
		{bound: time.Millisecond, factor: 100, want: 100 * time.Millisecond},
		// no wait, and no bound
		{bound: 0, factor: 5, want: 0},
		{bound: -1, factor: 5, want: -1},
		// a factor of 1 keeps the last nanosecond, which a float64 does not hold
		{bound: math.MaxInt64 - 1, factor: 1, want: math.MaxInt64 - 1},
		// past the longest duration there is
		{bound: math.MaxInt64 / 2, factor: 3, want: math.MaxInt64},
	} {
		if scaled := scaledBy(c.bound, c.factor); scaled != c.want {
			t.Errorf("%s times %v is %s, want %s", c.bound, c.factor, scaled, c.want)
		}
	}
}
