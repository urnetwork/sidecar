//go:build sidecar_signbench_driver && !js && !ios && !android && !wasip1

package signbench

import (
	"math"
	"os"
	"strconv"
	"testing"
	"time"
)

// The driver legs build without connect, so they read the shared time factor
// here instead of importing sidecartest. The variable and its range match
// sidecartest.TimeFactorVariable and DefaultTimeFactorSettings.
const (
	signBenchTimeFactorVariable = "SIDECAR_TEST_TIME_FACTOR"
	signBenchMaxTimeFactor      = 100
)

func signBenchTimeFactor(text string) (float64, bool) {
	if text == "" {
		return 1, true
	}
	factor, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsNaN(factor) || factor < 1 || signBenchMaxTimeFactor < factor {
		return 0, false
	}
	return factor, true
}

func signBenchScaled(t testing.TB, bound time.Duration) time.Duration {
	text := os.Getenv(signBenchTimeFactorVariable)
	factor, ok := signBenchTimeFactor(text)
	if !ok {
		t.Fatalf("%s is %q: want a number from 1 to %d", signBenchTimeFactorVariable, text, signBenchMaxTimeFactor)
	}
	if bound <= 0 || factor == 1 {
		return bound
	}
	scaled := float64(bound) * factor
	if math.MaxInt64 <= scaled {
		return math.MaxInt64
	}
	return time.Duration(scaled)
}

func TestSignBenchTimeFactor(t *testing.T) {
	for _, c := range []struct {
		text string
		want float64
		ok   bool
	}{{"", 1, true}, {"1", 1, true}, {"2.5", 2.5, true}, {"100", 100, true}, {"0.5", 0, false}, {"101", 0, false}, {"NaN", 0, false}, {"x", 0, false}} {
		got, ok := signBenchTimeFactor(c.text)
		if got != c.want || ok != c.ok {
			t.Errorf("%q: got %v %v, want %v %v", c.text, got, ok, c.want, c.ok)
		}
	}
}
