// The root's reading of sidecartest's time factor (sidecartest/timefactor.go; S-GOV-3, QD-1673), for the tests of this
// package, which cannot import sidecartest, since sidecartest imports this package. timefactor_ext_test.go holds this
// reading to sidecartest's. It carries no build tag, so every leg's tests have it.

package sidecar

import (
	"fmt"
	"math"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// sidecartest.TimeFactorVariable, the environment variable that carries the factor.
const testTimeFactorVariable = "SIDECAR_TEST_TIME_FACTOR"

// As sidecartest.ParseTimeFactor under its default settings: 1 for an empty text, else a number from 1 to 100.
func parseTestTimeFactor(text string) (float64, error) {
	if text == "" {
		return 1, nil
	}
	factor, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsNaN(factor) || factor < 1 || 100 < factor {
		return 0, fmt.Errorf("%s is %q: want a number from 1 to 100", testTimeFactorVariable, text)
	}
	return factor, nil
}

// Read once, and by syscall, for the reasons sidecartest's reading gives.
var testTimeFactor = sync.OnceValue(func() float64 {
	text, _ := syscall.Getenv(testTimeFactorVariable)
	factor, err := parseTestTimeFactor(text)
	if err != nil {
		panic(err)
	}
	return factor
})

// The real-time bound of a test's wait, lengthened by this process's factor, as sidecartest.Scaled.
func testScaled(bound time.Duration) time.Duration {
	factor := testTimeFactor()
	if bound <= 0 || factor == 1 {
		return bound
	}
	scaled := float64(bound) * factor
	if math.MaxInt64 <= scaled {
		return math.MaxInt64
	}
	return time.Duration(scaled)
}

// testScaled for this package's external tests that import no sidecartest.
func ScaledForTest(bound time.Duration) time.Duration {
	return testScaled(bound)
}

// This reading's variable, its parse and its factor, for the test that holds them to sidecartest's.
func TimeFactorReadingForTest() (variable string, parse func(text string) (float64, error), factor float64) {
	return testTimeFactorVariable, parseTestTimeFactor, testTimeFactor()
}
