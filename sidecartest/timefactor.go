// One factor for the fixed real-time waits of every test (S-GOV-3; QD-1673).
//
// A test here moves a fake clock and holds goroutines at barriers, so real time proves nothing. What is left of it is
// the bound on a wait: how long a test waits for what it expects before it fails, so a broken test fails instead of
// hanging. A bound that is ample on an idle machine is too short on a busy one, and then a test fails while the code is
// right. So a bound goes through Scaled, which multiplies it by the factor. A run on a shared machine sets the factor
// from the machine's load, as tip-check and landcheck do, and a run that sets none keeps every bound as written.
//
// Scale a bound that only stops a hang. Never scale:
//
//   - a time on a fake clock, which moves the same way whatever the load is;
//   - a limit of the product's own, or a bound whose size is what the test proves, such as "answers within 5 s";
//   - a wait whose end is the pass, which check's real-time rule refuses, scaled or not.
//
// A package whose tests cannot import this one reads the same variable itself: the root's internal tests in
// timefactor_test.go, and the sdk's in its wait_guard_test.go.

package sidecartest

import (
	"fmt"
	"math"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// The environment variable that carries the factor, a number such as 3 or 2.5. Unset or empty, the factor is 1.
const TimeFactorVariable = "SIDECAR_TEST_TIME_FACTOR"

// What a factor may be.
type TimeFactorSettings struct {
	// The most a run may ask for: 100, far past what any load needs, so a mistyped factor fails the run at once rather
	// than making a hung test wait for hours.
	MaxFactor float64
}

func DefaultTimeFactorSettings() *TimeFactorSettings {
	return &TimeFactorSettings{
		MaxFactor: 100,
	}
}

// The factor that text, the variable's value, asks for. Empty is 1, a wait as long as it is written. Anything but a
// number from 1 to settings.MaxFactor is refused: a factor only ever lengthens a wait.
func ParseTimeFactor(text string, settings *TimeFactorSettings) (float64, error) {
	if text == "" {
		return 1, nil
	}
	factor, err := strconv.ParseFloat(text, 64)
	// a NaN is neither below 1 nor above the most, so it is named
	if err != nil || math.IsNaN(factor) || factor < 1 || settings.MaxFactor < factor {
		return 0, fmt.Errorf("%s is %q: want a number from 1 to %g", TimeFactorVariable, text, settings.MaxFactor)
	}
	return factor, nil
}

// Read once, so every wait of a process has one factor. syscall's reading, where os.Getenv would do, keeps the variable
// out of what go test's cache tracks: a pass holds at any factor, so a change of load throws no cached pass away.
var processTimeFactor = sync.OnceValue(func() float64 {
	text, _ := syscall.Getenv(TimeFactorVariable)
	factor, err := ParseTimeFactor(text, DefaultTimeFactorSettings())
	if err != nil {
		// a bad factor fails every test at once; taken as 1, it would bring the load's failures back with no sign why
		panic(err)
	}
	return factor
})

// This process's factor, 1 unless the variable sets another. Panics on a value ParseTimeFactor refuses. Safe for
// concurrent use.
func TimeFactor() float64 {
	return processTimeFactor()
}

// The real-time bound of a wait, lengthened by this process's factor. A bound that is not positive stays as it is, since
// it means no wait, or no bound, to whatever reads it. Safe for concurrent use.
func Scaled(bound time.Duration) time.Duration {
	return scaledBy(bound, TimeFactor())
}

// bound times factor, at most the longest duration there is.
func scaledBy(bound time.Duration, factor float64) time.Duration {
	// a factor of 1 keeps every nanosecond of a bound, which a float64 may not hold
	if bound <= 0 || factor == 1 {
		return bound
	}
	scaled := float64(bound) * factor
	if math.MaxInt64 <= scaled {
		return math.MaxInt64
	}
	return time.Duration(scaled)
}
