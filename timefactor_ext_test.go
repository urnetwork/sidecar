//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"math"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The root's tests read the time factor as sidecartest does: one variable, one parse, one factor in a process, and one
// scaling, so a run's factor lengthens every package's waits alike.
func TestTimeFactorIsSidecartestsOwn(t *testing.T) {
	variable, parse, factor := sidecar.TimeFactorReadingForTest()
	if variable != sidecartest.TimeFactorVariable {
		t.Errorf("the root reads %s, and sidecartest %s", variable, sidecartest.TimeFactorVariable)
	}
	if factor != sidecartest.TimeFactor() {
		t.Errorf("the root's factor is %v, and sidecartest's %v", factor, sidecartest.TimeFactor())
	}
	for _, text := range []string{
		"", "1", "1.0", "2.5", "8", "100", "0", "0.99", "-3", "NaN", "Inf", "+Inf", "100.5", "1e9", "three", "3x", " 3", "3s",
	} {
		rootFactor, rootErr := parse(text)
		factor, err := sidecartest.ParseTimeFactor(text, sidecartest.DefaultTimeFactorSettings())
		if rootFactor != factor || (rootErr == nil) != (err == nil) {
			t.Errorf("%q: the root reads %v, %v, and sidecartest %v, %v", text, rootFactor, rootErr, factor, err)
		} else if err != nil && rootErr.Error() != err.Error() {
			t.Errorf("%q: the root refuses it as %v, and sidecartest as %v", text, rootErr, err)
		}
	}
	for _, bound := range []time.Duration{-1, 0, 1, time.Millisecond, 30 * time.Second, math.MaxInt64 / 2, math.MaxInt64} {
		if scaled, want := sidecar.ScaledForTest(bound), sidecartest.Scaled(bound); scaled != want {
			t.Errorf("the root scales %s to %s, and sidecartest to %s", bound, scaled, want)
		}
	}
}
