//go:build !ios_extension

// Worked costs, conditional useful work and decimal truncation.
package sidecar

import "testing"

// The release truncates rather than rounding to the nearest two significant digits.
func TestPickerMultiple(t *testing.T) {
	for value, want := range map[float64]string{0: "", 19.87: "19×", 3.81: "3.8×", 0.507: "0.50×", 0.00305: "0.0030×", 100.37: "100×", 7371: "7300×", 4: "4.0×", 0.1: "0.10×"} {
		if got := PickerMultiple(value); got != want {
			t.Fatalf("%v produced %q, want %q", value, got, want)
		}
	}
}

// Electricity is priced at the device's power, with a one percent floor. Time is capped at one.
func TestPickerLocalCost(t *testing.T) {
	rates := PickerReferenceRates(PickerClasses{Fresh: 100, Output: 100}, 100000000)
	counts := PickerCounts{Worker: PickerUsage{Tokens: PickerClasses{Fresh: 1000}, ActiveMs: 1}, ElapsedMs: 5, Passed: true, Useful: PickerUseful{Tokens: PickerClasses{Fresh: 1000}, Calls: 1, ActiveMs: 1}}
	score, err := rates.Score(PickerPrice{Watts: 30}, PickerPrice{}, []PickerCounts{counts})
	if err != nil || score.Goodput != 100 || score.NanoUsd != 1000 {
		t.Fatalf("floor %+v, %v", score, err)
	}
	counts.Worker.ActiveMs = 3600000
	counts.ElapsedMs = 3600000
	score, err = rates.Score(PickerPrice{Watts: 90}, PickerPrice{}, []PickerCounts{counts})
	if err != nil || score.NanoUsd != 9000000 {
		t.Fatalf("power %+v, %v", score, err)
	}
}

// A fifty-percent projection agrees with a measured pass and fail at the
// same cost. The useful seconds on only the pass count towards time.
func TestPickerProjectedExpectations(t *testing.T) {
	rates := PickerReferenceRates(PickerClasses{Fresh: 100, Output: 100}, 100_000_000)
	price := PickerPrice{NanoUsd: PickerClasses{Fresh: 100, Output: 100}}
	pass := PickerCounts{Worker: PickerUsage{Tokens: PickerClasses{Fresh: 1000}, ActiveMs: 1000}, Useful: PickerUseful{Tokens: PickerClasses{Fresh: 1000}, Calls: 1, ActiveMs: 1000}, Passed: true, ElapsedMs: 10000}
	failed := pass
	failed.Passed = false
	failed.Useful = PickerUseful{}
	observed, err := rates.Score(price, PickerPrice{}, []PickerCounts{pass, failed})
	if err != nil {
		t.Fatal(err)
	}
	projected, err := rates.score(price, PickerPrice{}, []PickerCounts{pass}, 0.5)
	if err != nil || projected.Goodput != observed.Goodput || projected.Behavioral != observed.Behavioral ||
		projected.MinutesPerPass != observed.MinutesPerPass || projected.NanoUsdPerPass != observed.NanoUsdPerPass {
		t.Fatalf("projected %+v, measured %+v, %v", projected, observed, err)
	}
}
