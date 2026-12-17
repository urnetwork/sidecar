package picker

import "testing"

// The release truncates rather than rounding to the nearest two significant digits.
func TestPickerMultiple(t *testing.T) {
	for value, want := range map[float64]string{0: "", 19.87: "19×", 3.81: "3.8×", 0.507: "0.50×", 0.00305: "0.0030×", 100.37: "100×", 7371: "7300×", 4: "4.0×", 0.1: "0.10×"} {
		if got := Multiple(value); got != want {
			t.Fatalf("%v produced %q, want %q", value, got, want)
		}
	}
}

// Electricity is priced at the device's power, with a one percent floor. Time is capped at one.
func TestPickerLocalCost(t *testing.T) {
	rates := ReferenceRates(Classes{Fresh: 100, Output: 100}, 100000000)
	counts := Counts{Worker: Usage{Tokens: Classes{Fresh: 1000}, ActiveMs: 1}, ElapsedMs: 5, Passed: true, Useful: Useful{Tokens: Classes{Fresh: 1000}, Calls: 1, ActiveMs: 1}}
	score, err := rates.Score(Price{Watts: 30}, Price{}, []Counts{counts})
	if err != nil || score.Goodput != 100 || score.NanoUsd != 1000 {
		t.Fatalf("floor %+v, %v", score, err)
	}
	counts.Worker.ActiveMs = 3600000
	counts.ElapsedMs = 3600000
	score, err = rates.Score(Price{Watts: 90}, Price{}, []Counts{counts})
	if err != nil || score.NanoUsd != 9000000 {
		t.Fatalf("power %+v, %v", score, err)
	}
}

// A fifty-percent projection agrees with a measured pass and fail at the
// same cost. The useful seconds on only the pass count towards time.
func TestPickerProjectedExpectations(t *testing.T) {
	rates := ReferenceRates(Classes{Fresh: 100, Output: 100}, 100_000_000)
	price := Price{NanoUsd: Classes{Fresh: 100, Output: 100}}
	pass := Counts{Worker: Usage{Tokens: Classes{Fresh: 1000}, ActiveMs: 1000}, Useful: Useful{Tokens: Classes{Fresh: 1000}, Calls: 1, ActiveMs: 1000}, Passed: true, ElapsedMs: 10000}
	failed := pass
	failed.Passed = false
	failed.Useful = Useful{}
	observed, err := rates.Score(price, Price{}, []Counts{pass, failed})
	if err != nil {
		t.Fatal(err)
	}
	projected, err := rates.score(price, Price{}, []Counts{pass}, 0.5)
	if err != nil || projected.Goodput != observed.Goodput || projected.Behavioral != observed.Behavioral ||
		projected.MinutesPerPass != observed.MinutesPerPass || projected.NanoUsdPerPass != observed.NanoUsdPerPass {
		t.Fatalf("projected %+v, measured %+v, %v", projected, observed, err)
	}
}
