//go:build sidecar_testhooks

// FS-127 on T2: the registered case and its twin (fs127.go), each on a fresh Net, and a bounded sample of the
// exhaustive form, every disk step kind at its first steps of a push, with H killed and with the power cut.

package fault

import (
	"strings"
	"testing"
)

func TestFs127(t *testing.T) {
	RunRow(t, "FS-127", "", nil)
}

func TestFs127NoFault(t *testing.T) {
	if result := runBuilt(t.Context(), Fs127NoFault, nil, nil); result.Err != nil {
		t.Fatalf("%s", result)
	}
}

// The review phase runs every step; this runs the first two of each kind.
func TestFs127EveryStepSample(t *testing.T) {
	if testing.Short() {
		t.Skip("the sample reruns a push a dozen times")
	}
	for _, kind := range Fs127StepKinds {
		for _, result := range []FaultResult{CrashAfterApply, PowerLoss} {
			for nth := 1; nth <= 2; nth += 1 {
				run := runBuilt(t.Context(), Fs127EveryStep(kind, nth, result), nil, nil)
				if run.Err != nil && strings.Contains(run.Err.Error(), "never fired") {
					break
				}
				if run.Err != nil {
					t.Errorf("%s", run)
				}
			}
		}
	}
}
