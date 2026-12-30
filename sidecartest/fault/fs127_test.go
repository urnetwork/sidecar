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

// The erase clause (fs127.go's header): an ERASE and a slot-keyed repo's slots on H, killed and its power cut.
func TestFs127Erase(t *testing.T) {
	RunRegisteredClause(t, "FS-127", "erase", nil)
}

// The purge case (fs127_deletes.go): H's versionless purge and evacuation's sweep on H's own disk, killed and its power
// cut inside their deletes: nothing a head names goes, and what went stays gone.
func TestFs127Purge(t *testing.T) {
	RunRow(t, "FS-127", "purge", nil)
}

// The drop case (fs127_deletes.go): a drop job cut at its start and inside two of its deletes, taken up again to its
// end, with the kept versions whole.
func TestFs127Drop(t *testing.T) {
	RunRow(t, "FS-127", "drop", nil)
}

func TestFs127NoFault(t *testing.T) {
	if result := runBuilt(t.Context(), Fs127NoFault, nil, nil); result.Err != nil {
		t.Fatalf("%s", result)
	}
}

// FI-31's hint rule (fi31.go): a restart lowers no hint version, and within one start an older commit's hint after a
// newer one's is evs's to send.
func TestFi31CatchesARestartThatLowersAHintVersion(t *testing.T) {
	hint := func(start int, topic string, version uint64) *EvsWorldHolderHint {
		return &EvsWorldHolderHint{Start: start, Topic: topic, Version: version}
	}
	for _, test := range []struct {
		name    string
		hints   []*EvsWorldHolderHint
		lowered bool
	}{
		{name: "none"},
		{name: "one start, out of order", hints: []*EvsWorldHolderHint{hint(1, "evs:a", 12), hint(1, "evs:a", 11), hint(1, "evs:a", 12)}},
		{name: "a restart above", hints: []*EvsWorldHolderHint{hint(1, "evs:a", 11), hint(1, "evs:a", 12), hint(3, "evs:a", 13), hint(3, "evs:a", 14)}},
		{name: "a restart repeating", hints: []*EvsWorldHolderHint{hint(1, "evs:a", 11), hint(1, "evs:a", 12), hint(2, "evs:a", 12)}, lowered: true},
		{name: "a restart below", hints: []*EvsWorldHolderHint{hint(1, "evs:a", 12), hint(2, "evs:a", 14), hint(2, "evs:a", 13), hint(3, "evs:a", 13)}, lowered: true},
		{name: "a restart below the start before the last", hints: []*EvsWorldHolderHint{hint(1, "evs:a", 20), hint(2, "evs:b", 5), hint(3, "evs:a", 19)}, lowered: true},
		{name: "topics apart", hints: []*EvsWorldHolderHint{hint(1, "evs:a", 20), hint(2, "evs:b", 5), hint(3, "evs:b", 6), hint(3, "evs:a", 21)}},
	} {
		err := fi31HintVersions(test.hints)
		if (err != nil) != test.lowered {
			t.Errorf("%s: %v", test.name, err)
		}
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
