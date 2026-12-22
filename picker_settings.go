//go:build !ios_extension

// Public dimensions of a complete release and the spending limits for its measurements.
package sidecar

// The published dimensions belong to the evidence format. Updating them requires
// a coordinated release of the bench, policy reader and clients.
type PickerSettings struct {
	// Eight committed tasks per kind. Zero cannot produce a valid measurement.
	TaskCount int
	// Three independent rounds per task. Zero cannot produce a valid measurement.
	RoundCount int
	// The private bench contributes twenty holdouts. Zero leaves every slot for additions.
	HoldoutCount int
	// One dollar in nano USD for the smallest calibrated run. Zero disables this floor.
	MinimumBudgetNanoUsd int64
	// Five thousand dollars in nano USD per release. Zero refuses all new measurements.
	ReleaseBudgetNanoUsd int64
	// An "In our tests" figure's share of tasks done is shown to this many points. Must be positive.
	TestsSuccessPoints int
	// Its cost beside the other setup's is shown to this many percent. Must be positive.
	TestsCostPercent int
}

// The frozen dimensions and budget of a tag release (§40.6, §40.11).
func DefaultPickerSettings() *PickerSettings {
	return &PickerSettings{
		TaskCount:            8,
		RoundCount:           3,
		HoldoutCount:         20,
		MinimumBudgetNanoUsd: 1_000_000_000,
		ReleaseBudgetNanoUsd: 5_000_000_000_000,
		TestsSuccessPoints:   5,
		TestsCostPercent:     10,
	}
}
