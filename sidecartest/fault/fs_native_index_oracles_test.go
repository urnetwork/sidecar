//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind

package fault

import (
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest"
)

func TestNativeSearchScheduleOraclesRejectIncorrectExpectations(t *testing.T) {
	cases := []struct {
		row       string
		invariant string
		reason    string
		build     func(*Net) (*Schedule, func())
	}{
		{
			row:       "FS-107",
			invariant: "FI-18/full-entries",
			reason:    "expected committed content version",
			build: func(net *Net) (*Schedule, func()) {
				schedule, latest := newFs107FullEntriesSchedule(net)
				return schedule, func() { latest.version++ }
			},
		},
		{
			row:       "FS-108",
			invariant: "FI-18/FI-20/removal-mask",
			reason:    "E is live at version",
			build: func(net *Net) (*Schedule, func()) {
				schedule, keptVersion := newFs108RemovalSchedule(net)
				return schedule, func() { (*keptVersion)++ }
			},
		},
		{
			row:       "FS-111 parked push",
			invariant: "FI-2/paused-push",
			reason:    "the parked attempt committed",
			build: func(net *Net) (*Schedule, func()) {
				schedule, expected := newFs111CutSchedule(net)
				return schedule, func() { expected.parked = expected.rebuilt }
			},
		},
		{
			row:       "FS-111 current index",
			invariant: "FI-19/current-index",
			reason:    "the rebuilt note is live at",
			build: func(net *Net) (*Schedule, func()) {
				schedule, expected := newFs111CutSchedule(net)
				return schedule, func() { expected.rebuiltVersion++ }
			},
		},
	}
	for _, row := range cases {
		// each row on a net of its own, closed and its context ended before the next row starts
		func() {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			net := sidecartest.NewNet(ctx, nil)
			defer net.Close()
			schedule, changeExpectation := row.build(net)
			schedule.Id = row.row
			mismatch := len(schedule.Steps)
			// All native writes and checks run as usual before this step.
			// Change only the expected value the oracle compares next.
			schedule.Steps = append(schedule.Steps, &Step{Actor: "check", Action: func(context.Context, *Net) error {
				changeExpectation()
				return nil
			}})
			result := Run(ctx, schedule, net)
			if result.FailedStep != mismatch || len(result.Violations) != 1 ||
				result.Violations[0].Invariant != row.invariant || !strings.Contains(result.Violations[0].Err.Error(), row.reason) {
				t.Errorf("%s: the schedule did not reject the mismatched expectation: %s", row.row, result)
			}
		}()
	}
}
