package controller

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/model"
)

// The period under way counts whole UTC days: from the plan's last renewal while the plan runs, else the days that end
// today.
func TestComputePeriodStart(t *testing.T) {
	now := time.Date(2026, time.December, 26, 7, 30, 0, 0, time.UTC)
	recent := time.Date(2026, time.November, 27, 0, 0, 0, 0, time.UTC)
	renewed := time.Date(2026, time.December, 14, 18, 45, 0, 0, time.UTC)
	tier := func(state model.ComputeTierState, start time.Time, end time.Time) *model.ComputeTier {
		return &model.ComputeTier{State: state, PeriodStart: start, PeriodEnd: end}
	}
	for _, r := range []struct {
		label string
		tier  *model.ComputeTier
		start time.Time
		plan  bool
	}{
		{label: "no plan", start: recent},
		{label: "a plan", tier: tier(model.ComputeTierStateActive, renewed, renewed.AddDate(0, 1, 0)), start: time.Date(2026, time.December, 14, 0, 0, 0, 0, time.UTC), plan: true},
		{label: "a plan that renews now", tier: tier(model.ComputeTierStateActive, now, now.AddDate(0, 1, 0)), start: time.Date(2026, time.December, 26, 0, 0, 0, 0, time.UTC), plan: true},
		{label: "a plan whose period is over", tier: tier(model.ComputeTierStateActive, now.AddDate(0, -1, 0), now), start: recent},
		{label: "a plan that ended", tier: tier(model.ComputeTierStateEnded, renewed, renewed.AddDate(0, 1, 0)), start: recent},
		{label: "a period to come", tier: tier(model.ComputeTierStateActive, now.Add(time.Hour), now.AddDate(0, 1, 0)), start: recent},
	} {
		if start, plan := computePeriodStart(r.tier, now, 30); !start.Equal(r.start) || plan != r.plan {
			t.Errorf("%s: %s, plan %t, want %s, plan %t", r.label, start, plan, r.start, r.plan)
		}
	}
}
