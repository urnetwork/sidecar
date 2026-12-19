// A due deletion requires a dated final warning for the same suspension.
package controller

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/model"
)

// Check the exact deadline, a late final warning and malformed receipts.
func TestComputeStorageDeleteDueRequiresFinalWarning(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	start := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	deadline := start.Add(30 * day)
	late := deadline.Add(day)
	final, earlier := 1, 7
	for _, c := range []struct {
		name string
		days *int
		sent time.Time
		now  time.Time
		want bool
	}{
		{name: "no receipt", now: late},
		{name: "early warning", days: &earlier, sent: deadline.Add(-7 * day), now: late},
		{name: "missing date", days: &final, now: late},
		{name: "premature", days: &final, sent: deadline.Add(-2 * day), now: late},
		{name: "old suspension", days: &final, sent: start.Add(-day), now: late},
		{name: "before day", days: &final, sent: deadline.Add(-day), now: deadline.Add(-time.Nanosecond)},
		{name: "on day", days: &final, sent: deadline.Add(-day), now: deadline, want: true},
		{name: "late notice", days: &final, sent: deadline, now: late.Add(-time.Nanosecond)},
		{name: "whole lead", days: &final, sent: deadline, now: late, want: true},
	} {
		suspended := &model.ComputeStorageSuspended{StateTime: start, WarnedLeadDays: c.days}
		if !c.sent.IsZero() {
			suspended.WarnedTime = &c.sent
		}
		if got := ComputeStorageDeleteDue(settings, suspended, c.now); got != c.want {
			t.Errorf("%s due %t, want %t", c.name, got, c.want)
		}
	}
	suspended := &model.ComputeStorageSuspended{StateTime: start, WarnedLeadDays: &final, WarnedTime: &deadline}
	settings.StorageSuspendWarningLeadDays = nil
	if ComputeStorageDeleteDue(settings, suspended, late) || ComputeStorageDeleteDue(nil, suspended, late) {
		t.Fatal("unverified warning policy allowed deletion")
	}
}
