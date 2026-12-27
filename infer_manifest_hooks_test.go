//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar

// The picker's table by the release a device runs.

import "testing"

// Two test devices of one process each price tags by the release they run, and a third by the process's own.
func TestPickerTableOfADevicesOwnRelease(t *testing.T) {
	world := newTestAttestStoreWorld(t)
	release := testPickerTable(t, "chutes-worker-high", "chatgpt-mentor-high").release
	UseInferReleaseProjectionsForTest(t, &release)
	old, updated, plain := world.open(t, 0), world.open(t, 0), world.open(t, 0)
	release.PriceDate = "2026-12-08"
	old.UseReleaseProjectionsForTest(t, &release)
	release.PriceDate = "2027-01-12"
	updated.UseReleaseProjectionsForTest(t, &release)
	for want, store := range map[string]*ComputePolicyStore{"2026-12-01": plain, "2026-12-08": old, "2027-01-12": updated} {
		table, err := store.PickerTable()
		if err != nil || table.release.PriceDate != want {
			t.Errorf("a device of the release priced on %s reads %+v, %v", want, table, err)
		}
	}
	// the update reaches a device that ran the older release
	old.UseReleaseProjectionsForTest(t, &release)
	if table, err := old.PickerTable(); err != nil || table.release.PriceDate != "2027-01-12" {
		t.Errorf("the updated device reads %+v, %v", table, err)
	}
}
