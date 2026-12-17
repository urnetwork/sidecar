package model

// A storage hour's units (DESIGN-SECOND-PASS.md §48.11, §9.6's kind 7 row; tier-storage-charge): the charge keeps its
// logical stored bytes in its units, every other kind's JSON is unchanged, and the rollups, which have no column for
// them, keep none.

import (
	"bytes"
	"testing"
)

// The stored bytes read back from the charge's units, are left out of every other kind's JSON, refuse a negative
// count, and leave the rollups' units.
func TestComputeUnitsCarryAStorageHoursBytes(t *testing.T) {
	units := ComputeUnits{StoredBytes: 120_000_000_000}
	data, err := units.Json()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(`"stored_bytes":120000000000`)) {
		t.Errorf("a storage hour's units: %s", data)
	}
	read, err := ParseComputeUnits(data)
	if err != nil || read != units {
		t.Errorf("read back %+v, %v", read, err)
	}
	other, err := ComputeUnits{InputTokens: 1, Seconds: 2}.Json()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(other, []byte("stored_bytes")) {
		t.Errorf("another kind's units name stored bytes: %s", other)
	}
	if _, err := ParseComputeUnits([]byte(`{"stored_bytes":-1}`)); err == nil {
		t.Error("a negative stored count is refused")
	}
	if rolled := units.Add(ComputeUnits{StoredBytes: 1, Searches: 2}).Rolled(); rolled != (ComputeUnits{Searches: 2}) {
		t.Errorf("a rollup keeps no stored bytes: %+v", rolled)
	}
}
