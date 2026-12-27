//go:build !ios_extension

package sidecar

// What a re-seed leaves out of a mirror that holds more than an executed DROP left (evs_reseed_dropped.go).

import (
	"bytes"
	"testing"
)

// A slot that the mirror holds and a DROP took is left out and counted, neither sent nor reported as one evs did not
// take, as a segment is; a slot no version names is reported.
func TestEvsReseedLeavesOutASlotADropTook(t *testing.T) {
	mirror, err := newEvsMirrorStore(newEvsTestStore(t), evsTestId("repo"))
	if err != nil {
		t.Fatal(err)
	}
	dropped, unnamed := evsTestId("dropped slot"), evsTestId("unnamed slot")
	for _, slotId := range []Id{dropped, unnamed} {
		if err := mirror.Put(EvsMirrorSlotKey(slotId.Bytes()), bytes.NewReader([]byte("a slot"))); err != nil {
			t.Fatal(err)
		}
	}
	run := &evsReseedRun{
		store: mirror, result: &EvsReseedResult{}, slotStatements: map[string][]byte{},
		withheld: map[string]bool{string(dropped.Bytes()): true},
	}
	if err := run.reseedSlots(t.Context()); err != nil {
		t.Fatal(err)
	}
	if slots := run.result.Slots; run.result.DroppedCount != 1 || len(slots) != 1 || slots[0].SlotId != unnamed {
		t.Errorf("%d slots left out, and %d reported as not taken", run.result.DroppedCount, len(slots))
	}
}
