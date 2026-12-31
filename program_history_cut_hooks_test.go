//go:build !ios_extension && !sidecar_http && !js && sidecar_testhooks

package sidecar_test

import (
	"encoding/hex"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A program's history goes by what its own read of the vault read (§29.8): another read that is cut off once that one is
// done, before any look that opens on what it read, does not refuse the history.
func TestProgramHistoryRunsAreOfTheirOwnRead(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	store := testOpenProgramStore(t, record)
	program := testVaultProgram()
	testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceApprover)
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	cut, isBeside := testReadCutOff(t, device, record, world.vaultId), false
	t.Cleanup(func() { sidecar.SetTestHooks(nil) })
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		if name == "record.view.before" && key == hex.EncodeToString(world.vaultId.Bytes()) && !isBeside {
			isBeside = true
			cut()
		}
	}})
	if found, err := sidecar.ProgramHistoryRunsForTest(t, store, program.Id); err != nil || found != 0 {
		t.Errorf("beside a read cut off (%t) the program's history finds %d runs, want none: %v", isBeside, found, err)
	}
	// a look that is not of its own read is what the read cut off leaves without an answer
	if isWhole := sidecar.ProgramVaultViewedWholeForTest(t, store); isWhole || !isBeside {
		t.Errorf("beside a read cut off (%t) a look that read nothing finds the vault read whole: %t", isBeside, isWhole)
	}
}
