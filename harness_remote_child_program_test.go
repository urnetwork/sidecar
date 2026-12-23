//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
)

// An agent that belongs to its person's program starts another in their enclave, which reads the program by its
// admission: it is no device of theirs, so the personal view of the programs answers it nothing (DESIGN-COMPUTE 7.9).
func TestEnclaveReadsAParentsProgramByItsAdmission(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	pair := newTestSessionEnclave(t, world.world)
	program := testVaultProgram()
	testPutVaultProgram(t, testOpenProgramStore(t, pair.sender.device.record), program, nil, sidecar.RecordSourceObserved)
	if err := pair.sender.device.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}

	store := testOpenProgramStore(t, pair.host.device.record)
	if _, err := store.Get(t.Context(), program.Id); !errors.Is(err, sidecar.ErrProgramVaultUnavailable) {
		t.Errorf("the enclave's personal view of the programs: %v", err)
	}
	version, err := sidecar.ProgramStoreAdmittedReadsForTest(store).Get(t.Context(), program.Id)
	if err != nil || version.Program.Id != program.Id || version.WriterSidecarId != pair.sender.device.sidecarId {
		t.Fatalf("the program as the enclave reads it: %+v, %v", version, err)
	}

	pair.unread.Store(true)
	if _, err := sidecar.ProgramStoreAdmittedReadsForTest(store).Get(t.Context(), program.Id); !errors.Is(err, sidecar.ErrProgramVaultUnavailable) {
		t.Errorf("an enclave that may not read the vault: %v", err)
	}
}
