//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

// An enclave's read of the program that started an agent in it (harness_remote_child_program.go).

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
)

// An agent that belongs to its person's program starts another in their enclave, which reads the program by its
// admission: it is no device of theirs, so the personal view of the programs answers it nothing (DESIGN-COMPUTE 7.9).
func TestEnclaveReadsAParentsProgramByItsAdmission(t *testing.T) {
	world := newTestRecordWorld(t)
	enclave, laptop := world.device(true), world.device(true)
	record, program := laptop.open(), testVaultProgram()
	testPutVaultProgram(t, testOpenProgramStore(t, record), program, nil, sidecar.RecordSourceObserved)
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}

	var closed atomic.Bool
	admitted := enclave.open()
	admitted.Bind(nil, func() sidecar.RecordAuthView {
		vault := world.vaultId
		if closed.Load() {
			vault = sidecar.Id{}
		}
		return sidecar.TemplateEnclaveAuthForTest(world.auth.Tip(), world.memberId, vault, enclave.sidecarId)
	})
	store := testOpenProgramStore(t, admitted)
	if _, err := store.Get(t.Context(), program.Id); !errors.Is(err, sidecar.ErrProgramVaultUnavailable) {
		t.Errorf("the enclave's personal view of the programs: %v", err)
	}
	version, err := sidecar.ProgramStoreAdmittedReadsForTest(store).Get(t.Context(), program.Id)
	if err != nil || version.Program.Id != program.Id || version.WriterSidecarId != laptop.sidecarId {
		t.Fatalf("the program as the enclave reads it: %+v, %v", version, err)
	}
	// the Harness of the enclave reads it so too: it refuses this child for what the program's record says
	refused := sidecar.HarnessEnclaveChildProgramForTest(t, store, program.Id)
	if !errors.Is(refused, sidecar.ErrHarnessRpcRefused) || errors.Is(refused, sidecar.ErrProgramVaultUnavailable) ||
		!strings.Contains(refused.Error(), "not the record of the parent's first prompt alone") {
		t.Errorf("the enclave's Harness read the program with %v", refused)
	}

	closed.Store(true)
	if _, err := sidecar.ProgramStoreAdmittedReadsForTest(store).Get(t.Context(), program.Id); !errors.Is(err, sidecar.ErrProgramVaultUnavailable) {
		t.Errorf("an enclave whose admission opens no vault: %v", err)
	}
}
