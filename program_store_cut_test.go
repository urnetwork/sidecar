//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Another read of the vault that ends with its caller, between a write's own sync and its look at what that read, leaves
// the reader's log with a push unread. Nothing in the vault is amiss, so a person's new program is not refused (§29.13).
func TestProgramStorePutsPastAReadCutOff(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	device.tap.RecordStreams = &testScheduleCutOffs{testScheduleListings: &testScheduleListings{
		RecordStreams: device.tap.RecordStreams, between: func(int) {},
	}}
	record := device.open()
	store := testOpenProgramStore(t, record)
	testPutVaultProgram(t, store, testVaultProgram(), nil, sidecar.RecordSourceApprover)
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	program := testVaultProgram()
	var ref *sidecar.RecordEntryRef
	var err error
	cut := sidecar.CutProgramReadFixture(t, store, func() {
		if err := record.Reader().Sync(context.WithValue(t.Context(), testScheduleCutOffKey{}, true), world.vaultId); !errors.Is(err, context.Canceled) {
			t.Errorf("the read cut off: %v", err)
		}
	}, func() {
		ref, err = store.Put(t.Context(), &sidecar.ProgramPutArgs{Program: program, Source: sidecar.RecordSourceApprover, Confirmed: true})
	})
	if !cut || err != nil {
		t.Fatalf("a new program beside a read cut off (%t): %+v, %v", cut, ref, err)
	}
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{ref}); err != nil {
		t.Fatal(err)
	}
	if version, err := store.Get(t.Context(), program.Id); err != nil || version.EntryId != ref.EntryId {
		t.Errorf("the new program: %+v, %v", version, err)
	}
}
