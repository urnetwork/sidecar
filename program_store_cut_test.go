//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A read of the vault on device that lists a push and then ends with its caller, which leaves the reader's log with it unread.
func testReadCutOff(t *testing.T, device *testRecordDevice, record *sidecar.SidecarRecord, vaultId sidecar.Id) func() {
	t.Helper()
	device.tap.RecordStreams = &testScheduleCutOffs{testScheduleListings: &testScheduleListings{
		RecordStreams: device.tap.RecordStreams, between: func(int) {},
	}}
	return func() {
		if err := record.Reader().Sync(context.WithValue(t.Context(), testScheduleCutOffKey{}, true), vaultId); !errors.Is(err, context.Canceled) {
			t.Errorf("the read cut off: %v", err)
		}
	}
}

// Another read of the vault that ends with its caller, between a write's own sync and its look at what that read, leaves
// the reader's log with a push unread. Nothing in the vault is amiss, so a person's new program is not refused (§29.13).
func TestProgramStorePutsPastAReadCutOff(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	store := testOpenProgramStore(t, record)
	testPutVaultProgram(t, store, testVaultProgram(), nil, sidecar.RecordSourceApprover)
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	program := testVaultProgram()
	var ref *sidecar.RecordEntryRef
	var err error
	cut := sidecar.CutProgramReadFixture(t, store, testReadCutOff(t, device, record, world.vaultId), func() {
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

// The details of a template's checks go by what each of its looks at the vault read itself: neither another read of the vault
// that is cut off beside one, nor a new version of the program that arrives once the last has read it, makes a proved
// history one that cannot be proved (§41.13).
func TestProgramTemplateChecksReadPastAReadCutOff(t *testing.T) {
	world, standing, _, request := templateService(t)
	world.gate.approved = true
	preview, err := standing.PreviewTemplate(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	installed, err := standing.InstallTemplate(t.Context(), request, true)
	if err != nil {
		t.Fatal(err)
	}
	var view *sidecar.ProgramTemplateChecksView
	open := func() { view, err = world.standing.TemplateChecks(t.Context(), installed.Program) }
	if open(); err != nil || view == nil || len(view.Rows) == 0 {
		t.Fatalf("the check details: %+v, %v", view, err)
	}
	shown := view.EntryId
	cut := sidecar.CutProgramReadFixture(t, world.store, testReadCutOff(t, world.device, world.record, world.records.vaultId), open)
	if !cut || err != nil || view == nil || view.EntryId != shown {
		t.Errorf("the check details beside a read cut off (%t): %+v, %v", cut, view, err)
	}

	writer := world.records.device(true).open()
	other := testOpenProgramStore(t, writer)
	const last = 2
	reads := sidecar.CrossProgramReadsFixture(t, world.store, func(read int) bool { return read == last }, func() {
		version, err := other.Get(t.Context(), installed.Program)
		if err != nil {
			t.Error(err)
			return
		}
		version.Program.Favorite = !version.Program.Favorite
		testPutVaultProgram(t, other, version.Program, &version.EntryId, sidecar.RecordSourceApprover)
		if err := writer.Flush(t.Context()); err != nil {
			t.Error(err)
		}
	}, open)
	if reads < last || err != nil || view == nil || view.EntryId != shown {
		t.Errorf("the check details, a new version after look %d of %d: %+v, %v", last, reads, view, err)
	}
	if open(); err != nil || view == nil || view.EntryId == shown {
		t.Errorf("the check details once the new version is read: %+v, %v", view, err)
	}
}

// Nor does one refuse what a person does with their import, whose installation is proved from its programs' own read (§43.13).
func TestProgramImportInstallationReadsPastAReadCutOff(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	store := testOpenProgramStore(t, record)
	id, _ := sidecar.InstallImportFixture(t, store)
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if cut, err := sidecar.CutImportInstallationFixture(t, store, id, testReadCutOff(t, device, record, world.vaultId)); !cut || err != nil {
		t.Errorf("the installation beside a read cut off (%t): %v", cut, err)
	}
}

// Nor does one refuse an export, between the read of the program and the look at when it was made (§29.8): the look goes by
// what it read itself.
func TestProgramExportReadsPastAReadCutOff(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	store := testOpenProgramStore(t, record)
	program := testVaultProgram()
	testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceApprover)
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	version, err := store.Get(t.Context(), program.Id)
	if err != nil {
		t.Fatal(err)
	}
	made, err := sidecar.ProgramExportCreatedForTest(t.Context(), store, world.vaultId, version)
	if err != nil || made.IsZero() {
		t.Fatalf("the program was made at %s: %v", made, err)
	}
	cut := sidecar.CutProgramReadFixture(t, store, testReadCutOff(t, device, record, world.vaultId), func() {
		if version, err = store.Get(t.Context(), program.Id); err != nil {
			t.Fatal(err)
		}
	})
	if created, err := sidecar.ProgramExportCreatedForTest(t.Context(), store, world.vaultId, version); !cut || err != nil || !created.Equal(made) {
		t.Errorf("beside a read cut off (%t) the program was made at %s, want %s: %v", cut, created, made, err)
	}
}

// Nor does one refuse a program's history, whose runs are of what their own read of the vault read (§29.8). The look is a
// part of that read, so the fixture finds no moment between the two; for a look that came after its read, it would, and the
// history would be refused as one of an incomplete log.
func TestProgramHistoryRunsReadPastAReadCutOff(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	store := testOpenProgramStore(t, record)
	program := testVaultProgram()
	testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceApprover)
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	found, err := 0, error(nil)
	cut := sidecar.CutProgramReadFixture(t, store, testReadCutOff(t, device, record, world.vaultId), func() {
		found, err = sidecar.ProgramHistoryRunsForTest(t, store, program.Id)
	})
	if err != nil || found != 0 {
		t.Errorf("beside a read cut off (%t) the program's history finds %d runs, want none and no refusal: %v", cut, found, err)
	}
}
