//go:build !ios_extension && !sidecar_http && !js

// The two devices use the same verified personal vault. The second has
// no enrolment in the fixture's ephemeral import service.
package sidecar_test

import (
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
)

// The committed import must cross a real sealed write and independent read.
// A generic confirmed edit on the second device still cannot install one.
func TestProgramImportVault(t *testing.T) {
	world := newTestRecordWorld(t)
	first, second := world.device(true), world.device(true)
	writer, reader := first.open(), second.open()
	id, expected := sidecar.InstallImportFixture(t, testOpenProgramStore(t, writer))
	if err := writer.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	store := testOpenProgramStore(t, reader)
	version, err := store.Get(t.Context(), id)
	if err != nil || version == nil || version.Program == nil {
		t.Fatalf("missing imported version %v", err)
	}
	p := version.Program
	if version.Source != sidecar.RecordSourceApprover || version.Replaces != nil || p.Kind != sidecar.ProgramKindImport || p.Trusted ||
		p.Import == nil || p.Import.Enclave != expected.Enclave || p.Import.Snapshot != expected.Snapshot || !proto.Equal(p.Import.Fields, expected.Fields) {
		t.Fatal("different approved import after sync")
	}
	body := testReadProgramBody(t, reader, world.vaultId, version.EntryId)
	if body.Kind != 5 || len(body.ImportJson) == 0 || len(body.TemplateJson) != 0 {
		t.Fatal("missing or mixed import attachment")
	}
	sidecar.CheckImportRuntimeFixture(t, store, expected, version.EntryId)
	p.Import.Snapshot = ""
	if _, err := store.Put(t.Context(), &sidecar.ProgramPutArgs{Program: p, Replaces: &version.EntryId,
		Source: sidecar.RecordSourceApprover, Confirmed: true}); !errors.Is(err, sidecar.ErrProgramConfirmationRequired) {
		t.Fatalf("bypassed installation gate %v", err)
	}
}
