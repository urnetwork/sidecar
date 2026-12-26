//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar_test

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A run started right after a pick's answer reads published versions alone, so the device's own list answers once the
// pick's version is one of them, with no push of the record by anybody else.
func TestProgramPickOfADeviceIsReadableAsItAnswers(t *testing.T) {
	ctx := t.Context()
	world := newTestRecordWorld(t)
	world.clock.Advance(time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC).Sub(world.clock.Now()))
	device := world.device(true)
	host := sidecar.EnrolledAgentxHostForTest(t, device.sidecarId, device.key.Seed(), world.clock, 64*1024, "no spill").Host
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	record.Bind(device.tap, func() sidecar.RecordAuthView { return world.auth.Tip() })
	if err := record.PrepareDirectWrites(ctx); err != nil {
		t.Fatal(err)
	}
	if err := record.DrainSpool(ctx); err != nil {
		t.Fatal(err)
	}
	store, err := host.ProgramStore()
	if err != nil {
		t.Fatal(err)
	}
	program := testVaultProgram()
	ref := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	if err := record.Land(ctx, []*sidecar.RecordEntryRef{ref}); err != nil {
		t.Fatal(err)
	}
	list, err := host.ProgramList()
	if err != nil {
		t.Fatal(err)
	}
	list.OfferEveryModelForTest()
	world.clock.Advance(time.Second)
	if err := list.SetPick(ctx, program.Id, &sidecar.ProgramPick{Task: "files", Id: "picked-model", Version: ref.EntryId}, false, true); err != nil {
		t.Fatal(err)
	}
	version, err := store.Get(ctx, program.Id)
	if err != nil || version.EntryId == ref.EntryId || version.Program.Agents[0].Spec.Model != "picked-model" {
		t.Fatalf("a run started now reads %+v: %v", version, err)
	}
}
