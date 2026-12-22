//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// What a template's run found, saved in the member's vault under signed authorization.
package sidecar_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A run saves its findings although nothing else sends this device's journal: its own claim reaches the vault first,
// and its findings are there for the review that follows.
func TestProgramTemplateObservationLands(t *testing.T) {
	testProgramTemplateObservation(t, 0)
}

// Another entry this device signs as a run's findings are being proved, such as one of another schedule due at the
// same minute, does not lose them: they are proved again, however often that happens.
func TestProgramTemplateObservationPastOtherEntries(t *testing.T) {
	testProgramTemplateObservation(t, 6)
}

// Runs a template's one due occurrence, whose checks find something, while the device signs another entry at each of
// the first others times the scheduler asks whether it may run: after a view of the vault, before what follows from it.
func testProgramTemplateObservation(t *testing.T, others int) {
	t.Helper()
	ctx := t.Context()
	records := newTestRecordWorld(t)
	device, phone := records.device(true), records.device(true)
	signed := sidecar.NewProgramFinishWorldForTest(t, records.memberId, records.vaultId, device.sidecarId, phone.sidecarId, device.key, phone.key, records.clock)
	world := &testStandingWorld{t: t, records: records, device: device, gate: &testStandingGate{approvalId: sidecar.NewId(), approved: true},
		settings: sidecar.DefaultProgramStandingSettings(), log: &testStandingSupportLog{}}
	world.open()
	world.record.Bind(device.tap, signed.Auth)
	if err := world.record.PrepareDirectWrites(ctx); err != nil {
		t.Fatal(err)
	}
	standing, host, request := templateServiceOn(t, world)
	host.snapshot.RunnerId, request.Trigger = device.sidecarId, "every 1h"
	preview, err := standing.PreviewTemplate(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	installed, err := standing.InstallTemplate(ctx, request, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := world.record.Flush(ctx); err != nil {
		t.Fatal(err)
	}

	records.clock.Advance(time.Hour)
	asked := 0
	scheduler := &sidecar.ProgramScheduler{Standing: standing, Clock: records.clock, RunnerId: device.sidecarId,
		Eligible: func(ctx context.Context, id sidecar.Id) error {
			if asked++; asked <= others {
				testRecordAppend(t, world.record, testRecordNote(nil, "another entry"))
			}
			return ctx.Err()
		},
		Decision: func(ctx context.Context, id sidecar.Id) ([]byte, error) { return world.gate.decided[id], ctx.Err() }}
	result, observed, err := sidecar.ObserveProgramTemplateForTest(ctx, scheduler, installed.Schedule)
	if err != nil || result.Outcome != sidecar.ProgramScheduleCompleted {
		t.Fatalf("the run ended %+v: %v", result, err)
	}
	if asked <= others {
		t.Fatalf("the run ended after the scheduler asked %d times", asked)
	}
	if err := world.record.Reader().Sync(ctx, records.vaultId); err != nil {
		t.Fatal(err)
	}
	entries, _ := world.record.Reader().EntriesOfKinds(records.vaultId, 0, sidecar.RecordKindProgram)
	if !slices.ContainsFunc(entries, func(entry *sidecar.RecordReadEntry) bool { return entry.EntryId == observed }) {
		t.Fatalf("the vault's %d program entries lack what the run found", len(entries))
	}
}
