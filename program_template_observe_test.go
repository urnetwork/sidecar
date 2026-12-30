//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// What a template's run found, saved in the member's vault under signed authorization.
package sidecar_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A run saves its findings although nothing else sends this device's journal: its own claim reaches the vault first,
// and its findings are there for the review that follows.
func TestProgramTemplateObservationLands(t *testing.T) {
	testProgramTemplateObservation(t, 0, 0)
}

// Another entry this device signs as a run's findings are being proved, such as one of another schedule due at the
// same minute, does not lose them: they are proved again, however often that happens.
func TestProgramTemplateObservationPastOtherEntries(t *testing.T) {
	testProgramTemplateObservation(t, 6, 0)
}

// Nor does one it signs and sends while a read of the vault is under way, whichever of the run's reads that is.
func TestProgramTemplateObservationPastEntriesSentBetween(t *testing.T) {
	testProgramTemplateObservation(t, 0, 24)
}

// Nor does one that comes within the step that writes them, once that has read the program's newest entry: before it proves
// the run's claim, or before it signs, whether the entry is in the vault by then or in this device's journal alone.
func TestProgramTemplateObservationPastAnEntryWithinItsWrite(t *testing.T) {
	for _, c := range []struct {
		what string
		at   int
		sent bool
	}{
		{what: "an entry sent before the proof", at: 1, sent: true},
		{what: "an entry sent before the signature", at: 2, sent: true},
		{what: "an entry signed before the signature", at: 2},
	} {
		ctx := t.Context()
		world, standing, installed := newTestInstalledTemplate(t)
		records := world.records
		records.clock.Advance(time.Hour)
		moved := sidecar.MoveWithinTemplateWriteForTest(world.record, c.at, func() {
			ref := testRecordAppend(t, world.record, testRecordNote(nil, "within the write"))
			if !c.sent {
				return
			}
			if err := world.record.Land(ctx, []*sidecar.RecordEntryRef{ref}); err != nil {
				t.Error(err)
			}
			if err := world.record.Reader().Sync(ctx, records.vaultId); err != nil {
				t.Error(err)
			}
		})
		// a new binding has the writer find its streams' heads again
		if err := world.record.PrepareDirectWrites(ctx); err != nil {
			t.Fatal(err)
		}
		scheduler := &sidecar.ProgramScheduler{Standing: standing, Clock: records.clock, RunnerId: world.device.sidecarId,
			Eligible: func(ctx context.Context, id sidecar.Id) error { return ctx.Err() },
			Decision: func(ctx context.Context, id sidecar.Id) ([]byte, error) { return world.gate.decided[id], ctx.Err() }}
		result, observed, err := sidecar.ObserveProgramTemplateForTest(ctx, scheduler, installed.Schedule)
		if err != nil || result.Outcome != sidecar.ProgramScheduleCompleted || !moved() {
			t.Errorf("%s, which came %t: the run ended %+v: %v", c.what, moved(), result, err)
			continue
		}
		if err := world.record.Reader().Sync(ctx, records.vaultId); err != nil {
			t.Fatal(err)
		}
		entries, _ := world.record.Reader().EntriesOfKinds(records.vaultId, 0, sidecar.RecordKindProgram)
		if !slices.ContainsFunc(entries, func(entry *sidecar.RecordReadEntry) bool { return entry.EntryId == observed }) {
			t.Errorf("%s: the vault's %d program entries lack what the run found", c.what, len(entries))
		}
	}
}

// Runs a template's one due occurrence, whose checks find something, while the device signs another entry at each of
// the first others times the scheduler asks whether it may run: after a view of the vault, before what follows from it.
// It signs and sends one more inside each of the first sent reads of the vault, after each read took the journal.
func testProgramTemplateObservation(t *testing.T, others int, sent int) {
	t.Helper()
	ctx := t.Context()
	world, standing, installed := newTestInstalledTemplate(t)
	records, device := world.records, world.device
	records.clock.Advance(time.Hour)
	listings := &testScheduleListings{RecordStreams: device.tap.RecordStreams}
	listings.between = func(listing int) {
		if sent < listing {
			return
		}
		ref := testRecordAppend(t, world.record, testRecordNote(nil, "sent between"))
		if err := world.record.Land(ctx, []*sidecar.RecordEntryRef{ref}); err != nil {
			t.Error(err)
		}
	}
	device.tap.RecordStreams = listings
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
	if listings.count <= sent {
		t.Fatalf("the run ended after %d reads", listings.count)
	}
	if err := world.record.Reader().Sync(ctx, records.vaultId); err != nil {
		t.Fatal(err)
	}
	entries, _ := world.record.Reader().EntriesOfKinds(records.vaultId, 0, sidecar.RecordKindProgram)
	if !slices.ContainsFunc(entries, func(entry *sidecar.RecordReadEntry) bool { return entry.EntryId == observed }) {
		t.Fatalf("the vault's %d program entries lack what the run found", len(entries))
	}
}

// A person's mark of a finding goes through although other entries of this device land in the vault as it is read and
// written: each of the first nine tries, which read the vault once, meets one. The mark is written once.
func TestProgramTemplateMarkPastEntriesSentBetween(t *testing.T) {
	ctx := t.Context()
	world, standing, installed := newTestInstalledTemplate(t)
	world.records.clock.Advance(time.Hour)
	scheduler := &sidecar.ProgramScheduler{Standing: standing, Clock: world.records.clock, RunnerId: world.device.sidecarId,
		Eligible: func(ctx context.Context, id sidecar.Id) error { return ctx.Err() },
		Decision: func(ctx context.Context, id sidecar.Id) ([]byte, error) { return world.gate.decided[id], ctx.Err() }}
	result, observed, err := sidecar.ObserveProgramTemplateForTest(ctx, scheduler, installed.Schedule)
	if err != nil || result.Outcome != sidecar.ProgramScheduleCompleted {
		t.Fatalf("the run ended %+v: %v", result, err)
	}
	programs := func() int {
		t.Helper()
		if err := world.record.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		if err := world.record.Reader().Sync(ctx, world.records.vaultId); err != nil {
			t.Fatal(err)
		}
		entries, _ := world.record.Reader().EntriesOfKinds(world.records.vaultId, 0, sidecar.RecordKindProgram)
		return len(entries)
	}
	before := programs()
	mark, err := sidecar.MarkProgramTemplateFindingForTest(ctx, standing, installed.Program, observed)
	if err != nil {
		t.Fatal(err)
	}
	const met = 9
	listings := &testScheduleListings{RecordStreams: world.device.tap.RecordStreams}
	listings.between = func(listing int) {
		if met < listing {
			return
		}
		ref := testRecordAppend(t, world.record, testRecordNote(nil, "sent between"))
		if err := world.record.Land(ctx, []*sidecar.RecordEntryRef{ref}); err != nil {
			t.Error(err)
		}
	}
	world.device.tap.RecordStreams = listings
	if err := mark(); err != nil {
		t.Fatalf("the mark ended after %d reads: %v", listings.count, err)
	}
	if listings.count <= met {
		t.Fatalf("the mark ended after %d reads", listings.count)
	}
	if after := programs(); after != before+1 {
		t.Fatalf("the mark left %d program entries after %d", after, before)
	}
}

// A run proves before and after everything it does that it still stands, and each proof looks at the vault several times.
// It reads the vault from the store once, however often a run where nothing changes proves itself. The first proof after
// this device sent an entry stands, and the first one after the person turned the schedule off on their phone refuses.
func TestProgramRunProofReadsTheVaultOnce(t *testing.T) {
	ctx := t.Context()
	world, standing, installed := newTestInstalledTemplate(t)
	clock := world.records.clock
	clock.Advance(time.Hour)
	listings := &testScheduleListings{RecordStreams: world.device.tap.RecordStreams, between: func(int) {}}
	world.device.tap.RecordStreams = listings
	phone := newTestStandingDevice(t, world.records, world.phone)
	phone.record.Bind(world.phone.tap, world.auth)
	if err := phone.record.PrepareDirectWrites(ctx); err != nil {
		t.Fatal(err)
	}
	scheduler := &sidecar.ProgramScheduler{Standing: standing, Clock: clock, RunnerId: world.device.sidecarId,
		Eligible: func(ctx context.Context, id sidecar.Id) error { return ctx.Err() },
		Decision: func(ctx context.Context, id sidecar.Id) ([]byte, error) { return world.gate.decided[id], ctx.Err() }}
	steps := 0
	result, err := sidecar.ProveProgramTemplateForTest(ctx, scheduler, installed.Schedule, func(prove func() error) error {
		for proof := range 5 {
			before := listings.count
			if err := prove(); err != nil {
				t.Errorf("proof %d of a run where nothing changed: %v", proof+1, err)
			}
			if read := listings.count - before; read != 1 {
				t.Errorf("proof %d of a run where nothing changed read the vault from the store %d times, want 1", proof+1, read)
			}
		}
		ref := testRecordAppend(t, world.record, testRecordNote(nil, "between two proofs"))
		if err := world.record.Land(ctx, []*sidecar.RecordEntryRef{ref}); err != nil {
			return err
		}
		if err := prove(); err != nil {
			t.Errorf("the proof after this device sent an entry: %v", err)
		}
		if _, err := sidecar.NewProgramSchedules(phone.standing, clock, nil, nil).Unschedule(ctx, installed.Program); err != nil {
			return err
		}
		if err := phone.record.Flush(ctx); err != nil {
			return err
		}
		if err := prove(); !errors.Is(err, sidecar.ErrProgramScheduleRefused) {
			t.Errorf("the first proof after the person turned the schedule off on their phone: %v", err)
		}
		steps++
		return nil
	})
	if err != nil || steps != 1 {
		t.Fatalf("the run took its steps %d times and ended %+v: %v", steps, result, err)
	}
}

// A proof whose read of the vault was overtaken begins again, and goes by what the vault holds then: a schedule that the
// person turned off meanwhile ends the run at this proof, not one step later.
func TestProgramRunProofThatBeginsAgainSeesTheScheduleTurnedOff(t *testing.T) {
	ctx := t.Context()
	world, standing, installed := newTestInstalledTemplate(t)
	clock := world.records.clock
	clock.Advance(time.Hour)
	phone := newTestStandingDevice(t, world.records, world.phone)
	phone.record.Bind(world.phone.tap, world.auth)
	if err := phone.record.PrepareDirectWrites(ctx); err != nil {
		t.Fatal(err)
	}
	overtaken := func() error { return nil }
	scheduler := &sidecar.ProgramScheduler{Standing: standing, Clock: clock, RunnerId: world.device.sidecarId,
		Eligible: func(ctx context.Context, id sidecar.Id) error { return ctx.Err() },
		Decision: func(ctx context.Context, id sidecar.Id) ([]byte, error) {
			if err := overtaken(); err != nil {
				return nil, err
			}
			return world.gate.decided[id], ctx.Err()
		}}
	steps := 0
	result, err := sidecar.ProveProgramTemplateForTest(ctx, scheduler, installed.Schedule, func(prove func() error) error {
		once := func(meanwhile func() error) func() error {
			return func() error {
				overtaken = func() error { return nil }
				return errors.Join(sidecar.ErrEvsReadStale, meanwhile())
			}
		}
		overtaken = once(func() error { return nil })
		if err := prove(); err != nil {
			t.Errorf("a proof that began again with nothing changed: %v", err)
		}
		ref := testRecordAppend(t, world.record, testRecordNote(nil, "the run's claim goes out with this"))
		if err := world.record.Land(ctx, []*sidecar.RecordEntryRef{ref}); err != nil {
			return err
		}
		overtaken = once(func() error {
			_, err := sidecar.NewProgramSchedules(phone.standing, clock, nil, nil).Unschedule(ctx, installed.Program)
			if err := errors.Join(err, phone.record.Flush(ctx)); err != nil {
				t.Error(err)
			}
			return nil
		})
		if err := prove(); !errors.Is(err, sidecar.ErrProgramScheduleRefused) {
			t.Errorf("a proof that began again after the person turned the schedule off: %v", err)
		}
		steps++
		return nil
	})
	if err != nil || steps != 1 {
		t.Fatalf("the run took its steps %d times and ended %+v: %v", steps, result, err)
	}
}

// The person turns a schedule off on their phone just as a run of it starts on another device, before that device has sent
// its claim. The run ends at its next proof and its end is recorded, and the person's list on the phone opens and says off.
func TestProgramRunEndsWhereItsScheduleWasTurnedOffBeforeItsClaimWasSent(t *testing.T) {
	ctx := t.Context()
	world, standing, installed := newTestInstalledTemplate(t)
	clock := world.records.clock
	clock.Advance(time.Hour)
	phone := newTestStandingDevice(t, world.records, world.phone)
	phone.record.Bind(world.phone.tap, world.auth)
	if err := phone.record.PrepareDirectWrites(ctx); err != nil {
		t.Fatal(err)
	}
	sheet := sidecar.NewProgramSchedules(phone.standing, clock, nil, nil)
	scheduler := &sidecar.ProgramScheduler{Standing: standing, Clock: clock, RunnerId: world.device.sidecarId,
		Eligible: func(ctx context.Context, id sidecar.Id) error { return ctx.Err() },
		Decision: func(ctx context.Context, id sidecar.Id) ([]byte, error) { return world.gate.decided[id], ctx.Err() }}
	steps := 0
	result, err := sidecar.ProveProgramTemplateForTest(ctx, scheduler, installed.Schedule, func(prove func() error) error {
		if _, err := sheet.Unschedule(ctx, installed.Program); err != nil {
			return err
		}
		if err := phone.record.Flush(ctx); err != nil {
			return err
		}
		if err := prove(); !errors.Is(err, sidecar.ErrProgramScheduleRefused) {
			t.Errorf("the proof after the person turned the schedule off beside the claim: %v", err)
		}
		steps++
		return nil
	})
	if err != nil || steps != 1 {
		t.Fatalf("the run took its steps %d times and ended %+v: %v", steps, result, err)
	}
	if err := world.record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := sheet.List(ctx)
	if err != nil || len(rows) != 1 || rows[0].State != sidecar.ProgramStateOff || rows[0].LastOutcome != sidecar.ProgramScheduleCompleted {
		t.Fatalf("the person's list on the phone: %+v, %v", rows, err)
	}
}

// A vault out of reach as a run asks whether it still stands says nothing against the run: its delivery asks again after the
// settings' wait and goes on.
func TestTemplateDeliveryAsksAgainWhetherItsRunStands(t *testing.T) {
	ctx := t.Context()
	world, standing, installed := newTestInstalledTemplate(t)
	clock, streams := world.records.clock, world.device.tap.RecordStreams
	clock.Advance(time.Hour)
	scheduler := &sidecar.ProgramScheduler{Standing: standing, Clock: clock, RunnerId: world.device.sidecarId,
		Eligible: func(ctx context.Context, id sidecar.Id) error { return ctx.Err() },
		Decision: func(ctx context.Context, id sidecar.Id) ([]byte, error) { return world.gate.decided[id], ctx.Err() }}
	away := &testScheduleOvertaken{RecordStreams: streams, err: &sidecar.EvsError{Status: http.StatusServiceUnavailable}, at: 1}
	result, err := sidecar.AskProgramTemplateStandsForTest(ctx, scheduler, installed.Schedule, func() {
		world.device.tap.RecordStreams = away
		back := clock.Now().Add(sidecar.DefaultProgramSettings().ScheduleReadRetryInterval)
		go func() {
			if clock.AwaitDeadline(ctx, back) == nil {
				clock.AdvanceTo(back)
			}
		}()
	}, func() {})
	if err != nil || result.Outcome != sidecar.ProgramScheduleCompleted || away.count < 2 {
		t.Fatalf("a vault away for one read of %d ended the run: %+v, %v", away.count, result, err)
	}
}

// Whether a run still stands is one answer, from one read of the vault, however many looks it takes. An entry that this
// device signs and sends as that read is under way shows as a gap in its own chain, and has the vault read once more.
func TestTemplateRunStandsByOneRead(t *testing.T) {
	testTemplateRunStands(t, 0, 1)
	testTemplateRunStands(t, 1, 2)
}

// Asks once whether a run stands, with an entry sent within each of the first sent of the reads it takes.
func testTemplateRunStands(t *testing.T, sent int, reads int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	world, standing, installed := newTestInstalledTemplate(t)
	world.records.clock.Advance(time.Hour)
	scheduler := &sidecar.ProgramScheduler{Standing: standing, Clock: world.records.clock, RunnerId: world.device.sidecarId,
		Eligible: func(ctx context.Context, id sidecar.Id) error { return ctx.Err() },
		Decision: func(ctx context.Context, id sidecar.Id) ([]byte, error) { return world.gate.decided[id], ctx.Err() }}
	streams := world.device.tap.RecordStreams
	listings := &testScheduleListings{RecordStreams: streams}
	listings.between = func(listing int) {
		if sent < listing {
			return
		}
		ref := testRecordAppend(t, world.record, testRecordNote(nil, "sent between"))
		if err := world.record.Land(ctx, []*sidecar.RecordEntryRef{ref}); err != nil {
			t.Error(err)
		}
	}
	asked := 0
	result, err := sidecar.AskProgramTemplateStandsForTest(ctx, scheduler, installed.Schedule, func() { world.device.tap.RecordStreams = listings },
		func() { asked, world.device.tap.RecordStreams = listings.count, streams })
	if err != nil || result.Outcome != sidecar.ProgramScheduleCompleted {
		t.Fatalf("with %d entries sent between: the run ended %+v: %v", sent, result, err)
	}
	if asked != reads {
		t.Fatalf("with %d entries sent between: the run's standing took %d reads of the vault, not %d", sent, asked, reads)
	}
}

// A template installed on the hour's schedule by a member with a second device, its entries in the vault.
func newTestInstalledTemplate(t *testing.T) (*testStandingWorld, *sidecar.ProgramStanding, *sidecar.ProgramTemplateResult) {
	t.Helper()
	ctx := t.Context()
	records := newTestRecordWorld(t)
	device, phone := records.device(true), records.device(true)
	signed := sidecar.NewProgramFinishWorldForTest(t, records.memberId, records.vaultId, device.sidecarId, phone.sidecarId, device.key, phone.key, records.clock)
	world := &testStandingWorld{t: t, records: records, device: device, gate: &testStandingGate{approvalId: sidecar.NewId(), approved: true},
		settings: sidecar.DefaultProgramStandingSettings(), log: &testStandingSupportLog{}, phone: phone, auth: signed.Auth}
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
	// the signed request and its approval are in the vault before the schedule they make active
	world.gate.using = func() {
		for _, draft := range signed.ScheduleApproval(t, world.gate.approvalId, world.gate.decided[world.gate.approvalId]) {
			testRecordAppend(t, world.record, draft)
		}
	}
	installed, err := standing.InstallTemplate(ctx, request, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := world.record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	return world, standing, installed
}
