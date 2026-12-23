//go:build !ios_extension && !sidecar_http && !js

// What a device that went away in the middle of a change to an import left, and what its next look does with it (§43.7,
// §43.16).
package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Writes one of the vault's files whole.
func (self *importRoomsTestWorld) keepsInVault(path string) {
	self.vault.stateLock.Lock()
	defer self.vault.stateLock.Unlock()
	self.vault.files[self.claim.vaultId.String()+" "+path] = []byte("kept")
}

// The record of the world's room as its rooms hold it.
func (self *importRoomsTestWorld) kept() *programImportRoomRecord {
	self.t.Helper()
	records, err := self.rooms.importRooms()
	if err != nil || len(records) != 1 || records[0].EnclaveId != self.target.EnclaveId {
		self.t.Fatal(records, err)
	}
	return records[0]
}

// A setup cut off at any of its steps stops its enclave and leaves nothing in the vault, whoever ends it: its own
// rollback, that rollback's failure and a later look, or the look of a device that went away.
func TestProgramImportRecoversCutOffSetup(t *testing.T) {
	refused := errors.New("the broker did not answer")
	for name, cut := range map[string]func(world *importRoomsTestWorld, record *programImportRoomRecord){
		"before anything ran": func(world *importRoomsTestWorld, record *programImportRoomRecord) {},
		"as its snapshot was written": func(world *importRoomsTestWorld, record *programImportRoomRecord) {
			record.Snapshot = ProgramSha256{7}.String()
			world.keepsInVault(programImportPackPath(record.EnclaveId))
		},
		"as it was ended": func(world *importRoomsTestWorld, record *programImportRoomRecord) {
			record.Snapshot, record.Phase = ProgramSha256{7}.String(), "rollback"
			world.keepsInVault(programImportPackPath(record.EnclaveId))
			world.keepsInVault(programImportSnapshotPath(record.EnclaveId))
		},
	} {
		world := newImportRoomsTestWorld(t)
		world.reserve()
		record := world.kept()
		cut(world, record)
		if err := world.rooms.save(record); err != nil {
			t.Fatal(name, err)
		}
		if left := world.kept().left(nil); left != programImportLeftSetup {
			t.Fatal(name, left)
		}
		// the broker cannot be reached: nothing is erased from under a machine that runs, and the next look tries again
		stops := world.rooms.args.stop
		world.rooms.args.stop = func(context.Context, Id) error { return refused }
		files := len(world.vault.files)
		if err := world.rooms.importAbandon(world.ctx, record.EnclaveId); !errors.Is(err, refused) || len(world.vault.files) != files {
			t.Fatal(name, err, len(world.vault.files))
		}
		if left := world.kept().left(nil); left != programImportLeftSetup {
			t.Fatal(name, "forgot a machine that may run", left)
		}
		world.rooms.args.stop = stops
		if err := world.rooms.importAbandon(world.ctx, record.EnclaveId); err != nil || world.stopped != 1 || len(world.vault.files) != 0 {
			t.Fatal(name, err, world.stopped, len(world.vault.files))
		}
		if ended := world.kept(); ended.Phase != "failed" || ended.left(nil) != programImportLeftNothing {
			t.Fatal(name, ended.Phase)
		}
		if err := world.rooms.importAbandon(world.ctx, record.EnclaveId); !errors.Is(err, ErrProgramImportChanged) || world.stopped != 1 {
			t.Fatal(name, "ended twice", err, world.stopped)
		}
	}
}

// A Get's own rollback that fails is not forgotten: its record says what is still to do before the first effect.
func TestProgramImportRollbackIsKept(t *testing.T) {
	refused := errors.New("the broker did not answer")
	world := newImportRoomsTestWorld(t)
	lease := world.reserve()
	stops := world.rooms.args.stop
	world.rooms.args.stop = func(context.Context, Id) error {
		if phase := world.kept().Phase; phase != "rollback" {
			t.Errorf("the stop was asked for in the phase %q", phase)
		}
		return refused
	}
	if err := lease.rollback(world.ctx); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	world.rooms.args.stop = stops
	if err := world.rooms.importAbandon(world.ctx, world.target.EnclaveId); err != nil || world.stopped != 1 {
		t.Fatal(err, world.stopped)
	}
}

// An installed import's snapshot is never erased as a setup's that was cut off, and the local file of one on its way to
// the vault does not outlast its setup.
func TestProgramImportRecoveryKeepsInstalled(t *testing.T) {
	world := newImportRoomsTestWorld(t)
	snapshot, _ := world.get()
	files := len(world.vault.files)
	if err := world.rooms.importAbandon(world.ctx, world.target.EnclaveId); !errors.Is(err, ErrProgramImportChanged) || len(world.vault.files) != files || world.stopped != 0 {
		t.Fatal(err, len(world.vault.files), world.stopped)
	}
	store, err := world.rooms.records()
	if err != nil {
		t.Fatal(err)
	}
	held, err := store.Create(world.target.EnclaveId.String() + programImportHeldSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(held.Commit(), held.Close(), world.rooms.importSweep()); err != nil {
		t.Fatal(err)
	}
	// a record that does not read holds back no other
	unreadable := NewId().String()
	damaged, err := store.Create(unreadable)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(damaged.Commit(), damaged.Close()); err != nil {
		t.Fatal(err)
	}
	if records, err := world.rooms.importRooms(); !errors.Is(err, ErrSidecarStoreFailed) || len(records) != 1 || records[0].EnclaveId != world.target.EnclaveId {
		t.Fatal(records, err)
	}
	if err := store.Remove(unreadable); err != nil {
		t.Fatal(err)
	}
	entries, err := store.List("")
	if err != nil || len(entries) != 1 || entries[0].Name != world.target.EnclaveId.String() {
		t.Fatal(entries, err)
	}
	if record := world.kept(); record.Phase != "ready" || record.Snapshot != snapshot.String() {
		t.Fatal(record.Phase, record.Snapshot)
	}
}

// Only what no signed record explains is left to do, and a signed record this device can use explains its room.
func TestProgramImportLeftovers(t *testing.T) {
	installed, signed := &ProgramImportProgress{installedEntryId: NewId()}, &ProgramImportProgress{Phase: "unavailable"}
	for _, c := range []struct {
		phase string
		row   *ProgramImportProgress
		left  programImportLeft
	}{
		{phase: "", row: nil, left: programImportLeftSetup},
		{phase: "rollback", row: nil, left: programImportLeftSetup},
		{phase: "ready", row: nil, left: programImportLeftUnnamed},
		{phase: "failed", row: nil, left: programImportLeftNothing},
		{phase: "erased", row: nil, left: programImportLeftNothing},
		{phase: "ready", row: installed, left: programImportLeftNothing},
		{phase: "ready", row: signed, left: programImportLeftReceipt},
		{phase: "erased", row: signed, left: programImportLeftReceipt},
		{phase: "", row: signed, left: programImportLeftNothing},
		{phase: "rollback", row: installed, left: programImportLeftNothing},
	} {
		if left := (&programImportRoomRecord{Phase: c.phase}).left(c.row); left != c.left {
			t.Errorf("a room %q, its import signed %t: %d, want %d", c.phase, c.row != nil, left, c.left)
		}
	}
}

// The enclave of a setup that was cut off ends wherever its launch was, once, and one that ended or never came so far as
// its settings needs nothing.
func TestProgramImportStopsCutOffRoom(t *testing.T) {
	for name, c := range map[string]struct {
		step     int
		state    protocol.EnclaveState
		status   EnclaveRemovalStatus
		finishes bool
		stops    int
		err      error
	}{
		"it runs":                    {step: EnclaveStepRunning, state: protocol.EnclaveState_ENCLAVE_STATE_RUNNING, stops: 1},
		"it stopped":                 {step: EnclaveStepRunning, state: protocol.EnclaveState_ENCLAVE_STATE_STOPPED},
		"it comes up":                {step: EnclaveStepRunning, state: protocol.EnclaveState_ENCLAVE_STATE_JOINING, err: ErrProgramImportUnavailable},
		"nobody knows its state":     {step: EnclaveStepRunning, err: ErrProgramImportUnavailable},
		"it still starts":            {step: EnclaveStepCreate, status: EnclaveRemovalStatus{Known: true, Starting: true}, stops: 1},
		"its start ended":            {step: EnclaveStepCreate, status: EnclaveRemovalStatus{Known: true}},
		"another provider's":         {step: EnclaveStepCreate, err: ErrProgramImportUnavailable},
		"it came up without a word":  {step: EnclaveStepJoined, state: protocol.EnclaveState_ENCLAVE_STATE_RUNNING, finishes: true, stops: 1},
		"it was admitted and starts": {step: EnclaveStepAdmitted, status: EnclaveRemovalStatus{Known: true, Starting: true}, stops: 1},
	} {
		func() {
			defer nameTestCase(t, name)()
			world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
			world.facts.View.State = c.state
			store, ctx := world.keeper.Store, t.Context()
			moveTo := func(step int) {
				t.Helper()
				read, err := store.Read(ctx, world.enclaveId)
				if err != nil {
					t.Fatal(err)
				}
				last := read.File.Incarnations[len(read.File.Incarnations)-1]
				last.Step = step
				if step < EnclaveStepAdmitted {
					last.SidecarId = nil
				}
				if _, err := store.Write(ctx, read, read.File); err != nil {
					t.Fatal(err)
				}
			}
			if c.step != EnclaveStepRunning {
				moveTo(c.step)
			}
			stops := 0
			lifecycle := &EnclaveLifecycle{
				Store: store, Keeper: world.keeper,
				RecordStop: func(context.Context, EnclaveLifecycleTarget, EnclaveStopRecord) error { return nil },
				RequestStop: func(ctx context.Context, target EnclaveLifecycleTarget) error {
					if target.EnclaveId != world.enclaveId {
						t.Errorf("stopped %+v", target)
					}
					stops++
					return nil
				},
				Status: func(context.Context, EnclaveLifecycleTarget) (EnclaveRemovalStatus, error) { return c.status, nil },
			}
			if c.finishes {
				lifecycle.finish = func(context.Context, Id) error { moveTo(EnclaveStepRunning); return nil }
			}
			if err := stopImportRoom(ctx, lifecycle, world.enclaveId); !errors.Is(err, c.err) || (err == nil) != (c.err == nil) || stops != c.stops {
				t.Fatal(err, stops)
			}
			if err := stopImportRoom(ctx, lifecycle, NewId()); err != nil || stops != c.stops {
				t.Fatal("an enclave without settings", err, stops)
			}
		}()
	}
}

// A receipt that a device never came to write is made from its room's own record, for exactly the import it set up; one
// that is there is never written over, and one whose removal began never comes back.
func TestProgramImportReceiptRecovered(t *testing.T) {
	store, device, scope, v := testImportReceipt(t)
	enclaveId, agentId, seal := NewId(), NewId(), ProgramSha256{5}
	v.Program.Import.Enclave, v.Program.Import.Snapshot = enclaveId.String(), ProgramSha256{9}.String()
	reference := v.Program.Import
	open := func() *programImportReceipt {
		t.Helper()
		receipt, err := importReceiptFor(store, testNetworkId, device, scope, v)
		if err != nil {
			t.Fatal(err)
		}
		return receipt
	}
	record := programImportRoomRecord{EnclaveId: enclaveId, BillingAgentId: agentId, Name: reference.Name, Phase: "ready", Snapshot: reference.Snapshot, Seal: seal.String()}
	for name, change := range map[string]func(record *programImportRoomRecord){
		"another enclave":  func(record *programImportRoomRecord) { record.EnclaveId = NewId() },
		"another name":     func(record *programImportRoomRecord) { record.Name = "other" },
		"another snapshot": func(record *programImportRoomRecord) { record.Snapshot = ProgramSha256{1}.String() },
		"an erased room":   func(record *programImportRoomRecord) { record.Phase = "erased" },
		"no seal":          func(record *programImportRoomRecord) { record.Seal = "" },
	} {
		other := record
		change(&other)
		if err := open().rewrite(&other, reference); !errors.Is(err, ErrProgramImportChanged) {
			t.Fatal(name, err)
		}
	}
	if err := open().rewrite(&record, reference); err != nil {
		t.Fatal(err)
	}
	if got, agent, err := open().recover(); err != nil || got != seal || agent != agentId {
		t.Fatal(got, agent, err)
	}
	other := record
	other.BillingAgentId = NewId()
	if err := open().rewrite(&other, reference); err != nil {
		t.Fatal(err)
	}
	if _, agent, err := open().recover(); err != nil || agent != agentId {
		t.Fatal("a kept receipt was written over", agent, err)
	}

	// a removal is known by its own marker alone
	if removed, err := open().removal(reference); err != nil || removed != nil {
		t.Fatal(removed, err)
	}
	want := reference.removal()
	mark, err := want.reviewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := open().add(open().key+".removed", mark[:]); err != nil {
		t.Fatal(err)
	}
	removed, err := open().removal(reference)
	if err != nil || !removed.Removed || removed.Enclave != "" || removed.Snapshot != "" || !validImportTransition(reference, removed) || !proto.Equal(removed.Fields, reference.Fields) {
		t.Fatal(removed, err)
	}
	v.EntryId = NewId()
	if err := open().add(open().key+".removed", make([]byte, len(mark))); err != nil {
		t.Fatal(err)
	}
	if _, err := open().removal(reference); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal("a marker of something else", err)
	}
	if err := open().rewrite(&record, reference); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal("a removal under way was forgotten", err)
	}
}

// Only an enclave whose settings its removal erased was removed. One this device never saw was not, for all it knows.
func TestProgramImportEnclaveRemoved(t *testing.T) {
	world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
	lifecycle := &EnclaveLifecycle{Store: world.keeper.Store, Keeper: world.keeper}
	for name, enclaveId := range map[string]Id{"one that is there": world.enclaveId, "one it never saw": NewId()} {
		if gone, err := importEnclaveRemoved(t.Context(), lifecycle, enclaveId); err != nil || gone {
			t.Fatal(name, gone, err)
		}
	}
}

// The page of a failed setup says that its enclave may still run exactly where it could not be ended.
func TestProgramImportSetupSaysEnclaveRuns(t *testing.T) {
	owner := newImportSetupFixture(t).owner
	program, _ := testProgramImportDefinition(t)
	for name, runs := range map[string]bool{"runs-on": true, "ended": false} {
		setup, track, state := program.Import.clone(), &programImportSetupTrack{}, &ProgramImportProgress{}
		setup.Name, setup.Enclave, setup.Snapshot = name, "", ""
		if runs {
			state.rollback = func(context.Context) error { return errors.New("the broker did not answer") }
		}
		ended := owner.followImportSetup(setup, ProgramImportOffer{}, track, false)
		track.enter("fetch")
		ended(t.Context(), state, ErrProgramImportChanged)
		views, err := owner.setupViews(name)
		if err != nil || len(views) != 1 || views[0].phase != "failed" {
			t.Fatal(name, views, err)
		}
		if says := slices.ContainsFunc(views[0].log, func(line ProgramImportLogLine) bool {
			return line.Phase == "fetch" && strings.HasPrefix(line.Text, "Its enclave could not be ended yet and may still run.")
		}); says != runs {
			t.Fatal(name, views[0].log)
		}
	}
}

// The page of a setup whose device went away in the middle of it says so, with Retry, and stops saying so for good once
// what it installed is known.
func TestProgramImportSetupCutOff(t *testing.T) {
	owner := newImportSetupFixture(t).owner
	program, _ := testProgramImportDefinition(t)
	reference := program.Import.clone()
	reference.Enclave, reference.Snapshot = "", ""
	begin := func(name string) {
		t.Helper()
		setup, track := reference.clone(), &programImportSetupTrack{}
		setup.Name = name
		owner.followImportSetup(setup, ProgramImportOffer{}, track, false)
		track.enter("fetch")
		track.note("Fetched it.")
		track.enter("setup")
	}
	begin("cut-off")
	begin("installed")
	if views, err := owner.setupViews("cut-off"); err != nil || len(views) != 1 || views[0].phase != "setup" {
		t.Fatal(views, err)
	}
	if err := owner.settleSetups(nil); err != nil {
		t.Fatal(err)
	}
	if views, err := owner.setupViews("cut-off"); err != nil || len(views) != 1 || views[0].phase != "setup" {
		t.Fatal("a setup under way was ended", views, err)
	}
	// the same device, started again
	owner.live = &programImportLiveRegistry{programIdControls: map[Id]*programImportControl{}}
	views, err := owner.setupViews("cut-off")
	if err != nil || len(views) != 1 || views[0].phase != "failed" || views[0].failure != "setup" || views[0].reason != "This device ended it." ||
		!slices.Equal(views[0].log, []ProgramImportLogLine{{Phase: "fetch", Text: "Fetched it."}}) {
		t.Fatal(views, err)
	}
	if row, err := views[0].row(); err != nil || len(row.Live.Actions) != 1 || row.Live.Actions[0].Action != "retry" {
		t.Fatal(row, err)
	}
	done := reference.clone()
	done.Name, done.Enclave, done.Snapshot = "installed", NewId().String(), ProgramSha256{3}.String()
	if err := owner.settleSetups([]*ProgramImportProgress{{Reference: done, installedEntryId: NewId()}}); err != nil {
		t.Fatal(err)
	}
	if open, err := owner.openSetups(); err != nil || len(open) != 0 {
		t.Fatal(open, err)
	}
	if views, err := owner.setupViews("installed"); err != nil || len(views) != 0 {
		t.Fatal("an installed import has a failed setup's page", views, err)
	}
	if log, _ := owner.installedSetup(t.Context(), done); len(log) != 1 {
		t.Fatal(log)
	}
	if views, err := owner.setupViews("cut-off"); err != nil || len(views) != 1 || views[0].failure != "setup" {
		t.Fatal(views, err)
	}
}
