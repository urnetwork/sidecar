//go:build !ios_extension && !sidecar_http && !js

// A page that an import moved under, on a device where one read of it takes longer than the time such a page is read
// again in, and the page an act answers with once it is done (§43.13).
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A clock that moves only as its test's looks take time. Its waits end at once and are written down.
type importLookClock struct {
	importPauseClock
	took time.Duration
}

// The time the looks took so far.
func (self *importLookClock) Now() time.Time {
	return self.importPauseClock.Now().Add(self.took)
}

// An import whose Get is at its last step while its page is read: from one look on this device answers its enclave, which
// says so under a revision of its own.
type importLinkingFixture struct {
	*importLiveFixture
	clock *importLookClock
	// How long each look takes, and how many were made.
	look  time.Duration
	looks int
	// Whether this device answers the enclave at that look, counted from 1.
	linked   func(look int) bool
	unlinked Id
}

// The clock the looks move.
func (self *importLinkingFixture) importClock() Clock {
	return self.clock
}

// One look, in the words of the enclave's own observation.
func (self *importLinkingFixture) importState(ctx context.Context, entry Id) (*programImportState, error) {
	self.looks++
	self.clock.took += self.look
	state, err := self.importLiveFixture.importState(ctx, entry)
	observed := &programImportObservation{bound: self.linked(self.looks)}
	state.report, state.unlinked = observed.report(), !observed.bound
	if !observed.bound {
		state.binding.Revision = self.unlinked
	}
	return state, err
}

// IMP-1. The page a phone reads beside its Get's last step finds, at its second look, that the device answers the enclave
// now. One read took longer than the whole time a page is read again in, so it was never read again and its person got
// the refusal, though the import stood still from then on. It is read again whole, and one that never stands still is
// still refused, after a bounded number of reads.
func TestProgramPackReadAgainAfterASlowRead(t *testing.T) {
	const changed = "The import changed while its page was read (this device answers its enclave: false, then this device answers its enclave: true). Read it again."
	defaults := DefaultProgramSettings()
	after := func(first int) func(int) bool { return func(look int) bool { return first <= look } }
	for name, test := range map[string]struct {
		look   time.Duration
		linked func(int) bool
		looks  int
		reads  bool
	}{
		"linked before the read":    {look: defaults.ImportReadRetryWindow, linked: after(1), looks: 2, reads: true},
		"linked under a quick read": {look: time.Millisecond, linked: after(2), looks: 4, reads: true},
		"linked under a slow read":  {look: defaults.ImportReadRetryWindow, linked: after(2), looks: 4, reads: true},
		"linked under a later read": {look: defaults.ImportReadRetryWindow / 4, linked: func(look int) bool { return look == 2 || 4 <= look }, looks: 6, reads: true},
		"never still, quick reads":  {look: time.Millisecond, linked: func(look int) bool { return look%2 == 0 }, looks: 2 * defaults.ImportReadTryMaxCount},
		"never still, slow reads":   {look: defaults.ImportReadRetryWindow, linked: func(look int) bool { return look%2 == 0 }, looks: 4},
		"never still, longer reads": {look: defaults.ImportReadRetryWindow / 4, linked: func(look int) bool { return look%2 == 0 }, looks: 6},
	} {
		settings, live := testImportLive(t, nil)
		host := &importLinkingFixture{importLiveFixture: live, clock: &importLookClock{}, look: test.look, linked: test.linked, unlinked: NewId()}
		settings.ImportHost = host
		rows, err := settings.InstalledPacks(t.Context(), live.saved[0].Reference.Name)
		if host.looks != test.looks || len(host.clock.pauses) != test.looks/2-1 {
			t.Errorf("%s: %d looks and the pauses %v", name, host.looks, host.clock.pauses)
		}
		if test.reads && (err != nil || len(rows) != 1 || rows[0].Phase != "ready" || !rows[0].Live.Talk) {
			t.Errorf("%s: %+v, %v", name, rows, err)
		}
		if !test.reads && (!errors.Is(err, ErrProgramImportChanged) || err.Error() != changed || rows != nil) {
			t.Errorf("%s: %+v, %v", name, rows, err)
		}
	}
}

// An import that moves under the first reads after an act on it, and under none before.
type importActedFixture struct {
	*importMovingFixture
	left int
}

// The state, which starts to move once the act is done.
func (self *importActedFixture) importState(ctx context.Context, entry Id) (*programImportState, error) {
	if 0 < self.applied {
		self.moves, self.left = self.moves+self.left, 0
	}
	return self.importMovingFixture.importState(ctx, entry)
}

// The page an act answers with is read again where the import moved under it: the act is done, once, and a refusal would
// say that it failed. One that never stands still is refused, after as many reads as a page's.
func TestProgramPackActAnswersAMovedImport(t *testing.T) {
	for action, phase := range map[string]string{"stop": "stopped", "retry": "waking"} {
		for _, moves := range []int{0, 1, 2, 99} {
			settings, live := testImportLive(t, nil)
			if action == "retry" {
				live.active.binding.Phase, live.active.failure, live.active.canRetry = "failed", "start", true
			}
			request := testImportAction(t, settings, action)
			host := &importActedFixture{importMovingFixture: &importMovingFixture{importLiveFixture: live}, left: moves}
			settings.ImportHost, settings.ImportReadRetryWait = host, 0
			result, err := settings.ControlPack(t.Context(), request, true)
			if live.applied != 1 {
				t.Fatalf("%s: done %d times", action, live.applied)
			}
			if moves < settings.ImportReadTryMaxCount && (err != nil || result.Phase != phase) {
				t.Errorf("%s, which moved the import %d times under its answer: %+v, %v", action, moves, result, err)
			}
			if settings.ImportReadTryMaxCount <= moves && (!errors.Is(err, ErrProgramImportChanged) || result != nil) {
				t.Errorf("%s of an import that never stands still: %+v, %v", action, result, err)
			}
		}
	}
}

// A Start past the plan's enclaves offers the idle import to stop also where that one, or the one to start, moved under the
// read of its page: the refusal alone would leave the person to find out which to stop. One that never stands still is not
// offered.
func TestProgramPackStopFirstReadsAMovedImport(t *testing.T) {
	limit := &EnclaveLimitError{Reason: EnclaveLimitReasonEnclaves}
	for _, moves := range []int{0, 1, 2, 99} {
		settings, live := testImportLive(t, nil)
		name, stop := live.saved[0].Reference.Name, testImportAction(t, settings, "stop")
		settings.ImportHost, settings.ImportReadRetryWait = &importMovingFixture{importLiveFixture: live, moves: moves}, 0
		offer, err := settings.stopFirst(t.Context(), name, name, limit)
		if moves < settings.ImportReadTryMaxCount && (err != nil || offer.Live.StopFirst == nil ||
			*offer.Live.StopFirst != (ProgramImportStopFirst{Input: name, Review: stop.Review}) || offer.Live.Log != limit.Error()) {
			t.Errorf("moved %d times under its read: %+v, %v", moves, offer, err)
		}
		if settings.ImportReadTryMaxCount <= moves && (offer != nil || err != error(limit)) {
			t.Errorf("an import that never stands still: %+v, %v", offer, err)
		}
	}
}

// The personal service of a device whose Get leaves an import with a live page, which moves under its first read.
type importAnswerFixture struct {
	*importSetupFixture
	settings *ProgramSettings
	version  *ProgramVersion
	live     *importMovingFixture
	installs int
}

// The one import there is, none before its Get.
func (self *importAnswerFixture) DefinitionSnapshot(ctx context.Context) (*ProgramDefinitionSnapshot, error) {
	view := &ProgramDefinitionSnapshot{}
	if self.version != nil {
		version := *self.version
		view.Versions = []*ProgramVersion{&version}
	}
	return view, nil
}

// Names an enclave of its own for each Get that follows an installed import, as the broker does.
func (self *importAnswerFixture) EnclaveOffer(ctx context.Context, size string) (*protocol.CanonicalAction, error) {
	action, err := self.importSetupFixture.EnclaveOffer(ctx, size)
	if err != nil {
		return nil, err
	}
	action.Enclave.EnclaveId = bytes.Clone(action.Enclave.EnclaveId)
	action.Enclave.EnclaveId[0] ^= byte(self.installs)
	return action, nil
}

// Signs the import that state installed, whose page moves under its next read.
func (self *importAnswerFixture) saveNewImport(ctx context.Context, state *ProgramImportProgress) error {
	program, err := state.definition(state.programId, self.settings)
	if err != nil {
		return err
	}
	self.version = &ProgramVersion{Program: program, EntryId: NewId(), Source: RecordSourceApprover}
	_, live := testImportLive(self.t, self.version)
	live.active.binding.Seal = state.Seal
	self.live = &importMovingFixture{importLiveFixture: live, moves: 1}
	self.installs++
	return nil
}

// Signs its replacement the same way.
func (self *importAnswerFixture) replaceImport(ctx context.Context, previous *ProgramVersion, state *ProgramImportProgress) error {
	return self.saveNewImport(ctx, state)
}

// Nothing of the installed source is compared by a setup at the same commit.
func (self *importAnswerFixture) InstalledSource(ctx context.Context, enclave string, snapshot string, limit int64) ([]byte, error) {
	return testImportArchive(self.t, self.files, "checkout/"), nil
}

// The same commit has none of its own.
func (self *importAnswerFixture) ImportCommits(ctx context.Context, source, previous, next string) ([]ProgramImportCommit, error) {
	return nil, nil
}

// Puts what install made in the place of the one import.
func (self *importAnswerFixture) ReplaceImport(ctx context.Context, previous *ProgramImportReference, install func() (*ProgramImportProgress, error)) error {
	state, err := install()
	if err != nil {
		return err
	}
	self.saved = []*ProgramImportProgress{state}
	return nil
}

// See programImportLiveHost: the installed import's, whose acts this fixture is not asked for.
func (self *importAnswerFixture) importClock() Clock { return importLiveClock{} }
func (self *importAnswerFixture) importState(ctx context.Context, entry Id) (*programImportState, error) {
	return self.live.importState(ctx, entry)
}
func (self *importAnswerFixture) ImportCharges(ctx context.Context, id Id, snapshot ProgramSha256) (*ProgramImportCharges, error) {
	return self.live.ImportCharges(ctx, id, snapshot)
}
func (self *importAnswerFixture) stopImport(ctx context.Context, b programImportBinding) error {
	return ErrProgramImportChanged
}
func (self *importAnswerFixture) retryImport(ctx context.Context, b programImportBinding) error {
	return ErrProgramImportChanged
}
func (self *importAnswerFixture) confirmImportPull(ctx context.Context, b programImportBinding, proposal programPullProposal) error {
	return ErrProgramImportChanged
}

// A Retry of a failed setup, and Set up again, each spend an approval and install the import. Their answer is the page of
// what they installed, also where it moves under the first read of it.
func TestProgramPackSetupAnswersAMovedImport(t *testing.T) {
	ctx := t.Context()
	settings := DefaultProgramSettings()
	settings.ImportReadRetryWait = 0
	host := &importAnswerFixture{importSetupFixture: newImportSetupFixture(t), settings: settings}
	settings.ImportHost, settings.importStore = host, host
	review, err := settings.DetectPack(ctx, &ProgramPackRequest{Input: "fixtures/folding", Options: ProgramImportOptions{Harness: "claude",
		SetupHosts: []string{"registry.example"}, Items: map[string]bool{"setup": true}}})
	if err != nil {
		t.Fatal(err)
	}
	host.fails = ErrHarnessWaitDeadline
	if _, err := settings.GetPack(ctx, review.Reference, review.Offer, true); !errors.Is(err, ErrHarnessWaitDeadline) || host.installs != 0 {
		t.Fatal(err)
	}
	host.fails = nil
	act := func(action string) {
		t.Helper()
		rows, err := settings.ShownPacks(ctx, review.Reference.Name)
		if err != nil || len(rows) != 1 || rows[0].Live == nil {
			t.Fatalf("the page before %s: %+v, %v", action, rows, err)
		}
		at := slices.IndexFunc(rows[0].Live.Actions, func(offered ProgramImportAction) bool { return offered.Action == action })
		if at < 0 {
			t.Fatalf("the page offers no %s: %+v", action, rows[0].Live)
		}
		installs := host.installs
		result, err := settings.ControlPack(ctx, &ProgramPackControl{Input: review.Reference.Name, Action: action, Review: rows[0].Live.Actions[at].Review}, true)
		if host.installs != installs+1 {
			t.Fatalf("%s installed the import %d times: %v", action, host.installs-installs, err)
		}
		if err != nil || result.Phase != "ready" || result.Reference.Enclave != host.version.Program.Import.Enclave || host.live.moves != 0 {
			t.Errorf("%s answers %+v, %v", action, result, err)
		}
	}
	act("retry")
	active := &host.live.active
	active.binding.Phase, active.failure, active.canStop, active.canRetry, active.canWake = "failed", "snapshot", false, true, true
	act("setup")
}

// An import whose looks say which of them went by the record their page began with.
type importPageFixture struct {
	*importLiveFixture
	looks []bool
	// This device's files are newer than the record a page begins with, so only a look that asks the store sees the import.
	newer bool
}

// The state, and whether the look at it was a page's.
func (self *importPageFixture) importState(ctx context.Context, entry Id) (*programImportState, error) {
	page := recordSyncOnceOf(ctx).stands()
	self.looks = append(self.looks, page)
	if page && self.newer {
		return nil, ErrProgramImportUnavailable
	}
	return self.importLiveFixture.importState(ctx, entry)
}

// A person's imports, one of which another device replaces under a page's looks: the first look past them finds it.
type importReplacedStore struct {
	*importControlStore
	replaced func()
}

// The imports as they are now.
func (self *importReplacedStore) DefinitionSnapshot(ctx context.Context) (*ProgramDefinitionSnapshot, error) {
	if self.replaced != nil && !recordSyncOnceOf(ctx).stands() {
		self.replaced()
		self.replaced = nil
	}
	return self.importControlStore.DefinitionSnapshot(ctx)
}

// Every look a page of imports takes goes by the record as its read began, and the store is asked once more at the end
// (§43.13). An act's own looks each ask the store, and only the page it answers with goes by one.
func TestProgramPackPageGoesByOneRecord(t *testing.T) {
	settings, live := testImportLive(t, nil)
	name := live.saved[0].Reference.Name
	host := &importPageFixture{importLiveFixture: live}
	settings.ImportHost = host
	reads := func(what string, rereads int, looks ...bool) {
		t.Helper()
		host.looks = nil
		again := 0
		settings.importReread = func(error) { again++ }
		rows, err := settings.InstalledPacks(t.Context(), name)
		if err != nil || len(rows) != 1 || rows[0].Phase != "ready" || again != rereads || !slices.Equal(host.looks, looks) {
			t.Errorf("%s: %+v, %v, after %d reads again and the looks %v", what, rows, err, again, host.looks)
		}
	}
	reads("a page", 0, true, true)
	host.newer = true
	reads("a page whose device's files are newer", 0, true, false, false)
	host.newer = false

	store := settings.importStore.(*importControlStore)
	settings.importStore = &importReplacedStore{importControlStore: store, replaced: func() {
		store.current.EntryId = NewId()
		live.active.binding.EntryId = store.current.EntryId
	}}
	reads("a page whose import another device replaced", 1, true, true, true, true)

	request := testImportAction(t, settings, "stop")
	host.looks = nil
	if page, err := settings.ControlPack(t.Context(), request, true); err != nil || page.Phase != "stopped" || live.applied != 1 {
		t.Fatalf("a stop: %+v, %v", page, err)
	}
	if len(host.looks) < 4 || host.looks[0] || host.looks[1] || slices.Contains(host.looks[len(host.looks)-2:], false) {
		t.Errorf("a stop's looks went by a page's record: %v", host.looks)
	}
}
