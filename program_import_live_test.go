//go:build !ios_extension && !sidecar_http && !js

// A member vault and its independent synthetic host. No account, remote
// Git target or enclave is contacted by these private control tests.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

type importLiveFixture struct {
	*importRunnerFixture
	active  programImportState
	bill    ProgramImportCharges
	applied int
	reject  bool
	// How many reads of a stopped import find its machine still stopping, before it has stopped.
	stopping int
	// How many reads find that the import moved under them.
	moving int
}

type importLiveClock struct{ RealClock }

func (importLiveClock) Now() time.Time             { return time.Unix(1, 0) }
func (self *importLiveFixture) importClock() Clock { return importLiveClock{} }
func (self *importLiveFixture) ImportCharges(ctx context.Context, id Id, d ProgramSha256) (*ProgramImportCharges, error) {
	return &self.bill, ctx.Err()
}
func (self *importLiveFixture) importState(ctx context.Context, entry Id) (*programImportState, error) {
	if 0 < self.moving {
		self.moving--
		return nil, importMoved("its enclave's state", nil)
	}
	state := self.active
	if self.applied != 0 && 0 < self.stopping {
		state.binding.Phase = "stopping"
		if self.stopping--; self.stopping == 0 {
			// the phase is part of what a revision covers
			self.active.binding.Revision = NewId()
		}
	}
	return &state, ctx.Err()
}
func (self *importLiveFixture) consume(b programImportBinding, phase string) error {
	if self.active.binding != b || self.reject {
		return ErrProgramImportChanged
	}
	self.applied++
	self.active.binding.Revision = NewId()
	self.active.binding.Phase = phase
	return nil
}
func (self *importLiveFixture) stopImport(ctx context.Context, b programImportBinding) error {
	return self.consume(b, "stopped")
}
func (self *importLiveFixture) retryImport(ctx context.Context, b programImportBinding) error {
	return self.consume(b, "waking")
}
func (self *importLiveFixture) confirmImportPull(ctx context.Context, b programImportBinding, p programPullProposal) error {
	if err := self.consume(b, "ready"); err != nil {
		return err
	}
	h := self.active.service.(*testImportPullHost)
	h.permit = &programPullPermit{Request: p.Request, Joint: self.active.pull.digest, Action: p.Action, EffectKey: ApprovalEffectKey(p.Request, p.Action)}
	return nil
}

func testImportLive(t *testing.T, v *ProgramVersion) (*ProgramSettings, *importLiveFixture) {
	t.Helper()
	settings, runner, store := testImportControls(t)
	if v != nil {
		store.current = v
	}
	v = store.current
	ref := v.Program.Import.clone()
	id, err := ParseId(ref.Enclave)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, ok := agentxSha256(ref.Snapshot)
	if !ok {
		t.Fatal("missing snapshot")
	}
	runner.config = map[string][]byte{"agent/config": []byte("sealed")}
	seal, err := importConfigurationSeal(runner.config)
	if err != nil {
		t.Fatal(err)
	}
	runner.saved = []*ProgramImportProgress{{programId: v.Program.Id, Phase: "ready", Reference: ref, Seal: seal}}
	b := programImportBinding{
		MemberId: NewId(), ProgramId: v.Program.Id, EntryId: v.EntryId, EnclaveId: id, AgentId: NewId(), Incarnation: 3,
		Revision: NewId(), Snapshot: snapshot, Seal: seal, Phase: "ready",
	}
	f := &importLiveFixture{importRunnerFixture: runner}
	f.active = programImportState{binding: b, session: NewId(), agentName: ref.Name, enclave: runner, pricePerHour: 200, canStop: true}
	machine, model := uint64(18), uint64(37)
	f.bill = ProgramImportCharges{MemberId: b.MemberId, ProgramId: b.ProgramId, EnclaveId: id, Snapshot: snapshot,
		BillingAgentId: NewId(), Period: "1970-01", RunningNanoUsd: &machine, ModelNanoUsd: &model}
	settings.ImportHost = f
	return settings, f
}

func testImportAction(t *testing.T, settings *ProgramSettings, action string) *ProgramPackControl {
	t.Helper()
	list, err := settings.InstalledPacks(t.Context(), "")
	if err != nil || len(list) != 1 || list[0].Live == nil || list[0].MonthSpentNanoUsd != 55 || list[0].Live.Budget.SpentNanoUsd != 55 {
		t.Fatal("inconsistent verified status", err)
	}
	for _, a := range list[0].Live.Actions {
		if a.Action == action {
			return &ProgramPackControl{Input: list[0].Reference.Name, Action: action, Review: a.Review}
		}
	}
	t.Fatal("action missing", action)
	return nil
}

func TestProgramPackControlCurrent(t *testing.T) {
	ctx := t.Context()
	s, f := testImportLive(t, nil)
	r := testImportAction(t, s, "stop")
	if _, err := s.ControlPack(ctx, r, false); !errors.Is(err, ErrProgramConfirmationRequired) {
		t.Fatal(err)
	}
	old := f.active.binding
	f.active.binding.Incarnation++
	if _, err := s.ControlPack(ctx, r, true); err == nil || f.applied != 0 {
		t.Fatal("stopped a later incarnation")
	}
	f.active.binding = old
	f.reject = true
	if _, err := s.ControlPack(ctx, r, true); err == nil || f.applied != 0 {
		t.Fatal("lost ownership accepted")
	}
	f.reject = false
	result, err := s.ControlPack(ctx, r, true)
	if err != nil || result.Phase != "stopped" || result.Reference.Snapshot != old.Snapshot.String() ||
		result.Live.Talk || len(result.Live.Actions) != 0 || f.applied != 1 {
		t.Fatal(result, err)
	}
	if _, err := s.ControlPack(ctx, r, true); err == nil || f.applied != 1 {
		t.Fatal("stop replay")
	}
}

// A machine that stops while the page is read again after the person's Stop is the stop at work, not a change to refuse.
func TestProgramPackStopSettles(t *testing.T) {
	for stopping, want := range []string{"stopped", "stopped", "stopping"} {
		s, f := testImportLive(t, nil)
		r := testImportAction(t, s, "stop")
		f.stopping = stopping
		result, err := s.ControlPack(t.Context(), r, true)
		if err != nil || result.Phase != want || result.Live.Talk || len(result.Live.Actions) != 0 || f.applied != 1 {
			t.Fatalf("a stop whose first %d reads find it stopping, applied %d times, want %s: %+v, %v", stopping, f.applied, want, result, err)
		}
	}
}

func TestProgramPackFailedRetry(t *testing.T) {
	s, f := testImportLive(t, nil)
	f.active.binding.Phase = "failed"
	f.active.failure = "start"
	f.active.canRetry = true
	request := testImportAction(t, s, "retry")
	f.active.failure = "unverified log contents"
	if _, err := s.ControlPack(t.Context(), request, true); err == nil || f.applied != 0 {
		t.Fatal("unknown failure")
	}
	f.active.failure = "start"
	f.active.uncertain = true
	if _, err := s.ControlPack(t.Context(), request, true); err == nil || f.applied != 0 {
		t.Fatal("retried uncertain effect")
	}
	f.active.uncertain = false
	result, err := s.ControlPack(t.Context(), request, true)
	if err != nil || result.Phase != "waking" || result.Live.Log != "" || result.Live.Talk || f.applied != 1 {
		t.Fatal(result, err)
	}
}

// An import whose enclave says something else at the second look of its page's first moves reads.
type importMovingFixture struct {
	*importLiveFixture
	moves, looks int
	// How many reads of the installed list find it changed as it was read, as one published meanwhile leaves it.
	lists int
}

// Says that the imports moved while lists are left, then lists them.
func (self *importMovingFixture) ListImports(ctx context.Context) ([]*ProgramImportProgress, error) {
	if 0 < self.lists {
		self.lists--
		return nil, importMoved("the person's imports", nil)
	}
	return self.importLiveFixture.ListImports(ctx)
}

// The state, which says something else at each second look while moves are left.
func (self *importMovingFixture) importState(ctx context.Context, entry Id) (*programImportState, error) {
	state, err := self.importLiveFixture.importState(ctx, entry)
	state.report = []string{"its enclave is starting: false", "1 of its calls hold a charge"}
	if self.looks++; self.looks%2 == 0 && 0 < self.moves {
		self.moves--
		state.binding.Revision, state.report = NewId(), []string{"its enclave is starting: false", "0 of its calls hold a charge"}
	}
	return state, err
}

// A page whose import changes under the read is read again, and says what changed where it never stands still (§43.13).
func TestProgramPackReadAgain(t *testing.T) {
	const changed = "The import changed while its page was read (1 of its calls hold a charge, then 0 of its calls hold a charge). Read it again."
	for name, test := range map[string]struct {
		moves, lists, looks, again, tries int
		window                            time.Duration
		reads                             bool
	}{
		"still":          {looks: 2, tries: 3, window: time.Second, reads: true},
		"moves once":     {moves: 1, looks: 4, again: 1, tries: 3, window: time.Second, reads: true},
		"list and entry": {moves: 1, lists: 1, looks: 4, again: 2, tries: 3, window: time.Second, reads: true},
		"always moves":   {moves: 99, looks: 6, again: 2, tries: 3, window: time.Second},
		"read once":      {moves: 1, looks: 2, window: time.Second},
		"no time to go":  {moves: 1, looks: 2, tries: 3},
	} {
		settings, live := testImportLive(t, nil)
		host, rereads := &importMovingFixture{importLiveFixture: live, moves: test.moves, lists: test.lists}, 0
		settings.ImportHost, settings.ImportReadTryMaxCount, settings.ImportReadRetryWindow = host, test.tries, test.window
		settings.importReread = func(err error) { rereads++ }
		rows, err := settings.InstalledPacks(t.Context(), "")
		if host.looks != test.looks || rereads != test.again {
			t.Errorf("%s: %d looks and %d reads again", name, host.looks, rereads)
		}
		if test.reads && (err != nil || len(rows) != 1 || rows[0].Phase != "ready" || !rows[0].Live.Talk) {
			t.Errorf("%s: %+v, %v", name, rows, err)
		}
		if !test.reads && (!errors.Is(err, ErrProgramImportChanged) || err.Error() != changed || rows != nil) {
			t.Errorf("%s: %+v, %v", name, rows, err)
		}
	}

	// an act is held to the page the person read, and never looks again
	settings, live := testImportLive(t, nil)
	request := testImportAction(t, settings, "stop")
	host := &importMovingFixture{importLiveFixture: live, moves: 1}
	settings.ImportHost = host
	if _, err := settings.ControlPack(t.Context(), request, true); !errors.Is(err, ErrProgramImportChanged) || host.looks != 2 || live.applied != 0 {
		t.Fatalf("a stop on an import that moved: %v, %d looks, %d done", err, host.looks, live.applied)
	}
}

// The device's own proofs of an import read again where it only moved between two looks, and never where it is refused. A
// page read beside a Get's last proof replaces the import's revision, which the Get took for changed files.
func TestProgramImportProofReadAgain(t *testing.T) {
	_, live := testImportLive(t, nil)
	before := live.active
	before.runId = NewId()
	after := before
	if err := before.moved(&after); err != nil {
		t.Fatal(err)
	}
	for name, move := range map[string]func(*programImportState){
		"revision": func(state *programImportState) { state.binding.Revision = NewId() },
		"phase":    func(state *programImportState) { state.binding.Phase = "running" },
		"run":      func(state *programImportState) { state.runId = NewId() },
		"session":  func(state *programImportState) { state.session = NewId() },
	} {
		after := before
		move(&after)
		moved := before.moved(&after)
		if !errors.As(moved, new(*programImportMovedError)) || !errors.Is(moved, ErrProgramImportChanged) {
			t.Fatalf("%s: %v", name, moved)
		}
		settings, reads := &ProgramSettings{ImportReadTryMaxCount: 3, ImportReadRetryWindow: time.Second}, 0
		err := settings.readImport(t.Context(), importLiveClock{}, func() error {
			if reads++; reads == 1 {
				return errors.Join(moved, ErrProgramImportUnavailable)
			}
			return nil
		})
		if err != nil || reads != 2 {
			t.Fatalf("%s: %d reads, %v", name, reads, err)
		}
	}
	for _, refusal := range []error{ErrProgramImportChanged, ErrProgramImportBudget} {
		settings, reads := &ProgramSettings{ImportReadTryMaxCount: 3, ImportReadRetryWindow: time.Second}, 0
		if err := settings.readImport(t.Context(), importLiveClock{}, func() error { reads++; return refusal }); !errors.Is(err, refusal) || reads != 1 {
			t.Fatalf("%d reads, %v", reads, err)
		}
	}
}

// A clock whose every wait ends at once and is written down.
type importPauseClock struct {
	importLiveClock
	pauses []time.Duration
}

// Writes the wait down and ends it.
func (self *importPauseClock) After(wait time.Duration) <-chan time.Time {
	self.pauses = append(self.pauses, wait)
	over := make(chan time.Time, 1)
	over <- self.Now()
	return over
}

// The reads of a moving import stand apart, so one stop of it does not take them all; one that ends has no pause left.
func TestProgramImportReadPauses(t *testing.T) {
	settings, clock, reads := DefaultProgramSettings(), &importPauseClock{}, 0
	moved := importMoved("its enclave's state", nil)
	if err := settings.readImport(t.Context(), clock, func() error { reads++; return moved }); !errors.Is(err, moved) || reads != 4 ||
		!slices.Equal(clock.pauses, []time.Duration{250 * time.Millisecond, 500 * time.Millisecond, time.Second}) {
		t.Fatalf("%d reads, the pauses %v, %v", reads, clock.pauses, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	reads = 0
	if err := settings.readImport(ctx, importLiveClock{}, func() error { reads++; cancel(); return moved }); !errors.Is(err, moved) || reads != 1 {
		t.Fatalf("%d reads by a page nobody waits for: %v", reads, err)
	}
}

func TestProgramPackLiveSeal(t *testing.T) {
	s, f := testImportLive(t, nil)
	list, err := s.InstalledPacks(t.Context(), "")
	if err != nil || !list[0].Live.Talk || list[0].Live.TalkSession != f.active.session.String() || list[0].Live.TalkReview == nil {
		t.Fatal(err)
	}
	// ready, and no turn starts before a device answers its enclave
	f.active.unlinked = true
	if list, err = s.InstalledPacks(t.Context(), ""); err != nil || list[0].Phase != "ready" || list[0].Live.Talk || list[0].Live.TalkReview != nil {
		t.Fatal(list, err)
	}
	f.active.unlinked = false
	f.config["agent/config"] = []byte("changed")
	list, err = s.InstalledPacks(t.Context(), "")
	if err != nil || list[0].Live.Talk || list[0].Live.TalkSession != "" || list[0].Live.TalkReview != nil {
		t.Fatal(err)
	}
	f.bill.ProgramId = NewId()
	if _, err = s.InstalledPacks(t.Context(), ""); err == nil {
		t.Fatal("borrowed another program's meter")
	}
}

func TestProgramPackReviewedPull(t *testing.T) {
	ctx := t.Context()
	branch := testImportBranch(t)
	s, f := testImportLive(t, branch.Version)
	_, base := testProgramPull()
	host := &testImportPullHost{testProgramPullHost: base, t: t, branch: branch}
	review, _, err := branch.review(ctx, host, NewId(), NewId(), "Test change", "Reviewed proposal", nil, testServiceSecrets{})
	if err != nil {
		t.Fatal(err)
	}
	f.active.pull, f.active.service = review, host
	request := testImportAction(t, s, "pull")
	host.view.Protected = true
	if _, err := s.ControlPack(ctx, request, true); err == nil || host.pushes != 0 || host.sends != 0 {
		t.Fatal("ignored protected branch")
	}
	host.view.Protected = false
	if _, err := s.ControlPack(ctx, request, true); err != nil || host.pushes != 1 || host.sends != 1 {
		t.Fatal("missing effects", err)
	}
	if _, err := s.ControlPack(ctx, request, true); err == nil || host.pushes != 1 || host.sends != 1 {
		t.Fatal("pull replay")
	}
}

// What a failed import's page says for each reason, in the product's words alone: a silent one still costs its person
// money, and says so. A reason nobody knows says nothing.
func TestProgramImportFailureWords(t *testing.T) {
	for _, row := range []struct{ code, step, words string }{
		{code: "source", step: "source", words: "The source could not be verified."},
		{code: "setup", step: "setup", words: "The approved setup did not finish."},
		{code: "install", step: "install", words: "The installation could not be verified."},
		{code: "snapshot", step: "snapshot", words: "The snapshot could not be verified."},
		{code: "start", step: "start", words: "The enclave did not start."},
		{code: "run", step: "run", words: "The import's harness ended by itself."},
		{code: "silent", step: "run", words: "The import's enclave can't be reached. It still runs and is charged until you stop it."},
		{code: "exit status 1: /home/agent"},
		{},
	} {
		if step, words := importFailure(row.code); step != row.step || words != row.words {
			t.Errorf("%q says %q, %q", row.code, step, words)
		}
	}
}
