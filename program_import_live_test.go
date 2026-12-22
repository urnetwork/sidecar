//go:build !ios_extension && !sidecar_http && !js

// A member vault and its independent synthetic host. No account, remote
// Git target or enclave is contacted by these private control tests.
package sidecar

import (
	"context"
	"errors"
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
}

type importLiveClock struct{ RealClock }

func (importLiveClock) Now() time.Time             { return time.Unix(1, 0) }
func (self *importLiveFixture) importClock() Clock { return importLiveClock{} }
func (self *importLiveFixture) ImportCharges(ctx context.Context, id Id, d ProgramSha256) (*ProgramImportCharges, error) {
	return &self.bill, ctx.Err()
}
func (self *importLiveFixture) importState(ctx context.Context, entry Id) (*programImportState, error) {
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

func TestProgramPackLiveSeal(t *testing.T) {
	s, f := testImportLive(t, nil)
	list, err := s.InstalledPacks(t.Context(), "")
	if err != nil || !list[0].Live.Talk || list[0].Live.TalkSession != f.active.session.String() || list[0].Live.TalkReview == nil {
		t.Fatal(err)
	}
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
