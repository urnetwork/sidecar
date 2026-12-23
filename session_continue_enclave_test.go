//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Two independent test Harnesses using the same synthetic member's record.
// The link carries the decision only. No process or socket is started.
type testSessionEnclave struct {
	testSessionSkill
	sender     *testSessionHarnessHost
	host       *testSessionHarnessHost
	receiver   *sidecar.SessionEnclaveContinue
	target     sidecar.SessionEnclaveTarget
	store      sidecar.SidecarStore
	sent       int
	registered []*sidecar.HarnessAgentRegistration
	// Whether the vault stopped answering the enclave.
	unread atomic.Bool
}

// The enclave has a container, but continuing a session may never execute a command in it.
func (self *testSessionEnclave) Exec(context.Context, *sidecar.EnclaveContainerExec) (sidecar.EnclaveContainerProcess, error) {
	panic("a continuation ran a container command")
}

// Observe the same registration that ordinarily writes the new agent's card.
func (self *testSessionEnclave) Register(ctx context.Context, row *sidecar.HarnessAgentRegistration) (string, error) {
	self.registered = append(self.registered, row)
	return self.testSessionSkill.Register(ctx, row)
}

// The local roster, with no connection to the destination.
func (self *testSessionEnclave) LocalTarget(context.Context, string) (sidecar.SessionEnclaveTarget, error) {
	return self.target, nil
}

// In-process delivery by the sender's device.
func (self *testSessionEnclave) SendContinuation(ctx context.Context, plan sidecar.SessionContinuePlan) (*sidecar.SessionContinued, error) {
	self.sent++
	return self.receiver.Receive(ctx, self.sender.device.sidecarId, sidecar.SidecarActConfirmed, plan)
}

// A new holder of the same durable decision directory.
func (self *testSessionEnclave) reopen(t *testing.T) {
	t.Helper()
	receiver, err := sidecar.NewSessionEnclaveContinue(self.host.continues, self.store, func(context.Context) (sidecar.SessionEnclaveTarget, error) {
		return self.target, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	self.receiver = receiver
}

// A synthetic signed roster. The target is fixed independently of the route the link reports.
type testSessionEnclaveAuth struct {
	sidecar.RecordAuthView
	target sidecar.SessionEnclaveTarget
	unread *atomic.Bool
}

// Only the one admitted agents' device may receive runs.
func (self *testSessionEnclaveAuth) AdmitsSessionEnclave(device sidecar.Id, enclave sidecar.Id, sponsor sidecar.Id) bool {
	return self.target.SidecarId == device && self.target.EnclaveId == enclave && self.target.SponsorId == sponsor
}

// A tagged device is no consented device of its sponsor's, as the live roster answers for every enclave.
func (self *testSessionEnclaveAuth) Consented(repoId sidecar.Id, device sidecar.Id) bool {
	return device != self.target.SidecarId && self.RecordAuthView.Consented(repoId, device)
}

// The enclave reads its sponsor's vault by its admission, until the grant ends.
func (self *testSessionEnclaveAuth) Reads(repoId sidecar.Id, device sidecar.Id) bool {
	if device == self.target.SidecarId && self.unread != nil && self.unread.Load() {
		return false
	}
	return self.RecordAuthView.Reads(repoId, device)
}

// A device with an admitted agents' enclave. Only the local roster knows its incarnation.
func newTestSessionEnclave(t *testing.T, world *testRecordWorld) *testSessionEnclave {
	t.Helper()
	pair := &testSessionEnclave{sender: newTestSessionHarnessHost(t, world, false), store: sidecartest.NewFakeStore().Root()}
	pair.host = newTestSessionHostWithSkill(t, world, false, pair, pair)
	pair.target = sidecar.SessionEnclaveTarget{
		EnclaveId: sidecar.NewEnclaveId(), SidecarId: pair.host.device.sidecarId, SponsorId: world.memberId,
		Name: "studio", Role: "agents", Egress: sidecar.EnclaveEgressAuto, Incarnation: 1,
	}
	admitted := pair.target
	for _, device := range []*testSessionHarnessHost{pair.sender, pair.host} {
		device.record.Bind(nil, func() sidecar.RecordAuthView {
			return &testSessionEnclaveAuth{RecordAuthView: world.auth.Tip(), target: admitted, unread: &pair.unread}
		})
	}
	pair.reopen(t)
	pair.sender.harness.SetSessionEnclaveLink(pair)
	return pair
}

// A person's preview stays local. Missing, stale and unconfirmed previews cannot reach the enclave.
func TestHarnessContinueSendsNothingBeforeConfirmation(t *testing.T) {
	ctx := t.Context()
	world := newTestSessionJournalWorld(t, nil, nil)
	source, _ := testSessionContinueSource(t, world, "Find a meeting time.", "Try Monday.")
	pair := newTestSessionEnclave(t, world.world)
	sender := pair.sender.continues
	spec := &sidecar.SessionContinueSpec{RunId: source.run.RunId, Enclave: pair.target.Name}
	plan, err := sender.Plan(ctx, spec)
	if err != nil || plan.Enclave == nil || plan.Enclave.Target != pair.target || plan.Enclave.ConfirmationId == (sidecar.Id{}) {
		t.Fatalf("preview %v, %v", plan, err)
	}
	if _, err := sender.ContinueConfirmed(ctx, spec, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrSessionEnclaveConfirm) {
		t.Fatalf("missing plan: %v", err)
	}
	spec.Confirmed = plan
	if _, err := sender.Continue(ctx, spec); !errors.Is(err, sidecar.ErrSessionContinueEnclave) {
		t.Fatalf("ordinary continuation accepted a move: %v", err)
	}
	if _, err := sender.ContinueConfirmed(ctx, spec, sidecar.SidecarActUnconfirmed); !errors.Is(err, sidecar.ErrSessionEnclaveConfirm) {
		t.Fatalf("unconfirmed move: %v", err)
	}
	for _, edit := range []func(*sidecar.SessionContinuePlan){
		func(p *sidecar.SessionContinuePlan) { p.NodeId = sidecar.NewId() },
		func(p *sidecar.SessionContinuePlan) { p.Enclave.Target.Incarnation++ },
		func(p *sidecar.SessionContinuePlan) { p.Enclave.Target.Egress = sidecar.EnclaveEgressNone },
		func(p *sidecar.SessionContinuePlan) { p.Private = !p.Private },
		func(p *sidecar.SessionContinuePlan) { p.Enclave.AgentName = "changed" },
	} {
		stale := *plan
		destination := *plan.Enclave
		stale.Enclave = &destination
		edit(&stale)
		spec.Confirmed = &stale
		if _, err := sender.ContinueConfirmed(ctx, spec, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrSessionEnclaveConfirm) {
			t.Fatalf("stale review: %v", err)
		}
	}
	spec.Confirmed = plan
	pair.sender.live.set(sidecar.AgentStateWorking, nil)
	if _, err := sender.ContinueConfirmed(ctx, spec, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrSessionContinueLive) {
		t.Fatalf("live run: %v", err)
	}
	pair.sender.live.set(sidecar.AgentStateIdle, nil)
	pair.target.SponsorId = sidecar.NewId()
	if _, err := sender.ContinueConfirmed(ctx, spec, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrSessionContinueEnclave) {
		t.Fatalf("another member's enclave: %v", err)
	}
	if pair.sent != 0 || len(pair.registered) != 0 {
		t.Fatal("a refused move reached the destination")
	}
}

// The enclave's admission stands for its consent, never for its right to the vault.
func TestHarnessContinueNeedsTheEnclavesReadOfTheVault(t *testing.T) {
	ctx := t.Context()
	world := newTestSessionJournalWorld(t, nil, nil)
	source, _ := testSessionContinueSource(t, world, "Find a meeting time.", "Try Monday.")
	pair := newTestSessionEnclave(t, world.world)
	spec := &sidecar.SessionContinueSpec{RunId: source.run.RunId, Enclave: pair.target.Name}
	pair.unread.Store(true)
	if _, err := pair.sender.continues.Plan(ctx, spec); !errors.Is(err, sidecar.ErrSessionContinueEnclave) {
		t.Fatalf("an enclave that cannot read the vault: %v", err)
	}
	pair.unread.Store(false)
	if plan, err := pair.sender.continues.Plan(ctx, spec); err != nil || plan.Enclave == nil {
		t.Fatalf("an admitted enclave that reads the vault: %v, %v", plan, err)
	}
	if pair.sent != 0 || len(pair.registered) != 0 {
		t.Fatal("a preview reached the destination")
	}
}

// The caller's identity is checked separately from the decision. A successful
// decision remains spent on reopening the receiver's store.
func TestSessionEnclaveContinueReplayRefused(t *testing.T) {
	ctx := t.Context()
	world := newTestSessionJournalWorld(t, nil, nil)
	source, tip := testSessionContinueSource(t, world, "Choose a room.", "The blue one.")
	pair := newTestSessionEnclave(t, world.world)
	spec := &sidecar.SessionContinueSpec{RunId: source.run.RunId, Enclave: pair.target.Name, At: source.nodes[tip].journaled.NodeId.String(), Act: sidecar.SessionContinueActFork}
	plan, err := pair.sender.continues.Plan(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pair.receiver.Receive(ctx, sidecar.NewId(), sidecar.SidecarActConfirmed, *plan); !errors.Is(err, sidecar.ErrSessionContinueEnclave) {
		t.Fatalf("foreign caller: %v", err)
	}
	if _, err := pair.receiver.Receive(ctx, pair.sender.device.sidecarId, sidecar.SidecarActUnconfirmed, *plan); !errors.Is(err, sidecar.ErrSessionEnclaveConfirm) {
		t.Fatalf("dialog counted as confirmation: %v", err)
	}
	spec.Confirmed = plan
	reply, err := pair.sender.continues.ContinueConfirmed(ctx, spec, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	if len(pair.registered) != 1 || pair.registered[0].Parent == nil || *pair.registered[0].Parent != *source.run.AgentId ||
		pair.registered[0].Profile != sidecar.HarnessProfileEnclave || reply.AgentId != pair.registered[0].AgentId ||
		reply.NewRunId == source.run.RunId || reply.Plan.NodeId != plan.NodeId {
		t.Fatalf("continued %v, registrations %v", reply, pair.registered)
	}
	pair.reopen(t)
	if _, err := pair.receiver.Receive(ctx, pair.sender.device.sidecarId, sidecar.SidecarActConfirmed, *plan); !errors.Is(err, sidecar.ErrSessionEnclaveReplay) || len(pair.registered) != 1 {
		t.Fatalf("replayed decision: %v, registrations %d", err, len(pair.registered))
	}
}

// Both marks survive an enclave continuation even when the receiver has no local run of the old agent.
func TestSessionEnclaveContinuedRunWithMailStartsPrivate(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	source := newTestSessionRecorder(t, world)
	key := source.message("", testSessionRebuildSystem("Answer from the mailbox."), "")
	entry := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), key, source.now(), testSessionRebuildUser("When is the meeting?"))
	run, node, err := sidecar.SessionNodeOfHarness(&sidecar.HarnessJournalNode{
		RunId: source.run.RunId, AgentId: *source.run.AgentId, Entry: entry, Untrusted: true, Sender: "other",
		Marks: sidecar.HarnessMarkPrivate | sidecar.HarnessMarkLimitedUse,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.journalNodes(run, node)
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	pair := newTestSessionEnclave(t, world.world)
	spec := &sidecar.SessionContinueSpec{RunId: source.run.RunId, Enclave: pair.target.Name, Model: testSessionContinueModel}
	plan, err := pair.sender.continues.Plan(t.Context(), spec)
	if err != nil || !plan.Private || !plan.LimitedUse || !plan.Tainted {
		t.Fatalf("preview %v, %v", plan, err)
	}
	spec.Confirmed = plan
	reply, err := pair.sender.continues.ContinueConfirmed(t.Context(), spec, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	marks, err := pair.host.runs.Marks(reply.NewRunId)
	agent, ok := pair.host.harness.Agent(reply.AgentId)
	if err != nil || !slices.Contains(marks, "private") || !slices.Contains(marks, "limited_use") || !ok || !agent.Run().Tainted() {
		t.Fatalf("continued marks %v, %v, agent present %t", marks, err, ok)
	}
}
