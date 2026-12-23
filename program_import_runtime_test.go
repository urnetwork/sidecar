//go:build !ios_extension && !sidecar_http && !js

// Exercise a signed single-use gate, the real harness dispatcher, and
// the publication hooks without a provider, service token or listener.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// An approved member device signs exactly what the waiting call filed.
// A spent grant never releases a second invocation with identical input.
func TestProgramImportExecutionGate(t *testing.T) {
	ctx := t.Context()
	world := newTestApprovalWorld(t)
	world.lookups[SidecarActionTaintedSend] = world.effect.lookup
	member, _, _ := newIdentityTestSidecar(t)
	t.Cleanup(member.InstallGate(world.gate))
	runtime := &programImportRuntime{owner: &programImportOwner{member: member, deviceId: world.spend.laptop},
		binding: programImportBinding{MemberId: world.spend.member}}
	_, fixture := testImportWrites()
	execution := fixture.active
	execution.MemberId, execution.RunId, execution.AgentId = world.spend.member, world.runId, world.agentId
	write := ProgramImportWrite{Execution: execution, Name: "sample", Operation: "agent_send", Arguments: []byte(`{"to":"reader","text":"entire synthetic message"}`)}
	raw, err := programCanonicalJson(write)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	for _, failure := range []string{"decline", "changed", ""} {
		stored, err := write.card(digest, testServiceSecrets{})
		if err != nil || !strings.Contains(stored.Action.GetSend().GetText(), string(write.Arguments)) || approvalAsksAuto(stored, true) {
			t.Fatalf("incomplete personal card %v", err)
		}
		action, err := importPersonalAction(stored, execution, "")
		if err != nil {
			t.Fatal(err)
		}
		request, err := runtime.file(ctx, action)
		if err != nil || !request.Request.GetTainted() || request.Request.GetUses() != 1 {
			t.Fatalf("exact request %v", err)
		}
		signed := world.approve(request)
		if failure == "decline" {
			signed = world.decision(request, world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 1)
		}
		if _, err := world.inbox.Receive(ctx, signed); err != nil {
			t.Fatal(err)
		}
		reads := 0
		effect := &programImportRuntimeEffect{request: request, current: func(context.Context) error {
			reads++
			if failure == "changed" && reads > 1 {
				return ErrProgramImportChanged
			}
			return nil
		}}
		err = runtime.spend(ctx, action, effect)
		if (err == nil) != (failure == "") || effect.consumed.Load() != (failure == "") {
			t.Fatalf("gate %q returned %v after %d reads", failure, err, reads)
		}
		if failure == "" {
			if len(world.state(request.ApprovalId()).Reserves) != 1 || runtime.spend(ctx, action, effect) == nil {
				t.Fatal("repeated a consumed approval")
			}
			again, err := write.card(digest, testServiceSecrets{})
			if err != nil || bytes.Equal(stored.Bytes, again.Bytes) {
				t.Fatal("two invocations shared a review")
			}
		}
	}
	if _, err := write.card(digest, testServiceSecrets{[]byte("synthetic message")}); err == nil {
		t.Fatal("filed a credential")
	}
	write.Arguments = []byte(`{"text":"changed"}`)
	if _, err := write.card(digest, testServiceSecrets{}); err == nil {
		t.Fatal("filed substituted arguments")
	}
}

// The caller's time for a call stands still from the filed request to the person's decision and runs again before the
// approved call does; a call its caller ended meanwhile stays unrun.
func TestProgramImportExecutionWait(t *testing.T) {
	world := newTestApprovalWorld(t)
	world.lookups[SidecarActionTaintedSend] = world.effect.lookup
	member, _, _ := newIdentityTestSidecar(t)
	t.Cleanup(member.InstallGate(world.gate))
	runtime := &programImportRuntime{owner: &programImportOwner{member: member, deviceId: world.spend.laptop},
		binding: programImportBinding{MemberId: world.spend.member}}
	_, fixture := testImportWrites()
	execution := fixture.active
	execution.MemberId, execution.RunId, execution.AgentId = world.spend.member, world.runId, world.agentId
	write := ProgramImportWrite{Execution: execution, Name: "sample", Operation: "agent_send", Arguments: []byte(`{"to":"reader","text":"synthetic"}`)}
	raw, err := programCanonicalJson(write)
	if err != nil {
		t.Fatal(err)
	}
	for _, ended := range []error{context.Canceled, nil} {
		stored, err := write.card(sha256.Sum256(raw), testServiceSecrets{})
		if err != nil {
			t.Fatal(err)
		}
		action, err := importPersonalAction(stored, execution, "")
		if err != nil {
			t.Fatal(err)
		}
		request, err := runtime.file(t.Context(), action)
		if err != nil {
			t.Fatal(err)
		}
		waiting, resumed := make(chan struct{}), false
		ctx := WithProgramImportWait(t.Context(), func(context.Context) func() error {
			close(waiting)
			return func() error {
				resumed = true
				return ended
			}
		})
		effect := &programImportRuntimeEffect{request: request, current: func(context.Context) error {
			if !resumed {
				t.Error("the call went on outside its caller's time")
			}
			return nil
		}}
		spent := make(chan error, 1)
		go func() {
			spent <- runtime.spend(ctx, action, effect)
		}()
		<-waiting
		if _, err := world.inbox.Receive(t.Context(), world.approve(request)); err != nil {
			t.Fatal(err)
		}
		if err := <-spent; (err == nil) != (ended == nil) || effect.consumed.Load() != (ended == nil) {
			t.Fatalf("a call resumed with %v ended with %v", ended, err)
		}
	}
}

// One tap on a pull request's card delivers it, with nothing pressed on the import's page. Declined, past its limit or
// not delivered, it gives its place to the import's next one (IMP-9; DESIGN-COMPUTE 43.12).
func TestProgramImportPullTap(t *testing.T) {
	world := newTestApprovalWorld(t)
	member, _, _ := newIdentityTestSidecar(t)
	t.Cleanup(member.InstallGate(world.gate))
	registry := &programImportLiveRegistry{programIdControls: map[Id]*programImportControl{}}
	runtime := &programImportRuntime{owner: &programImportOwner{member: member, deviceId: world.spend.laptop, live: registry},
		binding: programImportBinding{MemberId: world.spend.member}}
	_, fixture := testImportWrites()
	execution := fixture.active
	execution.MemberId, execution.RunId, execution.AgentId = world.spend.member, world.runId, world.agentId
	raw, err := programCanonicalJson(ProgramImportWrite{Execution: execution, Name: "sample", Operation: "agent_send", Arguments: []byte(`{"text":"one"}`)})
	if err != nil {
		t.Fatal(err)
	}
	next := &programImportDraft{}
	for _, end := range []string{"approved", "undelivered", "declined", "replaced", "lapsed"} {
		write := ProgramImportWrite{Execution: execution, Name: "sample", Operation: "agent_send", Arguments: []byte(`{"text":"one"}`)}
		stored, err := write.card(sha256.Sum256(raw), testServiceSecrets{})
		if err != nil {
			t.Fatal(err)
		}
		action, err := importPersonalAction(stored, execution, "")
		if err != nil {
			t.Fatal(err)
		}
		draft := &programImportDraft{runtime: runtime, execution: execution}
		if draft.request, err = runtime.file(t.Context(), action); err != nil {
			t.Fatal(err)
		}
		control := &programImportControl{pull: &programPullReview{}, service: draft, revision: NewId()}
		registry.programIdControls[execution.ProgramId] = control
		signed := world.approve(draft.request)
		switch end {
		case "declined":
			signed = world.decision(draft.request, world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 1)
		case "replaced":
			control.service = next
		case "lapsed":
			world.clock.advance(time.UnixMilli(draft.request.Request.GetNotAfterMillis()).Sub(world.clock.Now()))
		}
		delivered, over := 0, make(chan struct{})
		go func() {
			defer close(over)
			draft.awaitTap(t.Context(), func(_ context.Context, tapped *programImportDraft) error {
				if tapped != draft {
					t.Error("another proposal was delivered")
				}
				delivered++
				if end == "undelivered" {
					return ErrProgramImportChanged
				}
				return nil
			})
		}()
		if end != "lapsed" {
			select {
			case <-over:
				t.Fatalf("%s: the wait ended before the person decided", end)
			case <-time.After(20 * time.Millisecond):
			}
			if _, err := world.inbox.Receive(t.Context(), signed); err != nil {
				t.Fatal(err)
			}
		}
		<-over
		if want := map[string]int{"approved": 1, "undelivered": 1, "replaced": 1}[end]; delivered != want {
			t.Errorf("%s: delivered %d times", end, delivered)
		}
		if waits := control.pull != nil; waits != (end == "replaced") {
			t.Errorf("%s: a proposal still waits: %v", end, waits)
		}
	}
}

// Even a misclassified agent tool must consume a personal review.
// Persist the run taint before forwarding or outward classification.
func TestProgramImportExecutionHarness(t *testing.T) {
	ctx := t.Context()
	sidecar, _, _ := newIdentityTestSidecar(t)
	scope, host := testImportWrites()
	scope.networkId = sidecar.Identity().NetworkId
	host.active.NetworkId = scope.networkId
	sidecar.settings.Program.importWrites = func() *ProgramImportWrites { return scope }
	run, role, _ := newTestHarnessCrossing(t)
	run.harness.network = &harnessSidecarNetwork{sidecar: sidecar}
	host.active.RunId, host.active.AgentId = run.Id(), run.AgentId()
	executed := 0
	tool := &harnessTestTool{name: "agent_prompt", tier: HarnessToolTierRead, execute: func(ctx context.Context, id string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		executed++
		return &HarnessToolResult{Trust: HarnessToolTrusted}, nil
	}}
	spec := harnessTestSpec(tool, true, HarnessProfileEnclave)
	call := NewHarnessCall(&HarnessCallArgs{Run: run, Profile: HarnessProfileEnclave, ToolCallId: "call", ToolName: tool.Name()})
	args := []byte(`{"text":"review me"}`)
	host.refuse = "pending"
	if _, err := harnessRunToolCall(ctx, call, spec, tool, args, nil); !errors.Is(err, ErrProgramImportHeld) || executed != 0 || !run.Tainted() || len(host.seen) != 1 {
		t.Fatalf("unreviewed native prompt %v", err)
	}
	if !slices.Contains(run.TaintReasons(), harnessContainerTaint) {
		t.Fatal("first tool did not record container use")
	}
	role.view.mode = EnclaveEgressAuto
	if err := run.Mark(ctx, HarnessMarkPrivate); !errors.Is(err, ErrConnectionPrivateContainer) {
		t.Fatal("a private read escaped the crossing check")
	}
	host.refuse = ""
	if _, err := harnessRunToolCall(ctx, call, spec, tool, args, nil); err != nil || executed != 1 || len(host.seen) != 2 {
		t.Fatalf("reviewed native prompt %v", err)
	}
	run.harness.container = nil
	if _, err := harnessRunToolCall(ctx, call, spec, tool, args, nil); !errors.Is(err, ErrProgramImportHeld) || executed != 1 {
		t.Fatalf("unmeasured harness accepted a call %v", err)
	}
	run.harness.container = role
	sidecar.settings.Program.importWrites = func() *ProgramImportWrites { return nil }
	if _, err := harnessRunToolCall(ctx, call, spec, tool, args, nil); !errors.Is(err, ErrProgramImportHeld) || executed != 1 {
		t.Fatalf("lost owner opened the dispatcher %v", err)
	}
}

// The guard is attached to the upload and every send. Losing authority
// at either boundary stops the attempt independently of the file guard.
func TestProgramImportExecutionFileResend(t *testing.T) {
	for _, operation := range []string{"evs_write", "evs_delete"} {
		scope, host := testImportWrites()
		run := host.active
		ctx, err := scope.AdmitTool(t.Context(), run.NetworkId, run.RunId, &run.AgentId, operation, []byte(`{"path":"notes"}`), true)
		if err != nil {
			t.Fatal(err)
		}
		check, ok := ctx.Value(evsExecutionCheckKey{}).(func() error)
		if !ok || check() != nil {
			t.Fatal("missing upload check")
		}
		previous := 0
		attempt := &evsPushAttempt{beforeSend: func() error {
			previous++
			return nil
		}}
		attempt.bindExecution(check)
		if err := attempt.beforeSend(); err != nil {
			t.Fatal(err)
		}
		if operation == "evs_write" {
			scope.clock = fixedClock{at: host.expires}
		} else {
			host.active.Incarnation++
		}
		if !errors.Is(attempt.beforeSend(), ErrProgramImportHeld) || previous != 2 || len(host.seen) != 1 {
			t.Fatal("resend survived expired or changed authority")
		}
	}
}

// Every tag waits even when its short name resembles the import's own
// branch. Rewrites after segment upload never reach the journal.
func TestProgramImportExecutionGitAttempt(t *testing.T) {
	ctx := t.Context()
	for _, ref := range []string{"ur/stackpack/topic", "ur/another/topic", "refs/tags/ur/stackpack/topic"} {
		scope, host := testImportWrites()
		hold := newTestHarnessHold()
		host.active.MemberId = hold.view.SponsorId
		host.active.EnclaveId, scope.enclaveId = hold.view.EnclaveId, hold.view.EnclaveId
		repo := &EvsRepo{repoId: hold.path.RepoId}
		refId := NewId()
		guard := &gitContainerGuard{hold: hold.hold, view: hold.view, repo: repo, execution: host.active, importWrites: scope,
			authorize: func(context.Context, bool) error { return nil }}
		tip := EvsGitOid{1}
		args := &EvsGitPublishArgs{Repo: repo, AgentId: &host.active.AgentId, RunTainted: true, New: &tip, RefName: []byte(ref)}
		review, err := guard.reviewImport(ctx, refId, args)
		if err != nil {
			t.Fatal(err)
		}
		if ref == "ur/stackpack/topic" {
			if len(host.seen) != 0 {
				t.Fatal("held a verified own branch")
			}
		} else if len(host.seen) != 1 || host.seen[0].Branch != ref || host.seen[0].BaseChain != EvsChainStart(repo.repoId, refId) {
			t.Fatal("outside write escaped exact approval")
		}
		attempt := &EvsGitPublishAttempt{New: &tip, BaseChain: EvsChainStart(repo.repoId, refId)}
		if err := review.attempt(attempt); err != nil {
			t.Fatal(err)
		}
		attempt.BaseChain[0] ^= 1
		if review.attempt(attempt) == nil {
			t.Fatal("substituted predecessor reached journal")
		}
		attempt.BaseChain[0] ^= 1
		tip[0]++
		if review.attempt(attempt) == nil {
			t.Fatal("mutated tip reached journal")
		}
		tip[0]--
		publishCtx, err := guard.publication(ctx, refId, nil, args, nil)
		if err != nil || args.OnAttempt == nil {
			t.Fatal("publication lacks an attempt guard")
		}
		check, ok := publishCtx.Value(evsExecutionCheckKey{}).(func() error)
		if !ok || check() != nil {
			t.Fatal("publication lacks a send guard")
		}
		host.active.RunId = NewId()
		if review.attempt(attempt) == nil || args.OnAttempt(attempt) == nil || check() == nil {
			t.Fatal("a new run inherited the push")
		}
	}
}

// A changed branch policy cannot authorize even an exact prefix match.
func TestProgramImportExecutionProtection(t *testing.T) {
	active := programImportProtection{NetworkId: NewId(), RepoId: NewId(), Ref: "ur/sample/topic", Default: "main"}
	if active.blocked(active.NetworkId, active.RepoId, active.Ref) {
		t.Fatal("ordinary ref refused")
	}
	for _, change := range []func(*programImportProtection){
		func(p *programImportProtection) { p.Default = p.Ref },
		func(p *programImportProtection) { p.Default = GitBranchPrefix + p.Ref },
		func(p *programImportProtection) { p.Protected = true },
		func(p *programImportProtection) { p.Default = "" },
		func(p *programImportProtection) { p.RepoId = NewId() },
		func(p *programImportProtection) { p.NetworkId = NewId() },
		func(p *programImportProtection) { p.Ref = "ur/sample/other" },
	} {
		proof := active
		change(&proof)
		if !proof.blocked(active.NetworkId, active.RepoId, active.Ref) {
			t.Fatal("unproved branch permitted")
		}
	}
}
