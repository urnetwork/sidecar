//go:build !ios_extension && !sidecar_http && !js

// Synthetic, in-memory runner and log around the actual approval gate.
// The only signing keys here are those of the spend fixture.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The pair the local record took on one call, or its reported failure.
type testScheduledLog struct {
	*testApprovalLog
	request  *StoredApprovalRequest
	decision []byte
	fail     error
	after    func()
	pairs    int
}

// Recording the pair is the boundary before the effect.
func (self *testScheduledLog) fileLocalDecision(request *StoredApprovalRequest, decision []byte) (*RecordEntryRef, error) {
	if self.fail != nil {
		return nil, self.fail
	}
	self.request = request
	self.decision = bytes.Clone(decision)
	self.pairs++
	if self.after != nil {
		self.after()
	}
	return &RecordEntryRef{LogId: testApprovalLogId, EntryId: NewId(), Seq: uint64(self.pairs)}, nil
}

// All fields below belong to a single test. Changes model a fresh
// journal read or a caller that has lost its current authority.
type testScheduledApproval struct {
	*testApprovalWorld
	local      *testScheduledLog
	ctx        context.Context
	tool       string
	terms      *ProgramStandingApproval
	manifest   ProgramSha256
	grant      *protocol.StandingBasis
	channel    protocol.ApprovalChannel
	signer     Id
	signatures int
}

// A clean run with an approved work calendar and one mail recipient.
func newTestScheduledApproval(t *testing.T) *testScheduledApproval {
	t.Helper()
	world := newTestApprovalWorld(t)
	digest := sha256.Sum256([]byte("the approved kind 29 payload"))
	local := &testScheduledLog{testApprovalLog: world.log}
	world.args.Approvals = local
	world.lookups[SidecarActionCalendarWrite] = world.effect.lookup
	held := &testScheduledApproval{
		testApprovalWorld: world, local: local, tool: "mail_send", signer: world.spend.laptop,
		grant:   &protocol.StandingBasis{ApprovalId: NewId().Bytes(), PayloadSha256: digest[:]},
		channel: protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, manifest: ProgramSha256{1},
		terms: &ProgramStandingApproval{Tools: []string{"mail_send", CalendarToolUpdate}, Scope: ProgramStandingScope{
			MailRecipients: []string{"person@example.test"},
			Calendars:      []*ProgramStandingCalendar{{Link: recordIdOf(testComputeId(0x57)), Target: ProgramSha256(bytes.Repeat([]byte{0x58}, sha256.Size))}},
		}},
	}
	held.terms.Schedule.ManifestSha256 = held.manifest
	held.ctx = context.WithValue(t.Context(), approvalScheduleContextKey{}, held)
	return held
}

// Only a current, matching mock approval supplies the gate's proof.
func (self *testScheduledApproval) currentStanding(ctx context.Context, action *SidecarAction) (*programStandingDecision, error) {
	stored, err := ParseStoredCanonicalAction(action.Canonical)
	if err != nil || self.terms.Schedule.ManifestSha256 != self.manifest ||
		!programStandingActionCovered(self.terms, self.tool, stored.Action, self.runs.Tainted(self.runId)) {
		return nil, ErrProgramScheduleRefused
	}
	return &programStandingDecision{
		scope: self.terms, member: self.spend.member, runner: self.spend.laptop, run: self.runId, agent: self.agentId,
		basis: self.grant, channel: self.channel, action: stored.PayloadSha256(),
	}, nil
}

// Use the production decision body on the test world's synthetic key.
func (self *testScheduledApproval) signStanding(ctx context.Context, action *SidecarAction, request *StoredApprovalRequest, pin *bridge.AuthPin) ([]byte, error) {
	proof, err := self.currentStanding(ctx, action)
	if err != nil {
		return nil, err
	}
	body, err := proof.body(request, pin)
	if err != nil {
		return nil, err
	}
	decision := &protocol.ApprovalDecision{}
	if err := proto.Unmarshal(body, decision); err != nil {
		return nil, err
	}
	self.signatures++
	return proto.Marshal(self.spend.signed(self.t, self.signer, decision))
}

// The actual gate must keep exactly one bound decision and complete one
// use. No request is routed to a person or to the classifier.
func (self *testScheduledApproval) approve(stored *StoredCanonicalAction) *StoredApprovalDecision {
	self.t.Helper()
	action := self.action(stored)
	testGateExpectOutcome(self.t, "standing approval", self.gate.Authorize(self.ctx, action, nil), action, ApprovalOutcomeDone)
	runs, effects := self.effect.counts()
	if self.local.pairs != 1 || self.signatures != 1 || self.log.filedCount() != 0 || runs != 1 || effects != 1 {
		self.t.Fatal("wrong filing, signatures or effects", self.local.pairs, self.signatures, self.log.filedCount(), runs, effects)
	}
	kept, err := ParseStoredApprovalDecision(self.local.decision)
	if err != nil || !kept.Binds(self.local.request) || !proto.Equal(kept.Decision.GetBasis(), self.grant) ||
		kept.Decision.GetVersion() != approvalDecisionVersionStanding || protocol.ApprovalChannel(kept.Decision.GetChannel()) != ApprovalChannelStanding {
		self.t.Fatal("wrong standing decision", err)
	}
	return kept
}

// An unapproved request has no effect and stays in the person's inbox.
func (self *testScheduledApproval) pending(address string) {
	self.t.Helper()
	self.pendingRequest(self.gate.Authorize(self.ctx, self.action(self.mailAction(address)), nil))
	if runs, _ := self.effect.counts(); runs != 0 || self.local.pairs != 0 || self.log.filedCount() != 1 {
		self.t.Fatal("expected a pending personal request", runs, self.local.pairs, self.log.filedCount())
	}
}

// One current program, one recipient and one use of the approved scope.
func TestScheduledMailToApprovedRecipientProceeds(t *testing.T) {
	env := newTestScheduledApproval(t)
	env.approve(env.mailAction("person@example.test"))
}

// A program's unapproved recipient requires the person's decision.
func TestScheduledMailOutsideScopePauses(t *testing.T) {
	newTestScheduledApproval(t).pending("outside@example.test")
}

// The prior recipient approval does not cover a run after an untrusted read.
func TestScheduledInScopeSendAfterFetchedPagePauses(t *testing.T) {
	env := newTestScheduledApproval(t)
	if err := env.runs.Taint(t.Context(), env.runId, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	env.pending("person@example.test")
}

// An invitation on the approved link is covered as one complete batch.
func TestScheduledAttendeeEventByStandingApproval(t *testing.T) {
	env := newTestScheduledApproval(t)
	env.tool = CalendarToolUpdate
	action := testComputeActions(t)[SidecarActionCalendarWrite]
	action.CalendarEvents = action.CalendarEvents[1:]
	action.Auto.Rules = []uint32{uint32(SafetyRuleReachesPeople)}
	kept := env.approve(testComputeBuilt(t, action, nil))
	if len(kept.Decision.GetSelected()) != 1 || kept.Decision.GetSelected()[0] != 0 {
		t.Fatal("incomplete batch")
	}
}

// Even another approval-capable device of the same person cannot issue
// the runner's own decision.
func TestChannel5RefusedFromAnotherSidecar(t *testing.T) {
	env := newTestScheduledApproval(t)
	env.signer = env.spend.phone
	env.pending("person@example.test")
}

// The server and generic spend paths have no local run proof.
func TestChannel5RefusedAtServerGate(t *testing.T) {
	env := newTestScheduledApproval(t)
	stored := env.mailAction("person@example.test")
	kept := env.approve(stored)
	input := &SpendInput{Spender: env.spend.laptop, Action: stored, Now: env.clock.Now()}
	_, gateErr := SpendableAtGate([]*StoredApprovalDecision{kept}, input, nil, env.states)
	for _, err := range []error{gateErr, Spendable(kept, input, env.states, nil)} {
		var refusal *SpendRefusal
		if !errors.As(err, &refusal) || refusal.Code != SpendRefusalSigner {
			t.Fatalf("expected a local-only signer refusal, got %v", err)
		}
	}
}

// A newer program version with a different digest invalidates the basis.
func TestChannel5RefusedForOtherManifestHash(t *testing.T) {
	env := newTestScheduledApproval(t)
	env.manifest = ProgramSha256{2}
	env.pending("person@example.test")
}

// A request rule restricted to another approval channel still holds.
func TestChannel5RequiresOriginalEvidence(t *testing.T) {
	env := newTestScheduledApproval(t)
	env.states.rule.evidence = []protocol.ApprovalChannel{protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE}
	env.pending("person@example.test")
}

// A transient write failure leaves the effect unspent. A second attempt
// records the very same decision instead of signing a replacement.
func TestChannel5InterruptedFiling(t *testing.T) {
	env := newTestScheduledApproval(t)
	env.local.fail = errors.New("synthetic record unavailable")
	stored := env.mailAction("person@example.test")
	err := env.gate.Authorize(env.ctx, env.action(stored), nil)
	if runs, _ := env.effect.counts(); !errors.Is(err, env.local.fail) || runs != 0 {
		t.Fatal("missing durable record", err, runs)
	}
	env.local.fail = nil
	env.approve(stored)
}

// Revalidate even after logging. A changed approval between filing and
// the reserve cannot be spent on the old action.
func TestChannel5ChangedDuringFiling(t *testing.T) {
	env := newTestScheduledApproval(t)
	env.local.after = func() { env.manifest = ProgramSha256{2} }
	err := env.gate.Authorize(env.ctx, env.action(env.mailAction("person@example.test")), nil)
	if runs, _ := env.effect.counts(); err == nil || runs != 0 || env.local.pairs != 1 {
		t.Fatal("stale grant ran", err, runs)
	}
}
