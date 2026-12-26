//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An authority with a recovery that waits: what the network's rule says of it, and the admission that it began.
type pageRecoveryAuthority struct {
	*testActAuthority
	rule      SidecarRecoveryRule
	admission *SidecarAdmissionProposal
}

func (self *pageRecoveryAuthority) RecoveryRule(proposalId []byte) SidecarRecoveryRule {
	return self.rule
}

func (self *pageRecoveryAuthority) AdmissionSigning(signerId Id, sidecarId Id, memberId Id) SidecarAdmissionSigning {
	return SidecarAdmissionSigning{Counts: true, SignaturesNeeded: 1}
}

func (self *pageRecoveryAuthority) AdmissionProposals() []*SidecarAdmissionProposal {
	if self.admission == nil {
		return nil
	}
	return []*SidecarAdmissionProposal{self.admission}
}

// An open page of an admin's browser, over a recovery that memberId's code began for a new device.
type pageRecoveryWorld struct {
	*testApproverWorld
	alarms    *alarmTestWorld
	recovery  *pageRecoveryAuthority
	channel   *PageApprovalChannel
	proposal  [sha256.Size]byte
	recovered Id
	startedMs int64
}

func newPageRecoveryWorld(t *testing.T, mine bool, admin bool) *pageRecoveryWorld {
	t.Helper()
	alarms := newAlarmTestWorld(t)
	alarms.consentSelf()
	world := &pageRecoveryWorld{
		testApproverWorld: &testApproverWorld{t: t, sidecar: alarms.sidecar, authority: alarms.authority, memberId: alarms.memberId, log: &testApproverLog{}},
		alarms:            alarms, proposal: sha256.Sum256([]byte("a recovery")), recovered: NewId(), startedMs: alarms.clock.Now().UnixMilli(),
	}
	recovers := alarms.memberId
	if !mine {
		recovers = NewId()
	}
	world.recovery = &pageRecoveryAuthority{testActAuthority: alarms.authority, rule: SidecarRecoveryRule{StopBy: SidecarStopByOwner, WindowTimeMs: world.startedMs}}
	t.Cleanup(alarms.sidecar.InstallAuthority(world.recovery))
	t.Cleanup(alarms.sidecar.InstallApproverLog(world.log))
	world.channel = newTestPresencePageChannel(t, world.testApproverWorld)
	alarms.authority.stateLock.Lock()
	alarms.authority.covered[bridge.SignedType_SIGNED_RECOVERY_VETO] = true
	alarms.authority.stateLock.Unlock()
	alarms.apply(func(entry *SidecarAuthorityEntry) {
		entry.AdminMemberIds = []Id{NewId()}
		if admin {
			entry.AdminMemberIds = append(entry.AdminMemberIds, alarms.memberId)
		}
		entry.Windows = []SidecarRecoveryWindow{{ProposalId: world.proposal[:], State: SidecarRecoveryWindowPending, Start: alarms.n + 1, MemberId: recovers, SidecarId: &world.recovered, RecoverySigned: true}}
	})
	return world
}

// The admission that this person's own recovery began, in place of its alarm: it waits for one signature more. It is of a
// person who has another device, as every recovery is: the first device of somebody new takes an invite.
func (self *pageRecoveryWorld) asksSignature() {
	key := bytes.Repeat([]byte{7}, bridge.SigningPublicKeySize)
	self.recovery.admission = &SidecarAdmissionProposal{ProposalId: self.proposal[:], SidecarId: self.recovered, MemberId: self.memberId, IdentityPublicKey: key,
		RecoverySigned: true, WindowTimeMs: self.startedMs, CountedMemberIds: []Id{}, SignaturesNeeded: 1}
}

// The page's card of kind, nil where it has none.
func (self *pageRecoveryWorld) card(kind string) *PageApprovalItem {
	self.t.Helper()
	view, err := self.channel.Pending(self.t.Context(), "")
	if err != nil {
		self.t.Fatal(err)
	}
	for _, item := range view.Items {
		if item.Kind == kind {
			return &item
		}
	}
	return nil
}

func (self *pageRecoveryWorld) decision(card *PageApprovalItem, decision string) PageApprovalDecision {
	approvalId, err := ParseId(card.Id)
	if err != nil {
		self.t.Fatal(err)
	}
	return PageApprovalDecision{ApprovalId: approvalId, Decision: decision, Confirmation: card.Confirmation, SafetyNumber: card.SafetyNumber}
}

// The types of what was posted beside the browser's own key.
func (self *pageRecoveryWorld) posted() []bridge.SignedType {
	types := []bridge.SignedType{}
	for _, signed := range postedStatements(self.t, self.sidecar) {
		if signedType := bridge.SignedType(signed.GetType()); signedType != bridge.SignedType_SIGNED_KEY_REGISTER {
			types = append(types, signedType)
		}
	}
	return types
}

// A browser that holds no key stops its own network's recovery at once, and lets none on: neither the alarm nor the
// admission that it began.
func TestPageRecoveryIsStoppedWithoutAKeyAndNeverLetOn(t *testing.T) {
	world := newPageRecoveryWorld(t, true, true)
	card := world.card(SidecarApprovalRecoveryWindow)
	if card == nil || !slices.Equal(card.Decisions, []string{SidecarDecisionDeny}) || card.Presence != PagePresenceEnroll {
		t.Fatalf("the card: %+v", card)
	}
	window := DefaultConfigRecoverySettings().Window.Milliseconds()
	if said := card.Recovery; !said.Mine || said.MemberEmail != "" || said.StartedMillis != world.startedMs || said.GetsInMillis != world.startedMs+window ||
		!slices.Equal(said.Notes, []string{ApprovalNoteDoesRecoverMine, ApprovalNoteDoesRecoverCosign, ApprovalNoteDoesRecoverFrom}) {
		t.Errorf("it says %+v", said)
	}
	for _, decide := range []func(decision PageApprovalDecision) error{
		func(decision PageApprovalDecision) error { return world.channel.Decide(t.Context(), decision) },
		func(decision PageApprovalDecision) error {
			_, err := world.channel.DecideWithPresence(t.Context(), decision)
			return err
		},
	} {
		if err := decide(world.decision(card, SidecarDecisionApprove)); !errors.Is(err, ErrSidecarApprovalDecision) {
			t.Errorf("let on without a key: %v", err)
		}
	}

	world.asksSignature()
	// with no log to tell the new device's number over, nothing is signed, and the card asks for no key that wouldn't help
	if unnumbered := world.card(SidecarApprovalAdmission); unnumbered == nil || unnumbered.SafetyNumber != "" ||
		!slices.Equal(unnumbered.Decisions, []string{SidecarDecisionDeny}) || unnumbered.Presence != "" {
		t.Errorf("the admission's card with no number: %+v", unnumbered)
	}
	genesis := sha256.Sum256([]byte("the log of this network"))
	if err := world.sidecar.TrustFirstUse(genesis[:]); err != nil {
		t.Fatal(err)
	}
	admission := world.card(SidecarApprovalAdmission)
	if admission == nil || !slices.Equal(admission.Decisions, []string{SidecarDecisionDeny}) || admission.Presence != PagePresenceEnroll || admission.Recovery == nil {
		t.Fatalf("the admission's card: %+v", admission)
	}
	if _, err := world.channel.DecideWithPresence(t.Context(), world.decision(admission, SidecarDecisionApprove)); !errors.Is(err, ErrSidecarApprovalDecision) {
		t.Errorf("signed without a key: %v", err)
	}
	if posted := world.posted(); len(posted) != 0 {
		t.Fatalf("posted %v", posted)
	}

	if step, err := world.channel.DecideWithPresence(t.Context(), world.decision(card, SidecarDecisionDeny)); step != nil || err != nil {
		t.Fatalf("stopping it: %+v %v", step, err)
	}
	if posted := world.posted(); !slices.Equal(posted, []bridge.SignedType{bridge.SignedType_SIGNED_RECOVERY_VETO}) {
		t.Errorf("posted %v", posted)
	}
	if card := world.card(SidecarApprovalRecoveryWindow); card != nil {
		t.Errorf("a recovery that was stopped still waits: %+v", card)
	}
}

// With a key, letting one on takes it, from the key origin's own document; a page of ur.io's that ran the ceremony, one
// put away and a call without one leave the alarm open. Putting it away signs nothing.
func TestPageRecoveryIsLetOnWithTheBrowsersKeyAlone(t *testing.T) {
	world := newPageRecoveryWorld(t, false, true)
	browser := newTestPageBrowser(t)
	enrollTestPageKey(t, world.testApproverWorld, world.channel, browser)
	card := world.card(SidecarApprovalRecoveryWindow)
	if card == nil || !slices.Equal(card.Decisions, []string{SidecarDecisionApprove, SidecarDecisionDeny}) || card.Presence != PagePresenceReady || card.Recovery.Mine {
		t.Fatalf("the card: %+v", card)
	}
	approve := world.decision(card, SidecarDecisionApprove)
	if err := world.channel.Decide(t.Context(), approve); !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("without the key: %v", err)
	}
	ask := func() *PagePresenceStep {
		step, err := world.channel.DecideWithPresence(t.Context(), approve)
		if err != nil || step == nil || step.Ceremony == nil {
			t.Fatalf("it asks nothing: %+v %v", step, err)
		}
		return step
	}
	world.channel.CancelPresence(t.Context(), ask().SessionId)
	browser.getOrigin = testPresenceOrigin
	if _, err := browser.complete(world.channel, ask()); err == nil {
		t.Error("ur.io's own page let it on")
	}
	browser.getOrigin = ""
	if world.card(SidecarApprovalRecoveryWindow) == nil {
		t.Fatal("the alarm is gone")
	}
	if step, err := browser.complete(world.channel, ask()); err != nil || !step.Done {
		t.Fatalf("with the key: %+v %v", step, err)
	}
	if posted := world.posted(); len(posted) != 0 || world.card(SidecarApprovalRecoveryWindow) != nil {
		t.Errorf("posted %v, card %+v", posted, world.card(SidecarApprovalRecoveryWindow))
	}
}

// With a key, stopping one is signed under it, as the log asks of its device.
func TestPageRecoveryIsStoppedWithTheKeyWhereTheLogAsksIt(t *testing.T) {
	world := newPageRecoveryWorld(t, false, true)
	browser := newTestPageBrowser(t)
	enrollTestPageKey(t, world.testApproverWorld, world.channel, browser)
	deny := world.decision(world.card(SidecarApprovalRecoveryWindow), SidecarDecisionDeny)
	if err := world.channel.Decide(t.Context(), deny); !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("without the key: %v", err)
	}
	step, err := world.channel.DecideWithPresence(t.Context(), deny)
	if err != nil || step == nil {
		t.Fatalf("%+v %v", step, err)
	}
	if step, err = browser.complete(world.channel, step); err != nil || !step.Done {
		t.Fatalf("with the key: %+v %v", step, err)
	}
	if posted := world.posted(); !slices.Equal(posted, []bridge.SignedType{bridge.SignedType_SIGNED_RECOVERY_VETO}) {
		t.Errorf("posted %v", posted)
	}
}

// A person who may not stop a recovery is offered nothing of it.
func TestPageRecoveryOffersNothingToAPersonWhoMayNotStopIt(t *testing.T) {
	world := newPageRecoveryWorld(t, false, false)
	if card := world.card(SidecarApprovalRecoveryWindow); card != nil {
		t.Errorf("offered %+v", card)
	}
	items, err := world.sidecar.PendingApprovals()
	if err != nil || len(items) == 0 {
		t.Fatalf("the alarm itself is there: %+v %v", items, err)
	}
	if err := world.channel.Decide(t.Context(), PageApprovalDecision{ApprovalId: items[0].ApprovalId, Decision: SidecarDecisionApprove, Confirmation: "0"}); !errors.Is(err, ErrSidecarApprovalUnknown) {
		t.Errorf("decided unasked: %v", err)
	}
}

// A device that got in unseen can be taken away or its warning dismissed, and the card says whose it is.
func TestPageRecoveryUnseenIsShown(t *testing.T) {
	world := newPageRecoveryWorld(t, true, true)
	world.alarms.clock.advance(time.Minute)
	world.alarms.apply(func(entry *SidecarAuthorityEntry) {
		entry.Windows = []SidecarRecoveryWindow{{ProposalId: world.proposal[:], State: SidecarRecoveryWindowActivated, MemberId: world.memberId, SidecarId: &world.recovered}}
	})
	card := world.card(SidecarApprovalRecoveryUnseen)
	if card == nil || !slices.Equal(card.Decisions, []string{SidecarDecisionRevoke, SidecarDecisionDeny}) || !card.Recovery.Mine || len(card.Recovery.Notes) != 0 || card.Presence != "" {
		t.Fatalf("the card: %+v", card)
	}
	if err := world.channel.Decide(t.Context(), world.decision(card, SidecarDecisionDeny)); err != nil || world.card(SidecarApprovalRecoveryUnseen) != nil {
		t.Errorf("dismissing it: %v", err)
	}
}

// The signature under the admission of a device that a recovery brings takes the person's key in ur.io's page Worker, also
// where the log asks for none; every other admission and every other app stays as it was.
func TestPageRecoveryAdmissionIsKeyed(t *testing.T) {
	recovered, invited := &sidecarApprovalRecord{windowTimeMs: 1}, &sidecarApprovalRecord{}
	if !recovered.recoveryKeyed(true) || recovered.recoveryKeyed(false) || invited.recoveryKeyed(true) {
		t.Error("which admissions take the key")
	}
	world := newAlarmTestWorld(t)
	act, err := world.sidecar.newAct(SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	act.keyed = true
	if err := act.Add(bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{SidecarId: world.otherId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED}); err != nil {
		t.Fatal(err)
	}
	if _, err := act.Run(t.Context(), nil); !errors.Is(err, ErrSidecarActPresence) || len(postedStatements(t, world.sidecar)) != 0 {
		t.Errorf("signed without the key: %v", err)
	}
}

// The follower may close, or refuse the log, while a list waits for the devices' names: from then on no authority is in
// force, and the list takes nothing for this person's own and goes on.
func TestPageRecoveryWhereNoAuthorityIsInForce(t *testing.T) {
	world := newPageRecoveryWorld(t, true, true)
	if world.channel.ownMemberId() != world.memberId {
		t.Error("this device isn't its person's")
	}
	world.sidecar.InstallAuthority(world.recovery)()
	if world.sidecar.authority() != nil || world.channel.ownMemberId() != (Id{}) {
		t.Error("with no authority in force the device is somebody's")
	}
}
