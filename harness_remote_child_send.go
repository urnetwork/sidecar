//go:build !ios_extension && !sidecar_http && !js

// A tainted launch leaving an isolated peer boundary needs the same
// one-use kind 24 decision as an outward send (§7.10).
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sync/atomic"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Pin actual settings and service reach for the receiving incarnation.
// No caller-supplied machine or egress string can supply this view.
func (self *Sidecar) childReach(ctx context.Context, target RemoteHarnessTarget) (*harnessCrossingView, error) {
	return self.childReachWhile(ctx, target, target.currentScope)
}

// childReach while the target holds: under one configuration for a request,
// and past it for an agent already started (RemoteHarnessTarget.standing).
func (self *Sidecar) childReachWhile(ctx context.Context, target RemoteHarnessTarget, holds func() bool) (*harnessCrossingView, error) {
	store, err := self.EnclaveSettingsStore()
	if err != nil || store == nil || target.scope == nil || !holds() {
		return nil, ErrHarnessRpcRefused
	}
	place, err := store.place()
	if err != nil || place == nil || place.memberId != target.MemberId || place.sidecarId != target.CallerId {
		return nil, ErrHarnessRpcRefused
	}
	read, err := store.readAt(ctx, place, target.EnclaveId)
	if err != nil {
		return nil, ErrHarnessRpcRefused
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil, ErrHarnessRpcRefused
	}
	view, err := sponsorCrossingView(self, read, target.MemberId, state, self.clock.Now())
	if err != nil || view.guest != target.writer || view.enclave.Incarnation != target.Incarnation || "enclave:"+view.enclave.Name != target.Name ||
		!holds() {
		return nil, ErrHarnessRpcRefused
	}
	return view, nil
}

// The native approver sees the exact bounded invocation. The full
// rendered send fields, including the recipient, supply field 6.
// secrets are the daemon's credentials, which §27.7's secret rule reads; nil holds the rule.
func (self *harnessChildOffer) sendAction(run *HarnessRun, view *harnessCrossingView, secrets SafetySecretMatcher) (*StoredCanonicalAction, error) {
	if !view.valid() || len(run.TaintReasons()) == 0 {
		return nil, ErrHarnessRpcRefused
	}
	mode, ok := enclaveEgressBridgeMode(view.mode)
	egress := uint32(mode)
	if view.mode == EnclaveEgressDirect {
		egress = approvalComputeEgressModeDirect
	} else if !ok {
		return nil, ErrHarnessRpcRefused
	}
	body, err := json.Marshal(self)
	if err != nil {
		return nil, err
	}
	fields := &protocol.SendFields{TargetAgent: self.Name, TargetMemberId: view.sponsor.Bytes(), Text: string(body)}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(fields)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(encoded)
	reasons := []string{}
	for _, reason := range run.TaintReasons() {
		if reason == RunTaintFileMissing || reason == "" {
			return nil, ErrHarnessRpcRefused
		}
		reasons = append(reasons, string(reason))
	}
	facts := &SafetyAutoFacts{Text: fields.Text, Secrets: secrets}
	if self.Budget != nil {
		cap := &SafetyAutoBudget{Period: approvalComputeBudgetPeriodRun, AmountNanoUsd: self.Budget.RunNanoUsd}
		if self.Budget.DayNanoUsd > cap.AmountNanoUsd {
			cap.AmountNanoUsd, cap.Period = self.Budget.DayNanoUsd, approvalComputeBudgetPeriodDay
		}
		if self.Budget.MonthNanoUsd > cap.AmountNanoUsd {
			cap.AmountNanoUsd, cap.Period = self.Budget.MonthNanoUsd, approvalComputeBudgetPeriodMonth
		}
		facts.LaunchBudget = cap
	}
	return NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionTaintedSend), Version: canonicalActionVersionCompute,
		Tool: HarnessToolAgentLaunch, Subject: view.guest.Bytes(), Enclave: view.enclave, EgressMode: egress, Send: fields, BodySha256: digest[:],
		TaintReasons: reasons, Auto: SafetyAutoFields(SidecarActionTaintedSend, facts, nil)})
}

// A grant releases one exact invocation in this process. Replaying
// a past recorded outcome cannot open another connection.
type harnessChildGrant struct {
	owner    *Sidecar
	target   RemoteHarnessTarget
	offer    *harnessChildOffer
	parent   *harnessAgent
	reach    *harnessCrossingView
	action   *StoredCanonicalAction
	released atomic.Bool
}

// A changed reach, settings writer or ACL pin always needs a new request.
func (self *harnessChildGrant) current(ctx context.Context) bool {
	return self.reaches(ctx, false)
}

// Whether the agent that was started may go on. The request was bound to one
// configuration, and the work outlives it, as on a device: an agent that
// writes its first message makes its own repo, a statement in the network's
// log. The enclave, its settings and what it reaches must still be the same.
func (self *harnessChildGrant) stands(ctx context.Context) bool {
	return self.reaches(ctx, true)
}

// See current and stands.
func (self *harnessChildGrant) reaches(ctx context.Context, started bool) bool {
	if !self.target.standing() || self.parent.isClosed() {
		return false
	}
	if self.target.EnclaveId == (Id{}) {
		return self.target.DeviceId != (Id{}) && self.target.DeviceId == self.target.writer
	}
	holds := self.target.currentScope
	if started {
		holds = self.target.standing
	}
	fresh, err := self.owner.childReachWhile(ctx, self.target, holds)
	return err == nil && (started || proto.Equal(fresh.pin, self.reach.pin)) && fresh.sameReach(self.reach)
}

// The launch as its approver sees it, held to this daemon's credentials as they are now.
func (self *harnessChildGrant) sendAction(view *harnessCrossingView) (*StoredCanonicalAction, error) {
	// with none to read, the rule holds and the person decides
	secrets, _ := self.owner.safetySecrets()
	return self.offer.sendAction(self.parent.run, view, secrets)
}

// Spend only against the freshly reconstructed request.
func (self *harnessChildGrant) Run(ctx context.Context, key []byte) ([]byte, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || len(key) != sha256.Size || !self.current(ctx) {
		return nil, ErrSidecarEffectNotDone
	}
	current, err := self.sendAction(self.reach)
	if err != nil || !bytes.Equal(current.Bytes, self.action.Bytes) || spend == nil || spend.ApprovalId == (Id{}) ||
		!bytes.Equal(spend.Action, current.Bytes) || ctx.Err() != nil || !self.released.CompareAndSwap(false, true) {
		return nil, ErrSidecarEffectNotDone
	}
	return spend.ApprovalId.Bytes(), nil
}

// The exact mode and dial decision are also checked against the guest's
// applied network state, before a child sees its task or model.
func (self *harnessChildGrant) prepare(ctx context.Context) error {
	if self.target.EnclaveId == (Id{}) {
		if !self.current(ctx) {
			return ErrHarnessRpcRefused
		}
		return nil
	}
	view, err := self.owner.childReach(ctx, self.target)
	if err != nil {
		return err
	}
	self.reach = view
	self.offer.Egress = view.mode
	self.offer.Dials = view.dials
	if !self.parent.run.Tainted() || !view.reaches() {
		return nil
	}
	self.action, err = self.sendAction(view)
	if err != nil {
		return err
	}
	outcome, err := self.parent.run.Authorize(ctx, &HarnessAuthorizeRequest{Kind: SidecarActionTaintedSend, Action: self.action, PolicyRisk: SidecarRiskNormal,
		AgentAskedRisk: SidecarRiskNormal, Uses: 1, Effect: self})
	if err != nil || outcome == nil || outcome.State != ApprovalOutcomeDone || outcome.Err != nil || !self.released.Load() || !self.current(ctx) {
		if ctx.Err() == nil && !self.current(ctx) {
			// for this device's log: an approval holds for the enclave and the configuration its card was made at
			return fmt.Errorf("%w: the enclave or the network's configuration changed while a person decided", ErrHarnessRpcRefused)
		}
		return ErrHarnessRpcRefused
	}
	return ctx.Err()
}

// A recording of an isolated setting is not proof it has taken
// effect. Consult the serving guest and its current sponsor settings.
func (self *Harness) appliedChildReach(ctx context.Context, offer *harnessChildOffer) bool {
	if self.profile() != HarnessProfileEnclave {
		return offer.Egress == "" && !offer.Dials
	}
	role, ok := self.container.(harnessCrossingRole)
	if !ok {
		return false
	}
	current, err := role.crossingView(ctx)
	return err == nil && current.valid() && current.mode == offer.Egress && current.dials == offer.Dials
}
