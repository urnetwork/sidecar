//go:build !ios_extension && !sidecar_http && !js

// A tainted launch leaving an isolated peer boundary needs the same
// one-use kind 24 decision as an outward send (§7.10).
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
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
// and past it for one that is judged again (RemoteHarnessTarget.standing). It
// is for new work, which the enclave's privacy tier and the tiers' page have
// to admit (DESIGN-COMPUTE 59.5).
func (self *Sidecar) childReachWhile(ctx context.Context, target RemoteHarnessTarget, holds func() bool) (*harnessCrossingView, error) {
	view, err := self.childReachHeld(ctx, target, holds)
	if err != nil {
		return nil, err
	}
	if _, err := self.enclaveTierAllowed(ctx, view.enclave.Provider, ComputeLabel(view.enclave.Label)); err != nil {
		return nil, err
	}
	if !holds() {
		return nil, ErrHarnessRpcRefused
	}
	return view, nil
}

// What the target reaches now, for work that already runs there: it goes on
// where the enclave's tier is switched off (DESIGN-COMPUTE 59.5).
func (self *Sidecar) childReachHeld(ctx context.Context, target RemoteHarnessTarget, holds func() bool) (*harnessCrossingView, error) {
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

// Whether all that the request rests on is the same at the newest verified configuration. A changed right, reach or
// setting always needs a new request.
func (self *harnessChildGrant) current(ctx context.Context) bool {
	changed, err := self.changed(ctx)
	return err == nil && len(changed) == 0
}

// What of it changed since the request was made (harness_crossing_rights.go), or why that cannot be read.
func (self *harnessChildGrant) changed(ctx context.Context) ([]string, error) {
	if self.target.EnclaveId == (Id{}) {
		if !self.stands(ctx) {
			return nil, ErrHarnessRpcRefused
		}
		return nil, nil
	}
	if self.parent.isClosed() {
		return nil, ErrHarnessRpcRefused
	}
	fresh, err := self.owner.childReachWhile(ctx, self.target, self.target.standing)
	if err != nil {
		return nil, err
	}
	return self.reach.changedTo(fresh), nil
}

// Whether the agent that was started may go on. The request was bound to one
// configuration, and the work outlives it, as on a device: an agent that
// writes its first message makes its own repo, a statement in the network's
// log. The enclave, its settings and what it reaches must still be the same.
// Its privacy tier is asked of new work alone.
func (self *harnessChildGrant) stands(ctx context.Context) bool {
	if !self.target.standing() || self.parent.isClosed() {
		return false
	}
	if self.target.EnclaveId == (Id{}) {
		return self.target.DeviceId != (Id{}) && self.target.DeviceId == self.target.writer
	}
	fresh, err := self.owner.childReachHeld(ctx, self.target, self.target.standing)
	return err == nil && fresh.sameReach(self.reach)
}

// The same launch may be asked for again once its person's yes no longer held (SidecarReaskedEffect).
func (self *harnessChildGrant) AsksAgain() bool { return true }

// The launch as its approver sees it, held to this daemon's credentials as they are now.
func (self *harnessChildGrant) sendAction(view *harnessCrossingView) (*StoredCanonicalAction, error) {
	// with none to read, the rule holds and the person decides
	secrets, _ := self.owner.safetySecrets()
	return self.offer.sendAction(self.parent.run, view, secrets)
}

// Spend only against the freshly reconstructed request.
func (self *harnessChildGrant) Run(ctx context.Context, key []byte) ([]byte, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || len(key) != sha256.Size || spend == nil || spend.ApprovalId == (Id{}) || !bytes.Equal(spend.Action, self.action.Bytes) {
		return nil, ErrSidecarEffectNotDone
	}
	changed, err := self.changed(ctx)
	if err != nil {
		return nil, ErrSidecarEffectNotDone
	}
	current, err := self.sendAction(self.reach)
	if err != nil {
		return nil, ErrSidecarEffectNotDone
	}
	if len(changed) == 0 && !bytes.Equal(current.Bytes, self.action.Bytes) {
		changed = []string{harnessYesHeld}
	}
	if 0 < len(changed) {
		return nil, &harnessYesChangedError{what: changed}
	}
	if ctx.Err() != nil || !self.released.CompareAndSwap(false, true) {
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
	return self.ask(ctx, self.target.currentScope, nil)
}

// Asks once more where what an approval rested on changed after its use and before the launch left. Nothing was sent
// under it, and a launch nobody had to approve, or one whose rights stand, goes on.
func (self *harnessChildGrant) again(ctx context.Context) error {
	if self.action == nil {
		return nil
	}
	changed, err := self.changed(ctx)
	if err != nil || len(changed) == 0 {
		return err
	}
	return self.ask(ctx, self.target.standing, changed)
}

// Builds the request and asks for its one use, while the target holds: under one configuration at first, and under the
// one that ended it when it is asked again. told is what changed since a card before.
func (self *harnessChildGrant) ask(ctx context.Context, holds func() bool, told []string) error {
	asks := true
	self.released.Store(false)
	outcome, err := self.parent.run.authorizeStanding(ctx, nil, told, func([]string) (*HarnessAuthorizeRequest, error) {
		view, err := self.owner.childReachWhile(ctx, self.target, holds)
		if err != nil {
			return nil, err
		}
		holds = self.target.standing
		self.reach = view
		self.offer.Egress = view.mode
		self.offer.Dials = view.dials
		if carried := harnessCarriedBy(self.parent); carried != nil {
			// the asking session's own approval named this very reach, and its one use is this launch
			if !carried.approvedReach(view) {
				return nil, ErrHarnessRpcRefused
			}
			self.action, asks = nil, false
			return nil, errHarnessChildAsksNobody
		}
		if !self.parent.run.Tainted() || !view.reaches() {
			self.action, asks = nil, false
			return nil, errHarnessChildAsksNobody
		}
		if self.action, err = self.sendAction(view); err != nil {
			return nil, err
		}
		return &HarnessAuthorizeRequest{Kind: SidecarActionTaintedSend, Action: self.action, PolicyRisk: SidecarRiskNormal,
			AgentAskedRisk: SidecarRiskNormal, Uses: 1, Effect: self}, nil
	})
	if !asks {
		return nil
	}
	if err != nil || outcome == nil || outcome.State != ApprovalOutcomeDone || outcome.Err != nil || !self.released.Load() || !self.current(ctx) {
		var changed *harnessYesChangedError
		if err == nil && outcome != nil && errors.As(outcome.Err, &changed) {
			// for this device's log
			return fmt.Errorf("%w: %v", ErrHarnessRpcRefused, changed)
		}
		if ctx.Err() == nil && !self.current(ctx) {
			// for this device's log: the approval was used, and the enclave or its rights changed before the launch left
			return fmt.Errorf("%w: the enclave or what the approval rests on changed after it was given", ErrHarnessRpcRefused)
		}
		return ErrHarnessRpcRefused
	}
	return ctx.Err()
}

// Ends the asking of a launch that needs nobody's approval.
var errHarnessChildAsksNobody = errors.New("the launch needs no approval")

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
