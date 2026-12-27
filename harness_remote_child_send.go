//go:build !ios_extension && !sidecar_http && !js

// A tainted launch leaving an isolated peer boundary needs the same
// one-use kind 24 decision as an outward send (§7.10).
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Pin actual settings and service reach for the receiving incarnation.
// No caller-supplied machine or egress string can supply this view.
func (self *Sidecar) childReach(ctx context.Context, target RemoteHarnessTarget) (*harnessCrossingView, error) {
	store, err := self.EnclaveSettingsStore()
	if err != nil || store == nil || target.scope == nil || !target.currentScope() {
		return nil, ErrHarnessRpcRefused
	}
	place, err := store.place()
	if err != nil || place == nil || place.memberId != target.MemberId || place.sidecarId != target.CallerId {
		return nil, ErrHarnessRpcRefused
	}
	read, err := store.readAt(ctx, place, target.EnclaveId)
	if err != nil || read == nil || read.File == nil || read.Version == 0 || len(read.PassedOver) != 0 || read.base != read.Version {
		return nil, ErrHarnessRpcRefused
	}
	file := read.File
	if file.Role != "agents" || file.EnclaveId != target.EnclaveId || "enclave:"+file.Name != target.Name || len(file.Incarnations) == 0 {
		return nil, ErrHarnessRpcRefused
	}
	last := file.Incarnations[len(file.Incarnations)-1]
	if last == nil || last.SidecarId == nil || *last.SidecarId != target.writer || last.Incarnation != target.Incarnation || last.Step != EnclaveStepRunning {
		return nil, ErrHarnessRpcRefused
	}
	if _, err := self.enclaveTierAllowed(ctx, file.Provider, ComputeLabel(file.Label)); err != nil {
		return nil, err
	}
	state, err := self.verifiedConfigState()
	if err != nil || state == nil || !state.AuthFeatureOn(AuthFeatureEnclaves) {
		return nil, ErrHarnessRpcRefused
	}
	acl, err := state.Acl()
	if err != nil || acl == nil {
		return nil, ErrHarnessRpcRefused
	}
	now := time.UnixMilli(max(state.TimeMs(), self.clock.Now().UnixMilli()))
	admission, ok := ConfigRowEnclaveAdmission(state.SidecarRow(target.writer))
	if !ok || !admission.Agents || admission.MemberId != target.MemberId || admission.EnclaveTagId != EnclaveIdTagAtom(file.EnclaveId) ||
		!acl.EvsMember(target.writer, target.MemberId, now) || !target.currentScope() {
		return nil, ErrHarnessRpcRefused
	}
	view := &harnessCrossingView{read: read, owner: self, guest: target.writer, sponsor: target.MemberId, pin: acl.Pin(), mode: EnclaveEgressMode(file.Egress),
		dials:   acl.enclaveDials(AclSidecarSubject(target.writer), now),
		enclave: &protocol.EnclaveFields{EnclaveId: file.EnclaveId.Bytes(), Name: file.Name, Provider: file.Provider, Incarnation: last.Incarnation, Shape: file.Shape, Label: file.Label}}
	if !view.valid() {
		return nil, ErrHarnessRpcRefused
	}
	return view, nil
}

// The native approver sees the exact bounded invocation. The full
// rendered send fields, including the recipient, supply field 6.
func (self *harnessChildOffer) sendAction(run *HarnessRun, view *harnessCrossingView) (*StoredCanonicalAction, error) {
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
	facts := &SafetyAutoFacts{Text: fields.Text}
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
	if !self.target.currentScope() || self.parent.isClosed() {
		return false
	}
	if self.target.EnclaveId == (Id{}) {
		return self.target.DeviceId != (Id{}) && self.target.DeviceId == self.target.writer
	}
	fresh, err := self.owner.childReach(ctx, self.target)
	return err == nil && fresh.read.Version == self.reach.read.Version && fresh.read.WriterSidecarId == self.reach.read.WriterSidecarId &&
		fresh.mode == self.reach.mode && fresh.dials == self.reach.dials && proto.Equal(fresh.pin, self.reach.pin) && proto.Equal(fresh.enclave, self.reach.enclave)
}

// Spend only against the freshly reconstructed request.
func (self *harnessChildGrant) Run(ctx context.Context, key []byte) ([]byte, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || len(key) != sha256.Size || !self.current(ctx) {
		return nil, ErrSidecarEffectNotDone
	}
	current, err := self.offer.sendAction(self.parent.run, self.reach)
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
	if carried := harnessCarriedBy(self.parent); carried != nil {
		// the asking session's own approval named this very reach, and its one use is this launch
		if !carried.approvedReach(view) {
			return ErrHarnessRpcRefused
		}
		return ctx.Err()
	}
	if !self.parent.run.Tainted() || !view.reaches() {
		return nil
	}
	self.action, err = self.offer.sendAction(self.parent.run, view)
	if err != nil {
		return err
	}
	outcome, err := self.parent.run.Authorize(ctx, &HarnessAuthorizeRequest{Kind: SidecarActionTaintedSend, Action: self.action, PolicyRisk: SidecarRiskNormal,
		AgentAskedRisk: SidecarRiskNormal, Uses: 1, Effect: self})
	if err != nil || outcome == nil || outcome.State != ApprovalOutcomeDone || outcome.Err != nil || !self.released.Load() || !self.current(ctx) {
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
