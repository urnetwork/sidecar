//go:build !ios_extension && !sidecar_http && !js

// Person-confirmed movement between two devices of the same member
// (QD-2228). Rebuild the context independently at each device. The wire
// carries selectors and a decision identifier, never a history or grant.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// The review is distinct from an enclave admission and a local start.
type HarnessDeviceReview struct {
	Target         HarnessDeviceTarget `json:"target"`
	ConfirmationId Id                  `json:"confirmation_id"`
	AgentName      string              `json:"agent_name,omitempty"`
	Plan           SessionContinuePlan `json:"plan"`
}

// Only catalog availability can differ between devices (QD-2091).
func (self HarnessDeviceReview) stamp() (string, error) {
	p := &self.Plan
	t := self.Target
	if self.ConfirmationId == (Id{}) || t.Network == (Id{}) || t.Member == (Id{}) || t.Caller == (Id{}) ||
		t.Device == (Id{}) || t.Device == t.Caller || p.Enclave != nil || p.Live || p.LiveUnknown != "" ||
		p.AgentId == (Id{}) || p.RunId == (Id{}) || p.EntryId == (Id{}) || p.NodeId == (Id{}) || p.Model == "" ||
		p.Act != SessionContinueActContinue && p.Act != SessionContinueActFork {
		return "", ErrSessionEnclaveConfirm
	}
	p.PreviousModelHere = false
	data, err := json.Marshal(self)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return harnessDeviceContinuePrefix + self.ConfirmationId.String() + ":" + hex.EncodeToString(sum[:]), nil
}

// Both peers must still be admitted readers of this exact member's vault.
// A valid transport or local claim cannot stand in for this check.
func (self *SessionContinue) deviceReaders(target HarnessDeviceTarget, local Id) bool {
	if self == nil || self.harness == nil || self.harness.profile() != HarnessProfileLocal ||
		self.reader == nil || self.reader.record == nil || self.reader.record.writer == nil ||
		self.reader.record.writer.sidecarId != local || local != target.Caller && local != target.Device {
		return false
	}
	if host := self.harness.appHost(); host != nil && host.Mobile() {
		return false
	}
	vault, err := self.reader.VaultId()
	auth := self.reader.record.writer.auth()
	if err != nil || auth == nil {
		return false
	}
	for _, peer := range []Id{target.Caller, target.Device} {
		member, ok := auth.Member(peer)
		if !ok || member != target.Member || !auth.Consented(vault, peer) || !auth.Reads(vault, peer) {
			return false
		}
	}
	return true
}

// The receiver checks its own verified branch and live source before
// spending and once more before starting. No decision is rolled back.
func (self *HarnessRpcServer) continueOnDevice(ctx context.Context, link HarnessAttachLink, peer Id, command *HarnessRpcCommand) (*HarnessRpcResponse, error) {
	spec, id, err := harnessReadContinuation(command, harnessDeviceContinuePrefix)
	if err != nil || spec.Model == "" || !harnessDeviceManagement(link) || !self.mayListAgents(ctx, link, peer) {
		return nil, ErrHarnessRpcRefused
	}
	grant := link.(*sshDeviceLink).grant
	core := grant.local.core
	if core == nil || peer != grant.source.Id || grant.target != grant.local.device || grant.verifyFollowed(ctx) != nil {
		return nil, ErrHarnessRpcRefused
	}
	// The receiving end of a person's link, on ur daemon as in an app: over the replica, else the daemon's own follower
	// (decided 2026-12-23, §7.10).
	capture := memberTeamScopeCapture(core.captureDaemonMemberTeamScope)
	target, err := core.currentHarnessDevice(ctx, capture, peer, grant.target)
	if err != nil || !core.deviceManagementAllowed(ctx, capture, target) {
		return nil, ErrHarnessRpcRefused
	}
	continues, err := core.SessionContinue()
	if err != nil || !continues.deviceReaders(target, grant.target) || continues.harness != self.harness {
		return nil, ErrSessionContinueRefused
	}
	current := func() bool {
		return self.mayListAgents(ctx, link, peer) && grant.verifyFollowed(ctx) == nil && core.deviceManagementAllowed(ctx, capture, target) &&
			continues.deviceReaders(target, grant.target) && ctx.Err() == nil
	}
	started, err := continues.receiveDeviceContinuation(ctx, target, spec, id, command.Id, core.LocalStore(), current)
	if err != nil {
		return nil, err
	}
	return NewHarnessRpcSuccess(command.Id, command.Type, started)
}

// Once its SSH role is established, the destination reopens only the
// caller's verified selectors. The second read follows the durable claim.
func (self *SessionContinue) receiveDeviceContinuation(ctx context.Context, target HarnessDeviceTarget, spec *SessionContinueSpec, id Id, expected string, store SidecarStore, current func() bool) (*SessionContinued, error) {
	if !current() || !self.deviceReaders(target, target.Device) {
		return nil, ErrSessionContinueRefused
	}
	rebuild := func() (*sessionContinueWork, error) {
		work, err := self.plan(ctx, spec)
		if err != nil || work.liveErr != nil {
			return nil, ErrSessionContinueRefused
		}
		review := HarnessDeviceReview{Target: target, ConfirmationId: id, AgentName: spec.Name, Plan: *work.plan}
		if stamp, err := review.stamp(); err != nil || stamp != expected || !current() {
			return nil, ErrSessionEnclaveConfirm
		}
		return work, nil
	}
	if _, err := rebuild(); err != nil {
		return nil, err
	}
	if err := self.harness.claimDeviceContinuation(store, id); err != nil {
		return nil, err
	}
	work, err := rebuild()
	if err != nil {
		return nil, err
	}
	started, err := self.start(ctx, spec, work)
	if err != nil || !current() {
		return nil, ErrSessionContinueRefused
	}
	return started, nil
}

// A failed or uncertain start still consumes its one-use confirmation.
func (self *Harness) claimDeviceContinuation(store SidecarStore, id Id) error {
	if store == nil || id == (Id{}) {
		return ErrSessionEnclaveConfirm
	}
	self.continuationLock.Lock()
	defer self.continuationLock.Unlock()
	decisions, err := store.Directory("continuations", "session")
	if err != nil {
		return err
	}
	return recordContinuationDecision(decisions, id.String(), id.Bytes())
}

// Keep the reviewed host fixed through reconnects and refuse a requested
// grant, command, enclave or differently sourced channel on the same id. The run that the link just started may have
// changed the configuration, so one on its way is waited for.
func (self HarnessDeviceTarget) ownsManagement(ctx context.Context, link *HarnessRemoteSession) bool {
	if link == nil || link.target != self.Device || link.codec == nil || link.enclaveEntry || link.runList ||
		link.runHosts || link.runLaunch || !harnessDeviceManagement(link.codec.link) {
		return false
	}
	grant := link.codec.link.(*sshDeviceLink).grant
	return grant.source.Id == self.Caller && grant.target == self.Device && grant.local.device == self.Caller &&
		grant.local.network == self.Network && grant.verifyFollowed(ctx) == nil
}

// No management channel is opened during preview. After confirmation
// there is exactly one send, with no redirect or recovery on disconnect.
// The link is the person's by permit, as every other link of ur daemon's.
func (self *Sidecar) sendDeviceContinuation(ctx context.Context, permit *harnessLinkPermit, review HarnessDeviceReview, current func() bool) (*SessionContinued, error) {
	stamp, err := review.stamp()
	if err != nil || !current() {
		return nil, ErrSessionEnclaveConfirm
	}
	cmd, err := harnessContinueSelectors(stamp, review.Plan, review.AgentName)
	if err != nil {
		return nil, err
	}
	lease, err := self.openHarnessManagementAs(ctx, permit, "device:"+review.Target.Device.String())
	if err != nil {
		return nil, err
	}
	defer lease.Close()
	var reply *HarnessRpcResponse
	err = lease.ask(ctx, lease.startTimeout(), func(ctx context.Context, link *HarnessRemoteSession) (err error) {
		if !review.Target.ownsManagement(ctx, link) || !current() {
			return ErrHarnessRpcRefused
		}
		reply, err = link.call(ctx, cmd, HarnessRpcContinue)
		if err != nil || reply == nil || !reply.Success || !review.Target.ownsManagement(ctx, link) || !current() {
			return ErrSessionContinueRefused
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var result SessionContinued
	if json.Unmarshal(reply.Data, &result) != nil || result.Plan == nil || result.Name == "" ||
		result.AgentId == (Id{}) || result.NewRunId == (Id{}) || result.NewRunId == review.Plan.RunId {
		return nil, ErrSessionContinueRefused
	}
	got := review
	got.Plan = *result.Plan
	if returned, err := got.stamp(); err != nil || returned != stamp {
		return nil, ErrSessionEnclaveConfirm
	}
	result.Plan = &review.Plan
	return &result, nil
}
