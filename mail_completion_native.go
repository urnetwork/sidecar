//go:build !ios_extension && !sidecar_http

// The native SDK's local-only requester (QD-2025), built from the same verified sources as a host's gate.
// It serves one send, personal address or unsubscribe a call. No installation, no alternative approver or standing
// grant, and no route into other outward actions.
package sidecar

import (
	"context"

	"google.golang.org/protobuf/proto"
)

// P as a check of an approved recipient reads it in this process: the installed gate's, and in an app with none, what
// the private gate below reads of the standing follower, so that a person's yes in the app is remembered there too
// (decision 280). Any installed gate keeps the check, a denial among them.
func (self *Sidecar) mailSpendState() (SpendState, error) {
	if !self.mailGateAbsent() {
		return self.approvalSpendState()
	}
	follower := self.ConfigFollower()
	if follower == nil {
		return nil, ErrApprovalNoState
	}
	standing, config := follower.StandingPolicy()
	if standing == nil || config == nil {
		return nil, ErrApprovalNoState
	}
	return follower.ApprovalStates(config)
}

// Builds the private gate once per verified config client and identity. A changed generation cannot spend a
// decision for its predecessor. Without the standing follower there is no local requester to serve the call.
func (self *MailClient) localCompletionGate(ctx context.Context, owner *Sidecar, engine *AclEngine) (*mailNativeGate, error) {
	self.completionGateLock.Lock()
	defer self.completionGateLock.Unlock()
	if existing := self.completionGate; existing != nil && existing.owner == owner && existing.current(engine) {
		return existing, nil
	}
	identity := owner.Identity()
	enrollment := owner.recordEnrollment()
	follower := owner.ConfigFollower()
	if identity == nil || identity.SidecarId != self.sidecarId || identity.NetworkId != self.networkId ||
		enrollment == nil || *enrollment != self.networkId || follower == nil {
		return nil, ErrApprovalNoState
	}
	standing, config := follower.StandingPolicy()
	if standing == nil || standing != engine || config == nil || engine.sidecarId != identity.SidecarId {
		return nil, ErrApprovalNoState
	}
	current := func(active *AclEngine) bool {
		if active != engine || !owner.mailGateAbsent() || owner.ConfigFollower() != follower {
			return false
		}
		live := owner.Identity()
		if live == nil || !identity.equal(live) || owner.recordEnrollment() != enrollment {
			return false
		}
		now, client := follower.StandingPolicy()
		verified, installed := config.State(), engine.State()
		return now == engine && client == config && config.Fork() == nil &&
			verified != nil && verified.NetworkId() == identity.NetworkId &&
			verified.IdentityKeyMatches(identity.SidecarId, identity.IdentityPublicKey) &&
			installed != nil && proto.Equal(verified.Pin(), installed.Pin())
	}
	states := func() (ApprovalStates, error) {
		if !current(engine) {
			return nil, ErrApprovalNoState
		}
		read, err := follower.ApprovalStates(config)
		if err != nil {
			return nil, err
		}
		latest := config.State()
		if latest == nil || !current(engine) || !proto.Equal(read.Pin(), latest.Pin()) {
			return nil, ErrApprovalNoState
		}
		return read, nil
	}
	if _, err := states(); err != nil {
		return nil, err
	}
	gate, err := owner.newApprovalGate(&ApprovalGateSources{States: states, Grants: engine})
	if err != nil {
		return nil, err
	}
	if _, err := gate.Reconcile(ctx); err != nil {
		return nil, err
	}
	if !current(engine) {
		return nil, ErrApprovalNoState
	}
	self.completionGate = &mailNativeGate{owner: owner, gate: gate, current: current}
	return self.completionGate, nil
}
