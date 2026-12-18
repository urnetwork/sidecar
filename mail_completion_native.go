//go:build !ios_extension && !sidecar_http

// The native SDK's local-only requester (QD-2025), built from the same verified sources as a host's gate.
// No installation, no alternative approver or standing grant, and no route into other outward actions.
package sidecar

import "context"

// Builds the private gate once per verified config client and identity. A changed generation cannot spend a
// decision for its predecessor. Without the standing follower there is no local requester to serve the call.
func (self *MailClient) localCompletionGate(ctx context.Context, owner *Sidecar, engine *AclEngine) (*mailNativeGate, error) {
	self.completionGateLock.Lock()
	defer self.completionGateLock.Unlock()
	if existing := self.completionGate; existing != nil && existing.owner == owner && existing.current(engine) {
		return existing, nil
	}
	identity := owner.Identity()
	follower := owner.ConfigFollower()
	if identity == nil || identity.SidecarId != self.sidecarId || identity.NetworkId != self.networkId || follower == nil {
		return nil, ErrApprovalNoState
	}
	standing, config := follower.StandingPolicy()
	if standing == nil || standing != engine || config == nil {
		return nil, ErrApprovalNoState
	}
	current := func(active *AclEngine) bool {
		if active != engine || !owner.mailGateAbsent() || owner.ConfigFollower() != follower {
			return false
		}
		live := owner.Identity()
		if live == nil || live.NetworkId != identity.NetworkId || live.SidecarId != identity.SidecarId ||
			live.ClientId != identity.ClientId || live.Generation != identity.Generation {
			return false
		}
		now, client := follower.StandingPolicy()
		return now == engine && client == config && config.Fork() == nil
	}
	states := func() (ApprovalStates, error) {
		if !current(engine) {
			return nil, ErrApprovalNoState
		}
		return follower.ApprovalStates(config)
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
