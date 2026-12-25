//go:build !ios_extension && !sidecar_http

// The page Worker's own approval gate (CO-48; §16.6, D-HARN-15): the page's Harness runs the apps' tools, and its outward
// calls wait for the person as a daemon's do. The page's approval channel shows and decides them (page_approval_channel.go,
// page_member_presence.go). Without this gate Authorize refuses each one.

package sidecar

import (
	"context"
)

// Installs the page's gate while the page stands as a full member device, and answers its removal, nil where a gate
// already stands. The gate reads the follower's state at each use, so once the page is revoked, forked or closed it files
// no request and spends no decision. Its inbox polls until ctx ends.
func (self *MemberReplica) InstallPageApprovalGate(ctx context.Context) (func(), error) {
	if err := self.pageMemberStanding(); err != nil {
		return nil, err
	}
	follower := self.follower
	engine, client := follower.StandingPolicy()
	if engine == nil {
		return nil, ErrApprovalNoState
	}
	sources := &ApprovalGateSources{
		Grants:      engine,
		Activations: NewAclGrantActivations(engine, client),
		States: func() (ApprovalStates, error) {
			if err := self.pageMemberStanding(); err != nil {
				return nil, err
			}
			return follower.ApprovalStates(follower.Client())
		},
	}
	// with no classifier here, every taint-driven request is the person's to decide
	if approver, err := self.running.SafetyAutoApprover(); err == nil {
		sources.Auto = approver
	}
	gate, remove, err := self.running.InstallApprovalGateIfAbsent(sources)
	if err != nil || gate == nil {
		return nil, err
	}
	if _, err := gate.Reconcile(ctx); err != nil {
		remove()
		return nil, err
	}
	go gate.Inbox().Run(ctx)
	return remove, nil
}
