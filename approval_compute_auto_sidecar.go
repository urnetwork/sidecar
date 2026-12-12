//go:build !ios_extension && !sidecar_http

// What auto_ok reads of the network (DESIGN-COMPUTE §27.9, §27.10, §16.6; CACL-M13-01), on the device legs that run
// the safety classifier (§27.5). The verified state supplies auto_capable for a member. Its compiled policy supplies
// the network's one approvals.auto switch (QD-1676). SAFE checks the person's mode and acknowledgment separately.
//
// Every read fails closed: no identity, no verified state or no compiled policy answers ErrApprovalNoState, which
// auto_ok takes as an ask. Safe for concurrent use: each read takes the follower's current state and holds no lock of
// its own.

package sidecar

import (
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// The classifier can decide only kinds 23 to 27 and no requests rule's action. The network must allow it
// both in the supplied view and in the compiled policy that a spend will check.
func ApprovalAutoAllowed(view *ComputePolicyView, local *AclLocalPolicy, kind SidecarActionKind, ruleId []byte) bool {
	return len(ruleId) == 0 && slices.Contains(aclComputeApprovalKindsAll, kind) &&
		view.ApprovalAutoAllowed(kind) && local.approvalAutoAllowed()
}

// This sidecar's auto_capable for memberId (AclState.AutoCapable) at its verified state and that state's time: whether
// it may sign a channel-4 decision on its own runs' requests under memberId's settings.
func (self *Sidecar) AutoCapable(memberId Id) (bool, error) {
	identity := self.Identity()
	if identity == nil {
		return false, ErrSidecarNoIdentity
	}
	follower := self.ConfigFollower()
	if follower == nil {
		return false, ErrApprovalNoState
	}
	state := follower.VerifiedState()
	if state == nil {
		return false, ErrApprovalNoState
	}
	acl, err := state.Acl()
	if err != nil {
		return false, err
	}
	return acl.AutoCapable(identity.SidecarId, memberId, state.timeMs), nil
}

// Compatibility for the safety reader. The compiled network switch governs automatic approvals.
func (self *Sidecar) EvidenceAdmitsAuto(action *protocol.CanonicalAction) (bool, error) {
	allowed, err := self.ApprovalAutoAllowed(SidecarActionKind(action.GetKind()), action)
	if err == ErrComputePolicyUnread {
		return false, ErrApprovalNoState
	}
	return allowed, err
}

// Whether this sidecar's network lets the classifier decide action of kind: the package's ApprovalAutoAllowed over its
// compute block (Sidecar.ComputePolicy) and its compiled policy.
func (self *Sidecar) ApprovalAutoAllowed(kind SidecarActionKind, action *protocol.CanonicalAction) (bool, error) {
	if action == nil || SidecarActionKind(action.GetKind()) != kind {
		return false, nil
	}
	view, local, err := self.computePolicy()
	if err != nil {
		return false, err
	}
	if local == nil {
		return false, ErrApprovalNoState
	}
	return ApprovalAutoAllowed(view, local, kind, action.GetRuleId()), nil
}
