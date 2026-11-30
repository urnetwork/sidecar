//go:build !ios_extension && !sidecar_http

// What auto_ok reads of the network (DESIGN-COMPUTE §27.9, §27.10, §16.6; CACL-M13-01), on the device legs that run
// the safety classifier (§27.5): this sidecar's auto_capable for a member, read from its verified state; whether the
// evidence list governing an action admits auto, read from the policy its follower compiled at that state's head; and
// ApprovalAutoAllowed, which joins that list with the compute block's approvals.auto, the network's say on whether
// the classifier may decide a kind. SAFE's SafetyComponent takes them as its AutoCapable and policy sources
// (safety_component.go); SAFE signs, and these only judge.
//
// Every read fails closed: no identity, no verified state or no compiled policy answers ErrApprovalNoState, which
// auto_ok takes as an ask. Safe for concurrent use: each read takes the follower's current state and holds no lock of
// its own.

package sidecar

import (
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether the network lets the classifier decide an approval of kind (DESIGN-COMPUTE §27.9's auto_ok): kind one of the
// five automatic approvals take (23 to 27), no requests rule governing the action, since no grant takes channel 4, the
// network's compute block letting auto decide kind (ComputePolicyView.ApprovalAutoAllowed, all five by default), and
// the governing evidence list admitting auto (AclLocalPolicy.EvidenceAdmitsAuto). Either policy nil answers no.
func ApprovalAutoAllowed(view *ComputePolicyView, local *AclLocalPolicy, kind SidecarActionKind, ruleId []byte) bool {
	switch {
	case view == nil || local == nil:
		return false
	case !slices.Contains(aclComputeApprovalKindsAll, kind) || 0 < len(ruleId):
		return false
	}
	return view.ApprovalAutoAllowed(kind) && local.EvidenceAdmitsAuto(ruleId)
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

// The compiled policy at this sidecar's verified state's head, ErrApprovalNoState while none is.
func (self *Sidecar) approvalAutoLocal() (*AclLocalPolicy, error) {
	follower := self.ConfigFollower()
	if follower == nil {
		return nil, ErrApprovalNoState
	}
	local := follower.AclLocal()
	if local == nil {
		return nil, ErrApprovalNoState
	}
	return local, nil
}

// Whether the evidence list governing action admits auto, as this device compiled the network's document
// (AclLocalPolicy.EvidenceAdmitsAuto).
func (self *Sidecar) EvidenceAdmitsAuto(action *protocol.CanonicalAction) (bool, error) {
	if action == nil {
		return false, nil
	}
	local, err := self.approvalAutoLocal()
	if err != nil {
		return false, err
	}
	return local.EvidenceAdmitsAuto(action.GetRuleId()), nil
}

// Whether this sidecar's network lets the classifier decide action of kind: the package's ApprovalAutoAllowed over its
// compute block (Sidecar.ComputePolicy) and its compiled policy.
func (self *Sidecar) ApprovalAutoAllowed(kind SidecarActionKind, action *protocol.CanonicalAction) (bool, error) {
	view, err := self.ComputePolicy()
	if err != nil {
		return false, err
	}
	local, err := self.approvalAutoLocal()
	if err != nil {
		return false, err
	}
	return ApprovalAutoAllowed(view, local, kind, action.GetRuleId()), nil
}
