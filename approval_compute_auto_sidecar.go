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

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The classifier can decide only kinds 23 to 27 and no requests rule's action. The network must allow it
// both in the supplied view and in the compiled policy that a spend will check.
func ApprovalAutoAllowed(view *ComputePolicyView, local *AclLocalPolicy, kind SidecarActionKind, ruleId []byte) bool {
	return len(ruleId) == 0 && slices.Contains(aclComputeApprovalKindsAll, kind) &&
		view.ApprovalAutoAllowed(kind) && local.approvalAutoAllowed()
}

// Both the follower and its engine must have installed the very policy compiled for this verified head.
func (self *SidecarConfigFollower) approvalPolicyCurrent(state *ConfigState, local *AclLocalPolicy) bool {
	engine, client := self.StandingPolicy()
	if state == nil || local == nil || engine == nil || client == nil || client.Fork() != nil {
		return false
	}
	acl := self.AclFollower()
	if acl == nil || acl.args == nil || acl.args.Engine != engine {
		return false
	}
	current, _ := acl.localForState(state)
	installed := engine.installed.Load()
	return current == local && installed != nil && installed.local == local && installed.state != nil &&
		proto.Equal(installed.state.Pin(), state.Pin())
}

// The gate's approval states over one read of its standing client's verified state. While a new head installs,
// the current rows can still take a person's decision, their unlock of this computer among them where the document that
// the head names is compiled: what comes to the log beside it changes nothing there. No local policy then admits an
// automatic decision.
func (self *SidecarConfigFollower) ApprovalStates(client *ConfigClient) (ApprovalStates, error) {
	if self == nil || client == nil || self.Client() != client || client.Fork() != nil {
		return nil, ErrApprovalNoState
	}
	state := client.State()
	if state == nil {
		return nil, ErrApprovalNoState
	}
	local := self.AclLocal()
	if !self.approvalPolicyCurrent(state, local) {
		local = nil
	}
	states, err := NewConfigApprovalStates(state, false, local)
	if err != nil {
		return nil, err
	}
	if acl := self.AclFollower(); local == nil && acl != nil {
		states.unlocks, _ = acl.localForState(state)
	}
	if self.Client() != client || client.Fork() != nil {
		return nil, ErrApprovalNoState
	}
	return states, nil
}

// The states of this Sidecar's own standing client.
func (self *Sidecar) approvalUnlockStates() (ApprovalStates, error) {
	follower := self.ConfigFollower()
	if follower == nil {
		return nil, ErrApprovalNoState
	}
	return follower.ApprovalStates(follower.Client())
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
