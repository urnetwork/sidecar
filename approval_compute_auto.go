//go:build !ios_extension

// Channel auto's authority (DESIGN-COMPUTE §27.9, §16.6's spend-check row; Appendix D's §2.9 I-8 and I-9 row; IC-22,
// IC-23; CACL-M13-01): what a channel-4 decision, the requesting device's own safety classifier's, spends on. SAFE
// signs it under auto_ok (safety_auto_ok.go); this file only judges it, in the spend check every spender runs
// (record_spend.go) and in spend step 3 (record_gate_spend.go):
//
//	signer     the decision's signer is its spender, s itself (AD1), auto_capable for d.approver_member_id at P
//	           (AclState.AutoCapable): an approval-capable device of that member, or the running incarnation of the
//	           member's agents' enclave deciding its own runs' requests
//	auto       d at version 3 with auto set; a at version 5, of kinds 23 to 27, field 70 saying basis taint and naming
//	           no rule, and naming no requests rule, so no grant ever spends it
//	evidence   the governing evidence list admits auto: the document's lists as this device compiled them
//	           (AclLocalPolicy.EvidenceAdmitsAuto), since rows carry the persons' channels alone
//	TS1        the request it answers was filed tainted, read where the daemon holds the request, spend step 3
//	           (approvalAutoRequestCheck)
//	never      at a server gate, which refuses channel 4 before anything else (SpendableAtGate); inside a GrantActivate
//	           (acl_grant.go); as one of several decisions or toward a rule's k above 1 (spendableSet); and at any
//	           state that cannot answer SpendAutoState, a reader's and a gate's among them
//
// Only the spending daemon's states, ConfigApprovalStates, answer SpendAutoState, reading auto_capable from the
// verified state and the evidence lists from the policy the daemon compiled at that state's head. A test's or another
// area's SpendState that answers none refuses every channel-4 decision, the closed direction.
//
// Pure, safe for concurrent use. Nothing here creates, derives or unwraps a key, and nothing linearizes. On every leg
// but the ios_extension legs, as record_spend.go is.

package sidecar

import (
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// What a SpendState answers for channel 4 (DESIGN-COMPUTE §27.9). A state that answers none spends no channel-4
// decision. Answers never change for one value.
type SpendAutoState interface {
	// §16.6's auto_capable(d, M) at P, at P's time.
	AutoCapable(sidecarId Id, memberId Id) bool
	// Whether the evidence list governing action admits auto, as the spender read the document at P's head: never
	// from rows, whose lists name the persons' channels alone (AclLocalPolicy.EvidenceAdmitsAuto).
	EvidenceAdmitsAuto(action *StoredCanonicalAction) bool
}

// Whether a decision is on channel 4.
func approvalChannelAuto(decision *StoredApprovalDecision) bool {
	return protocol.ApprovalChannel(decision.Decision.GetChannel()) == protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO
}

// The signer step for channel 4: s itself, auto_capable for the approver at P, at a state that can say so.
func spendAutoSigner(state SpendState, signerId Id, spender Id, approver Id) *SpendRefusal {
	if signerId != spender {
		return spendRefuse(SpendRefusalSigner, errors.New("a channel-4 decision another sidecar signed"))
	}
	auto, answers := state.(SpendAutoState)
	if !answers {
		return spendRefuse(SpendRefusalSigner, errors.New("a state that cannot say who decides automatically"))
	}
	if !auto.AutoCapable(signerId, approver) {
		return spendRefuse(SpendRefusalSigner, fmt.Errorf("sidecar %s may not decide automatically for member %s", signerId, approver))
	}
	return nil
}

// Channel 4's own rules on the decision and the action as stored, nil where they hold: the file comment's auto row.
func spendAutoRules(decision *StoredApprovalDecision, action *StoredCanonicalAction) *SpendRefusal {
	body := decision.Decision
	if body.GetVersion() != approvalDecisionVersionAuto || !body.GetAuto() || body.GetAutoVerdict() == nil {
		return spendRefuse(SpendRefusalAuto, fmt.Errorf("a channel-4 decision at version %d", body.GetVersion()))
	}
	canonical := action.Action
	kind := SidecarActionKind(canonical.GetKind())
	auto := canonical.GetAuto()
	switch {
	case canonical.GetVersion() != canonicalActionVersionCompute:
		return spendRefuse(SpendRefusalAuto, fmt.Errorf("an action at version %d", canonical.GetVersion()))
	case !slices.Contains(aclComputeApprovalKindsAll, kind):
		return spendRefuse(SpendRefusalAuto, fmt.Errorf("an action of kind %d, which no automatic decision takes", kind))
	case auto == nil || auto.GetBasis() != approvalComputeAutoBasisTaint:
		return spendRefuse(SpendRefusalAuto, errors.New("an action outward in any run, not only because its run is tainted"))
	case 0 < len(auto.GetRules()):
		return spendRefuse(SpendRefusalAuto, errors.New("an action whose field 70 names a rule"))
	case 0 < len(canonical.GetRuleId()):
		return spendRefuse(SpendRefusalAuto, errors.New("an action a requests rule names, which no automatic decision spends"))
	}
	return nil
}

// The evidence step for channel 4: whether the governing list admits auto, at a state that can say so.
func spendAutoEvidence(state SpendState, action *StoredCanonicalAction) bool {
	auto, answers := state.(SpendAutoState)
	return answers && auto.EvidenceAdmitsAuto(action)
}

// Refuses channel 4 in a set of more than one decision, or under a rule whose k is above 1: an automatic decision is
// never one of a k (§16.6), so it spends alone or not at all.
func spendAutoAlone(decisions []*StoredApprovalDecision, rule SpendRule) *SpendRefusal {
	if !slices.ContainsFunc(decisions, approvalChannelAuto) {
		return nil
	}
	if 1 < len(decisions) {
		return spendRefuse(SpendRefusalAuto, errors.New("a channel-4 decision beside another"))
	}
	if rule != nil && 1 < rule.ApproverCount() {
		return spendRefuse(SpendRefusalAuto, fmt.Errorf("a channel-4 decision toward %d approvers", rule.ApproverCount()))
	}
	return nil
}

// Refuses channel 4 wherever a server gate judges: a gate spends no automatic decision (§16.6, IC-22).
func spendAutoAtGate(decisions []*StoredApprovalDecision) *SpendRefusal {
	if slices.ContainsFunc(decisions, func(decision *StoredApprovalDecision) bool {
		return decision != nil && decision.Decision != nil && approvalChannelAuto(decision)
	}) {
		return spendRefuse(SpendRefusalAuto, errors.New("a channel-4 decision at a server gate"))
	}
	return nil
}

// TS1 for channel 4 (DESIGN-COMPUTE §27.9; DESIGN §16.6's spend step 3): an automatic decision spends only on a request
// its run filed tainted, ApprovalRequest.tainted, which the daemon's spend step 3 reads where it holds the request. Nil,
// or a *SpendRefusal.
func approvalAutoRequestCheck(request *StoredApprovalRequest, decisions []*StoredApprovalDecision) error {
	if !slices.ContainsFunc(decisions, approvalChannelAuto) {
		return nil
	}
	if request == nil || request.Request == nil || !request.Request.GetTainted() {
		return spendRefuse(SpendRefusalAuto, errors.New("a channel-4 decision on a request its run did not file tainted"))
	}
	return nil
}

// The daemon's reading of the evidence list governing action, from the policy it compiled at the state's head: no
// policy, or no action, admits nothing.
func (self *ConfigApprovalStates) EvidenceAdmitsAuto(action *StoredCanonicalAction) bool {
	if action == nil || action.Action == nil {
		return false
	}
	return self.local.EvidenceAdmitsAuto(action.Action.GetRuleId())
}

var _ SpendAutoState = (*ConfigApprovalStates)(nil)
