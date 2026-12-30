//go:build !ios_extension

// Channel unlock (§16.6; owner decision 1151): one request of a computer's own that the person at it approved, after ur
// daemon had the system ask for the computer's unlock. The proof is the word of the computer the agent runs on, so it
// counts for less than a presence key's countersignature or another device's signature, stands in the record under a
// name of its own and never as either, and its decision is version 5's, which a build that does not know it refuses
// whole. The daemon signs one after the unlock (approvals_unlock_daemon.go); this file says what one is worth, at every
// spender, server gate and reader alike:
//
//	signer    the sidecar that asked, an approval-capable device of the member who approved: another sidecar's request
//	          takes channel device
//	once      an approval of one use, alone and not one of a rule's several approvers. A denial needs no unlock and is
//	          none of this channel's
//	action    approvalUnlockTakes', one of two:
//	            single   an act that is over once it ran, or a yes that ends with the session or the run it was given
//	                     to: the use of a git repository that is on the person's list already (owner decision 1212),
//	                     and a session's first change to a calendar account (record_approval_session.go).
//	                     With them a listen for this device's own mail (owner decision 1152)
//	            started  an act that lasts, on this list, where the person at the asking computer started it themselves
//	                     (person_start.go; owner decision 1472). That computer alone knows whether they did, says so to
//	                     nobody and neither shows nor keeps an unlock where it can't tell (approvalUnlockHere). Every
//	                     other reader takes its word, as for channel harness
//	          Everything else is refused, whoever started it: a template, an invite, access, a repository put on the list
//	          or let onto cloud computers, an enclave's direct egress, a payment
//	evidence  the governing list names unlock, or its document names no list at all. The compiled rows cannot tell a
//	          document that names all three of the others from one that names none, and they stay as they are, since
//	          every reader recompiles them: the computer that asks reads the document and refuses the first
//	          (AclLocalPolicy.EvidenceAdmitsUnlock). A server lets it pass, which gives a computer that lies nothing
//	          new, as such a document already takes its word on channel harness
//	kept      nothing. A recipient, a destination or a program that a phone's yes makes known stays unknown
//	          (MailApprovedRecipients, SafetyKnown), and no standing approval rests on an unlock
//
// Pure, safe for concurrent use. Nothing here creates, derives or unwraps a key.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// An action that lasts or lets somebody else in, and that a computer's own unlock doesn't approve: an agent asked for it,
// nobody can tell who did, or no unlock ever does.
var ErrApprovalUnlockLasting = errors.New("the computer's own unlock approves what lasts only where you started it yourself: approve it on another device or with a presence key")

// The acts an unlock approves whoever asks, each over once it ran. A kind that is not here is refused, a new one too
// until somebody judged it: approvalUnlockStarts has those that last and that the person may start. In neither: an invite,
// a write to what agents are configured by, an access request, an enclave's direct egress. Nor a payment, which no request
// carries yet, so that nothing says what a prompt for one would name.
var approvalUnlockKinds = []SidecarActionKind{
	SidecarActionAliasCreate,
	SidecarActionAliasDelete,
	SidecarActionDnsSet,
	SidecarActionDnsDelete,
	SidecarActionMail,
	SidecarActionRestore,
	SidecarActionEnclaveCreate,
	SidecarActionEnclaveDelete,
	SidecarActionFetchUnlistedUrl,
	SidecarActionTaintedSend,
	SidecarActionCalendarWrite,
	SidecarActionServiceWrite,
	SidecarActionSupportSend,
	SidecarActionMailUnsubscribe,
	SidecarActionDeliveryReview,
	SidecarActionGitPush,
	SidecarActionGivenFolderChange,
	SidecarActionRepositoryCreate,
}

// Whether a person decided on channel for one action: on another device, with a presence key or by the asking computer's
// unlock. What a decision also leaves behind for later asks for device or presence itself (see the file header).
func approvalPersonChannel(channel protocol.ApprovalChannel) bool {
	switch channel {
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE, ApprovalChannelUnlock:
		return true
	}
	return false
}

// Whether a decision is on channel unlock.
func approvalChannelUnlock(decision *StoredApprovalDecision) bool {
	return protocol.ApprovalChannel(decision.Decision.GetChannel()) == ApprovalChannelUnlock
}

// nil where an unlock may approve requester's own action, else ErrApprovalUnlockLasting: the file header's action row, as
// every reader but the asking computer has it.
func approvalUnlockTakes(action *StoredCanonicalAction, requester Id) error {
	err := approvalUnlockSingle(action, requester)
	if err != nil && approvalUnlockStarts(action, requester) == nil {
		return nil
	}
	return err
}

// approvalUnlockTakes on the asking computer itself, which knows whether its person started the act: person is the word of
// its own ledger (ApprovalRequestRow.Person).
func approvalUnlockHere(action *StoredCanonicalAction, requester Id, person bool) error {
	if person {
		return approvalUnlockTakes(action, requester)
	}
	return approvalUnlockSingle(action, requester)
}

// nil where action lasts and an unlock may approve it once requester's own person started it: owner decision 1472's list,
// with mail to one domain whose mail server can't be authenticated, until an end (owner decision 1558).
// Each is about requester itself or the person's own agent, and stands under Settings, Approvals with its end. A kind that
// is not here is refused.
func approvalUnlockStarts(action *StoredCanonicalAction, requester Id) error {
	if action == nil || action.Action == nil {
		return ErrApprovalUnlockLasting
	}
	canonical := action.Action
	kind := SidecarActionKind(canonical.GetKind())
	refused := fmt.Errorf("%w: kind %d", ErrApprovalUnlockLasting, canonical.GetKind())
	if canonical.GetScope() {
		return fmt.Errorf("%w: a template", ErrApprovalUnlockLasting)
	}
	takes := false
	switch kind {
	case SidecarActionPublish, SidecarActionListen, SidecarActionForward:
		ask, err := ParseAclGrantAction(canonical)
		if err != nil || ask.Subject != requester || ask.share() && kind != SidecarActionForward {
			return fmt.Errorf("%w: a grant that is not this computer's own", ErrApprovalUnlockLasting)
		}
		takes = !slices.Contains(ask.Allow, protocol.AclAction_ACL_ACTION_SSH)
	case SidecarActionExpose:
		takes = bytes.Equal(canonical.GetTargetSidecarId(), requester.Bytes())
	case SidecarActionEgressChange:
		takes = len(canonical.GetSubject()) == len(Id{})
	case SidecarActionComputeBudgetRaise:
		// a gateway grant's limit has no agent, and nothing here takes a raise of it back
		takes = len(canonical.GetBudget().GetAgentId()) == len(Id{})
	case SidecarActionProgramShare, SidecarActionProgramSchedule:
		takes = true
	case SidecarActionAliasCreate:
		takes = canonical.GetAliasGroup() != "" && len(canonical.GetGrantDst()) == 0 && len(canonical.GetGrantAllow()) == 0
	case SidecarActionMailTlsUnauthenticated:
		// one without an end is for another device or a key
		takes = canonical.GetHost() != "" && 0 < canonical.GetExpiresMillis() && !AclGrantHasNoEnd(canonical.GetExpiresMillis())
	case SidecarActionThreadsFinish:
		plan, err := readThreadFinishAction(canonical.GetDeviceAction())
		takes = err == nil && plan.Always
	}
	if !takes {
		return refused
	}
	return nil
}

// nil where an unlock approves requester's own action whoever asked for it.
func approvalUnlockSingle(action *StoredCanonicalAction, requester Id) error {
	if action == nil || action.Action == nil {
		return ErrApprovalUnlockLasting
	}
	canonical := action.Action
	kind := SidecarActionKind(canonical.GetKind())
	switch {
	case canonical.GetScope():
		return fmt.Errorf("%w: a template", ErrApprovalUnlockLasting)
	case kind == SidecarActionThreadsFinish:
		plan, err := readThreadFinishAction(canonical.GetDeviceAction())
		if err != nil || plan.Always {
			return fmt.Errorf("%w: a repository's standing Finish", ErrApprovalUnlockLasting)
		}
		return nil
	case kind == SidecarActionGitRepositoryUse:
		// one that is on the person's list already, for the session or the run that asks: what puts one there, or lets it
		// onto their cloud computers, lasts
		use, err := parseGitRepositoryUse(canonical.GetDeviceAction())
		if err != nil || !use.Reason.session() {
			return fmt.Errorf("%w: a git repository that agents may use from then on", ErrApprovalUnlockLasting)
		}
		return nil
	case kind == SidecarActionAssistantUse:
		return fmt.Errorf("%w: an outside assistant that reads from then on", ErrApprovalUnlockLasting)
	case kind == SidecarActionListen:
		if _, ok := approvalMailListen(canonical, requester); !ok {
			return fmt.Errorf("%w: a listen that is not for this device's mail", ErrApprovalUnlockLasting)
		}
		return nil
	case !slices.Contains(approvalUnlockKinds, kind):
		return fmt.Errorf("%w: kind %d", ErrApprovalUnlockLasting, canonical.GetKind())
	case canonical.GetAliasGroup() != "":
		return fmt.Errorf("%w: a mail address of a group, whose members then read what comes to it", ErrApprovalUnlockLasting)
	case len(canonical.GetGrantDst()) != 0 || len(canonical.GetGrantAllow()) != 0 || len(canonical.GetShareNetworkId()) != 0:
		return fmt.Errorf("%w: a grant", ErrApprovalUnlockLasting)
	}
	return nil
}

// The receiver's socket name, smtp/25/mx or a Team scope's beneath it, where canonical is requester's own listen on it
// and on nothing else: the one grant an unlock approves (owner decision 1152). It lets this device take the mail that
// is sent to its person's addresses, and nobody in.
func approvalMailListen(canonical *protocol.CanonicalAction, requester Id) (string, bool) {
	if SidecarActionKind(canonical.GetKind()) != SidecarActionListen || canonical.GetScope() || len(canonical.GetGrantDst()) != 1 {
		return "", false
	}
	ask, err := ParseAclGrantAction(canonical)
	if err != nil || ask.Subject != requester || ask.share() || len(ask.Ports) != 0 ||
		!slices.Equal(ask.Allow, []protocol.AclAction{protocol.AclAction_ACL_ACTION_LISTEN}) {
		return "", false
	}
	name, socket := strings.CutPrefix(canonical.GetGrantDst()[0], "sock:")
	if !socket {
		return "", false
	}
	if scope, scoped := strings.CutPrefix(name, aclMailReceiverName+"."); name != aclMailReceiverName &&
		(!scoped || scope == "" || strings.Trim(scope, "abcdefghijklmnopqrstuvwxyz0123456789-") != "") {
		return "", false
	}
	return name, true
}

// Channel unlock's signer, decision and action, nil where they hold: spendable's signer step for it. The caller has
// verified the signature and that the signer is an approval-capable device of the approver.
func spendUnlockRules(decision *StoredApprovalDecision, signerId Id, action *StoredCanonicalAction, spender Id) *SpendRefusal {
	if signerId != spender {
		return spendRefuse(SpendRefusalSigner, errors.New("an unlock's decision another sidecar signed"))
	}
	if body := decision.Decision; body.GetVersion() != approvalDecisionVersionUnlock || body.GetUses() != 1 {
		return spendRefuse(SpendRefusalUnlock, fmt.Errorf("an unlock's decision at version %d for %d uses", body.GetVersion(), body.GetUses()))
	}
	if err := approvalUnlockTakes(action, spender); err != nil {
		return spendRefuse(SpendRefusalUnlock, err)
	}
	return nil
}

// What a SpendState that has the policy's document says of channel unlock. One that has the rows alone, a server gate's
// or a reader's of another device's grant, answers none, and the rows' list decides.
type SpendUnlockState interface {
	EvidenceAdmitsUnlock(action *StoredCanonicalAction) bool
}

// The evidence step for channel unlock under rule.
func spendUnlockEvidence(state SpendState, action *StoredCanonicalAction, rule SpendRule) bool {
	if !approvalUnlockListed(rule.Evidence()) {
		return false
	}
	document, answers := state.(SpendUnlockState)
	return !answers || document.EvidenceAdmitsUnlock(action)
}

// Refuses an unlock in a set of more than one decision, or under a rule that asks several approvers: whoever wrote such
// a rule wants more than one computer's word.
func spendUnlockAlone(decisions []*StoredApprovalDecision, rule SpendRule) *SpendRefusal {
	if !slices.ContainsFunc(decisions, approvalChannelUnlock) {
		return nil
	}
	if 1 < len(decisions) {
		return spendRefuse(SpendRefusalUnlock, errors.New("an unlock's decision beside another"))
	}
	if rule != nil && 1 < rule.ApproverCount() {
		return spendRefuse(SpendRefusalUnlock, fmt.Errorf("an unlock's decision toward %d approvers", rule.ApproverCount()))
	}
	return nil
}

// Whether one unlock of memberId's is all that rule asks for action, which the computer offers it on and a request's
// approvals count it by: it spends alone or not at all, so one that needs another approval beside it is worth nothing.
func approvalUnlockWhole(state SpendState, action *StoredCanonicalAction, rule SpendRule, memberId Id) bool {
	return approvalSetWhole(rule, []Id{memberId}) && spendUnlockEvidence(state, action, rule)
}

// Whether the document's list that governs an action takes an unlock: that of the requests rule ruleId names, else the
// document's evidenceDefault. A policy that names no list does; one this device has not compiled, and a rule it does
// not hold, do not.
func (self *AclLocalPolicy) EvidenceAdmitsUnlock(ruleId []byte) bool {
	if self == nil {
		return false
	}
	if len(ruleId) == 0 {
		return self.unlockDefault
	}
	request := self.Request(ruleId)
	return request != nil && request.AdmitsUnlock
}

// The asking daemon's reading, from the policy it compiled at the state's head. A network with no document has none that
// names a list.
func (self *ConfigApprovalStates) EvidenceAdmitsUnlock(action *StoredCanonicalAction) bool {
	if action == nil || action.Action == nil {
		return false
	}
	if self.unlocks == nil && !self.acl.Rows().GetHasDocument() {
		return true
	}
	return self.unlocks.EvidenceAdmitsUnlock(action.Action.GetRuleId())
}

var _ SpendUnlockState = (*ConfigApprovalStates)(nil)
