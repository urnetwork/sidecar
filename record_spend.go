//go:build !ios_extension

// §16.6's spend check, spendable(d, a, s, P), run before any effect (D-MCP-12, R-MCP-9, I-8, I-16, AD1-AD4, FI-3,
// FI-7): by the executing daemon at spend step 1, by every server gate after its stored-result lookup, and by every
// reader's and api's GrantActivate and bridge-approval check as ACL-M2-07's AclSpendCheck. It is one pure function of
// the decision as received, the action as stored, the spender, the verifier's time and what SpendState says of P, so
// all three reach one verdict from one position, and it reads no local state and no clock of its own.
//
// In §16.6's order, each refusal a SpendRefusal with its code:
//
//	forked     P is a projection the spender knows forked (AD3), checked first
//	signer     d's signer resolves to the identity key P holds for signer_id on every channel, a sidecar's and never a
//	           presence key's (D-MCP-43): device, a sidecar other than s; harness, auto and unlock, s's own; presence,
//	           any sidecar, s included
//	signature  d verifies over its bytes as received, never a re-marshal (§6.9, SIGNED_APPROVAL_DECISION, purpose
//	           approval), the identity key's double signature first; for presence, then the countersignature beside it
//	           of the presence key its evidence's key_id names, registered to d.approver_member_id and live at P, over
//	           the signer's act (VerifyPresenceCountersignature; owner decision 821's answer 2), so a presence key's
//	           signature alone decides nothing
//	verdict    d.decision is approve
//	signer     the signer fits d.channel: device, an approval-capable device of d.approver_member_id other than s;
//	           harness, s itself, an approval-capable device of that member, since harness_ok's requester is the
//	           approver's own untagged consented sidecar and a read_only one signs no decision; presence, an
//	           approval-capable device of that member, s included, the countersignature showing only that a person
//	           was there, so a presence decision decides what its signing device may and nothing more; auto, s
//	           itself, auto_capable for that member (DESIGN-COMPUTE §16.6), which only a state that answers
//	           SpendAutoState can say. A harness decision's other conditions, taint included, are the signing
//	           daemon's, which no gate sees, so nothing here re-derives them
//	auto       channel 4's own rules (approval_compute_auto.go): d at version 3; a at version 5 of kinds 23 to 27,
//	           field 70 saying basis taint and naming no rule, no requests rule naming it. That its request was filed
//	           tainted (TS1) is spend step 3's, where the daemon holds the request (AD4 keeps it out of this input)
//	unlock     channel 6's own rules (approval_unlock.go): d at version 5 of one use; a an act that does not last; s an
//	           approval-capable device of the approver; never one of several decisions nor under a k above 1
//	requester  d.requester_sidecar_id = s (AD1)
//	payload    d.payload_sha256 = SHA-256(a as stored), and d's selection one a's events take
//	           (CheckApprovalDecisionSelection: DESIGN-COMPUTE §23.9's kind 25)
//	template   d.uses > 1 exactly when a is a template, scope = true (record.proto's uses comment)
//	expired    now <= d.not_after_millis plus the settings' skew, skipped for a use already reserved (spend step 1)
//	pin        d.auth_pin is 40 bytes' worth, its version <= P's, and its digest equals A_k wherever P retains k
//	rule       a rule governs a: a grant's requests rule still takes it at P, its subject s (SpendState.Govern)
//	approver   the approver is still eligible under P: one the rule names (SpendRule.Names), or an Owner or Admin
//	           whose decision meets §8.6's admin clause where that applies (SpendRule.ClauseAdmin), as the
//	           authorization log takes each decision it judges (acl_grant.go's grantQuorum)
//	evidence   d.channel is in the governing evidence list: the requests rule's, else the document's evidenceDefault,
//	           both from P's rows (QD-727); for auto, which rows never list, whether that list admits auto as the
//	           device read the document (SpendAutoState.EvidenceAdmitsAuto)
//
// Channel 4 spends only at the spending daemon: never at a server gate (SpendableAtGate refuses it first), never in a
// GrantActivate (acl_grant.go refuses it), never in a set of more than one decision or under a rule asking more than
// one approver, and never where the state cannot answer SpendAutoState, as a reader's and a gate's cannot.
//
// SpendableSet adds §16.6's k approvers: decisions of one approval and one request_sha256 from distinct eligible
// approvers, at least the rule's k of them ones the rule names, and meeting §8.6's admin clause, the budget the
// smallest uses and the expiry the earliest not_after. An Owner's or Admin's decision the rule does not name meets
// only the clause and is never one of the k, as the log's quorum counts it (owner decisions 349 and 471), so a set
// holding only such a decision spends nowhere: under the directory's rule, autogroup:dst-owner at k = 1, an Admin's
// lone decision on reach to another member's device spends at no gate, as its GrantActivate takes effect at no reader.
// A gate adds the field comparison (SpendableAtGate): a carries only fields its kind's server column lets a server path
// see (QD-064), and those equal the gate's own request.
//
// A presence decision's countersignature compares no signCount, here or anywhere (§16.6's countersign row): each
// statement carries its own nonce, and a decision is spent many times over (its uses, its retries, each reader's
// check).
//
// Nothing here creates, derives or unwraps a key, and nothing linearizes, so nothing calls testHookSecret or
// testHookBarrier. Package-level functions are safe for concurrent use, and so is a SpendCheck. On every leg but the
// ios_extension legs, whose forwarding role spends no decision, the sidecar_http page Worker's included: root Id, no
// connect type.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A decision does not spend: SpendRefusal says why.
var ErrSpendRefused = errors.New("approval decision does not spend")

// Why a decision does not spend, one value a step of §16.6's spendable. Stable text: vectors and records name these.
type SpendRefusalCode string

const (
	// P is a projection the spender knows forked (AD3).
	SpendRefusalForked SpendRefusalCode = "forked"
	// The signer resolves to no key P holds for the channel, or does not fit the channel.
	SpendRefusalSigner SpendRefusalCode = "signer"
	// The signature does not verify.
	SpendRefusalSignature SpendRefusalCode = "signature"
	// The decision denies.
	SpendRefusalVerdict SpendRefusalCode = "verdict"
	// The decision names another requester (AD1).
	SpendRefusalRequester SpendRefusalCode = "requester"
	// The decision hashes another action.
	SpendRefusalPayload SpendRefusalCode = "payload"
	// uses and scope disagree: a template under a single-use decision, or a multi-use decision of one action.
	SpendRefusalTemplate SpendRefusalCode = "template"
	// Past not_after.
	SpendRefusalExpired SpendRefusalCode = "expired"
	// auth_pin is malformed, ahead of P, or off P's chain where P retains its position.
	SpendRefusalPin SpendRefusalCode = "pin"
	// No rule governs the action at P that should: the rule is gone or no longer takes it.
	SpendRefusalRule SpendRefusalCode = "rule"
	// The approver is not eligible under P: the rule does not name it, and its decision meets no admin clause.
	SpendRefusalApprover SpendRefusalCode = "approver"
	// The channel is not in the governing evidence list.
	SpendRefusalEvidence SpendRefusalCode = "evidence"
	// Decisions of more than one approval or request, or one approver twice.
	SpendRefusalSet SpendRefusalCode = "set"
	// Fewer distinct approvers the rule names than its k, or §8.6's admin clause unmet.
	SpendRefusalQuorum SpendRefusalCode = "quorum"
	// The action carries a field no server path may see, or its fields differ from the gate's request.
	SpendRefusalGateField SpendRefusalCode = "gate_field"
	// The inputs or the state cannot be judged: none given, or a state that holds no keys.
	SpendRefusalState SpendRefusalCode = "state"
	// An ApprovalCancel that names another approval, or does not parse.
	SpendRefusalCancel SpendRefusalCode = "cancel"
	// A channel-4 decision outside channel auto's rules (DESIGN-COMPUTE §27.9): not at version 3; an action not at
	// version 5 of kinds 23 to 27 with field 70's basis taint and no rule, or one a requests rule names; no request it
	// binds that was filed tainted; at a server gate; or one of several decisions or of a k above 1.
	SpendRefusalAuto SpendRefusalCode = "auto"
	// A channel-6 decision outside channel unlock's rules (approval_unlock.go): not at version 5 or of more than one
	// use, on an action that lasts, or one of several decisions or of a k above 1.
	SpendRefusalUnlock SpendRefusalCode = "unlock"
)

// One refusal: its code and what did not hold, ids and positions only (I-13).
type SpendRefusal struct {
	Code SpendRefusalCode
	// nil for none
	Cause error
}

// ErrSpendRefused, the code and the cause.
func (self *SpendRefusal) Error() string {
	if self.Cause == nil {
		return fmt.Sprintf("%s: %s", ErrSpendRefused, self.Code)
	}
	return fmt.Sprintf("%s: %s: %s", ErrSpendRefused, self.Code, self.Cause)
}

// ErrSpendRefused and the cause.
func (self *SpendRefusal) Unwrap() []error {
	if self.Cause == nil {
		return []error{ErrSpendRefused}
	}
	return []error{ErrSpendRefused, self.Cause}
}

// A refusal with a cause, nil for none.
func spendRefuse(code SpendRefusalCode, cause error) *SpendRefusal {
	return &SpendRefusal{Code: code, Cause: cause}
}

// The code an error from this file carries, empty for nil or any other error.
func SpendRefusalCodeOf(err error) SpendRefusalCode {
	refusal := &SpendRefusal{}
	if errors.As(err, &refusal) {
		return refusal.Code
	}
	return ""
}

// The spend check's settings.
type SpendSettings struct {
	// How far past a decision's not_after_millis a client still spends it, for the clock skew between approver,
	// spender and server: §8.6's ±60 s, which every reader's GrantActivate check applies alike. A gate judges on its
	// own server time with none (SpendableAtGate). Non-positive allows none.
	DecisionSkew time.Duration
}

// §8.6's values.
func DefaultSpendSettings() *SpendSettings {
	return &SpendSettings{
		DecisionSkew: 60 * time.Second,
	}
}

// What a spend is judged on besides the decision and P. AD4: a gate's inputs hold no run id, agent id, recipient or
// preview, so this holds none either.
type SpendInput struct {
	// a, as stored: the action every decision hashes, a multi-use decision's template.
	Action *StoredCanonicalAction
	// s: the sidecar spending, at a gate the bearer token's ur_sidecar_id.
	Spender Id
	// The verifier's time: the daemon's clock, the gate's server time, or a log entry's time at a reader.
	Now time.Time
	// A use of the decision is reserved already, so spend step 3's expiry bounds the retry and this check skips its
	// own (§16.6's spend step 1).
	Reserved bool
}

// §16.6's spendable(d, a, s, P) on one decision: nil when d spends, else a *SpendRefusal. See the file header.
func Spendable(decision *StoredApprovalDecision, input *SpendInput, state SpendState, settings *SpendSettings) error {
	if settings == nil {
		settings = DefaultSpendSettings()
	}
	if refusal := spendCheckInputs(decision, input, state); refusal != nil {
		return refusal
	}
	if state.Forked() {
		return spendRefuse(SpendRefusalForked, nil)
	}
	if refusal := spendDecision(decision, input, state, settings.DecisionSkew); refusal != nil {
		return refusal
	}
	rule, err := state.Govern(input.Action, input.Spender, input.Now)
	if err != nil {
		return spendRefuse(SpendRefusalRule, err)
	}
	if refusal := spendAutoAlone([]*StoredApprovalDecision{decision}, rule); refusal != nil {
		return refusal
	}
	if refusal := spendUnlockAlone([]*StoredApprovalDecision{decision}, rule); refusal != nil {
		return refusal
	}
	if refusal := spendUnderRuleAt(decision, rule, input.Action, state); refusal != nil {
		return refusal
	}
	return nil
}

// What k decisions spend for: the approval, the request, and the budget and expiry the set has.
type SpendBudget struct {
	ApprovalId    Id
	RequestSha256 [sha256.Size]byte
	// The smallest uses.
	Uses uint32
	// The earliest not_after_millis.
	NotAfterMillis int64
	// The distinct approvers, sorted: those the rule names, and any Owner or Admin whose decision only meets §8.6's
	// admin clause.
	ApproverMemberIds []Id
}

// §16.6's k approvers: every decision spendable, all of one approval_id and request_sha256, each approver once, at
// least the governing rule's k of them ones it names, an Owner's or Admin's decision it does not name counting for the
// admin clause alone (owner decision 471), and §8.6's admin clause met. The budget is the smallest uses and the expiry
// the earliest not_after, every decision's in the set. nil and a *SpendRefusal when the set does not spend.
func SpendableSet(decisions []*StoredApprovalDecision, input *SpendInput, state SpendState, settings *SpendSettings) (*SpendBudget, error) {
	return spendableSet(decisions, input, state, settings.decisionSkew())
}

// SpendableSet under a skew the caller fixes.
func spendableSet(decisions []*StoredApprovalDecision, input *SpendInput, state SpendState, skew time.Duration) (*SpendBudget, error) {
	return spendableLocalSet(decisions, input, state, skew, nil, nil)
}

// Only the local gate can supply a runner's proof. Keep the public and
// server inputs unchanged. The basis is one person's decision, never
// one vote in a multi-person approval.
func spendableLocalSet(decisions []*StoredApprovalDecision, input *SpendInput, state SpendState, skew time.Duration, request *StoredApprovalRequest, standing *programStandingDecision) (*SpendBudget, error) {
	if len(decisions) == 0 {
		return nil, spendRefuse(SpendRefusalSet, errors.New("no decision"))
	}
	for _, decision := range decisions {
		if refusal := spendCheckInputs(decision, input, state); refusal != nil {
			return nil, refusal
		}
	}
	if standing != nil && (len(decisions) != 1 || !standing.binds(request, decisions[0]) || input.Spender != standing.runner || input.Action.PayloadSha256() != standing.action) {
		return nil, spendRefuse(SpendRefusalSigner, nil)
	}
	if state.Forked() {
		return nil, spendRefuse(SpendRefusalForked, nil)
	}
	first := decisions[0].Decision
	if len(first.GetApprovalId()) != recordIdByteCount || len(first.GetRequestSha256()) != sha256.Size {
		return nil, spendRefuse(SpendRefusalSet, errors.New("a decision its parser did not check"))
	}
	budget := &SpendBudget{
		ApprovalId:     recordIdOf(first.GetApprovalId()),
		RequestSha256:  [sha256.Size]byte(first.GetRequestSha256()),
		Uses:           first.GetUses(),
		NotAfterMillis: first.GetNotAfterMillis(),
	}
	for _, decision := range decisions {
		body := decision.Decision
		if !bytes.Equal(body.GetApprovalId(), first.GetApprovalId()) || !bytes.Equal(body.GetRequestSha256(), first.GetRequestSha256()) {
			return nil, spendRefuse(SpendRefusalSet, errors.New("decisions of more than one request"))
		}
		approver := recordIdOf(body.GetApproverMemberId())
		if slices.Contains(budget.ApproverMemberIds, approver) {
			return nil, spendRefuse(SpendRefusalSet, fmt.Errorf("two decisions of approver %s", approver))
		}
		if refusal := spendDecisionAt(decision, input, state, skew, standing); refusal != nil {
			return nil, refusal
		}
		budget.ApproverMemberIds = append(budget.ApproverMemberIds, approver)
		budget.Uses = min(budget.Uses, body.GetUses())
		budget.NotAfterMillis = min(budget.NotAfterMillis, body.GetNotAfterMillis())
	}
	rule, err := state.Govern(input.Action, input.Spender, input.Now)
	if err != nil {
		return nil, spendRefuse(SpendRefusalRule, err)
	}
	// an automatic decision is never one of a k: it spends alone, under a k of 1 (DESIGN-COMPUTE §16.6)
	if refusal := spendAutoAlone(decisions, rule); refusal != nil {
		return nil, refusal
	}
	if refusal := spendUnlockAlone(decisions, rule); refusal != nil {
		return nil, refusal
	}
	for _, decision := range decisions {
		if refusal := spendUnderRuleWithBasis(decision, rule, input.Action, state, standing); refusal != nil {
			return nil, refusal
		}
	}
	// only the approvers the rule names count toward k, as the log's quorum counts them (acl_grant.go): an Owner or
	// Admin it does not name is in the set for the admin clause alone
	namedCount := 0
	for _, approver := range budget.ApproverMemberIds {
		if rule.Names(approver) {
			namedCount += 1
		}
	}
	if namedCount < rule.ApproverCount() {
		return nil, spendRefuse(SpendRefusalQuorum, fmt.Errorf("%d of %d approvers the rule names", namedCount, rule.ApproverCount()))
	}
	if !rule.AdminClauseMet(budget.ApproverMemberIds) {
		return nil, spendRefuse(SpendRefusalQuorum, errors.New("a grant touching others needs an admin's approval"))
	}
	slices.SortFunc(budget.ApproverMemberIds, Id.Cmp)
	return budget, nil
}

// The skew, none for nil settings' defaults.
func (self *SpendSettings) decisionSkew() time.Duration {
	if self == nil {
		return DefaultSpendSettings().DecisionSkew
	}
	return self.DecisionSkew
}

// Refuses a call with nothing to judge.
func spendCheckInputs(decision *StoredApprovalDecision, input *SpendInput, state SpendState) *SpendRefusal {
	switch {
	case decision == nil || decision.Decision == nil || decision.Signed == nil:
		return spendRefuse(SpendRefusalState, errors.New("no decision"))
	case input == nil || input.Action == nil || input.Action.Action == nil:
		return spendRefuse(SpendRefusalState, errors.New("no action"))
	case state == nil:
		return spendRefuse(SpendRefusalState, errors.New("no state"))
	}
	return nil
}

// spendable's steps before "under P": signer, signature, verdict, requester, payload, template, expiry and pin.
func spendDecision(decision *StoredApprovalDecision, input *SpendInput, state SpendState, skew time.Duration) *SpendRefusal {
	return spendDecisionAt(decision, input, state, skew, nil)
}

// A verified standing decision has a private local signer check. All
// decisions still need a live key, signature, payload, pin and expiry.
func spendDecisionAt(decision *StoredApprovalDecision, input *SpendInput, state SpendState, skew time.Duration, standing *programStandingDecision) *SpendRefusal {
	body := decision.Decision
	approver := recordIdOf(body.GetApproverMemberId())
	channel := protocol.ApprovalChannel(body.GetChannel())

	// the signer's identity key, then the signatures over the bytes as received
	signerId, refusal := spendDecisionSignerAt(decision, state, standing)
	if refusal != nil {
		return refusal
	}
	if protocol.ApprovalVerdict(body.GetDecision()) != protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE {
		return spendRefuse(SpendRefusalVerdict, nil)
	}

	// A standing decision or a signature made on a harness's behalf
	// can never release an action that did not pass review.
	if approvalPersonAlone(SidecarActionKind(input.Action.Action.GetKind())) && !approvalPersonDecision(decision) {
		return spendRefuse(SpendRefusalSigner, errors.New("this action needs the person's own decision"))
	}
	if SidecarActionKind(input.Action.Action.GetKind()) == SidecarActionDeliveryReview {
		review, err := parseDeliveryReviewAction(input.Action.Action.GetDeviceAction())
		if err != nil || review.ExpiresMillis < body.GetNotAfterMillis() || input.Now.UnixMilli() >= review.ExpiresMillis && !input.Reserved {
			return spendRefuse(SpendRefusalExpired, err)
		}
	}

	// the signer fits the channel
	switch channel {
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE:
		if signerId == input.Spender {
			return spendRefuse(SpendRefusalSigner, errors.New("a device decision the spender signed itself"))
		}
		if !state.ApprovalCapable(signerId, approver) {
			return spendRefuse(SpendRefusalSigner, fmt.Errorf("sidecar %s is no approval-capable device of member %s", signerId, approver))
		}
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS:
		if signerId != input.Spender {
			return spendRefuse(SpendRefusalSigner, errors.New("a harness decision another sidecar signed"))
		}
		if !state.ApprovalCapable(signerId, approver) {
			return spendRefuse(SpendRefusalSigner, fmt.Errorf("sidecar %s is no approval-capable device of member %s", signerId, approver))
		}
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE:
		// the countersignature adds that a person was there, never what the device may decide (D-MCP-43)
		if !state.ApprovalCapable(signerId, approver) {
			return spendRefuse(SpendRefusalSigner, fmt.Errorf("sidecar %s is no approval-capable device of member %s", signerId, approver))
		}
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO:
		// spendable only by its signer, auto_capable for the approver, and only within channel 4's own rules
		// (DESIGN-COMPUTE §27.9)
		if refusal := spendAutoSigner(state, signerId, input.Spender, approver); refusal != nil {
			return refusal
		}
		if refusal := spendAutoRules(decision, input.Action); refusal != nil {
			return refusal
		}
	case ApprovalChannelUnlock:
		if !state.ApprovalCapable(signerId, approver) {
			return spendRefuse(SpendRefusalSigner, fmt.Errorf("sidecar %s is no approval-capable device of member %s", signerId, approver))
		}
		if refusal := spendUnlockRules(decision, signerId, input.Action, input.Spender); refusal != nil {
			return refusal
		}
	}

	if recordIdOf(body.GetRequesterSidecarId()) != input.Spender {
		return spendRefuse(SpendRefusalRequester, nil)
	}
	payloadSha256 := input.Action.PayloadSha256()
	if !bytes.Equal(body.GetPayloadSha256(), payloadSha256[:]) {
		return spendRefuse(SpendRefusalPayload, nil)
	}
	if err := CheckApprovalDecisionSelection(decision, input.Action); err != nil {
		// a kind-25 approval spends on the events it selected, which its action holds (DESIGN-COMPUTE §23.9)
		return spendRefuse(SpendRefusalPayload, err)
	}
	if (1 < body.GetUses()) != input.Action.Action.GetScope() {
		return spendRefuse(SpendRefusalTemplate, fmt.Errorf("uses %d, scope %t", body.GetUses(), input.Action.Action.GetScope()))
	}
	if !input.Reserved && body.GetNotAfterMillis()+max(0, skew.Milliseconds()) < input.Now.UnixMilli() {
		return spendRefuse(SpendRefusalExpired, nil)
	}

	pin := body.GetAuthPin()
	current := state.Pin()
	switch {
	case pin == nil || len(pin.GetChain()) != sha256.Size:
		return spendRefuse(SpendRefusalPin, errors.New("a malformed auth_pin"))
	case current == nil || current.GetVersion() < pin.GetVersion():
		return spendRefuse(SpendRefusalPin, fmt.Errorf("auth_pin %d is ahead of P", pin.GetVersion()))
	}
	if chain, retained := state.ChainAt(pin.GetVersion()); retained && !bytes.Equal(chain[:], pin.GetChain()) {
		return spendRefuse(SpendRefusalPin, fmt.Errorf("auth_pin %d is off P's chain", pin.GetVersion()))
	}
	return nil
}

// spendUnderRuleAt with no state to read channel 4's evidence from, so a channel-4 decision is refused at evidence: what
// a caller judging the persons' channels alone takes (mail_approved.go).
func spendUnderRule(decision *StoredApprovalDecision, rule SpendRule) *SpendRefusal {
	return spendUnderRuleAt(decision, rule, nil, nil)
}

// spendable's "under P": the approver still eligible, one the rule names or an Owner or Admin whose decision meets
// §8.6's admin clause where that applies, and the channel in the governing evidence list, which for channel 4 is the
// device's reading of the document at state (spendAutoEvidence), rows listing the persons' channels alone. So one
// decision judged alone, as the log judges each a GrantActivate embeds, spends for the clause where the rule does not
// name its approver; only a set's count asks whether it is one of the k.
func spendUnderRuleAt(decision *StoredApprovalDecision, rule SpendRule, action *StoredCanonicalAction, state SpendState) *SpendRefusal {
	return spendUnderRuleWithBasis(decision, rule, action, state, nil)
}

// Channel 5 itself is never evidence. The current rule must accept the
// channel on which the member approved the schedule.
func spendUnderRuleWithBasis(decision *StoredApprovalDecision, rule SpendRule, action *StoredCanonicalAction, state SpendState, standing *programStandingDecision) *SpendRefusal {
	body := decision.Decision
	approver := recordIdOf(body.GetApproverMemberId())
	if action != nil && canonicalActionAsksForAgents(action.Action.GetVersion()) && !harnessGrantDecision(body) {
		return spendRefuse(SpendRefusalEvidence, nil)
	}
	if !rule.Names(approver) && !rule.ClauseAdmin(approver) {
		return spendRefuse(SpendRefusalApprover, nil)
	}
	channel := protocol.ApprovalChannel(body.GetChannel())
	if channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO {
		if !spendAutoEvidence(state, action) {
			return spendRefuse(SpendRefusalEvidence, errors.New("the governing evidence list does not admit auto"))
		}
		return nil
	}
	if channel == ApprovalChannelUnlock {
		if !spendUnlockEvidence(state, action, rule) {
			return spendRefuse(SpendRefusalEvidence, errors.New("the governing evidence list does not admit unlock"))
		}
		return nil
	}
	if channel == ApprovalChannelStanding {
		if standing == nil || rule.ApproverCount() != 1 || !rule.Names(standing.member) {
			return spendRefuse(SpendRefusalEvidence, nil)
		}
		channel = standing.channel
	}
	if !slices.Contains(rule.Evidence(), channel) {
		return spendRefuse(SpendRefusalEvidence, nil)
	}
	return nil
}

// The ApprovalCancel a server gate (POST /approval/cancel) or the requesting daemon takes for decision (§16.6's cancel
// row): the decision verifies under its signer as the spend check resolves it, and the cancel is §6.9's Signed of type
// SIGNED_APPROVAL_CANCEL under purpose approval, naming the decision's approval_id, signed by its approver, the
// identity key of an approval-capable device of d.approver_member_id at P. A presence key signs no cancel (D-MCP-43),
// and a countersignature beside one is ignored. A cancel only takes uses away, so neither expiry, the pin nor the
// approver's eligibility bars one. nil, or a *SpendRefusal.
func CheckApprovalCancel(cancel *bridge.Signed, decision *StoredApprovalDecision, state SpendState) error {
	if cancel == nil || decision == nil || decision.Decision == nil || decision.Signed == nil || state == nil {
		return spendRefuse(SpendRefusalState, errors.New("nothing to judge"))
	}
	if refusal := spendVerifyDecision(decision, state); refusal != nil {
		return refusal
	}
	return checkApprovalCancelBy(cancel, decision.Decision.GetApprovalId(), recordIdOf(decision.Decision.GetApproverMemberId()), state)
}

// That cancel cancels approvalId and an approval-capable device of approver at P signs it with its identity key. nil, or
// a *SpendRefusal.
func checkApprovalCancelBy(cancel *bridge.Signed, approvalId []byte, approver Id, state SpendState) error {
	if cancel.GetType() != uint32(bridge.SignedType_SIGNED_APPROVAL_CANCEL) {
		return spendRefuse(SpendRefusalCancel, fmt.Errorf("a Signed of type %#x", cancel.GetType()))
	}
	body := &protocol.ApprovalCancel{}
	if err := proto.Unmarshal(cancel.GetBody(), body); err != nil || len(body.ProtoReflect().GetUnknown()) != 0 {
		return spendRefuse(SpendRefusalCancel, errors.New("a cancel that does not parse"))
	}
	if !bytes.Equal(body.GetApprovalId(), approvalId) {
		return spendRefuse(SpendRefusalCancel, errors.New("a cancel of another approval"))
	}
	signerId, err := IdFromBytes(cancel.GetSignerId())
	if err != nil || len(cancel.GetKeyId()) != 0 {
		// a presence key's signature alone, among others, cancels nothing (D-MCP-43)
		return spendRefuse(SpendRefusalSigner, errors.New("no sidecar's identity key signs the cancel"))
	}
	if !state.ApprovalCapable(signerId, approver) {
		return spendRefuse(SpendRefusalSigner, fmt.Errorf("sidecar %s is no approval-capable device of member %s", signerId, approver))
	}
	identityKey := state.IdentityKey(signerId)
	if identityKey == nil {
		return spendRefuse(SpendRefusalSigner, fmt.Errorf("sidecar %s has no identity key at P", signerId))
	}
	if err := bridge.VerifySigned(cancel, ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_CANCEL, bridge.SignedKeyAlgSigning, identityKey); err != nil {
		return spendRefuse(SpendRefusalSignature, err)
	}
	return nil
}

// That a decision verifies under the keys its channel names, as spendDecision resolves them, nothing more: a channel-4
// decision under its signer's identity key, so the person's device may cancel one, which only takes uses away.
func spendVerifyDecision(decision *StoredApprovalDecision, state SpendState) *SpendRefusal {
	_, refusal := spendDecisionSigner(decision, state)
	return refusal
}

// The sidecar that signed a decision, once its signatures verify as its channel names them: on every channel the
// identity key P admits for signer_id, a double signature over the bytes as received, checked first; for presence,
// then the countersignature beside it of the presence key its evidence's key_id names, registered to
// d.approver_member_id and live at P, over that signer's act, as VerifyPresenceSigned reads the two (D-MCP-43, owner
// decision 821's answer 2). A Signed that carries a key_id is a presence key's own signature, which decides nothing
// alone. Whether the signer fits the channel is the caller's. The *SpendRefusal of the step that failed, or nil.
func spendDecisionSigner(decision *StoredApprovalDecision, state SpendState) (Id, *SpendRefusal) {
	return spendDecisionSignerAt(decision, state, nil)
}

// The schedule's runner can sign a single request it made. A generic
// intake, a server gate and other devices have no local standing proof.
func spendDecisionSignerAt(decision *StoredApprovalDecision, state SpendState, standing *programStandingDecision) (Id, *SpendRefusal) {
	signed := decision.Signed
	channel := protocol.ApprovalChannel(decision.Decision.GetChannel())
	switch channel {
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS,
		protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE, ApprovalChannelUnlock:
	case ApprovalChannelStanding:
		if standing == nil || !bytes.Equal(signed.GetSignerId(), standing.runner[:]) {
			return Id{}, spendRefuse(SpendRefusalSigner, nil)
		}
	default:
		return Id{}, spendRefuse(SpendRefusalSigner, fmt.Errorf("channel %d", decision.Decision.GetChannel()))
	}
	signerId, err := IdFromBytes(signed.GetSignerId())
	if err != nil || len(signed.GetKeyId()) != 0 {
		return Id{}, spendRefuse(SpendRefusalSigner, errors.New("no sidecar's identity key signs it"))
	}
	identityKey := state.IdentityKey(signerId)
	if identityKey == nil {
		return Id{}, spendRefuse(SpendRefusalSigner, fmt.Errorf("sidecar %s has no identity key at P", signerId))
	}
	if err := decision.Verify(bridge.SignedKeyAlgSigning, identityKey); err != nil {
		return Id{}, spendRefuse(SpendRefusalSignature, err)
	}
	if channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE {
		return signerId, nil
	}
	approver := recordIdOf(decision.Decision.GetApproverMemberId())
	key := state.PresenceKey(signed.GetWebauthn().GetKeyId(), approver)
	if key == nil {
		return Id{}, spendRefuse(SpendRefusalSigner, fmt.Errorf("no live presence key of member %s countersigns it", approver))
	}
	if err := verifyPresenceCountersignatureOf(state.Browser(signerId), signed, ApprovalPurpose, key); err != nil {
		return Id{}, spendRefuse(SpendRefusalSignature, err)
	}
	return signerId, nil
}

// What a server gate's own request shows of the action it acts on, which the action's fields must equal (§16.6's gate
// clause: host, port, audience, expiry, name and rdata). Kind picks which fields compare.
type SpendGateFields struct {
	Kind SidecarActionKind
	// A publish's host, port, audience and expiry. A request's audience of 0 compares as members, 1, since a publish's
	// action always writes the resolved value (plan-MCP-wire-enum-numbers).
	Host          string
	Port          uint32
	Audience      uint32
	ExpiresMillis int64
	// A publish's sign-in fields (owner decisions 811, 812), which a version-6 action carries: open routes, and the
	// visitors-pay mode in AclVisitorPays' numbers. An action that sets neither matches only false and off, and off
	// compares alike whether written as 0 or as AclVisitorPays' off.
	OpenRoutes  bool
	VisitorPays uint32
	// A version-7 re-file's predecessor grant id (QD-1867), which the gate already holds; nil for any other publish,
	// which matches only an action naming none, so no gate passes a re-file it did not see as one.
	PredecessorGrantId []byte
	// A DNS write's name, type, value (its rdata) and ttl (§12.8).
	DnsName  string
	DnsType  string
	DnsValue string
	DnsTtl   uint32
}

// The gate clause: the action is of the request's kind, carries no field its kind's server column does not let a
// server path see (QD-064, CheckCanonicalActionForServer), and every field the gate sees equals the request's. A dns
// action's optional value, ttl and expiry compare only where the action sets them, so a delete naming only its name
// and type matches a request that names the same.
func CheckSpendGateFields(action *StoredCanonicalAction, fields *SpendGateFields) error {
	if action == nil || action.Action == nil || fields == nil {
		return spendRefuse(SpendRefusalGateField, errors.New("nothing to compare"))
	}
	if err := CheckCanonicalActionForServer(action); err != nil {
		return spendRefuse(SpendRefusalGateField, err)
	}
	canonical := action.Action
	kind := SidecarActionKind(canonical.GetKind())
	if kind != fields.Kind {
		return spendRefuse(SpendRefusalGateField, fmt.Errorf("kind %d for a request of kind %d", kind, fields.Kind))
	}
	differ := func(name string) error {
		return spendRefuse(SpendRefusalGateField, fmt.Errorf("%s differs from the request's", name))
	}
	switch kind {
	case SidecarActionPublish:
		audience := fields.Audience
		if audience == uint32(protocol.AclAudience_ACL_AUDIENCE_UNSPECIFIED) {
			audience = uint32(protocol.AclAudience_ACL_AUDIENCE_MEMBERS)
		}
		switch {
		case canonical.GetHost() != fields.Host:
			return differ("host")
		case canonical.GetPort() != fields.Port:
			return differ("port")
		case canonical.GetAudience() != audience:
			return differ("audience")
		case canonical.GetExpiresMillis() != fields.ExpiresMillis:
			return differ("expiry")
		case canonical.GetOpenRoutes() != fields.OpenRoutes:
			return differ("open_routes")
		case aclPublishVisitorPays(protocol.AclVisitorPays(canonical.GetVisitorPays())) != aclPublishVisitorPays(protocol.AclVisitorPays(fields.VisitorPays)):
			return differ("visitor_pays")
		case !bytes.Equal(canonical.GetPredecessorGrantId(), fields.PredecessorGrantId):
			return differ("predecessor_grant_id")
		}
	case SidecarActionDnsSet, SidecarActionDnsDelete:
		switch {
		case canonical.GetDnsName() != fields.DnsName:
			return differ("dns name")
		case canonical.GetDnsType() != fields.DnsType:
			return differ("dns type")
		case (canonical.GetDnsValue() != "" || kind == SidecarActionDnsSet) && canonical.GetDnsValue() != fields.DnsValue:
			return differ("dns value")
		case canonical.GetDnsTtl() != 0 && canonical.GetDnsTtl() != fields.DnsTtl:
			return differ("dns ttl")
		case canonical.GetExpiresMillis() != 0 && canonical.GetExpiresMillis() != fields.ExpiresMillis:
			return differ("expiry")
		}
	default:
		return spendRefuse(SpendRefusalGateField, fmt.Errorf("kind %d has no gate comparison", kind))
	}
	return nil
}

// A server gate's whole check at server time (§16.6's gate step 1, after its stored-result lookup): channel 4 and 5
// decisions refused first, since no gate spends one (DESIGN-COMPUTE §27.9, §29.10, IC-22), the gate clause; then SpendableSet
// with no skew, since the gate's own clock is the one decisions are judged by and a first presentation past not_after
// is refused there (§16.6's expiry row; §8.6's "gates use server time").
func SpendableAtGate(decisions []*StoredApprovalDecision, input *SpendInput, fields *SpendGateFields, state SpendState) (*SpendBudget, error) {
	if input == nil {
		return nil, spendRefuse(SpendRefusalState, errors.New("no action"))
	}
	for _, decision := range decisions {
		if decision != nil && protocol.ApprovalChannel(decision.Decision.GetChannel()) == ApprovalChannelStanding {
			return nil, spendRefuse(SpendRefusalSigner, errors.New("a schedule decision is local to its runner"))
		}
	}
	if refusal := spendAutoAtGate(decisions); refusal != nil {
		return nil, refusal
	}
	if err := CheckSpendGateFields(input.Action, fields); err != nil {
		return nil, err
	}
	return spendableSet(decisions, input, state, 0)
}

// §16.6's spend check as ACL-M2-07's AclSpendCheck, which api and every reader install in ConfigLogSettings: the
// state is S(n-1), the state the entry lands on, its view TEAM's ConfigState, never forked, since a fork stops a log
// before any entry applies. An action no requests rule names, a bridge_expose approval's, is held to that state's
// evidence_default, as a gate holds a dns write to its own (QD-727). Immutable once made.
type SpendCheck struct {
	settings *SpendSettings
}

// A spend check on settings, nil for the defaults.
func NewSpendCheck(settings *SpendSettings) *SpendCheck {
	if settings == nil {
		settings = DefaultSpendSettings()
	}
	return &SpendCheck{settings: settings}
}

// A copy of settings, nil for the defaults, whose log runs §16.6's spend check on the default settings where settings
// name no check: what every verifier that is no follower's builds its log with, so a person's approval activates its
// grant at a network's own store, and in what is read back from it, as it does at api. The given settings stay as they
// are.
func ConfigLogSettingsWithSpendCheck(settings *ConfigLogSettings) *ConfigLogSettings {
	if settings == nil {
		settings = DefaultConfigLogSettings()
	}
	checked := *settings
	if checked.AclSpendCheck == nil {
		checked.AclSpendCheck = NewSpendCheck(nil)
		// another check than the settings these are a copy of
		checked.copiedFrom = nil
	}
	return &checked
}

// §16.6's check on S(n-1) at the entry's time. A state over any view but a ConfigState holds no keys, so it refuses.
func (self *SpendCheck) Spendable(state *AclState, decision *StoredApprovalDecision, action *StoredCanonicalAction, spender Id, pin *bridge.AuthPin, now time.Time) error {
	if state == nil {
		return spendRefuse(SpendRefusalState, errors.New("no state"))
	}
	config, ok := state.View().(*ConfigState)
	if !ok || config == nil {
		return spendRefuse(SpendRefusalState, errors.New("a state that holds no keys"))
	}
	if pin == nil || config.n != pin.GetVersion() || !bytes.Equal(config.chain[:], pin.GetChain()) {
		return spendRefuse(SpendRefusalState, errors.New("a pin other than the state's"))
	}
	spendState, err := NewConfigSpendState(config, false)
	if err != nil {
		return spendRefuse(SpendRefusalState, err)
	}
	return Spendable(decision, &SpendInput{Action: action, Spender: spender, Now: now}, spendState, self.settings)
}
