//go:build !ios_extension

// §16.8's return of a requested grant to a requester that reads no vault (R-ACL-5, R-MCP-9, D-ACL-7, D-MCP-12): "admin
// approvals, and all for deposit-only requesters, activate requested grants once, as §8.8 GrantActivate deltas, which
// every admitted sidecar reads". A cloud VM is tagged and ephemeral (§16.9): it deposits its request into its sponsor's
// vault and never reads the decision filed beside it there.
//
//	activate  ApprovalApprover.activateGrant: after an approver's device files its approval of a deposit-only
//	          requester's grant, it files the GrantActivate itself, under the grant_id the approval fixes, embedding the
//	          approvals its log holds on the request. No verifier asks who signs a GrantActivate but for a Harness grant
//	          (AclState.CheckGrantActivate): its authority is the approvals it embeds, so the approver's device gives
//	          nothing the requester could not have filed. Under a rule asking k approvers the last one's device files it
//	take      ApprovalInbox.pollActivation: the requester's poll, answered undeliverable by the record, reads those
//	          approvals back out of the activation its verified log holds, and each is kept by the inbox's own intake,
//	          verified as one from the vault is. The approval then spends as any other: the grant component finds its
//	          grant_id in the log and files nothing (aclGrantEffect.Run)
//
// A denial, a cancel and a decision on an action that carries no grant activate nothing, so they still reach a
// deposit-only requester only by the ApprovalDelivery delta, which is not built (plan-RECORD-deposit-only-decisions):
// its request waits until it expires, the closed direction. Nothing here creates, derives or unwraps a key. Safe for
// concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The approver's device filed its approval, and the network refused the activation of the grant it gives.
var ErrApprovalNotActivated = errors.New("the approval is filed and its grant was not activated")

// The approvals a log this device reads holds on one request, which an activation for a requester that reads no such
// log embeds. Optional beside ApproverLog: with a log that lacks it, an activation embeds the device's own alone.
type approverApprovals interface {
	// Each decision approving approvalId in logId, its Signed as stored, in the log's order.
	approvals(logId Id, approvalId Id) [][]byte
}

var _ approverApprovals = (*RecordApprovals)(nil)

// See approverApprovals, over the entries this device's reader holds.
func (self *RecordApprovals) approvals(logId Id, approvalId Id) [][]byte {
	approvals := [][]byte{}
	for _, entry := range self.reader.Entries(logId) {
		answered, ok := recordAnswerApprovalId(entry)
		if !ok || answered != approvalId || entry.Kind() == RecordKindApprovalCancel {
			continue
		}
		decision, err := ParseStoredApprovalDecision(entry.Body)
		if err == nil && protocol.ApprovalVerdict(decision.Decision.GetDecision()) == protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE {
			approvals = append(approvals, bytes.Clone(entry.Body))
		}
	}
	return approvals
}

// Whether requester reads no vault its approver files a decision in: a tagged sidecar, or an ephemeral one its member
// has not consented to (§16.8).
func approvalDepositOnly(authority SidecarAuthority, requesterId Id, requester *AclSidecar) bool {
	if requester == nil {
		return false
	}
	return 0 < len(requester.TagIds) || (requester.Ephemeral && !authority.Consented(requesterId, requester.MemberId))
}

// Activates the grant request asks for, its approval by this device filed as storedSigned in logId, where its requester
// reads no vault (the file header's activate row). Nil for every other request, and where the rule asks more approvers
// than have approved. An activation whose post did not land is kept and posted again with the same bytes, so it is no
// error here; one the network refused is ErrApprovalNotActivated.
func (self *ApprovalApprover) activateGrant(ctx context.Context, authority SidecarAuthority, logId Id, request *StoredApprovalRequest, storedSigned []byte) error {
	requesterId := recordIdOf(request.Request.GetRequesterSidecarId())
	if !approvalDepositOnly(authority, requesterId, authority.Admission(requesterId)) || request.Action.Action.GetScope() {
		return nil
	}
	ask, err := ParseAclGrantAction(request.Action.Action)
	if err != nil || ask.Subject != requesterId || ask.harnessRequest() {
		// an action that asks no grant, or one only its requester may activate
		return nil
	}
	approvals := [][]byte{storedSigned}
	if log, ok := self.log.(approverApprovals); ok {
		for _, approval := range log.approvals(logId, request.ApprovalId()) {
			if !bytes.Equal(approval, storedSigned) {
				approvals = append(approvals, approval)
			}
		}
	}
	if len(approvals) < self.grantApprovers(ask) {
		return nil
	}
	grantId := AclGrantId(request.ApprovalId(), request.Action.PayloadSha256())
	activate := &protocol.GrantActivate{GrantId: grantId[:], CanonicalAction: bytes.Clone(request.Action.Bytes)}
	for _, approval := range approvals {
		decision := &bridge.Signed{}
		if err := proto.Unmarshal(approval, decision); err != nil {
			return err
		}
		activate.Decisions = append(activate.Decisions, decision)
	}
	act, err := self.sidecar.newAct(SidecarActUnconfirmed)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrApprovalNotActivated, err)
	}
	if err := act.Add(bridge.SignedType_SIGNED_GRANT_ACTIVATE, activate); err != nil {
		return fmt.Errorf("%w: %w", ErrApprovalNotActivated, err)
	}
	if _, err := act.Run(ctx, nil); err != nil && !errors.Is(err, ErrSidecarActPending) {
		return fmt.Errorf("%w: %w", ErrApprovalNotActivated, err)
	}
	return nil
}

// How many approvers the requests rule that takes ask counts, by the state this device's engine holds; 1 where it holds
// none or no rule takes it, which leaves the count to the network's own check.
func (self *ApprovalApprover) grantApprovers(ask *AclGrantAsk) int {
	follower := self.sidecar.ConfigFollower()
	if follower == nil {
		return 1
	}
	engine, _ := follower.StandingPolicy()
	if engine == nil || engine.State() == nil {
		return 1
	}
	match, err := MatchAclRequest(engine.State(), ask, self.sidecar.clock.Now())
	if err != nil {
		return 1
	}
	return max(1, int(match.Rule.GetApprovers()))
}

// The approvals a requester that reads no vault takes from its network's log (the file header's take row). Safe for
// concurrent use.
type ApprovalActivations interface {
	// The approvals the GrantActivate of approvalId's grant on action embeds, each Signed as the log carries it; none
	// while this device's installed state does not hold that grant.
	ActivationApprovals(ctx context.Context, approvalId Id, action *StoredCanonicalAction) [][]byte
}

// What an ApprovalActivations may also do: say when to look for an activation again.
type approvalActivationWake interface {
	// Closes as the network's log next moves this device's installed state, nil where nothing will say.
	nextActivation() <-chan struct{}
}

// The activations of one network as its device reads them: a grant counts once the engine that enforces it holds it, and
// its approvals come from the log client beside it.
type AclGrantActivations struct {
	engine *AclEngine
	client *ConfigClient
}

var _ ApprovalActivations = (*AclGrantActivations)(nil)

// The activations client's log holds, as engine enforces them.
func NewAclGrantActivations(engine *AclEngine, client *ConfigClient) *AclGrantActivations {
	return &AclGrantActivations{engine: engine, client: client}
}

// See approvalActivationWake.
func (self *AclGrantActivations) nextActivation() <-chan struct{} {
	if self == nil || self.engine == nil {
		return nil
	}
	_, installed := self.engine.installWake.Get()
	return installed
}

// See ApprovalActivations.
func (self *AclGrantActivations) ActivationApprovals(ctx context.Context, approvalId Id, action *StoredCanonicalAction) [][]byte {
	if self == nil || self.engine == nil || self.client == nil || action == nil {
		return nil
	}
	grantId := AclGrantId(approvalId, action.PayloadSha256())
	if !self.engine.holdsGrant(grantId[:]) {
		return nil
	}
	return self.client.grantApprovals(ctx, grantId[:])
}

// The approvals the GrantActivate of grantId embeds: from the entries this client keeps, else from the records its
// base's head folded, nil where neither holds it or the head does not read.
func (self *ConfigClient) grantApprovals(ctx context.Context, grantId []byte) [][]byte {
	approvals, state := func() ([][]byte, *ConfigState) {
		self.followLock.Lock()
		defer self.followLock.Unlock()
		log := self.configLog.Load()
		if log == nil {
			return nil, nil
		}
		return log.grantApprovals(grantId), log.State()
	}()
	if approvals != nil || state == nil || state.Base() == nil || self.args.Heads == nil {
		return approvals
	}
	head, err := self.args.Heads.ReadConfigHead(ctx, state.Base().GetConfigVersion(), state.Base().GetConfigHeadSha256())
	if err != nil {
		return nil
	}
	return configHeadGrantApprovals(head, grantId)
}

// The approvals of grantId's activation among the entries the log keeps, nil where it keeps none.
func (self *ConfigLog) grantApprovals(grantId []byte) [][]byte {
	for _, kept := range self.kept {
		if kept.statement == nil || kept.statement.signedType != bridge.SignedType_SIGNED_GRANT_ACTIVATE || !kept.verdict.Accepted() {
			continue
		}
		if approvals := aclGrantApprovals(kept.statement.bodyBytes, grantId); approvals != nil {
			return approvals
		}
	}
	return nil
}

// The approvals of grantId's activation among the records a head folded, nil where it folded none or a fold does not
// read.
func configHeadGrantApprovals(head *ConfigHead, grantId []byte) [][]byte {
	var approvals [][]byte
	_ = head.eachRecord(func(record *protocol.ConfigRecord) bool {
		if record.GetKind() != bridge.AuthEntryKindStatement {
			return true
		}
		signed := &bridge.Signed{}
		if proto.Unmarshal(record.GetBody(), signed) == nil && signed.GetType() == uint32(bridge.SignedType_SIGNED_GRANT_ACTIVATE) {
			approvals = aclGrantApprovals(signed.GetBody(), grantId)
		}
		return approvals == nil
	})
	return approvals
}

// The approvals a GrantActivate's body embeds where it activates grantId, each Signed encoded; nil for another grant's
// and for a body that does not parse.
func aclGrantApprovals(body []byte, grantId []byte) [][]byte {
	activate := &protocol.GrantActivate{}
	if proto.Unmarshal(body, activate) != nil || !bytes.Equal(activate.GetGrantId(), grantId) {
		return nil
	}
	approvals := [][]byte{}
	for _, decision := range activate.GetDecisions() {
		storedSigned, err := proto.Marshal(decision)
		if err != nil {
			return nil
		}
		approvals = append(approvals, storedSigned)
	}
	return approvals
}

// Whether the installed state holds a grant_id: an active rule, or a spent id, which every activation and revocation
// leaves (plan-ACL-folded-grant-state #3).
func (self *AclEngine) holdsGrant(grantId []byte) bool {
	state := self.State()
	if state == nil {
		return false
	}
	return state.spentGrant(grantId) != nil || state.grantRule(grantId) != nil
}

// Keeps the approvals of a grant the network's log activated for a request whose decision the record does not deliver
// here (the file header's take row). Nothing where no activation is known.
func (self *ApprovalInbox) pollActivation(ctx context.Context, approvalId Id) error {
	if self.args.Activations == nil {
		return nil
	}
	state, err := self.args.Ledger.State(approvalId)
	if err != nil || state.Request == nil {
		return err
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	if err != nil {
		return err
	}
	for _, storedSigned := range self.args.Activations.ActivationApprovals(ctx, approvalId, request.Action) {
		if err := self.receivePolled(ctx, approvalId, storedSigned); err != nil {
			return err
		}
	}
	return nil
}
