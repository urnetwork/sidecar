// A requested Harness attachment (QD-1417) has an exact caller and
// target, the destination owner's consent and a finite lifetime. Its
// grant never supplies users or rights to a general SSH server.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"google.golang.org/protobuf/proto"
)

// The exact clear fields of an SSH request. Reject duplicate actions,
// ports and alternative spellings before the generic parser folds a set.
func aclHarnessGrantAction(action *protocol.CanonicalAction) bool {
	return action.GetVersion() == canonicalActionVersionHarnessGrant && aclHarnessGrantFields(action, nil)
}

// The same for either version: terms are those of a request for one agent, nil for version 8.
func aclHarnessGrantFields(action *protocol.CanonicalAction, terms *aclAgentTerms) bool {
	if action.GetKind() != uint32(SidecarActionAccessRequest) ||
		len(action.GetGrantDst()) != 1 || len(action.GetRuleId()) != aclAtomByteCount || action.GetExpiresMillis() <= 0 {
		return false
	}
	subject, err := IdFromBytes(action.GetSubject())
	if err != nil || subject == (Id{}) {
		return false
	}
	dst, port, err := ParseAclGrantDst(action.GetGrantDst()[0])
	target, ok := aclTargetId(dst.GetSidecarId())
	if err != nil || port != nil || !ok || target == (Id{}) || target == subject {
		return false
	}
	expected := &protocol.CanonicalAction{
		Kind: uint32(SidecarActionAccessRequest), Version: canonicalActionVersionHarnessGrant,
		Subject: subject.Bytes(), RuleId: action.GetRuleId(), ExpiresMillis: action.GetExpiresMillis(),
		GrantDst: action.GetGrantDst(), GrantAllow: []string{"ssh"},
	}
	if terms != nil {
		expected.Version = canonicalActionVersionAgentRequest
		expected.AgentId, expected.AgentLevel, expected.SpendLimitNanoUsd = terms.agentId.Bytes(), uint32(terms.level), terms.spendLimitNanoUsd
	}
	return proto.Equal(action, expected)
}

// Whether the request belongs to the dedicated action, including mixed
// and malformed asks which must not take an ordinary grant's path.
func (self *AclGrantAsk) harnessRequest() bool {
	return self != nil && slices.Contains(self.Allow, protocol.AclAction_ACL_ACTION_SSH)
}

// Whether target is a person's own device in a network whose people ask for one session at a time. Nobody asks for all of
// it there: such a grant has no spending limit, and what the sessions answer would go out unread.
func (self *AclState) harnessAskedBySession(target AclSubject, now time.Time) bool {
	if self == nil {
		return false
	}
	features, ok := self.view.(aclAuthFeatureView)
	return ok && features.AuthFeatureOn(AuthFeatureAgentRequests) && self.harnessDeviceMember(target, now.UnixMilli()) != (Id{})
}

// The destination owner for a single Harness request. An admitted
// agents' incarnation names its sponsor only for this purpose. It
// remains a tagged sidecar for every general ownership decision.
func (self *AclState) harnessRequestOwner(rule *protocol.AclRequestRule, ask *AclGrantAsk, now time.Time) Id {
	if self == nil || !self.HasDocument() || !ask.harnessRequest() || len(ask.Allow) != 1 ||
		ask.share() || len(ask.Dst) != 1 || len(ask.Ports) != 0 || len(rule.GetRuleId()) != aclAtomByteCount ||
		len(rule.GetActions()) != 1 || rule.GetActions()[0] != uint32(protocol.AclAction_ACL_ACTION_SSH) {
		return Id{}
	}
	features, ok := self.view.(aclAuthFeatureView)
	if !ok || !features.AuthFeatureOn(AuthFeatureEnclaves) || ask.agent != nil && !features.AuthFeatureOn(AuthFeatureAgentRequests) {
		return Id{}
	}
	atom := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_DST_OWNER)
	if !slices.ContainsFunc(rule.GetApproverAtoms(), func(v []byte) bool { return bytes.Equal(v, atom.Bytes()) }) {
		return Id{}
	}
	id, ok := aclTargetId(ask.Dst[0].GetSidecarId())
	if !ok || id == (Id{}) || !proto.Equal(ask.Dst[0], &protocol.AclTarget{SidecarId: id.Bytes()}) {
		return Id{}
	}
	member := self.harnessDeviceMember(AclSidecarSubject(ask.Subject), now.UnixMilli())
	target := AclSidecarSubject(id)
	owner := self.harnessDeviceMember(target, now.UnixMilli())
	if ask.agent == nil && self.harnessAskedBySession(target, now) {
		return Id{}
	}
	if owner == (Id{}) {
		owner = self.harnessEnclaveMember(target, now)
	}
	if member == (Id{}) || owner == member {
		return Id{}
	}
	return owner
}

// Resolve all approvers as usual except the requested Harness's
// destination owner. A tagged incarnation must not instead add an admin.
func (self *AclState) grantApprovers(rule *protocol.AclRequestRule, ask *AclGrantAsk, now time.Time) *AclApprovers {
	requester := AclSidecarSubject(ask.Subject)
	if !ask.harnessRequest() {
		return self.ResolveApprovers(rule.GetApproverAtoms(), requester, ask.Dst, now)
	}
	owner := self.harnessRequestOwner(rule, ask, now)
	if owner == (Id{}) {
		return &AclApprovers{}
	}
	atom := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_DST_OWNER)
	others := slices.DeleteFunc(slices.Clone(rule.GetApproverAtoms()), func(v []byte) bool { return bytes.Equal(v, atom.Bytes()) })
	approvers := self.ResolveApprovers(others, requester, ask.Dst, now)
	if i, found := slices.BinarySearchFunc(approvers.MemberIds, owner, Id.Cmp); !found {
		approvers.MemberIds = slices.Insert(approvers.MemberIds, i, owner)
	}
	return approvers
}

// Require the folded activation for this exact caller and destination.
// A general SSH rule, an admin's grant, a revoked activation and an
// activation under a removed requests rule confer no management right.
func (self *AclState) requestedHarnessGrant(source, destination AclSubject, now time.Time, prior []byte) []byte {
	var grantId []byte
	self.eachRequestedGrant(source, destination, now, func(row *protocol.AclRule, terms *aclAgentTerms) bool {
		// a grant of one agent is never one of them all
		if terms == nil && (len(prior) == 0 || bytes.Equal(prior, row.GetRuleId())) {
			grantId = bytes.Clone(row.GetRuleId())
		}
		return grantId == nil
	})
	return grantId
}

// Calls visit with each live activation for this exact caller and destination, until it answers false: terms are those
// of a grant of one agent, nil for one of them all. What either needs to stand is the same.
func (self *AclState) eachRequestedGrant(source, destination AclSubject, now time.Time, visit func(row *protocol.AclRule, terms *aclAgentTerms) bool) {
	if self == nil || source.Kind != AclSubjectSidecar || destination.Kind != AclSubjectSidecar ||
		source.Deny != 0 || destination.Deny != 0 || !self.HasDocument() {
		return
	}
	src := AclDerivedAtom(AclDerivedAtomSidecar, source.Id.Bytes())
	for i := range self.rules {
		active := &self.rules[i]
		row := active.row
		id := row.GetRuleId()
		if len(id) != sha256.Size || !active.activeAt(now.UnixMilli()) ||
			!active.allows(protocol.AclAction_ACL_ACTION_SSH) || row.GetExpires() <= now.UnixMilli() ||
			len(row.GetSourceRuleId()) != aclAtomByteCount || self.spentGrant(id) == nil {
			continue
		}
		expected := &protocol.AclRule{
			RuleId: id, SrcAtoms: [][]byte{src.Bytes()}, Targets: []*protocol.AclTarget{{SidecarId: destination.Id.Bytes()}},
			Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_SSH)}, Expires: row.GetExpires(), SourceRuleId: row.GetSourceRuleId(),
		}
		var terms *aclAgentTerms
		if len(row.GetAgentId()) != 0 || row.GetAgentLevel() != 0 || row.GetSpendLimitNanoUsd() != 0 {
			if terms = aclAgentTermsOf(row.GetAgentId(), row.GetAgentLevel(), row.GetSpendLimitNanoUsd()); terms == nil {
				continue
			}
			expected.AgentId, expected.AgentLevel, expected.SpendLimitNanoUsd = terms.agentId.Bytes(), terms.level, terms.spendLimitNanoUsd
		}
		subject, ok := self.grantSubject(active)
		if !ok || subject != source.Id || !proto.Equal(row, expected) {
			continue
		}
		ask := &AclGrantAsk{Subject: source.Id, Dst: row.GetTargets(), Allow: []protocol.AclAction{protocol.AclAction_ACL_ACTION_SSH}, ExpiresMs: row.GetExpires(), RuleId: row.GetSourceRuleId(), agent: terms}
		if _, err := MatchAclRequest(self, ask, now); err == nil && !visit(row, terms) {
			return
		}
	}
}

// When the active rule of that id ends, 0 for none.
func (self *AclState) harnessGrantEnd(id []byte) int64 {
	if self == nil || len(id) == 0 {
		return 0
	}
	for i := range self.rules {
		if row := self.rules[i].row; bytes.Equal(row.GetRuleId(), id) {
			return row.GetExpires()
		}
	}
	return 0
}

// Decisions are signed over this request by a human channel. The
// regular spend verifier checks the signer, pin and actual presence.
func harnessGrantDecision(body *protocol.ApprovalDecision) bool {
	channel := protocol.ApprovalChannel(body.GetChannel())
	return body.GetUses() == 1 && (channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE ||
		channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE)
}
