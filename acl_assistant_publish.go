// The address at which a person's cloud computer serves their private tools to assistants outside URnetwork
// (assistant_address.go; owner decisions 1597 and 1613), as the network's signed log lets it. A computer of the person's own
// needs none of this: it is one of their devices, and its row says so. An agents' enclave runs on somebody else's machine,
// and gets the network's certificate only while a grant of its own publishes something (acl_enclave_publish.go). So the
// person's own yes stands in the log here:
//
//	the ask      a publish and a listen on tls/443/assistant-<h>[.<scope>], where <h> is the hash of this network and this
//	             very incarnation, and on nothing else
//	the rule     one that every network has beside its document's, on every plan, with or without a document: it isn't in
//	             the rows, and no document can name its id or take it away. An ask of this kind is matched with it alone
//	who decides  the sponsor, with a key or presence. Though the address is public it lets nobody in by itself, and each
//	             assistant needs a yes of its own, so no admin is asked where the sponsor is one, as a person alone in their
//	             network is, or holds a scope of their own, under which the address then is. Any other member's needs an
//	             admin's yes beside theirs: a name right under the network's own brings its computer the certificate of the
//	             whole network (§13.8), which only an admin gives, on a computer of the member's own too (§13.9)
//	while        until it is revoked, by the person or by the incarnation, or until the incarnation's admission ends, and
//	             not while the person is suspended (enclaveNameSponsor). The next incarnation is another subject with
//	             another address, so it starts turned off
//	the plan     it takes no address of the plan's (tls_endpoints), as a person's own computer's doesn't
//
// The grant opens nothing by itself: Listen refuses every assistant- host, and the sockets service holds the system
// publish to it (AclGateSnapshot.AssistantEvidence). On every leg, since every reader of the log matches this rule.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The rule's id, which no compiled one has: theirs are drawn from other contexts.
var aclAssistantRequestId = func() []byte {
	digest := sha256.Sum256([]byte("urnetwork-sidecar-v1/acl-assistant-request"))
	return digest[:aclAtomByteCount]
}()

// The rule. Its targets and its src are judged by takesAssistantAddress, so it names none.
func aclAssistantRequest() *protocol.AclRequestRule {
	return &protocol.AclRequestRule{
		RuleId:           bytes.Clone(aclAssistantRequestId),
		Actions:          []uint32{uint32(protocol.AclAction_ACL_ACTION_PUBLISH), uint32(protocol.AclAction_ACL_ACTION_LISTEN)},
		ApproverAtoms:    [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF).Bytes()},
		Approvers:        1,
		MaxExpirySeconds: int64(AclMaxExpiryNone / time.Second),
		// a harness's own prompt isn't enough, nor is the unlock of the computer that asks
		Evidence: []uint32{uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE), uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE)},
	}
}

// Whether id is that rule's.
func isAclAssistantRequest(id []byte) bool {
	return bytes.Equal(id, aclAssistantRequestId)
}

// The requests rule of id: one of the rows', or the assistants'. Nil for none.
func aclRequestRuleOf(rows *protocol.AclRows, id []byte) *protocol.AclRequestRule {
	if isAclAssistantRequest(id) {
		return aclAssistantRequest()
	}
	index := slices.IndexFunc(rows.GetRequests(), func(request *protocol.AclRequestRule) bool { return bytes.Equal(request.GetRuleId(), id) })
	if index < 0 {
		return nil
	}
	return rows.GetRequests()[index]
}

// The host that an ask or a grant is for, where it names an assistants' address and nothing beside it: false for any other.
func aclAssistantHost(targets []*protocol.AclTarget) (string, bool) {
	if len(targets) != 2 || !aclTargetIsPublicName(targets[0]) || !aclTargetIsPublicName(targets[1]) {
		return "", false
	}
	host, name := targets[0].GetPublicName(), targets[1].GetPublicName()
	if strings.Contains(host, "/") {
		host, name = name, host
	}
	_, _, ok := ParseAssistantHost(host)
	return host, ok && name == aclTlsEndpointPrefix+"443/"+host
}

// Whether an ask is one of these, whoever asks it.
func (self *AclGrantAsk) assistants() bool {
	_, ok := aclAssistantHost(self.Dst)
	return ok
}

// Whether an ask is a standing agents' enclave's for its own address: the assistants' rule takes it.
func (self *AclState) takesAssistantAddress(ask *AclGrantAsk, nowMs int64) bool {
	host, ok := aclAssistantHost(ask.Dst)
	if !ok || ask.share() || ask.harnessRequest() || len(ask.Ports) != 0 || !aclPublishesAlone(ask.Allow, ask.Dst) {
		return false
	}
	return self.ownsAssistantHost(ask.Subject, host) && self.harnessEnclaveMember(AclSidecarSubject(ask.Subject), time.UnixMilli(nowMs)) != (Id{})
}

// Whether that ask is its sponsor's alone to answer (grantTouches): the address is under a scope, whose certificate is the
// scope's, or the sponsor is an admin, who may give the network's. A scope that isn't the computer's own gives nothing: the
// certificate and the sockets service hold it to its row.
func (self *AclState) assistantAddressIsSponsors(ask *AclGrantAsk, nowMs int64) bool {
	if !self.takesAssistantAddress(ask, nowMs) {
		return false
	}
	host, _ := aclAssistantHost(ask.Dst)
	_, scope, _ := ParseAssistantHost(host)
	return scope != "" || self.memberAdmin(self.harnessEnclaveMember(AclSidecarSubject(ask.Subject), time.UnixMilli(nowMs)))
}

// Whether host is made of this network's id and sidecarId's.
func (self *AclState) ownsAssistantHost(sidecarId Id, host string) bool {
	networkId, err := IdFromBytes(self.view.Genesis().GetNetworkId())
	label, _, ok := ParseAssistantHost(host)
	return err == nil && ok && label == AssistantLabel(networkId, sidecarId)
}

// The grant under which a person's cloud computer serves assistants at host now, nil for none: its sponsor stands, and so
// does the yes.
func (self *AclState) assistantGrant(sidecarId Id, host string, now time.Time) []byte {
	if self == nil || self.enclaveNameSponsor(AclSidecarSubject(sidecarId), now) == (Id{}) {
		return nil
	}
	sidecar := self.sidecarState(sidecarId)
	for i := range self.rules {
		rule := &self.rules[i]
		if !isAclAssistantRequest(rule.row.GetSourceRuleId()) || !rule.activeAt(now.UnixMilli()) || !sidecar.publishes || !sidecar.srcRules.has(rule.index) {
			continue
		}
		if granted, ok := aclAssistantHost(rule.row.GetTargets()); ok && granted == host {
			return bytes.Clone(rule.row.GetRuleId())
		}
	}
	return nil
}
