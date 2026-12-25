//go:build !sidecar_http && !ios_extension

// D-ACL-12's mail authorization, split as §8.10 says (ACL-M7-01; I-5, X6, X7). No edge sees an alias, inbound or
// outbound, so the server side is coarse and the client side exact:
//
//	mxedge, /dns/key-record   listen on smtp/25/mx, or a Team scope's smtp/25/mx.<scope>, a member scope's only from
//	                          its member's consented devices (owner decision 126): MayReceive
//	smtpedge                  mail_send, the one bit rows hold of mail:<alias>: MaySendMail; the From domain beside it is
//	                          smtpedge's own check (§14.5), wired with M9's SMTP tasks
//	receivers, local server   mail:<alias> for send or listen through AclEngine.AllowAlias, which reads the aliases
//	                          AclLocalPolicy keeps on the device (§15.10)
//	/mail/burned              a member's own device that may write mailcfg's burner records: MayBurnMailAddress
//	mailcfg records           a receiver honors a creator-signed record for an alias only while policy grants its
//	                          creator mail:<alias>#listen (§15.10): AclEngine.HonorsMailcfgRecord
//
// Rows carry only mail_send, so no gate is ever handed an alias, and none of these takes one at a gate. A Find for
// ur/smtpedge needs no §8 grant (§9.4): it is smtpedge's service name, which the service authorizes.
//
// Safe for concurrent use. Nothing here creates, derives or unwraps a key.

package sidecar

import (
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Whether a receiver may take a network's mail: listen on smtp/25/mx, or for a Team scope smtp/25/mx.<scope>, which in
// a member scope only that member's consented devices take, whatever the grants say. mxedge's routing gate and POST
// /dns/key-record's ask this. A zero scope is the network's own receiver.
func (self *AclGateView) MayReceive(networkId Id, receiver AclSubject, scope AclScope, now time.Time) AclDecision {
	state, local, deny := self.state(networkId)
	if deny != 0 {
		return aclDeny(deny)
	}
	if local {
		// Community: any client's listen, the network's one receiver being its mail repos' holder by its own rule; a
		// local store holds no Team scope
		if scope.Label != "" {
			return aclDeny(AclReasonNoState)
		}
		return aclGateLocalDecision(&receiver)
	}
	return state.mayReceive(receiver, scope, now)
}

// Resolves a tlsa request's scope and its listen grant in one verified snapshot.
// The empty label names the network's own receiver.
func (self *AclGateView) MayReceiveByScopeLabel(networkId Id, receiver AclSubject, label string, now time.Time) AclDecision {
	snapshot, local, deny := self.snapshot(networkId)
	if deny != 0 {
		return aclDeny(deny)
	}
	if local {
		if label != "" {
			return aclDeny(AclReasonNoState)
		}
		return aclGateLocalDecision(&receiver)
	}
	var scope AclScope
	if label != "" {
		var found bool
		scope, found = snapshot.Config.TeamScope(label)
		if !found {
			return aclDeny(AclReasonNoState)
		}
	}
	return snapshot.Acl.mayReceive(receiver, scope, now)
}

// Checks whether the receiver may listen on the mail socket named by the scope.
func (self *AclState) mayReceive(receiver AclSubject, scope AclScope, now time.Time) AclDecision {
	name := aclMailReceiverName
	if scope.Label != "" {
		name = aclMailReceiverName + "." + scope.Label
	}
	return self.MayListenInScope(receiver, AclSocketName{PublicName: name}, scope, now)
}

// MAILDNS-16 requires the admitted, unscoped receiver's current grant in one verified snapshot.
// A local store's general permission to listen says nothing about a custom domain's ownership.
func (self *AclGateView) MayReceiveMailPolicy(networkId Id, sidecarId Id, now time.Time) bool {
	snapshot, local, deny := self.snapshot(networkId)
	return deny == 0 && !local && snapshot.Config != nil &&
		snapshot.Acl.View() == snapshot.Config && snapshot.Acl.mayReceiveMailPolicy(networkId, sidecarId, now)
}

// The DNS gate, receiver and ordering desktop apply the same rule. The ordinary TLS publish grant
// gives no authority to issue or serve the reserved policy.
func (self *AclState) mayReceiveMailPolicy(networkId Id, sidecarId Id, now time.Time) bool {
	if self == nil || networkId == (Id{}) || sidecarId == (Id{}) {
		return false
	}
	config, ok := self.View().(*ConfigState)
	if !ok || config == nil || config.NetworkId() != networkId || config.Sidecar(sidecarId) == nil {
		return false
	}
	if _, scoped := config.TeamScopeForDevice(sidecarId); scoped {
		return false
	}
	decision := self.mayReceive(AclSidecarSubject(sidecarId), AclScope{}, now)
	return decision.Allowed && decision.Rule != nil
}

// Whether a subject may send mail through smtpedge: a send grant with mail_send (D-ACL-12). The From domain is
// smtpedge's to check beside it (§14.5).
func (self *AclGateView) MaySendMail(networkId Id, subject AclSubject, now time.Time) AclDecision {
	state, local, deny := self.state(networkId)
	if deny != 0 {
		return aclDeny(deny)
	}
	if local {
		return aclGateLocalDecision(&subject)
	}
	return state.MaySend(subject, now)
}

// Whether a sidecar may have DNS refuse a burned address's mail for good (POST /mail/burned; §15.9): one that writes the
// burner records, which is a member's own device (§15.8's mailcfg row). A page's, a tagged or a read_only device may not,
// nor an agents' enclave, though it is its sponsor's device: only a person burns an address. Where the network's log is
// at home the server reads no rows, so any device of the network passes here, and api refuses the tagged and temporary
// ones by its own rows (model.PublishMailBurned). Whose label it is stands in a sealed record, which no gate reads, so
// the members' devices check it (MailClient.TakeBackUnburnedLabels). dns shows the burned labels to whoever passes.
func (self *AclGateView) MayBurnMailAddress(networkId Id, sidecarId Id, now time.Time) AclDecision {
	state, local, deny := self.state(networkId)
	if deny != 0 {
		return aclDeny(deny)
	}
	if local {
		subject := AclSidecarSubject(sidecarId)
		return aclGateLocalDecision(&subject)
	}
	return state.mayBurnMailAddress(sidecarId, now)
}

// Whether the device may have a burned address's mail refused for good: a member's own that writes, and no enclave. See
// MayBurnMailAddress.
func (self *AclState) mayBurnMailAddress(sidecarId Id, now time.Time) AclDecision {
	sidecar := self.sidecarState(sidecarId)
	if sidecar == nil {
		return aclDeny(AclReasonUnadmitted)
	}
	if reason := sidecar.hardDeny(now.UnixMilli()); reason != 0 {
		return aclDeny(reason)
	}
	if sidecar.class != AclSubjectClassMemberDevice || sidecar.facts.hasCapability(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE) {
		return aclDeny(AclReasonNotMemberDevice)
	}
	if sidecar.readOnly {
		return aclDeny(AclReasonNoGrant)
	}
	return AclDecision{Allowed: true, Reason: AclReasonKindDefault}
}

// The send grant and From-domain scope labels at the same verified position. An unavailable projection
// holds the preamble. A loaded projection with no Team scope rows can authorize ordinary network mail.
func (self *AclGateView) MaySendMailWithScopes(networkId Id, subject AclSubject, now time.Time) (AclDecision, []string) {
	snapshot, local, deny := self.snapshot(networkId)
	if deny != 0 {
		return aclDeny(deny), nil
	}
	if local {
		// no Team scope on a local store: the From domain is smtpedge's own check
		return aclGateLocalDecision(&subject), nil
	}
	if snapshot.Config == nil {
		return aclDeny(AclReasonNoState), nil
	}
	decision := snapshot.Acl.MaySend(subject, now)
	if !decision.Allowed {
		return decision, nil
	}
	return decision, snapshot.Config.TeamScopeLabels()
}
