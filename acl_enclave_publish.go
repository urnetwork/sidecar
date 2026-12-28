// What an agents' enclave may publish. An agents' enclave is one of its sponsor's devices (DESIGN-COMPUTE IC-23), but
// its row carries a member and tags at once, so it holds no subject class, no atom and no rule of the policy: its reach
// stays its own. A name for a port on it is the one thing beside that, and only by a grant that a person gave to this
// very incarnation:
//
//	the ask      a publish and a listen on public names, and nothing else, is matched with the requests rules as its
//	             sponsor's device asks it, and no other ask is
//	who decides  the sponsor, as for their other devices (§8.6's owner of the requester); what anybody may reach stays
//	             the admins' (grantTouches)
//	the grant    an activated one whose src is this incarnation alone, whose actions are publish and listen and whose
//	             targets are all public names. No rule of the document gives an enclave a name, a tag's neither
//	the log      the incarnation signs the GrantActivate and the GrantRevoke of such a grant of its own, and no other
//	             statement of ACL's
//	while        the incarnation's admission stands with its sponsor's consent (harnessEnclaveMember) and nobody has
//	             suspended the sponsor (enclaveNameSponsor). A new incarnation is another subject, so it starts with no
//	             name
//
// On every leg, the sidecar_http page Worker's included.

package sidecar

import (
	"bytes"
	"slices"
	"time"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol"
)

// Gives each agents' enclave the publish grants that name it alone, after the consent replay. Its other rule sets stay
// empty, and every check but a publish's still refuses it for its admission (hardDeny).
func (self *AclState) indexEnclavePublishers() {
	for i := range self.sidecars {
		sidecar := &self.sidecars[i]
		if sidecar.valid || !sidecar.tagged || !configRowEnclave(sidecar.facts.Row) || !self.agentsEnclaveAdmission(sidecar) {
			continue
		}
		atom := AclDerivedAtom(AclDerivedAtomSidecar, sidecar.id.Bytes())
		for j := range self.rules {
			rule := &self.rules[j]
			if rows := rule.row.GetSrcAtoms(); len(rows) == 1 && bytes.Equal(rows[0], atom.Bytes()) && aclRulePublishesAlone(rule) {
				sidecar.srcRules.set(rule.index)
				sidecar.publishes = true
			}
		}
	}
}

// Whether a rule is an activated grant that gives a publish of public names and nothing else.
func aclRulePublishesAlone(rule *aclRule) bool {
	actions := []protocol.AclAction{}
	for _, action := range rule.row.GetActions() {
		actions = append(actions, protocol.AclAction(action))
	}
	return !rule.mailEnclave && len(rule.row.GetSourceRuleId()) != 0 && aclPublishesAlone(actions, rule.row.GetTargets())
}

// Whether actions on targets are a publish and its listen on public names, and nothing else.
func aclPublishesAlone(actions []protocol.AclAction, targets []*protocol.AclTarget) bool {
	publishes := false
	for _, action := range actions {
		switch action {
		case protocol.AclAction_ACL_ACTION_PUBLISH:
			publishes = true
		case protocol.AclAction_ACL_ACTION_LISTEN:
		default:
			return false
		}
	}
	for _, target := range targets {
		if !aclTargetIsPublicName(target) {
			return false
		}
	}
	return publishes && len(targets) != 0
}

// Whether a target names a public name and nothing beside it that this build knows or doesn't know.
func aclTargetIsPublicName(target *protocol.AclTarget) bool {
	if target.GetPublicName() == "" || len(target.ProtoReflect().GetUnknown()) != 0 {
		return false
	}
	fields := 0
	target.ProtoReflect().Range(func(protoreflect.FieldDescriptor, protoreflect.Value) bool {
		fields += 1
		return true
	})
	return fields == 1
}

// resolve for an access that a publish needs: a standing agents' enclave that holds a publish grant of its own is resolved
// to it, and everybody else as resolve does. A check of the log asks resolveLogPublisher.
func (self *AclState) resolvePublisher(subject *AclSubject, nowMs int64) aclResolved {
	resolved := self.resolve(subject, nowMs)
	if resolved.deny != AclReasonUnadmitted || resolved.sidecar == nil || !resolved.sidecar.publishes {
		return resolved
	}
	if sponsor := self.enclaveNameSponsor(*subject, time.UnixMilli(nowMs)); sponsor != (Id{}) {
		resolved.deny, resolved.owner, resolved.hasOwner = 0, sponsor, true
	}
	return resolved
}

// resolvePublisher for a check of the log, whose subjects carry no deny of their own. A person's Suspend stops their
// device there as logDeny counts it. An agents' enclave stops only by a Suspend that names it (§8.6), so its sponsor is
// the one that grantSigner and requesterFor take, suspended or not.
func (self *AclState) resolveLogPublisher(subject *AclSubject, nowMs int64) aclResolved {
	resolved := self.resolve(subject, nowMs)
	if resolved.sidecar != nil {
		resolved.deny = self.logDeny(resolved.sidecar, nowMs)
	}
	if resolved.deny != AclReasonUnadmitted || resolved.sidecar == nil || !resolved.sidecar.publishes {
		return resolved
	}
	if sponsor := self.harnessEnclaveMember(*subject, time.UnixMilli(nowMs)); sponsor != (Id{}) {
		resolved.deny, resolved.owner, resolved.hasOwner = 0, sponsor, true
	}
	return resolved
}

// The sponsor in whose name a standing agents' enclave holds the names it was granted, zero for any other sidecar and
// while the sponsor is suspended: their own devices hold none then, and an enclave spends nothing for them either
// (AgentsEnclaveSponsor). For an access alone: a check of the log asks harnessEnclaveMember, as every reader of one log
// has judged it.
func (self *AclState) enclaveNameSponsor(subject AclSubject, now time.Time) Id {
	sponsor := self.harnessEnclaveMember(subject, now)
	if sponsor == (Id{}) || self.suspendNames(sponsor) {
		return Id{}
	}
	return sponsor
}

// Whether the sidecar is a standing agents' enclave that holds a publish grant of its own at now. Admitted never answers
// for one, so a service that a publish needs, the sockets', the certificates' and the exchange that gives their tokens,
// asks this beside it.
func (self *AclState) EnclavePublishes(sidecarId Id, now time.Time) bool {
	return self.enclavePublisher(sidecarId, now) != (Id{})
}

// Whether such an enclave is memberId's, whose member scope takes its names as it takes those of their consented devices.
func (self *AclState) EnclavePublishesFor(sidecarId Id, memberId Id, now time.Time) bool {
	return memberId != (Id{}) && self.enclavePublisher(sidecarId, now) == memberId
}

// The sponsor of a standing agents' enclave with a publish grant of its own that is in force at now, zero for any other.
func (self *AclState) enclavePublisher(sidecarId Id, now time.Time) Id {
	if self == nil {
		return Id{}
	}
	sidecar := self.sidecarState(sidecarId)
	if sidecar == nil || !sidecar.publishes || !slices.ContainsFunc(self.rules, func(rule aclRule) bool {
		return sidecar.srcRules.has(rule.index) && rule.activeAt(now.UnixMilli())
	}) {
		return Id{}
	}
	return self.enclaveNameSponsor(AclSidecarSubject(sidecarId), now)
}

// The sidecar an ask is matched as: the subject's own state, or for an agents' enclave that asks a publish and nothing
// else its state with what its sponsor's own devices ask with. Nil for a subject that doesn't stand at nowMs.
func (self *AclState) requesterFor(ask *AclGrantAsk, nowMs int64) *aclSidecarState {
	requester := self.sidecarState(ask.Subject)
	if requester == nil {
		return nil
	}
	if self.logDeny(requester, nowMs) == 0 {
		return requester
	}
	if ask.share() || ask.harnessRequest() || len(ask.Ports) != 0 || !aclPublishesAlone(ask.Allow, ask.Dst) {
		return nil
	}
	sponsor := self.harnessEnclaveMember(AclSidecarSubject(ask.Subject), time.UnixMilli(nowMs))
	if sponsor == (Id{}) {
		return nil
	}
	asking := self.newSidecarState(requester.id, &AclSidecar{Row: requester.facts.Row, MemberId: sponsor}, nil)
	return &asking
}

// The signer of a statement about a grant: statementSigner's, or the agents' enclave that the grant is about, for a
// publish of its own. It signs no other statement, and this answers its state as rows hold it, with no class, so that
// it passes for nobody's approver and no admin.
func (self *AclState) grantSigner(statement *AclStatement, own func(sidecarId Id) bool) (*aclSidecarState, error) {
	signer, err := self.statementSigner(statement)
	if err == nil || len(statement.Signers) != 1 || statement.Signers[0].Kind != ConfigSignerSidecar {
		return signer, err
	}
	enclaveId := statement.Signers[0].SidecarId
	sidecar := self.sidecarState(enclaveId)
	if sidecar == nil || sidecar.readOnly || !own(enclaveId) ||
		self.harnessEnclaveMember(AclSidecarSubject(enclaveId), aclTime(statement.TimeMs)) == (Id{}) {
		return nil, err
	}
	return sidecar, nil
}

// Whether a GrantActivate asks a publish and nothing else, for the sidecar itself.
func (self *aclGrantBody) publishesFor(sidecarId Id) bool {
	return self.ask.Subject == sidecarId && !self.ask.share() && !self.ask.harnessRequest() && aclPublishesAlone(self.ask.Allow, self.ask.Dst)
}

// Whether grantId is a publish grant in force that names the sidecar alone.
func (self *AclState) ownPublishGrant(grantId []byte, sidecarId Id) bool {
	rule := self.grantRule(grantId)
	return rule != nil && aclRulePublishesAlone(rule) && self.grantSubjectIs(rule, sidecarId)
}
