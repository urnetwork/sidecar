// The private measured endpoint’s separate user check (QD-2110), and the
// document's own ssh rules for a sponsor's attach (§§12.5, 16.5).
package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Why a document lets a sponsor's device into its enclave as no user, each
// in words the person reads. No name of the policy stands in them.
var (
	errAclEnclaveNoRule   = errors.New("no ssh rule of the network's policy names it for this device and this user")
	errAclEnclaveCheckDue = errors.New("the network's only ssh rule for it asks for a check at each login, which this release cannot make")
	errAclEnclaveUnread   = errors.New("this device is still reading the network's policy")
)

// Return the document's ssh rule in force that lets caller into its own
// enclave as user, or why there is none. Resolve the dual admission only
// after both present roles, sponsor ownership and the sponsor's consent to the
// device have been proved, as an Admin may admit a device for it. Ordinary
// subject denials stay in force. Each rule stands alone, so one that asks for
// a check takes nothing from another that asks for none.
//
// With prior, a live link's rule, only that rule counts. Its row answers
// alone while the detail of a new head is still being read, as a rule keeps
// its id only as long as it keeps its users and its check (AclPolicyRuleKeys).
func (self *AclState) enclaveLoginRule(local *AclLocalPolicy, caller, target AclSubject, user string, prior []byte, now time.Time) (*aclRule, error) {
	if self == nil || !self.HasDocument() || user != "agent" && user != "root" {
		return nil, errAclEnclaveNoRule
	}
	member := self.harnessDeviceMember(caller, now.UnixMilli())
	if member == (Id{}) || self.harnessEnclaveMember(target, now) != member {
		return nil, errAclEnclaveNoRule
	}
	if local != nil && !local.HasDocument {
		local = nil
	}
	if local == nil && len(prior) == 0 {
		return nil, errAclEnclaveUnread
	}
	source := self.resolve(&caller, now.UnixMilli())
	destination := self.sidecarState(target.Id)
	refused := errAclEnclaveNoRule
	for i := range self.rules {
		rule := &self.rules[i]
		if len(rule.row.GetRuleId()) != aclAtomByteCount || len(rule.row.GetSourceRuleId()) != 0 || !rule.activeAt(now.UnixMilli()) ||
			len(prior) != 0 && !bytes.Equal(prior, rule.row.GetRuleId()) ||
			!rule.allows(protocol.AclAction_ACL_ACTION_SSH) || !self.inSrc(&source, rule) || !self.enclaveIsSshTarget(destination, rule) {
			continue
		}
		if local == nil {
			return rule, nil
		}
		detail := local.Rule(rule.row.GetRuleId())
		if detail == nil || detail.Ssh == nil {
			return nil, errAclEnclaveUnread
		}
		if !slices.Contains(detail.Ssh.Users, user) {
			continue
		}
		if detail.Ssh.Check != 0 {
			refused = errAclEnclaveCheckDue
			continue
		}
		return rule, nil
	}
	return nil, refused
}

// Whether an ssh rule names this enclave, for a source proved its sponsor's
// device: by the sidecar's id, by tag:enclave or the enclave's own tag, or as
// autogroup:self, which its sponsor's devices share with it. No wider name
// reaches it, as an enclave is in no ordinary subject class (QD-2105).
func (self *AclState) enclaveIsSshTarget(enclave *aclSidecarState, rule *aclRule) bool {
	return rule.selfTarget || self.sidecarIsSubjectTarget(enclave, rule) ||
		slices.ContainsFunc(enclave.facts.TagIds, func(tagId Id) bool {
			index, found := self.atomIndexes[tagId]
			return found && slices.Contains(rule.atomTargets, index)
		})
}

// An ssh rule of a document that lets nobody into the enclaves it names, since its `check` asks for a login's check that
// this release cannot make (§12.5).
type AclEnclaveCheck struct {
	// The destinations of the rule that name an enclave, as the document writes them.
	Dst   []string
	Users []string
	Check time.Duration
}

// Each such rule of policy in the document's order, over the state its save makes.
func (self *AclState) enclaveChecks(policy *AclPolicy) []AclEnclaveCheck {
	checks := []AclEnclaveCheck{}
	for _, grant := range policy.Grants {
		if grant.Ssh == nil || grant.Ssh.Check == 0 {
			continue
		}
		dst := []string{}
		for _, resource := range grant.Dst {
			if resource.Kind == AclResourceSubject && self.namesSshEnclave(resource.Subject) {
				dst = append(dst, resource.String())
			}
		}
		if 0 < len(dst) {
			checks = append(checks, AclEnclaveCheck{Dst: dst, Users: slices.Clone(grant.Ssh.Users), Check: grant.Ssh.Check})
		}
	}
	return checks
}

// Whether an ssh rule's destination may be an agents' enclave (enclaveIsSshTarget). The two tags name one before it
// exists.
func (self *AclState) namesSshEnclave(selector AclSelector) bool {
	switch selector.Kind {
	case AclSelectorAutogroup:
		return selector.Autogroup == protocol.AclAutogroup_ACL_AUTOGROUP_SELF
	case AclSelectorTag:
		_, one := aclImplicitTagEnclaveId(selector.Name)
		return one || selector.Name == "enclave"
	case AclSelectorSidecar:
		device := self.sidecarState(selector.Id)
		return device != nil && self.agentsEnclaveAdmission(device)
	default:
		return false
	}
}
