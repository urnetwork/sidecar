// The private measured endpoint’s separate user check (QD-2110).
// A device management grant never selects a login user.
package sidecar

import (
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Return the exact effective document rule and its bound. An older
// reader, partial local policy or unimplemented check has no login.
// Resolve the dual admission only after both present roles and sponsor
// ownership have been proved. Ordinary subject denials stay in force.
func (self *AclState) enclaveLoginRule(local *AclLocalPolicy, caller, target AclSubject, user string, now time.Time) *aclRule {
	if self == nil || !self.HasDocument() || local == nil || !local.HasDocument || user != "agent" && user != "root" {
		return nil
	}
	member := self.harnessDeviceMember(caller, now.UnixMilli())
	if member == (Id{}) || self.harnessEnclaveMember(target, now) != member {
		return nil
	}
	source := self.resolve(&caller, now.UnixMilli())
	destination := self.sidecarState(target.Id)
	var matched *aclRule
	for i := range self.rules {
		rule := &self.rules[i]
		if len(rule.row.GetRuleId()) != aclAtomByteCount || len(rule.row.GetSourceRuleId()) != 0 || !rule.activeAt(now.UnixMilli()) ||
			!rule.allows(protocol.AclAction_ACL_ACTION_SSH) || !self.inSrc(&source, rule) || !self.sidecarIsSubjectTarget(destination, rule) {
			continue
		}
		detail := local.Rule(rule.row.GetRuleId())
		if detail == nil || detail.Ssh == nil {
			return nil
		}
		if !slices.Contains(detail.Ssh.Users, user) {
			continue
		}
		if matched != nil || detail.Ssh.Check != 0 {
			return nil
		}
		matched = rule
	}
	return matched
}
