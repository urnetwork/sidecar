// An act this device runs on its own, for what a person said before (owner decision 1595): a rule for a role's folders
// names the role's people, and when they change, an admin's device files the same rule with the people of now.
//
//	signs     RepoPrefixRules alone, and only where the log asks for no key: where it asks for one, the page asks the person
//	          (sidecarAct.Run, whose check is nil here)
//	content   the set in force with each role's people as the verified state has them and nothing else changed
//	          (AclPrefixRulesRoles; acl_prefix.go's File takes no other change from this origin), so no call, tool or
//	          agent chooses any of it
//	right     the statement is judged like any other, at its own position in the log: a repo admin or a config writer at
//	          that moment. A device whose person was removed, lost the role or is suspended before it lands files nothing,
//	          whatever pin it carries. While they are an Admin it could file any set at all, as they could by hand, and
//	          the page's history says whose device filed each one.
//
// On every leg.

package sidecar

import (
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Whether this act's origin files the type on its own.
func (self *sidecarAct) standingFiles(signedType bridge.SignedType) bool {
	return self.origin == SidecarActStanding && signedType == bridge.SignedType_SIGNED_REPO_PREFIX_RULES
}
