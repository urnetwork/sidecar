// The built-in roles' names (§7.5), which the config's own refusals and the approvals' cards use on every leg.

package sidecar

import (
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// §7.5's roles in its table's order, by the name an answer gives each.
var teamAccessBuiltInRoles = []struct {
	role bridge.MemberRole
	name string
}{
	{role: bridge.MemberRole_MEMBER_ROLE_OWNER, name: "owner"},
	{role: bridge.MemberRole_MEMBER_ROLE_ADMIN, name: "admin"},
	{role: bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN, name: "network_admin"},
	{role: bridge.MemberRole_MEMBER_ROLE_IT_ADMIN, name: "it_admin"},
	{role: bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN, name: "billing_admin"},
	{role: bridge.MemberRole_MEMBER_ROLE_AUDITOR, name: "auditor"},
	{role: bridge.MemberRole_MEMBER_ROLE_MEMBER, name: "member"},
}

// A built-in role's name, empty for a value §7.5 does not number.
func teamAccessRoleName(role bridge.MemberRole) string {
	for _, builtIn := range teamAccessBuiltInRoles {
		if builtIn.role == role {
			return builtIn.name
		}
	}
	return ""
}

// The built-in role of a name TeamAccess gives, MEMBER_ROLE_UNSPECIFIED for any other text, which no change takes.
func TeamAccessRoleOf(name string) bridge.MemberRole {
	for _, builtIn := range teamAccessBuiltInRoles {
		if builtIn.name == name {
			return builtIn.role
		}
	}
	return bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED
}
