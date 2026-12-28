//go:build !ios_extension

// Folder rules for a role, and for everybody whom no rule names (owner decisions 1593 and 1595; DESIGN-DETAILS 16.2.2).
//
//	others    PrefixRuleSet.others_write: a signer whom nothing in the set names writes every path. Without it a set lists
//	          the only ones who write at all, so a rule for one person would stop everybody else.
//	role      a rule for a group, or for the Owners, Admins or Auditors, carries its people as the filer's state had them.
//	          A reader judges by those people alone, since it holds no state at a push's pin (16.3's P1), so a set means the
//	          same to a device that watched the push land and to one that started at a later base.
//	refile    when the role's people change, the set says something else than the log. A repo admin's device or a config
//	          writer's then files it again with the people of now and nothing else changed (AclPrefixRulesRoles;
//	          evs_prefix_roles.go says when). Until then the people of before are held.
//	enclave   an agents' enclave writes as its sponsor does: its admission fixes the sponsor for good, no SponsorSet moves
//	          it, and the sponsor's MemberRevoke ends it in the same entry (config_enclave.go). Any other tagged sidecar
//	          writes as its tags do, since its sponsor may change.
//
// Pure functions of a state and a set: no clock, no I/O.

package sidecar

import (
	"bytes"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The member whose rules hold a signer: an untagged row's own, and an agents' enclave's sponsor. Nil for every other
// tagged sidecar.
func aclPrefixRowMember(row *bridge.SidecarRow) []byte {
	if row == nil {
		return nil
	}
	if len(row.GetTagIds()) == 0 {
		return row.GetMemberId()
	}
	if aclPrefixRowEnclave(row) {
		// a bit-3 row names its sponsor as its member, beside its tags (configApplyEnclaveAdmission)
		return row.GetMemberId()
	}
	return nil
}

// Whether the row is an agents' enclave's, which works for the person whom it names as its sponsor.
func aclPrefixRowEnclave(row *bridge.SidecarRow) bool {
	return len(row.GetTagIds()) != 0 && len(row.GetMemberId()) != 0 &&
		row.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE) != 0
}

// Whether a role names a field that this release does not know, at any level.
func aclPrefixRolesNewer(roles []*protocol.PrefixRole) bool {
	for _, role := range roles {
		if len(role.ProtoReflect().GetUnknown()) != 0 {
			return true
		}
		for _, path := range role.GetPaths() {
			if len(path.ProtoReflect().GetUnknown()) != 0 {
				return true
			}
		}
	}
	return false
}

// What the roles add to a set's count of rules: one for each path and each of their people.
func aclPrefixRolesRuleCount(roles []*protocol.PrefixRole) int {
	count := 0
	for _, role := range roles {
		count += len(role.GetMemberIds()) + len(role.GetPaths())
	}
	return count
}

// The roles' part of 16.2.2's validator: opened, or void with the first cause.
func aclPrefixCheckRoles(roles []*protocol.PrefixRole) (AclPrefixSetState, AclPrefixVoidCause) {
	for i, role := range roles {
		if len(role.GetRole()) != aclAtomByteCount {
			return AclPrefixSetVoid, AclPrefixVoidSubject
		}
		if 0 < i && 0 <= bytes.Compare(roles[i-1].GetRole(), role.GetRole()) {
			return AclPrefixSetVoid, AclPrefixVoidOrder
		}
		for j, memberId := range role.GetMemberIds() {
			if len(memberId) != aclAtomByteCount {
				return AclPrefixSetVoid, AclPrefixVoidSubject
			}
			if 0 < j && 0 <= bytes.Compare(role.GetMemberIds()[j-1], memberId) {
				return AclPrefixSetVoid, AclPrefixVoidOrder
			}
		}
		if len(role.GetPaths()) == 0 {
			return AclPrefixSetVoid, AclPrefixVoidPath
		}
		for j, path := range role.GetPaths() {
			if EvsTokenPathMaxLength < len(path.GetPath()) {
				return AclPrefixSetVoid, AclPrefixVoidPath
			}
			for _, name := range path.GetPath() {
				if checkEvsPathName(name) != nil {
					return AclPrefixSetVoid, AclPrefixVoidPath
				}
			}
			if 0 < j && 0 <= aclPrefixPathCompare(role.GetPaths()[j-1].GetPath(), path.GetPath()) {
				return AclPrefixSetVoid, AclPrefixVoidOrder
			}
		}
	}
	return AclPrefixSetOpened, AclPrefixVoidNone
}

// An opened set's content from the set as it was filed.
func (self *AclPrefixRuleSet) fill(filed *protocol.PrefixRuleSet) {
	self.Rules, self.Roles, self.OthersWrite = filed.GetRules(), filed.GetRoles(), filed.GetOthersWrite()
}

// The set as it was filed.
func (self *AclPrefixRuleSet) asFiled() *protocol.PrefixRuleSet {
	return &protocol.PrefixRuleSet{Rules: self.Rules, Roles: self.Roles, OthersWrite: self.OthersWrite}
}

// Every path of an opened set in one order, its rules' and then its roles', and whether each is given to the signer whose
// row this is: a rule's by its subject, a role's by the people that the set names in it. No row is given none.
func (self *AclPrefixRuleSet) eachPath(row *bridge.SidecarRow, visit func(i int, subject []byte, path [][]byte, named bool)) {
	i := 0
	for _, rule := range self.Rules {
		visit(i, rule.GetSubject(), rule.GetPath(), aclPrefixNames(rule.GetSubject(), row))
		i += 1
	}
	member := aclPrefixRowMember(row)
	for _, role := range self.Roles {
		named := false
		if len(member) != 0 {
			_, named = slices.BinarySearchFunc(role.GetMemberIds(), member, bytes.Compare)
		}
		for _, path := range role.GetPaths() {
			visit(i, role.GetRole(), path.GetPath(), named)
			i += 1
		}
	}
}

// How many paths eachPath visits.
func (self *AclPrefixRuleSet) pathCount() int {
	count := len(self.Rules)
	for _, role := range self.Roles {
		count += len(role.GetPaths())
	}
	return count
}

// Whether the set holds nobody to a folder: a repo whose rules were taken away.
func AclPrefixSetFree(set *protocol.PrefixRuleSet) bool {
	if set == nil {
		return true
	}
	if set.GetOthersWrite() && len(set.GetRules()) == 0 && len(set.GetRoles()) == 0 {
		return true
	}
	everyone := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SIDECAR)
	return slices.ContainsFunc(set.GetRules(), func(rule *protocol.PrefixRule) bool {
		return len(rule.GetPath()) == 0 && bytes.Equal(rule.GetSubject(), everyone[:])
	})
}

// A role's people in a state, sorted, and whether the state knows the role: a group's by its atom, or the Owners, Admins
// or Auditors. Only members that the state holds: a group keeps the id of one who left until the next base.
func aclPrefixRolePeople(state *ConfigState, acl *AclState, role []byte) ([]Id, bool) {
	if len(role) != aclAtomByteCount {
		return nil, false
	}
	atom := Id(role)
	people := []Id{}
	if aclAtomHasAutogroupForm(atom) {
		autogroup, _ := aclAtomAutogroup(atom)
		wanted, ok := map[protocol.AclAutogroup]bridge.MemberRole{
			protocol.AclAutogroup_ACL_AUTOGROUP_OWNER:   bridge.MemberRole_MEMBER_ROLE_OWNER,
			protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN:   bridge.MemberRole_MEMBER_ROLE_ADMIN,
			protocol.AclAutogroup_ACL_AUTOGROUP_AUDITOR: bridge.MemberRole_MEMBER_ROLE_AUDITOR,
		}[autogroup]
		if !ok {
			return nil, false
		}
		for _, memberId := range state.MemberIds() {
			if state.Member(memberId).GetRole() == wanted {
				people = append(people, memberId)
			}
		}
		return people, true
	}
	for _, row := range acl.Rows().GetAtoms() {
		if !bytes.Equal(row.GetAtom(), role) {
			continue
		}
		if len(row.GetClientIds()) != 0 || len(row.GetNetworkIds()) != 0 || row.GetRole() != "" || row.GetPrincipal() != "" {
			return nil, false
		}
		for _, memberBytes := range row.GetMemberIds() {
			if memberId, err := IdFromBytes(memberBytes); err == nil && state.Member(memberId) != nil && !slices.Contains(people, memberId) {
				people = append(people, memberId)
			}
		}
		slices.SortFunc(people, Id.Cmp)
		return people, true
	}
	return nil, false
}

// A role as a filer seals it: its people in the state, and its paths in their order, each once.
func aclPrefixRoleOf(state *ConfigState, acl *AclState, role []byte, paths [][][]byte) (*protocol.PrefixRole, error) {
	people, known := aclPrefixRolePeople(state, acl, role)
	if !known {
		return nil, fmt.Errorf("%w: a role the state does not know", ErrAclPrefixSetInvalid)
	}
	made := &protocol.PrefixRole{Role: bytes.Clone(role)}
	for _, memberId := range people {
		made.MemberIds = append(made.MemberIds, memberId.Bytes())
	}
	for _, path := range paths {
		made.Paths = append(made.Paths, &protocol.PrefixRolePath{Path: aclPrefixClonePath(path)})
	}
	compare := func(a *protocol.PrefixRolePath, b *protocol.PrefixRolePath) int {
		return aclPrefixPathCompare(a.GetPath(), b.GetPath())
	}
	slices.SortStableFunc(made.Paths, compare)
	made.Paths = slices.CompactFunc(made.Paths, func(a *protocol.PrefixRolePath, b *protocol.PrefixRolePath) bool { return compare(a, b) == 0 })
	return made, nil
}

// The paths of a role as a filer takes them.
func aclPrefixRolePaths(role *protocol.PrefixRole) [][][]byte {
	paths := [][][]byte{}
	for _, path := range role.GetPaths() {
		paths = append(paths, path.GetPath())
	}
	return paths
}

// The set with each role's people as the state has them, and whether that says anything else than the set does. A role that
// the state no longer knows keeps the people it had: a group that was taken away frees nobody without a person's word.
func aclPrefixRolesNow(state *ConfigState, acl *AclState, set *protocol.PrefixRuleSet) (*protocol.PrefixRuleSet, bool) {
	now := proto.Clone(set).(*protocol.PrefixRuleSet)
	now.Roles = nil
	changed := false
	for _, role := range set.GetRoles() {
		made, err := aclPrefixRoleOf(state, acl, role.GetRole(), aclPrefixRolePaths(role))
		if err != nil {
			now.Roles = append(now.Roles, proto.Clone(role).(*protocol.PrefixRole))
			continue
		}
		changed = changed || !slices.EqualFunc(made.GetMemberIds(), role.GetMemberIds(), bytes.Equal)
		now.Roles = append(now.Roles, made)
	}
	return now, changed
}

// Allow, Limit and Free for a role: its paths grow, are replaced, or the role goes; its people are the state's.
func aclPrefixChangeRole(state *ConfigState, acl *AclState, set *protocol.PrefixRuleSet, request *AclPrefixRulesRequest) (*protocol.PrefixRuleSet, error) {
	paths := request.Paths
	set.Roles = slices.DeleteFunc(set.Roles, func(role *protocol.PrefixRole) bool {
		if !bytes.Equal(role.GetRole(), request.Subject[:]) {
			return false
		}
		if request.Change == AclPrefixRulesAllow {
			paths = append(aclPrefixRolePaths(role), paths...)
		}
		return true
	})
	if request.Change == AclPrefixRulesFree {
		return set, nil
	}
	made, err := aclPrefixRoleOf(state, acl, request.Subject[:], paths)
	if err != nil {
		return nil, err
	}
	set.Roles = append(set.Roles, made)
	return set, nil
}
