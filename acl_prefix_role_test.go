//go:build !ios_extension

package sidecar

import (
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func aclTestPrefixRole(role Id, members []Id, paths ...string) *protocol.PrefixRole {
	made := &protocol.PrefixRole{Role: role.Bytes()}
	for _, member := range slices.SortedFunc(slices.Values(members), Id.Cmp) {
		made.MemberIds = append(made.MemberIds, member.Bytes())
	}
	for _, path := range paths {
		made.Paths = append(made.Paths, &protocol.PrefixRolePath{Path: aclTestNames(path)})
	}
	return made
}

// A role holds the people that the set names in it, on each of their devices and on their agents' enclave, and no tagged
// device of theirs; whom nothing names writes everywhere where others write, and nowhere where they don't.
func TestPrefixVerdictForARoleAndForOthers(t *testing.T) {
	world := newAclTestVerdictWorld(t, 1)
	group, person, stranger := testConfigId("role design"), testConfigId("role person"), testConfigId("role stranger")
	device := func(label string, member Id) *bridge.SidecarRow {
		return &bridge.SidecarRow{SidecarId: testConfigId(label).Bytes(), MemberId: member.Bytes()}
	}
	enclave := device("role enclave", person)
	enclave.TagIds, enclave.Capabilities = [][]byte{world.ci.Bytes()}, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE)
	server := device("role server", person)
	server.TagIds = [][]byte{world.ci.Bytes()}
	set := aclTestOpenedSet(10, aclTestRowId(world.admin), aclTestPrefixRule(world.ci, "build"))
	set.Roles = []*protocol.PrefixRole{aclTestPrefixRole(group, []Id{person, testConfigId("role colleague")}, "design", "notes/2026")}
	for _, others := range []bool{true, false} {
		set.OthersWrite = others
		for _, c := range []struct {
			name    string
			signer  *bridge.SidecarRow
			path    string
			allowed bool
		}{
			{name: "the person in the role's folder", signer: device("role laptop", person), path: "design/logo.svg", allowed: true},
			{name: "in its second", signer: device("role phone", person), path: "notes/2026/plan.md", allowed: true},
			{name: "beside it", signer: device("role phone", person), path: "notes/2025/plan.md"},
			{name: "their agents' enclave", signer: enclave, path: "design/logo.svg", allowed: true},
			{name: "outside", signer: enclave, path: "src/main.go"},
			{name: "the enclave by its tag", signer: enclave, path: "build/out", allowed: true},
			{name: "a server of theirs", signer: server, path: "design/logo.svg"},
			{name: "whom nothing names", signer: device("role other", stranger), path: "src/main.go", allowed: others},
		} {
			want := AclPrefixIgnored
			if c.allowed {
				want = AclPrefixAllowed
			}
			if got := PrefixVerdict(world.args(c.signer, 12, world.file(c.path, false), set)); got.Outcome != want {
				t.Errorf("others write %t, %s: %s (%s), want %s", others, c.name, got.Outcome, got.Reason, want)
			}
		}
	}
}

// Every reader finds the same first fault in a set's roles, and a field that this release doesn't know makes the set a
// newer one's.
func TestAclPrefixRolesHaveOneForm(t *testing.T) {
	a, b, group := testConfigId("form a"), testConfigId("form b"), testConfigId("form group")
	for name, c := range map[string]struct {
		change func(set *protocol.PrefixRuleSet)
		state  AclPrefixSetState
		cause  AclPrefixVoidCause
	}{
		"as filed":                   {change: func(set *protocol.PrefixRuleSet) {}, state: AclPrefixSetOpened},
		"nobody in it":               {change: func(set *protocol.PrefixRuleSet) { set.Roles[0].MemberIds = nil }, state: AclPrefixSetOpened},
		"no folder":                  {change: func(set *protocol.PrefixRuleSet) { set.Roles[0].Paths = nil }, state: AclPrefixSetVoid, cause: AclPrefixVoidPath},
		"a role twice":               {change: func(set *protocol.PrefixRuleSet) { set.Roles = append(set.Roles, set.Roles[0]) }, state: AclPrefixSetVoid, cause: AclPrefixVoidOrder},
		"people out of order":        {change: func(set *protocol.PrefixRuleSet) { slices.Reverse(set.Roles[0].MemberIds) }, state: AclPrefixSetVoid, cause: AclPrefixVoidOrder},
		"folders out of order":       {change: func(set *protocol.PrefixRuleSet) { slices.Reverse(set.Roles[0].Paths) }, state: AclPrefixSetVoid, cause: AclPrefixVoidOrder},
		"no id":                      {change: func(set *protocol.PrefixRuleSet) { set.Roles[0].MemberIds[0] = []byte("x") }, state: AclPrefixSetVoid, cause: AclPrefixVoidSubject},
		"a path of two names in one": {change: func(set *protocol.PrefixRuleSet) { set.Roles[0].Paths[0].Path = [][]byte{[]byte("a/b")} }, state: AclPrefixSetVoid, cause: AclPrefixVoidPath},
		"more than a set holds": {change: func(set *protocol.PrefixRuleSet) {
			for len(set.Roles[0].MemberIds) < DefaultAclPrefixSettings().RuleMaxCount {
				set.Roles[0].MemberIds = append(set.Roles[0].MemberIds, NewId().Bytes())
			}
		}, state: AclPrefixSetVoid, cause: AclPrefixVoidRuleCount},
		"a newer field": {change: func(set *protocol.PrefixRuleSet) {
			set.Roles[0].Paths[0].ProtoReflect().SetUnknown([]byte{0xf8, 0x01, 0x01})
		}, state: AclPrefixSetNewer},
	} {
		set := &protocol.PrefixRuleSet{OthersWrite: true, Roles: []*protocol.PrefixRole{aclTestPrefixRole(group, []Id{a, b}, "design", "notes")}}
		c.change(set)
		if state, cause := aclPrefixCheckRuleSet(set, DefaultAclPrefixSettings()); state != c.state || cause != c.cause {
			t.Errorf("%s: %s (%s), want %s (%s)", name, state, cause, c.state, c.cause)
		}
	}
}

// A role follows the state: who came and who left, a member who is gone, the built-in ones by each member's role. A role
// that the state no longer knows keeps its people.
func TestAclPrefixRolesFollowTheState(t *testing.T) {
	net := newTestConfigNet(t)
	ana, ben := net.admitMemberDevice("roles ana"), net.admitMemberDevice("roles ben")
	group, gone := testConfigId("roles group"), testConfigId("roles deleted group")
	inGroup := func(memberIds ...Id) {
		net.withAclRows(func(rows *protocol.AclRows) {
			row := &protocol.AclAtom{Atom: group.Bytes()}
			for _, memberId := range memberIds {
				row.MemberIds = append(row.MemberIds, memberId.Bytes())
			}
			rows.Atoms = []*protocol.AclAtom{row}
		})
	}
	owners := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_OWNER)
	set := &protocol.PrefixRuleSet{OthersWrite: true, Roles: []*protocol.PrefixRole{
		aclTestPrefixRole(group, []Id{ana.memberId}, "design"), aclTestPrefixRole(gone, []Id{ben.memberId}, "notes"),
		aclTestPrefixRole(owners, []Id{net.ownerMemberId}, "keys"),
	}}
	now := func(want ...Id) (*protocol.PrefixRuleSet, bool) {
		t.Helper()
		state := net.log.State()
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		next, changed := aclPrefixRolesNow(state, acl, set)
		if !proto.Equal(next.Roles[0], aclTestPrefixRole(group, want, "design")) || !proto.Equal(next.Roles[1], set.Roles[1]) || !proto.Equal(next.Roles[2], set.Roles[2]) {
			t.Fatalf("the roles now: %v", next.Roles)
		}
		return next, changed
	}
	inGroup(ana.memberId)
	if _, changed := now(ana.memberId); changed {
		t.Error("nobody came or left, and it changed")
	}
	inGroup(ana.memberId, ben.memberId, testConfigId("roles nobody"))
	next, changed := now(ana.memberId, ben.memberId)
	if !changed || !next.OthersWrite {
		t.Errorf("somebody came: changed %t, %v", changed, next)
	}
	inGroup()
	if _, changed := now(); !changed {
		t.Error("the last one left, and nothing changed")
	}
	state := net.log.State()
	acl, _ := state.Acl()
	if _, err := aclPrefixRoleOf(state, acl, ana.memberId.Bytes(), nil); !errors.Is(err, ErrAclPrefixSetInvalid) {
		t.Errorf("a person as a role: %v", err)
	}
}

func TestAclPrefixSetFree(t *testing.T) {
	everyone := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SIDECAR)
	for name, c := range map[string]struct {
		set  *protocol.PrefixRuleSet
		free bool
	}{
		"none":                    {free: true},
		"taken away":              {set: &protocol.PrefixRuleSet{OthersWrite: true}, free: true},
		"everybody everywhere":    {set: &protocol.PrefixRuleSet{Rules: []*protocol.PrefixRule{aclTestPrefixRule(everyone, "")}}, free: true},
		"nobody writes":           {set: &protocol.PrefixRuleSet{}},
		"everybody in one folder": {set: &protocol.PrefixRuleSet{Rules: []*protocol.PrefixRule{aclTestPrefixRule(everyone, "docs")}}},
		"one person":              {set: &protocol.PrefixRuleSet{OthersWrite: true, Rules: []*protocol.PrefixRule{aclTestPrefixRule(NewId(), "docs")}}},
		"a role":                  {set: &protocol.PrefixRuleSet{OthersWrite: true, Roles: []*protocol.PrefixRole{aclTestPrefixRole(NewId(), nil, "docs")}}},
	} {
		if free := AclPrefixSetFree(c.set); free != c.free {
			t.Errorf("%s: free %t", name, free)
		}
	}
}
