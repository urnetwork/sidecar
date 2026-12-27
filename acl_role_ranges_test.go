//go:build !ios_extension && !sidecar_http

// The ranges of a Team's roles in the access policy (§8.5, §17.4; owner decisions 909, 911, 1286): which one a role that
// asks for a size alone gets, what no role may have, and that no reader's rows say anything of them. Synthetic values only.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// A role with a range as the policy writes it, its id the name's.
func testRangedRole(name string, addresses string) *AclOwnRole {
	return &AclOwnRole{Id: testConfigId("role " + name), Name: name, Group: "group:" + name, Tag: "tag:" + name, Range: addresses}
}

// The host bits that a range names, which must read.
func testRoleHosts(t *testing.T, addresses string) aclRoleRange {
	t.Helper()
	hosts, err := parseAclRoleRange(addresses)
	if err != nil {
		t.Fatalf("%s: %v", addresses, err)
	}
	return hosts
}

// Any run of new roles of any sizes gets ranges that are aligned, of the size asked, inside the lower /17, past the
// services' /24 and disjoint, until no room of that size is left, which is so only once none is.
func TestRoleRangesAreDisjointAndLeaveTheServicesAlone(t *testing.T) {
	for seed := range uint64(40) {
		// seeded, so that a run of roles that fails comes again
		random := rand.New(rand.NewPCG(seed, 911))
		stands := [aclRoleHostEnd]bool{}
		for range random.IntN(4000) {
			stands[0x100+random.Uint32N(aclRoleHostEnd-0x100)] = true
		}
		held := func(hosts aclRoleRange) int {
			count := 0
			for hostBits := hosts.first; hostBits <= hosts.last; hostBits += 1 {
				if stands[hostBits] {
					count += 1
				}
			}
			return count
		}
		roles, ranges := []*AclOwnRole{}, []aclRoleRange{}
		for i := range 140 {
			bits := AclRoleRangeMinBits + random.IntN(AclRoleRangeMaxBits-AclRoleRangeMinBits+1)
			size := uint32(1) << (32 - bits)
			addresses, err := aclRoleRangeFree(roles, bits, "", held)
			if err != nil {
				if !errors.Is(err, ErrAclRoleRangeNone) {
					t.Fatal(err)
				}
				for first := uint32(0); first < aclRoleHostEnd; first += size {
					if (aclRoleRange{first: first, last: first + size - 1}).fits(ranges) {
						t.Fatalf("seed %d: a /%d is refused while %d is free", seed, bits, first)
					}
				}
				continue
			}
			hosts := testRoleHosts(t, addresses)
			if hosts.last-hosts.first+1 != size || hosts.first%size != 0 || hosts.first < 0x100 || aclRoleHostEnd <= hosts.last {
				t.Fatalf("seed %d: role %d holds %s for a /%d", seed, i, addresses, bits)
			}
			if slices.ContainsFunc(ranges, hosts.overlaps) {
				t.Fatalf("seed %d: %s is another role's too", seed, addresses)
			}
			roles, ranges = append(roles, testRangedRole(fmt.Sprintf("role-%d", i), addresses)), append(ranges, hosts)
		}
		if err := (&AclPolicy{Roles: slices.Clone(roles), Groups: testRoleGroups(t, roles), TagOwners: testRoleTags(t, roles)}).checkRoles(); err != nil {
			t.Fatalf("seed %d: the readers refuse them: %v", seed, err)
		}
	}
}

// The groups and the tags that roles are made of, as a policy declares them.
func testRoleGroups(t *testing.T, roles []*AclOwnRole) []AclGroup {
	t.Helper()
	groups := []AclGroup{}
	for _, role := range roles {
		group, err := parseAclSelector(role.Group, aclPositionSrc)
		if err != nil {
			t.Fatal(err)
		}
		groups = append(groups, AclGroup{Group: group})
	}
	return groups
}

// See testRoleGroups.
func testRoleTags(t *testing.T, roles []*AclOwnRole) []AclTagOwner {
	t.Helper()
	tags := []AclTagOwner{}
	for _, role := range roles {
		tag, err := parseAclSelector(role.Tag, aclPositionSrc)
		if err != nil {
			t.Fatal(err)
		}
		tags = append(tags, AclTagOwner{Tag: tag})
	}
	return tags
}

// A new role's range has room around it, since only a range that grows around its own moves nobody: every role of a team
// grows to a /20 with all the others standing, until the lower /17 has no such room left, and the next takes the largest
// that is.
func TestANewRolesRangeHasRoomToGrow(t *testing.T) {
	roles, ranges := []*AclOwnRole{}, []aclRoleRange{}
	for i, want := range []string{
		"16.0/24", "32.0/24", "48.0/24", "64.0/24", "80.0/24", "96.0/24", "112.0/24",
		// past the services' /24, where no /20 fits, and then beside a role that may grow no more to a /20
		"8.0/24", "24.0/24",
	} {
		if i == 7 {
			for k, hosts := range ranges {
				if at := hosts.growsTo(24, slices.Delete(slices.Clone(ranges), k, k+1)); at != aclRoleRangeGrowBits {
					t.Errorf("%s grows to a /%d, not a /%d", roles[k].Range, at, aclRoleRangeGrowBits)
				}
			}
		}
		addresses, err := aclRoleRangeFree(roles, 24, "", nil)
		if err != nil || addresses != want {
			t.Fatalf("role %d takes %s, not %s: %v", i, addresses, want, err)
		}
		roles, ranges = append(roles, testRangedRole(fmt.Sprintf("role-%d", i), addresses)), append(ranges, testRoleHosts(t, addresses))
	}
	// where devices stand counts before the room: they would stand in a range that is not their role's
	stands := func(hosts aclRoleRange) int {
		if hosts.first < 0x7300 {
			return 1
		}
		return 0
	}
	if addresses, err := aclRoleRangeFree(nil, 24, "", stands); err != nil || addresses != "115.0/24" {
		t.Errorf("beside devices a role takes %s: %v", addresses, err)
	}
	// a range where fewer stand comes before one with more room
	stands = func(hosts aclRoleRange) int {
		if hosts.first == 0x100 {
			return 0
		}
		return 1
	}
	if addresses, err := aclRoleRangeFree(nil, 24, "", stands); err != nil || addresses != "1.0/24" {
		t.Errorf("the one range where nobody stands is passed over for %s, %v", addresses, err)
	}
}

// A role that asks for another size keeps what it can of its own: a larger range lies around it, a smaller one where most
// of it stand, and one with another role in its way lies elsewhere.
func TestARolesOtherSizeStaysAroundItsOwn(t *testing.T) {
	builders := testRangedRole("builders", "34.0/24")
	stands := func(hosts aclRoleRange) int {
		if hosts.has(0x2090) {
			return 3
		}
		return 0
	}
	for _, test := range []struct {
		own  string
		bits int
		want string
	}{
		{own: "32.0/24", bits: 23, want: "32.0/23"}, {own: "33.0/24", bits: 23, want: "32.0/23"}, {own: "48.0/24", bits: 18, want: "64.0/18"},
		{own: "32.0/24", bits: 22, want: "16.0/22"}, {own: "32.0/24", bits: 25, want: "32.128/25"}, {own: "48.0/24", bits: 28, want: "48.0/28"},
		// around it lie the services
		{own: "1.0/24", bits: 23, want: "16.0/23"},
	} {
		addresses, err := aclRoleRangeFree([]*AclOwnRole{builders}, test.bits, test.own, stands)
		if err != nil || addresses != test.want {
			t.Errorf("%s as a /%d is %s, not %s: %v", test.own, test.bits, addresses, test.want, err)
		}
	}
}

// Each broken rule of a role is refused by every reader, and the words say which.
func TestRoleRulesAreRefusedInWords(t *testing.T) {
	for _, broken := range []struct {
		edit func(role *AclOwnRole)
		says string
	}{
		{edit: func(role *AclOwnRole) { role.Range = "32.0/29" }, says: "range"},
		{edit: func(role *AclOwnRole) { role.Range = "64.0/17" }, says: "range"},
		{edit: func(role *AclOwnRole) { role.Range = "33.0/23" }, says: "range"},
		{edit: func(role *AclOwnRole) { role.Range = "128.0/24" }, says: "range"},
		{edit: func(role *AclOwnRole) { role.Range = "0.0/24" }, says: "range"},
		{edit: func(role *AclOwnRole) { role.Range = "0.0/20" }, says: "range"},
		{edit: func(role *AclOwnRole) { role.Range = "19.0/24" }, says: "overlaps"},
		{edit: func(role *AclOwnRole) { role.Range = "16.0/20" }, says: "overlaps"},
		{edit: func(role *AclOwnRole) { role.Name = "" }, says: "no name"},
		{edit: func(role *AclOwnRole) { role.Name = strings.Repeat("a", AclRoleNameMaxByteCount+1) }, says: "name"},
		{edit: func(role *AclOwnRole) { role.Name = "builders" }, says: "another role has it"},
		{edit: func(role *AclOwnRole) { role.Group = "group:builders" }, says: "another role has it"},
		{edit: func(role *AclOwnRole) { role.Tag = "tag:builders" }, says: "another role has it"},
		{edit: func(role *AclOwnRole) { role.Id = testConfigId("role builders") }, says: "another role has it"},
		// a member's agents have this tag
		{edit: func(role *AclOwnRole) { role.Tag = "tag:sidecar" }, says: "no role can have"},
		{edit: func(role *AclOwnRole) { role.Tag = "tag:enclave" }, says: "no role can have"},
		{edit: func(role *AclOwnRole) { role.Tag = "tag:enclave-1" }, says: "no role can have"},
		// a device with this one is a mail indexer, whatever the rules say (acl_kind.go)
		{edit: func(role *AclOwnRole) { role.Tag = "tag:" + aclMailIndexerTag }, says: "no role can have"},
		{edit: func(role *AclOwnRole) { role.Group = "group:a b" }, says: "group"},
		{edit: func(role *AclOwnRole) { role.Id = Id{} }, says: "role's id"},
	} {
		role := testRangedRole("contractors", "32.0/24")
		broken.edit(role)
		source := fmt.Sprintf(`{ "groups": { "group:builders": [], "group:contractors": [] }, "tagOwners": { "tag:builders": ["autogroup:admin"], "tag:contractors": ["autogroup:admin"] },
  "roles": [ %s, %s ] }`, aclPolicyRoleText(testRangedRole("builders", "16.0/22")), aclPolicyRoleText(role))
		if _, err := ParseAclPolicy([]byte(source)); err == nil || !strings.Contains(err.Error(), broken.says) {
			t.Errorf("%+v: %v, want %q", role, err, broken.says)
		}
	}
	provider := testRangedRole("contractors", "32.0/24")
	provider.Directory = "group:contractors@acme.example"
	source := fmt.Sprintf(`{ "groups": { "group:contractors": [] }, "tagOwners": { "tag:contractors": ["autogroup:admin"] }, "roles": [ %s ] }`, aclPolicyRoleText(provider))
	if policy, err := ParseAclPolicy([]byte(source)); err != nil || len(policy.Roles) != 1 || *policy.Roles[0] != *provider {
		t.Errorf("a role that a provider's group is compared with: %v", err)
	}
}

// The rows of a head say nothing of its roles or their ranges, so a server and a reader of the rows alone learn of none,
// and only the devices that open the policy know who stands where.
func TestRolesAreInNoReadersRows(t *testing.T) {
	team := newTestTeamRoleNet(t)
	team.person("cleo")
	rowsWith := func(roles string) []byte {
		t.Helper()
		source := fmt.Sprintf(`{ "groups": { "group:builders": ["cleo@acme.example"] }, "tagOwners": { "tag:builders": ["autogroup:admin"] }, "roles": [%s] }`, roles)
		plan, err := PlanAclSave(t.Context(), &AclSaveInput{
			Policy: []byte(source), Head: team.head, State: team.net.log.State(), Resolver: &aclTestResolver{members: team.members}, Now: aclTestNow,
			// seeded, so that both plans draw the same ids for the group and the tag
			Random: rand.NewChaCha8([32]byte{0x86}),
		})
		if err != nil {
			t.Fatal(err)
		}
		rows, err := CompileProjectionRows(plan.Head, ConfigCompileRowsOf(team.net.log.State()))
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	if !bytes.Equal(rowsWith(string(aclPolicyRoleText(testRangedRole("builders", "16.0/22")))), rowsWith("")) {
		t.Fatal("the rows differ with the roles")
	}
}
