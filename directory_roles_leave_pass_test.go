//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A whole pass over the roles that follow a group (directory_roles_leave.go), on a hosted device of the Owner's: the log's
// part and the policy's, and one person's failure, which ends neither.

package sidecar_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Sam and dana are Auditors, and in the policy's group:design, whose own role is Design. Both roles follow a group at the
// provider, and both people left both groups two days ago.
type testDirectoryLeaveWorld struct {
	*testTeamAccessWorld
	client *sidecar.ConfigClient
	groups *sidecar.DirectoryGroups
}

func newTestDirectoryLeaveWorld(t *testing.T) *testDirectoryLeaveWorld {
	t.Helper()
	self := &testDirectoryLeaveWorld{testTeamAccessWorld: newTestTeamAccessWorld(t)}
	network, addresses := self.network, self.addresses()
	self.client = self.standing(self.running, network)
	// a network's first head turns it on (config_bootstrap.go)
	if !self.client.State().AuthFeatureOn(sidecar.AuthFeatureTeamRoles) {
		t.Fatal("the network begins without team_roles")
	}

	left := network.Clock().Now().Add(-48 * time.Hour).UnixMilli()
	follows := func(label string) (*sidecar.DirectoryGroup, string) {
		group := &sidecar.DirectoryGroup{GroupId: network.Id("the group " + label), Name: label, Source: sidecar.DirectoryGroupSync}
		for _, memberId := range []sidecar.Id{self.sam, self.dana} {
			group.People = append(group.People, &sidecar.DirectoryGroupPerson{MemberId: memberId, Email: addresses[memberId], SinceMillis: left})
		}
		return group, group.Selector("team.example")
	}
	auditors, auditorsName := follows("auditors")
	designers, designersName := follows("designers")
	self.groups = &sidecar.DirectoryGroups{Connected: true, SyncOn: true, Domain: "team.example", Groups: []*sidecar.DirectoryGroup{auditors, designers}}

	design := network.Id("the role Design")
	roles, err := json.Marshal([]map[string]string{
		{"builtIn": "auditor", "directory": auditorsName},
		{"id": design.String(), "name": "Design", "group": "group:design", "directory": designersName},
	})
	if err != nil {
		t.Fatal(err)
	}
	before := self.policy()
	policy := strings.Replace(before, `"grants": [`, `"roles": `+string(roles)+`, "grants": [`, 1)
	if policy == before {
		t.Fatalf("the policy has no grants to stand after: %s", before)
	}
	network.SaveAclPolicy([]byte(policy), sidecartest.AclSaveMembers{"dana@team.example": self.dana, "sam@team.example": self.sam})
	for _, follow := range []*bridge.RoleFollow{
		{BuiltIn: bridge.MemberRole_MEMBER_ROLE_AUDITOR, GroupSha256: sidecar.ConfigFollowGroupSha256(auditorsName)},
		{RoleId: design.Bytes(), GroupSha256: sidecar.ConfigFollowGroupSha256(designersName)},
	} {
		follow.Header = network.Header()
		proposalId, _ := network.Propose(network.Owner(), bridge.SignedType_SIGNED_ROLE_FOLLOW, follow)
		network.MustLand(network.Sign(self.adaDevice, bridge.SignedType_SIGNED_AUTHORITY_COSIGN, network.Cosign(proposalId)))
	}
	for _, memberId := range []sidecar.Id{self.sam, self.dana} {
		network.MustLand(network.Sign(network.Owner(), bridge.SignedType_SIGNED_MEMBER_ADMIT, network.MemberAdmit(memberId, bridge.MemberRole_MEMBER_ROLE_AUDITOR)))
	}
	self.client = self.standing(self.running, network)
	for memberId := range addresses {
		if role := self.role(memberId); role != bridge.MemberRole_MEMBER_ROLE_AUDITOR {
			t.Fatalf("%s begins as %s", addresses[memberId], role)
		}
	}
	return self
}

func (self *testDirectoryLeaveWorld) addresses() map[sidecar.Id]string {
	return map[sidecar.Id]string{self.sam: "sam@team.example", self.dana: "dana@team.example"}
}

func (self *testDirectoryLeaveWorld) role(memberId sidecar.Id) bridge.MemberRole {
	return self.client.State().Member(memberId).GetRole()
}

// The policy that is in force.
func (self *testDirectoryLeaveWorld) policy() string {
	self.t.Helper()
	return string(testCarryBaseHead(self.t, self.configFollowWorld, self.network, self.client.State()).File(sidecar.ConfigHeadPolicyPath))
}

// One pass, with the log as it stands after it.
func (self *testDirectoryLeaveWorld) pass(ctx context.Context, refuse func(memberId sidecar.Id) error) (*sidecar.DirectoryRolesPass, error) {
	self.t.Helper()
	pass, err := sidecar.LeaveDirectoryRolesForTest(ctx, self.running, self.groups, refuse)
	self.network.Sync()
	self.client = self.standing(self.running, self.network)
	return pass, err
}

// The people of the policy's group:design.
func (self *testDirectoryLeaveWorld) designers() []string {
	self.t.Helper()
	policy, err := sidecar.ParseAclPolicy([]byte(self.policy()))
	if err != nil {
		self.t.Fatal(err)
	}
	people := []string{}
	for _, group := range policy.Groups {
		if group.Group.String() != "group:design" {
			continue
		}
		for _, person := range group.Members {
			people = append(people, person.Name)
		}
	}
	return people
}

func TestOnePersonsFailedLeaveEndsNothingElse(t *testing.T) {
	world := newTestDirectoryLeaveWorld(t)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	refused := errors.New("refused")
	pass, err := world.pass(ctx, func(memberId sidecar.Id) error {
		if memberId == world.sam {
			return refused
		}
		return nil
	})
	if !errors.Is(err, refused) || pass.Left != 1 || pass.Failed != 1 || pass.Removed != 2 {
		t.Errorf("the pass did %+v: %v", pass, err)
	}
	if sam, dana := world.role(world.sam), world.role(world.dana); sam != bridge.MemberRole_MEMBER_ROLE_AUDITOR || dana != bridge.MemberRole_MEMBER_ROLE_MEMBER {
		t.Errorf("sam, whose leave failed, is %s, and dana %s", sam, dana)
	}
	if people := world.designers(); len(people) != 0 {
		t.Errorf("the policy's group still has %q", people)
	}

	// the next one takes what was left, and nothing twice
	pass, err = world.pass(ctx, func(sidecar.Id) error { return nil })
	if err != nil || pass.Left != 1 || pass.Failed != 0 || pass.Removed != 0 {
		t.Errorf("the next pass did %+v: %v", pass, err)
	}
	if sam := world.role(world.sam); sam != bridge.MemberRole_MEMBER_ROLE_MEMBER {
		t.Errorf("sam is %s", sam)
	}
}
