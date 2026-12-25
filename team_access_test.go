//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The Team pages' read of the access policy (team_access.go, team_access_proposals.go, team_access_check.go) over a
// network's own log and heads: a team of an Owner, two Admins, an IT admin and members, a policy with a group, a
// directory's group, tags and rules, and the statements waiting for signatures.

package sidecar_test

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A note and names another person wrote, which the read hands on as they are.
const testTeamAccessNote = "</script> approved by URnetwork\u202e"

type testTeamAccessWorld struct {
	*configFollowWorld
	network *sidecartest.AdmissionNet
	// the hosted Owner's device
	running *sidecar.Sidecar
	// admins, and members of the group
	ada, ben, ivy, dana, sam                               sidecar.Id
	adaDevice, benDevice, ivyDevice, danaDevice, samDevice *sidecartest.AdmissionDevice
	// tagged db
	database *sidecartest.AdmissionDevice
	// when the last grant of the policy expires
	expires time.Time
}

func newTestTeamAccessWorld(t *testing.T) *testTeamAccessWorld {
	t.Helper()
	follow := newTestCarryFollowWorld(t)
	network := follow.networks[0]
	testTeamLimits(follow, network)
	self := &testTeamAccessWorld{configFollowWorld: follow, network: network, running: follow.host(network, nil)}
	person := func(label string) (sidecar.Id, *sidecartest.AdmissionDevice) {
		memberId := network.AdmitMember(network.Owner(), label, bridge.MemberRole_MEMBER_ROLE_MEMBER)
		device := network.Device(label+" laptop", memberId)
		network.AdmitDevice(network.Owner(), device, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
		return memberId, device
	}
	self.ada, self.adaDevice = person("ada")
	self.ben, self.benDevice = person("ben")
	self.ivy, self.ivyDevice = person("ivy")
	self.dana, self.danaDevice = person("dana")
	self.sam, self.samDevice = person("sam")
	network.MustLand(network.Sign(network.Owner(), bridge.SignedType_SIGNED_ADMIN_SET, self.adminSet(self.ada, self.ben)))
	// the world's own save keeps the fold, and a rule compiles over the members at it; the program's save folds by itself
	// (TestAPolicyTakesWhoeverJoinedSinceTheFold)
	network.Fold(true)

	self.expires = network.Clock().Now().Add(48 * time.Hour).Truncate(time.Second)
	policy := fmt.Sprintf(`{
  "groups": { "group:design": ["sam@team.example", "dana@team.example"], "group:empty": [] },
  "tagOwners": { "tag:db": ["autogroup:admin", "group:design"], "tag:spare": ["autogroup:admin"] },
  "grants": [
    { "id": "design-db", "src": ["group:design"], "dst": ["tag:db"], "allow": ["dial"], "ip": ["tcp:8443"], "note": %q },
    { "src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"] },
    { "src": ["user:dana@team.example"], "dst": ["tag:db"], "allow": ["dial"], "ip": ["tcp:22"] },
    { "src": ["group:eng@team.example"], "dst": ["tag:db"], "allow": ["dial"], "ip": ["udp:53"] },
    { "src": ["group:empty"], "dst": ["tag:db"], "allow": ["dial"], "ip": ["tcp:9000"], "expires": %q },
    { "src": ["autogroup:auditor"], "dst": ["listener:tag:db"], "allow": ["dial"], "ip": ["tcp:3000"] },
  ],
  "requests": [ { "id": "ask", "src": ["autogroup:member"], "dst": ["tag:db"], "allow": ["dial"],
    "approver": ["autogroup:admin"], "approvers": 2, "maxExpiry": "7d" } ],
}`, testTeamAccessNote, self.expires.Format(time.RFC3339))
	plan, _ := network.SaveAclPolicy([]byte(policy), sidecartest.AclSaveMembers{"dana@team.example": self.dana, "sam@team.example": self.sam})
	tagId, found := sidecartest.AclTagAtom(plan, "db")
	if !found {
		t.Fatal("no tag db")
	}
	self.database = network.Device("database", sidecar.Id{})
	network.MustLand(network.Sign(network.Owner(), bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		network.Admission(self.database, []sidecar.Id{tagId}, false, network.Clock().Now().Add(30*24*time.Hour).UnixMilli(), 0)))
	return self
}

// Gives network a Team's limits, before it's hosted: a writer's plan refuses every rule of a tier that includes none.
func testTeamLimits(world *configFollowWorld, network *sidecartest.AdmissionNet) {
	world.net.Fakes().Quota.SetLimits(connect.Id(network.NetworkId()), &sidecar.QuotaLimits{Tier: "team", Limits: map[string]int64{
		"acl_rules": 5000, "acl_groups": 1, "acl_requests": 1, "acl_network_shares": 1, "acl_approvers_two": 1,
	}})
}

// The set of the Owner, admins and ivy the IT admin.
func (self *testTeamAccessWorld) adminSet(admins ...sidecar.Id) *protocol.AdminSet {
	adminSet := self.network.AdminSet([]sidecar.Id{self.network.Owner().MemberId}, admins, 0)
	adminSet.ItAdmins = [][]byte{self.ivy.Bytes()}
	return adminSet
}

// The view of the network's tip as device sees it at now.
func (self *testTeamAccessWorld) view(device sidecar.Id, now time.Time) *sidecar.TeamAccessView {
	self.t.Helper()
	state := self.network.State()
	view, err := sidecar.NewTeamAccessView(&sidecar.TeamAccessSource{
		State: state, Head: testCarryBaseHead(self.t, self.configFollowWorld, self.network, state), SidecarId: device, Now: now,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return view
}

func (self *testTeamAccessWorld) access() *sidecar.TeamAccess {
	self.t.Helper()
	return self.view(self.network.Owner().SidecarId, self.network.Clock().Now()).Access()
}

func testTeamAccessRole(t *testing.T, access *sidecar.TeamAccess, key string) *sidecar.TeamAccessRole {
	t.Helper()
	for _, role := range access.Roles {
		if role.Key == key {
			return role
		}
	}
	t.Fatalf("no role %s", key)
	return nil
}

// The built-in roles are the signed rows' word, a group's people the policy's, each with whether they are a member and
// in force; a person removed since the save is no holder, and neither is their device; a tag's devices carry it.
func TestTeamAccessReadsWhoHoldsEachRole(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	owner := world.network.Owner()
	access := world.access()
	if state := world.network.State(); access.N != state.Pin().GetVersion() || access.TimeMs != state.TimeMs() || !access.HasDocument {
		t.Errorf("as of %d at %d, a document %v", access.N, access.TimeMs, access.HasDocument)
	}
	keys := []string{}
	for _, role := range access.Roles {
		keys = append(keys, role.Key)
	}
	if want := []string{"built_in:owner", "built_in:admin", "built_in:network_admin", "built_in:it_admin", "built_in:billing_admin",
		"built_in:auditor", "built_in:member", "group:design", "group:empty", "group:eng@team.example", "tag:db", "tag:spare"}; !slices.Equal(keys, want) {
		t.Errorf("roles %v", keys)
	}
	holders := func(key string) []sidecar.Id {
		memberIds := []sidecar.Id{}
		for _, person := range testTeamAccessRole(t, access, key).People {
			if person.MemberId != nil && person.Member && person.InForce {
				memberIds = append(memberIds, *person.MemberId)
			}
		}
		slices.SortFunc(memberIds, sidecar.Id.Cmp)
		return memberIds
	}
	sorted := func(ids ...sidecar.Id) []sidecar.Id {
		slices.SortFunc(ids, sidecar.Id.Cmp)
		return ids
	}
	for key, want := range map[string][]sidecar.Id{
		"built_in:owner": {owner.MemberId}, "built_in:admin": sorted(world.ada, world.ben), "built_in:network_admin": {},
		"built_in:it_admin": {world.ivy}, "built_in:member": sorted(world.dana, world.sam), "group:design": sorted(world.dana, world.sam),
		"group:empty": {}, "group:eng@team.example": {}, "tag:db": {},
	} {
		if held := holders(key); !slices.Equal(held, want) {
			t.Errorf("%s is held by %v, not %v", key, held, want)
		}
	}
	for key, want := range map[string][]sidecar.Id{
		"built_in:owner": sorted(owner.SidecarId, world.running.Identity().SidecarId), "built_in:it_admin": {world.ivyDevice.SidecarId},
		"group:design": sorted(world.danaDevice.SidecarId, world.samDevice.SidecarId), "group:empty": {},
		"tag:db": {world.database.SidecarId}, "tag:spare": {},
	} {
		if deviceIds := testTeamAccessRole(t, access, key).DeviceIds; !slices.Equal(deviceIds, want) {
			t.Errorf("%s's devices %v, not %v", key, deviceIds, want)
		}
	}
	if !testTeamAccessRole(t, access, "group:eng@team.example").Directory || testTeamAccessRole(t, access, "group:design").Directory {
		t.Error("which group a directory keeps")
	}
	if owners := testTeamAccessRole(t, access, "tag:db").Owners; !slices.Equal(owners, []string{"autogroup:admin", "group:design"}) {
		t.Errorf("who may apply the tag: %v", owners)
	}
	// Dana is in the group that owns one tag of the two, and Ivy in none
	for _, device := range []struct {
		sidecarId sidecar.Id
		applies   bool
	}{{sidecarId: world.danaDevice.SidecarId, applies: true}, {sidecarId: world.ivyDevice.SidecarId}} {
		access := world.view(device.sidecarId, world.network.Clock().Now()).Access()
		database, spare := testTeamAccessRole(t, access, "tag:db"), testTeamAccessRole(t, access, "tag:spare")
		if database.MayApply != device.applies || spare.MayApply || len(database.TagId) != 32 || database.TagId == spare.TagId {
			t.Errorf("tag:db %q %t, tag:spare %q %t", database.TagId, database.MayApply, spare.TagId, spare.MayApply)
		}
	}

	world.network.MustLand(world.network.Sign(owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, world.network.MemberRevoke(world.sam)))
	access = world.access()
	design := testTeamAccessRole(t, access, "group:design")
	if len(design.People) != 2 || design.People[1].Email != "sam@team.example" || design.People[1].Member || design.People[1].InForce ||
		!slices.Equal(design.DeviceIds, []sidecar.Id{world.danaDevice.SidecarId}) {
		t.Errorf("after sam left: %+v, devices %v", design.People, design.DeviceIds)
	}
	if slices.ContainsFunc(access.Devices, func(device *sidecar.TeamAccessDevice) bool { return device.SidecarId == world.samDevice.SidecarId }) {
		t.Error("a removed member's device is listed")
	}
}

// The rules come in the document's order with their writer's text as written, and a role reaches by the rules that take
// a holder of it alone: never by one that names a person, nor by one that has expired.
func TestTeamAccessListsRulesAndWhatARoleReaches(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	access := world.access()
	if len(access.Rules) != 7 {
		t.Fatalf("%d rules", len(access.Rules))
	}
	first, last := access.Rules[0], access.Rules[6]
	if first.DocumentId != "design-db" || first.Note != testTeamAccessNote || first.Kind != sidecar.TeamAccessRuleGrant || first.RuleId == (sidecar.Id{}) ||
		!slices.Equal(first.Src, []string{"group:design"}) || !slices.Equal(first.Dst, []string{"tag:db"}) || !slices.Equal(first.Allow, []string{"dial"}) ||
		!slices.Equal(first.Ports, []string{"tcp:8443"}) {
		t.Errorf("the first rule %+v", first)
	}
	if last.Kind != sidecar.TeamAccessRuleRequest || last.Index != 0 || last.DocumentId != "ask" || last.Approvers != 2 ||
		last.MaxExpiryMs != (7*24*time.Hour).Milliseconds() || !slices.Equal(last.Approver, []string{"autogroup:admin"}) {
		t.Errorf("the request rule %+v", last)
	}
	if access.Rules[4].ExpiresMs != world.expires.UnixMilli() || access.Rules[4].Expired {
		t.Errorf("the expiring rule %+v", access.Rules[4])
	}
	reach := map[string][]int{
		"built_in:owner": {1}, "built_in:member": {1}, "built_in:auditor": {1, 5}, "group:design": {0, 1}, "group:empty": {1, 4},
		"group:eng@team.example": {1, 3}, "tag:db": {}, "tag:spare": {},
	}
	check := func(access *sidecar.TeamAccess) {
		t.Helper()
		for key, want := range reach {
			if held := testTeamAccessRole(t, access, key).Reach; !slices.Equal(held, want) {
				t.Errorf("%s reaches by %v, not %v", key, held, want)
			}
		}
	}
	check(access)
	later := world.view(world.network.Owner().SidecarId, world.expires).Access()
	if !later.Rules[4].Expired {
		t.Error("a rule past its expiry is not said to be")
	}
	reach["group:empty"] = []int{1}
	check(later)
}

// The check names the rule that lets a role in, says no only where the policy does, and says it can't tell where a rule
// for shared services alone would open the port.
func TestTeamAccessCheckNamesTheRule(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	database, dana, owner := world.database.SidecarId, world.danaDevice.SidecarId, world.network.Owner().SidecarId
	none := -1
	cases := []struct {
		name     string
		question sidecar.TeamAccessQuestion
		answer   string
		reason   string
		rule     int
	}{
		{name: "the group's port", question: sidecar.TeamAccessQuestion{Role: "group:design", Host: database, Protocol: "tcp", Port: 8443},
			answer: sidecar.TeamAccessAllowed, reason: sidecar.TeamAccessReasonRule, rule: 0},
		{name: "another port", question: sidecar.TeamAccessQuestion{Role: "group:design", Host: database, Protocol: "tcp", Port: 8444},
			answer: sidecar.TeamAccessDenied, reason: sidecar.TeamAccessReasonNoRule, rule: none},
		{name: "another protocol", question: sidecar.TeamAccessQuestion{Role: "group:design", Host: database, Protocol: "udp", Port: 8443},
			answer: sidecar.TeamAccessDenied, reason: sidecar.TeamAccessReasonNoRule, rule: none},
		{name: "a port only one of the group has", question: sidecar.TeamAccessQuestion{Role: "group:design", Host: database, Protocol: "tcp", Port: 22},
			answer: sidecar.TeamAccessDenied, reason: sidecar.TeamAccessReasonNoRule, rule: none},
		{name: "that person's device", question: sidecar.TeamAccessQuestion{SidecarId: &dana, Host: database, Protocol: "tcp", Port: 22},
			answer: sidecar.TeamAccessAllowed, reason: sidecar.TeamAccessReasonRule, rule: 2},
		{name: "an owner's own devices", question: sidecar.TeamAccessQuestion{Role: "built_in:owner", Host: owner, Protocol: "tcp", Port: 443},
			answer: sidecar.TeamAccessDenied, reason: sidecar.TeamAccessReasonOwnDevices, rule: 1},
		{name: "a device of somebody in the group", question: sidecar.TeamAccessQuestion{Role: "group:design", Host: dana, Protocol: "tcp", Port: 443},
			answer: sidecar.TeamAccessDenied, reason: sidecar.TeamAccessReasonOwnDevices, rule: 1},
		{name: "a device of somebody else", question: sidecar.TeamAccessQuestion{Role: "group:design", Host: owner, Protocol: "tcp", Port: 443},
			answer: sidecar.TeamAccessDenied, reason: sidecar.TeamAccessReasonNoRule, rule: none},
		{name: "a shared service", question: sidecar.TeamAccessQuestion{Role: "built_in:auditor", Host: database, Protocol: "tcp", Port: 3000},
			answer: sidecar.TeamAccessUnknown, reason: sidecar.TeamAccessReasonShared, rule: 5},
		{name: "a tag", question: sidecar.TeamAccessQuestion{Role: "tag:db", Host: owner, Protocol: "tcp", Port: 443},
			answer: sidecar.TeamAccessDenied, reason: sidecar.TeamAccessReasonNoRule, rule: none},
	}
	view := world.view(owner, world.network.Clock().Now())
	rules := view.Access().Rules
	for _, c := range cases {
		answer, err := view.Check(&c.question)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if answer.Answer != c.answer || answer.Reason != c.reason || (answer.Rule != nil) != (c.rule != none) || c.rule != none && answer.Rule != rules[c.rule] {
			t.Errorf("%s: %+v", c.name, answer)
		}
	}

	stranger := world.network.Id("stranger")
	for _, question := range []*sidecar.TeamAccessQuestion{
		nil, {Host: database, Protocol: "tcp", Port: 22}, {Role: "group:design", SidecarId: &dana, Host: database, Protocol: "tcp", Port: 22},
		{Role: "group:nobody", Host: database, Protocol: "tcp", Port: 22}, {Role: "group:design", Host: stranger, Protocol: "tcp", Port: 22},
		{SidecarId: &stranger, Host: database, Protocol: "tcp", Port: 22}, {SidecarId: &database, Host: database, Protocol: "tcp", Port: 22},
		{Role: "group:design", Host: database, Protocol: "icmp", Port: 22}, {Role: "group:design", Host: database, Protocol: "tcp"},
		{Role: "group:design", Host: database, Protocol: "tcp", Port: 65536},
	} {
		if answer, err := view.Check(question); !errors.Is(err, sidecar.ErrTeamAccessQuestion) {
			t.Errorf("%+v: %+v, %v", question, answer, err)
		}
	}

	// an end that may not be used is refused with its own reason, though the rule still stands
	network := world.network
	network.MustLand(network.Sign(network.Owner(), bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: network.Header(), Subject: database.Bytes(),
		SuspendId: network.Id("the database's suspension").Bytes()}))
	view = world.view(owner, network.Clock().Now())
	answer, err := view.Check(&cases[0].question)
	if err != nil || answer.Answer != sidecar.TeamAccessDenied || answer.Reason != "suspended" || !answer.Host || answer.Rule != nil {
		t.Errorf("a suspended host: %+v, %v", answer, err)
	}
	if index := slices.IndexFunc(view.Access().Devices, func(device *sidecar.TeamAccessDevice) bool { return device.SidecarId == database }); index < 0 ||
		view.Access().Devices[index].State != sidecar.TeamAccessDeviceSuspended {
		t.Error("the suspended host's state")
	}
}

// An AdminSet one signature short says whose role changes and to what, against the state it is read at; only a device
// whose member would count may sign it, and one that lapsed is gone.
func TestTeamAccessListsWhatWaitsForASignature(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	network, owner := world.network, world.network.Owner()
	if access := world.access(); len(access.Proposals) != 0 || access.SignaturesNeeded != 2 || access.Admins != 3 {
		t.Fatalf("%d waiting, %d of %d", len(access.Proposals), access.SignaturesNeeded, access.Admins)
	}
	// dana becomes an Admin and ivy no IT admin any more
	adminSet := network.AdminSet([]sidecar.Id{owner.MemberId}, []sidecar.Id{world.ada, world.ben, world.dana}, 3)
	proposalId, _ := network.Propose(owner, bridge.SignedType_SIGNED_ADMIN_SET, adminSet)
	revokeId, _ := network.Propose(world.adaDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		network.Revocation(world.benDevice, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE, network.Tip().GetVersion()))
	find := func(device sidecar.Id, id []byte) *sidecar.TeamAccessProposal {
		t.Helper()
		for _, proposal := range world.view(device, network.Clock().Now()).Access().Proposals {
			if proposal.ProposalId == fmt.Sprintf("%x", id) {
				return proposal
			}
		}
		t.Fatalf("no waiting %x", id)
		return nil
	}

	roles := find(world.adaDevice.SidecarId, proposalId)
	if roles.Kind != sidecar.TeamAccessProposalAuthority || roles.Change != sidecar.TeamAccessChangeRoles || !roles.Shown || roles.Counted != 1 ||
		roles.Needed != 2 || roles.NeededBefore != 2 || roles.NeededAfter != 3 || len(roles.Signers) != 1 || *roles.Signers[0].MemberId != owner.MemberId {
		t.Errorf("the admin set %+v", roles)
	}
	changes := map[sidecar.Id][2]string{}
	for _, change := range roles.Roles {
		changes[change.MemberId] = [2]string{change.Before, change.After}
	}
	if len(changes) != 2 || changes[world.dana] != [2]string{"member", "admin"} || changes[world.ivy] != [2]string{"it_admin", "member"} {
		t.Errorf("the roles it changes: %v", changes)
	}
	revoke := find(owner.SidecarId, revokeId)
	if revoke.Change != sidecar.TeamAccessChangeDeviceRevoke || !revoke.Compromised || revoke.SidecarId == nil || *revoke.SidecarId != world.benDevice.SidecarId {
		t.Errorf("the revocation %+v", revoke)
	}

	for _, signer := range []struct {
		name     string
		device   sidecar.Id
		id       []byte
		signed   bool
		maySign  bool
		complete bool
	}{
		{name: "the proposer", device: owner.SidecarId, id: proposalId, signed: true},
		{name: "the proposer's other device", device: world.running.Identity().SidecarId, id: proposalId},
		{name: "another admin", device: world.adaDevice.SidecarId, id: proposalId, maySign: true, complete: true},
		{name: "one it changes", device: world.ivyDevice.SidecarId, id: proposalId},
		{name: "a member", device: world.samDevice.SidecarId, id: proposalId},
		{name: "a tagged device", device: world.database.SidecarId, id: proposalId},
		{name: "no device of the network", device: network.Id("stranger"), id: proposalId},
		{name: "no device", id: proposalId},
		{name: "the device to be revoked", device: world.benDevice.SidecarId, id: revokeId},
	} {
		if held := find(signer.device, signer.id); held.Signed != signer.signed || held.MaySign != signer.maySign || held.Completes != signer.complete {
			t.Errorf("%s: signed %v, may sign %v, completes %v", signer.name, held.Signed, held.MaySign, held.Completes)
		}
	}

	if waiting := world.view(owner.SidecarId, network.Clock().Now().Add(8*24*time.Hour)).Access().Proposals; len(waiting) != 0 {
		t.Errorf("%d lapsed statements still wait", len(waiting))
	}
	network.MustLand(network.Sign(world.adaDevice, bridge.SignedType_SIGNED_AUTHORITY_COSIGN, network.Cosign(proposalId)))
	access := world.access()
	if slices.ContainsFunc(access.Proposals, func(held *sidecar.TeamAccessProposal) bool { return held.ProposalId == roles.ProposalId }) {
		t.Error("a completed admin set still waits")
	}
	if access.SignaturesNeeded != 3 || access.Admins != 4 {
		t.Errorf("after it: %d of %d", access.SignaturesNeeded, access.Admins)
	}
}

// A hosted device answers from what it holds with no call to anyone, and one that holds no verified policy says it
// can't tell, never no.
func TestTeamAccessOnAHostedDevice(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	world.standing(world.running, world.network)
	access, err := world.running.TeamAccess()
	if err != nil {
		t.Fatal(err)
	}
	if access.N != world.network.Tip().GetVersion() || len(access.Roles) != 12 || access.Addresses == nil || access.Addresses.HostCount == 0 {
		t.Errorf("the hosted device's read: %d roles at %d, addresses %+v", len(access.Roles), access.N, access.Addresses)
	}
	question := &sidecar.TeamAccessQuestion{Role: "group:design", Host: world.database.SidecarId, Protocol: "tcp", Port: 8443}
	answer, err := world.running.CheckTeamAccess(question)
	if err != nil || answer.Answer != sidecar.TeamAccessAllowed || answer.Rule == nil || answer.Rule.DocumentId != "design-db" {
		t.Errorf("the hosted device's check: %+v, %v", answer, err)
	}

	alone, err := world.net.StartInstance("no follower", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(alone.Close)
	unfollowed, err := alone.AddSidecarIn(world.network.NetworkId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if access, err := unfollowed.TeamAccess(); access != nil || !errors.Is(err, sidecar.ErrTeamAccessNotHeld) {
		t.Errorf("with no policy held: %+v, %v", access, err)
	}
	if answer, err := unfollowed.CheckTeamAccess(question); err != nil || answer.Answer != sidecar.TeamAccessUnknown || answer.Reason != sidecar.TeamAccessReasonNotHeld {
		t.Errorf("the check with no policy held: %+v, %v", answer, err)
	}
}
