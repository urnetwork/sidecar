//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Who may change the access policy (DESIGN §7.5's roles table; CheckAclPolicyWriter): the devices of an Owner, an Admin
// and a Network admin. An IT admin's device writes config heads, so it publishes bases, and saves no policy.
//
//	rule    every role's device against CheckAclPolicyWriter and the three saves that take a writer: the document's,
//	        the block-alone tls record's and the block-alone compute record's
//	hosted  an IT admin's device in ur daemon's shape: the plan, the save, the rule on a blocked endpoint and the
//	        sign-in rules of a public name are refused with nothing saved, and the document's tests still run
//	browser an owner's device that has somebody ask the person's key adds a rule only with its yes (owner decision 1165)
//	people  a rule goes into a policy that names people by address, whose addresses stay as they are

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Admits a member of each role with one device, by role, beside the world's own owner.
func (self *testAclSaveWorld) roleDevices() map[bridge.MemberRole]testWriterDevice {
	self.t.Helper()
	post := func(signedType bridge.SignedType, statement []byte) {
		self.t.Helper()
		if _, err := self.api.AppendStatement(self.ctx, self.networkId, statement); err != nil {
			self.t.Fatalf("%s: %v", signedType, err)
		}
	}
	devices := map[bridge.MemberRole]testWriterDevice{bridge.MemberRole_MEMBER_ROLE_OWNER: self.owner}
	adminSet := &protocol.AdminSet{Owners: [][]byte{self.owner.memberId.Bytes()}}
	for _, role := range []bridge.MemberRole{
		bridge.MemberRole_MEMBER_ROLE_ADMIN, bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN, bridge.MemberRole_MEMBER_ROLE_IT_ADMIN,
		bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN, bridge.MemberRole_MEMBER_ROLE_AUDITOR, bridge.MemberRole_MEMBER_ROLE_MEMBER,
	} {
		device := testWriterDeviceOf(role.String()+" device", testWriterId(role.String()))
		devices[role] = device
		admitAs := bridge.MemberRole_MEMBER_ROLE_MEMBER
		switch role {
		case bridge.MemberRole_MEMBER_ROLE_ADMIN:
			adminSet.Admins = append(adminSet.Admins, device.memberId.Bytes())
		case bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN:
			adminSet.NetworkAdmins = append(adminSet.NetworkAdmins, device.memberId.Bytes())
		case bridge.MemberRole_MEMBER_ROLE_IT_ADMIN:
			adminSet.ItAdmins = append(adminSet.ItAdmins, device.memberId.Bytes())
		default:
			admitAs = role
		}
		post(bridge.SignedType_SIGNED_MEMBER_ADMIT, self.statement(self.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, &protocol.MemberAdmit{
			Header: self.header(), MemberId: device.memberId.Bytes(), Role: admitAs,
		}))
	}
	adminSet.Header = self.header()
	post(bridge.SignedType_SIGNED_ADMIN_SET, self.statement(self.owner, bridge.SignedType_SIGNED_ADMIN_SET, adminSet))
	for role, device := range devices {
		if role == bridge.MemberRole_MEMBER_ROLE_OWNER {
			continue
		}
		post(bridge.SignedType_SIGNED_SIDECAR_ADMIT, self.statement(self.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
			Header: self.header(), NetworkId: self.networkId.Bytes(), SidecarId: device.sidecarId.Bytes(),
			IdentityPublicKey: device.publicKey(), IdentityAlg: "mldsa65-ed25519", MemberId: device.memberId.Bytes(),
		}))
	}
	state := self.caughtUp(self.client)
	for role, device := range devices {
		if held := state.Member(device.memberId).GetRole(); held != role {
			self.t.Fatalf("%s's member holds %s", role, held)
		}
	}
	return devices
}

// The rule by role: an Owner, an Admin and a Network admin; an IT admin writes config heads and no policy; the others
// write neither. An IT admin's refusal answers as both errors, and any other as a non-writer's alone.
func TestOnlyPolicyRolesSaveTheAccessPolicy(t *testing.T) {
	world := newTestAclSaveWorld(t)
	devices := world.roleDevices()
	state := world.caughtUp(world.client)
	for _, c := range []struct {
		role   bridge.MemberRole
		policy bool
		writer bool
	}{
		{role: bridge.MemberRole_MEMBER_ROLE_OWNER, policy: true, writer: true},
		{role: bridge.MemberRole_MEMBER_ROLE_ADMIN, policy: true, writer: true},
		{role: bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN, policy: true, writer: true},
		{role: bridge.MemberRole_MEMBER_ROLE_IT_ADMIN, writer: true},
		{role: bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN},
		{role: bridge.MemberRole_MEMBER_ROLE_AUDITOR},
		{role: bridge.MemberRole_MEMBER_ROLE_MEMBER},
	} {
		sidecarId := devices[c.role].sidecarId
		if state.IsConfigWriter(sidecarId) != c.writer {
			t.Errorf("%s: a config writer %v", c.role, !c.writer)
		}
		err := sidecar.CheckAclPolicyWriter(state, sidecarId)
		if (err == nil) != c.policy || (!c.policy && !errors.Is(err, sidecar.ErrConfigWriterNotWriter)) ||
			errors.Is(err, sidecar.ErrAclPolicyRole) == c.policy {
			t.Errorf("%s: %v", c.role, err)
		}
	}
	if err := sidecar.CheckAclPolicyWriter(state, testWriterId("no such device")); !errors.Is(err, sidecar.ErrConfigWriterNotWriter) || errors.Is(err, sidecar.ErrAclPolicyRole) {
		t.Errorf("a device the state does not hold: %v", err)
	}
}

// Each save that takes a writer asks the role itself: an IT admin's saves no document, tls record or compute record,
// and the head stays; its device still publishes a base; and a Network admin's saves land.
func TestAnItAdminsWriterSavesNoPolicy(t *testing.T) {
	world := newTestAclSaveWorld(t)
	devices := world.roleDevices()
	itWriter := world.writer(devices[bridge.MemberRole_MEMBER_ROLE_IT_ADMIN], world.client, nil, 0.5, nil)
	networkWriter := world.writer(devices[bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN], world.client, nil, 0.5, nil)
	tlsRecord := []byte(`{"tls": {"tls/443/wiki": {"routes": {"/": "required"}}}}`)
	computeRecord := []byte(`{"compute": {"assurance_floor": "A1"}}`)

	saves := []struct {
		name string
		save func(writer *sidecar.ConfigWriter) (*bridge.AuthPin, error)
	}{
		{name: "the tls record", save: func(writer *sidecar.ConfigWriter) (*bridge.AuthPin, error) {
			head, _ := world.head()
			return sidecar.AclTlsRecordSave(world.ctx, writer, head, world.caughtUp(world.client), tlsRecord, nil)
		}},
		{name: "the compute record", save: func(writer *sidecar.ConfigWriter) (*bridge.AuthPin, error) {
			head, _ := world.head()
			return sidecar.AclComputeRecordSave(world.ctx, writer, head, world.caughtUp(world.client), computeRecord, nil)
		}},
		{name: "the document", save: func(writer *sidecar.ConfigWriter) (*bridge.AuthPin, error) {
			return sidecar.AclSave(world.ctx, writer, world.plan(testAclSavePolicyA))
		}},
	}
	for _, c := range saves {
		_, version := world.head()
		if _, err := c.save(itWriter); !errors.Is(err, sidecar.ErrAclPolicyRole) || !errors.Is(err, sidecar.ErrConfigWriterNotWriter) {
			t.Errorf("an IT admin's save of %s: %v", c.name, err)
		}
		if _, after := world.head(); after != version {
			t.Errorf("an IT admin's save of %s moved the head from %d to %d", c.name, version, after)
		}
		if _, err := c.save(networkWriter); err != nil {
			t.Errorf("a Network admin's save of %s: %v", c.name, err)
		}
		if _, after := world.head(); after <= version {
			t.Errorf("a Network admin's save of %s left the head at %d", c.name, after)
		}
	}

	// the log's folds stay an IT admin's work, over the head that holds the policy
	if _, err := world.admitMember("a later member"); err != nil {
		t.Fatal(err)
	}
	world.caughtUp(world.client)
	pin, err := itWriter.PublishBase(world.ctx, true)
	if err != nil {
		t.Fatalf("an IT admin's fold: %v", err)
	}
	if state := world.caughtUp(world.client); state.Base().GetVersion() < pin.GetVersion() {
		t.Errorf("the readers' base at %d, the IT admin's at %d", state.Base().GetVersion(), pin.GetVersion())
	}
}

// The hosted device of a new member who holds role in the world's network, in ur daemon's shape, and its client.
func testHostedRoleDevice(t *testing.T, world *configFollowWorld, role bridge.MemberRole) (*sidecar.Sidecar, *sidecar.ConfigClient) {
	t.Helper()
	network := world.networks[0]
	memberId := network.AdmitMember(network.Owner(), role.String(), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	adminSet := network.AdminSet([]sidecar.Id{network.Owner().MemberId}, nil, 0)
	switch role {
	case bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN:
		adminSet.NetworkAdmins = [][]byte{memberId.Bytes()}
	case bridge.MemberRole_MEMBER_ROLE_IT_ADMIN:
		adminSet.ItAdmins = [][]byte{memberId.Bytes()}
	default:
		t.Fatalf("no hosted device of %s", role)
	}
	network.MustLand(network.Sign(network.Owner(), bridge.SignedType_SIGNED_ADMIN_SET, adminSet))
	instance, err := world.net.StartInstance(role.String()+" daemon", &sidecartest.TestInstanceArgs{Start: world.follow})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	running, err := instance.AddSidecarIn(network.NetworkId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	network.AdmitSidecar(network.Owner(), running.Identity(), memberId, 0)
	client := world.standing(running, network)
	testCarryConfirmedOnly(t, client)
	return running, client
}

// An IT admin's hosted device: no plan, no save, no rule on a blocked endpoint and no sign-in rule, each leaving the
// head, while it still runs a document's tests.
func TestAnItAdminsHostedDeviceEditsNoPolicy(t *testing.T) {
	world := newTestCarryFollowWorld(t)
	network := world.networks[0]
	running, client := testHostedRoleDevice(t, world, bridge.MemberRole_MEMBER_ROLE_IT_ADMIN)
	if !client.State().IsConfigWriter(running.Identity().SidecarId) {
		t.Fatal("an IT admin's device writes no config head")
	}

	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	version := network.Heads().Version()
	source := []byte(testAclSavePolicyA)
	if _, err := running.PlanAclPolicy(ctx, source); !errors.Is(err, sidecar.ErrAclPolicyRole) {
		t.Errorf("the plan: %v", err)
	}
	if _, err := running.SaveAclPolicy(ctx, source, [32]byte{}, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrAclPolicyRole) {
		t.Errorf("the save: %v", err)
	}
	if sidecar.ListenersRulesMayEditForTest(running) {
		t.Error("the device may add a rule on a blocked endpoint")
	}
	if state, err := running.TlsSignInState(); err != nil || state.MayEditRules || !state.RoleRefused {
		t.Errorf("the sign-in state: %+v, %v", state, err)
	}
	result, err := running.SetTlsRoutes(ctx, network.NetworkId(), testTlsRulesFollowName, testTlsRulesFollowRoutes, sidecar.SidecarActConfirmed)
	if err != nil || result.Rules != sidecar.TlsSignInRulesNotConfigWriter || !result.RoleRefused {
		t.Errorf("the sign-in routes: %+v, %v", result, err)
	}
	if after := network.Heads().Version(); after != version {
		t.Errorf("the head moved from %d to %d", version, after)
	}
	if report, err := running.TestAclPolicy(ctx, source); err != nil || !report.Passed() {
		t.Errorf("the document's tests: %+v, %v", report, err)
	}
}

// A rule on a blocked endpoint, on an owner's device: where the person's own key is asked and doesn't say yes, the head
// stays; an app, which asked the person itself, saves it.
func TestARuleIsAddedInABrowserOnlyWithThePersonsKey(t *testing.T) {
	world := newTestCarryFollowWorld(t)
	network := world.networks[0]
	testTeamLimits(world, network)
	running := world.host(network, nil)
	client := world.standing(running, network)
	base := &sidecar.ListenersRuleBase{Version: client.State().Base().GetConfigVersion()}
	copy(base.Chain[:], client.State().Base().GetConfigHeadSha256())
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()

	asked := []sidecar.HarnessSave{}
	running.SetHarnessSavePresence(func(ctx context.Context, step *sidecar.HarnessSaveStep) sidecar.SidecarPresenceCheck {
		asked = append(asked, step.Save)
		return nil
	})
	version := network.Heads().Version()
	if err := sidecar.ListenersRulesSaveForTest(ctx, running, []byte(testAclSavePolicyA), base); err == nil {
		t.Error("a rule was added without the person's key")
	}
	if len(asked) != 1 || asked[0] != sidecar.HarnessSaveAccessRule {
		t.Errorf("asked for %v", asked)
	}
	if result, err := running.SetTlsRoutes(ctx, network.NetworkId(), testTlsRulesFollowName, testTlsRulesFollowRoutes, sidecar.SidecarActConfirmed); err == nil {
		t.Errorf("a public name's routes were saved without the person's key: %+v", result)
	}
	if len(asked) != 2 || asked[1] != sidecar.HarnessSaveAccessRules {
		t.Errorf("asked for %v", asked)
	}
	if after := network.Heads().Version(); after != version {
		t.Fatalf("the head moved from %d to %d", version, after)
	}

	running.SetHarnessSavePresence(nil)
	other := &sidecar.ListenersRuleBase{Version: base.Version + 1, Chain: base.Chain}
	if err := sidecar.ListenersRulesSaveForTest(ctx, running, []byte(testAclSavePolicyA), other); !errors.Is(err, sidecar.ErrListenersRuleStale) {
		t.Errorf("on another head: %v", err)
	}
	if err := sidecar.ListenersRulesSaveForTest(ctx, running, []byte(testAclSavePolicyA), base); err != nil {
		t.Fatalf("an app's add: %v", err)
	}
	if after := network.Heads().Version(); after <= version {
		t.Errorf("the app's rule left the head at %d", after)
	}
}

// A rule on a blocked endpoint in a Team whose policy names people by address, in a group and in a rule of their own. The
// addresses stay whose the policy in force has them, and nobody looks one up. One that the document names for the first
// time, or whose member left, is in no save.
func TestARuleIsAddedToAPolicyThatNamesPeople(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	client := world.standing(world.running, world.network)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	base := func() (*sidecar.ListenersRuleBase, string) {
		held := &sidecar.ListenersRuleBase{Version: client.State().Base().GetConfigVersion()}
		copy(held.Chain[:], client.State().Base().GetConfigHeadSha256())
		return held, string(testCarryBaseHead(t, world.configFollowWorld, world.network, client.State()).File(sidecar.ConfigHeadPolicyPath))
	}
	withRule := func(source string, rule string) []byte {
		return []byte(strings.Replace(source, `"grants": [`, `"grants": [ `+rule+`,`, 1))
	}
	named := func(when string, key string, people ...string) {
		t.Helper()
		access, err := world.running.TeamAccess()
		if err != nil {
			t.Fatal(err)
		}
		emails := []string{}
		for _, person := range testTeamAccessRole(t, access, key).People {
			if person.InForce {
				emails = append(emails, person.Email)
			}
		}
		if !slices.Equal(emails, people) {
			t.Errorf("%s %s holds %v, not %v", when, key, emails, people)
		}
	}
	named("before the rule", "group:design", "dana@team.example", "sam@team.example")

	held, source := base()
	rule := `{ "src": ["group:design"], "dst": ["autogroup:member"], "allow": ["dial"], "ip": ["tcp:5432"] }`
	if err := sidecar.ListenersRulesSaveForTest(ctx, world.running, withRule(source, rule), held); err != nil {
		t.Fatalf("a rule for a group of people: %v", err)
	}
	world.standing(world.running, world.network)
	named("after the rule", "group:design", "dana@team.example", "sam@team.example")
	held, source = base()
	if !strings.Contains(source, rule) {
		t.Errorf("the policy in force has no such rule:\n%s", source)
	}

	version := world.network.Heads().Version()
	var required *sidecar.AclMemberLookupRequired
	newcomer := `{ "src": ["user:ada@team.example"], "dst": ["autogroup:self"], "allow": ["dial"] }`
	if err := sidecar.ListenersRulesSaveForTest(ctx, world.running, withRule(source, newcomer), held); !errors.As(err, &required) ||
		!slices.Equal(required.Emails, []string{"ada@team.example"}) {
		t.Errorf("an address that the policy never named: %v", err)
	}
	if after := world.network.Heads().Version(); after != version {
		t.Errorf("the refused rule moved the head from %d to %d", version, after)
	}
}
