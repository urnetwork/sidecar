//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Which base each member's device may publish (config_base_changes.go), through api and the writers: a changed IT
// admin's device gets no base past api that says more than the log, and an honest writer neither publishes for
// somebody what they may not change, nor signs what another's device pushed without the right to.

package sidecar_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An IT admin's device signs a base with one rule more, one repo more or other settings than the log and the base
// before give: api refuses each, and takes the same device's honest fold. An Owner's rule api can't judge without the
// policy, so it takes that and refuses the repo, which is the log's whoever signs.
func TestApiRefusesAnItAdminsRules(t *testing.T) {
	world := newTestForgedBaseWorld(t)
	inAcl := func(edit func(acl *protocol.AclRows)) func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
		return func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
			acl := &protocol.AclRows{}
			if err := proto.Unmarshal(rows.GetAcl(), acl); err != nil {
				t.Fatal(err)
			}
			edit(acl)
			var err error
			if rows.Acl, err = (proto.MarshalOptions{Deterministic: true}).Marshal(acl); err != nil {
				t.Fatal(err)
			}
		}
	}
	rule := inAcl(func(acl *protocol.AclRows) {
		somebody := testWriterId("an atom").Bytes()
		acl.Atoms = append(acl.Atoms, &protocol.AclAtom{Atom: somebody, MemberIds: [][]byte{world.it.memberId.Bytes()}})
		acl.Rules = append(acl.Rules, &protocol.AclRule{RuleId: testWriterId("a rule").Bytes(), SrcAtoms: [][]byte{somebody},
			Targets: []*protocol.AclTarget{{SidecarId: world.owner.sidecarId.Bytes()}}, Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_DIAL)}})
	})
	repo := inAcl(func(acl *protocol.AclRows) {
		acl.Repos = append(acl.Repos, &protocol.AclRepo{RepoId: testWriterId("a repo").Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
			OwnerMemberId: world.it.memberId.Bytes()})
		slices.SortFunc(acl.Repos, func(a *protocol.AclRepo, b *protocol.AclRepo) int { return bytes.Compare(a.GetRepoId(), b.GetRepoId()) })
	})
	settings := func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
		changed := &bridge.ProjectionSettings{}
		if rows.GetSettings() != nil {
			changed = proto.Clone(rows.GetSettings()).(*bridge.ProjectionSettings)
		}
		changed.SelfAdmit = uint32(protocol.SelfAdmitMode_SELF_ADMIT_MODE_OFF)
		rows.Settings = changed
	}
	honest := func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {}
	for _, c := range []struct {
		name   string
		device testWriterDevice
		forge  func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows)
		taken  bool
	}{
		{name: "an IT admin's rule", device: world.it, forge: rule},
		{name: "an IT admin's repo", device: world.it, forge: repo},
		{name: "an IT admin's settings", device: world.it, forge: settings},
		{name: "an IT admin's honest fold", device: world.it, forge: honest, taken: true},
		{name: "an Owner's repo", device: world.owner, forge: repo},
		{name: "an Owner's rule", device: world.owner, forge: rule, taken: true},
	} {
		// something for each base to fold
		if _, err := world.admitMember("a member before " + c.name); err != nil {
			t.Fatal(err)
		}
		if base := world.forges(c.device, c.forge); (base != 0) != c.taken {
			t.Errorf("%s: api stands on the base at %d", c.name, base)
		}
	}
}

// The world of a policy save with a device of every role, whose pushes can stay without a base.
type testPushedWorld struct {
	*testAclSaveWorld
	devices map[bridge.MemberRole]testWriterDevice
}

// The Owner's policy A and settings are in force.
func newTestPushedWorld(t *testing.T) *testPushedWorld {
	t.Helper()
	world := &testPushedWorld{testAclSaveWorld: newTestAclSaveWorld(t)}
	world.devices = world.roleDevices()
	if _, err := sidecar.AclSave(world.ctx, world.ownerWriter, world.plan(testAclSavePolicyA)); err != nil {
		t.Fatal(err)
	}
	world.caughtUp(world.client)
	if err := world.ownersSettings(func(settings *protocol.ServiceSettings) { settings.MailStrict = true }); err != nil {
		t.Fatal(err)
	}
	return world
}

// The Owner saves the settings in force with edit's change.
func (self *testPushedWorld) ownersSettings(edit func(settings *protocol.ServiceSettings)) error {
	self.t.Helper()
	settings := &protocol.ServiceSettings{}
	state := self.caughtUp(self.client)
	if held, _ := state.HeadSettings(); held != nil {
		settings = proto.Clone(held).(*protocol.ServiceSettings)
	}
	settings.AuthFeatures |= state.Settings().GetAuthFeatures()
	edit(settings)
	record := self.statement(self.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, settings)
	_, err := self.ownerWriter.SaveHead(self.ctx, func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		return head.WithFile(sidecar.ConfigHeadServiceSettingsPath, record)
	})
	return err
}

// The role's device pushes source as the policy, with its tables, and publishes no base.
func (self *testPushedWorld) pushPolicy(role bridge.MemberRole, source string) uint64 {
	self.t.Helper()
	planned := self.plan(source).Head
	device := self.devices[role]
	return testPushHead(self.t, self.ctx, self.heads.For(device.sidecarId, device.key), func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		return planned, nil
	})
}

// The policy of the head the newest base names.
func (self *testPushedWorld) policy() string {
	self.t.Helper()
	base := self.caughtUp(self.client).Base()
	head, err := self.heads.ReadConfigHead(self.ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
	if err != nil {
		self.t.Fatal(err)
	}
	return string(head.File(sidecar.ConfigHeadPolicyPath))
}

// An Admin's device pushed another policy and its base got lost. An IT admin's writer signs no base over it, its fold
// included, and leaves the ref as it is. The Owner's publishes it, and the IT admin's folds again.
func TestAWriterLeavesAPolicyToWhoeverMayPublishIt(t *testing.T) {
	world := newTestPushedWorld(t)
	itWriter := world.writer(world.devices[bridge.MemberRole_MEMBER_ROLE_IT_ADMIN], world.client, nil, 0.5, nil)
	pushed := world.pushPolicy(bridge.MemberRole_MEMBER_ROLE_ADMIN, testAclSavePolicyB)
	before := world.caughtUp(world.client).Base().GetVersion()
	for _, fold := range []bool{false, true} {
		if _, err := itWriter.PublishBase(world.ctx, fold); !errors.Is(err, sidecar.ErrConfigBaseLeft) {
			t.Errorf("an IT admin's base over an Admin's policy, folding %t: %v", fold, err)
		}
	}
	if _, version := world.head(); version != pushed || world.caughtUp(world.client).Base().GetVersion() != before {
		t.Errorf("the ref went from %d to %d, the base from %d to %d", pushed, version, before, world.caughtUp(world.client).Base().GetVersion())
	}
	if _, err := world.ownerWriter.PublishBase(world.ctx, false); err != nil {
		t.Fatalf("the Owner's base: %v", err)
	}
	if policy := world.policy(); policy != testAclSavePolicyB {
		t.Errorf("the policy in force is %s", policy)
	}
	if _, err := world.admitMember("a later member"); err != nil {
		t.Fatal(err)
	}
	world.caughtUp(world.client)
	if _, err := itWriter.PublishBase(world.ctx, true); err != nil {
		t.Errorf("an IT admin's fold over the published policy: %v", err)
	}
}

// Each head pushed since the newest base counts for its own pusher alone. After an IT admin's, a Network admin's and an
// IT admin's again, the Network admin's policy is published, by a base that nobody's save asked for too, and never one
// of the IT admin's; an IT admin's own writer publishes a base without another's.
func TestTheNextBaseHoldsOnlyWhatItsPushersMayChange(t *testing.T) {
	itAdmin, networkAdmin := bridge.MemberRole_MEMBER_ROLE_IT_ADMIN, bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN
	const itAdmins = `{ "grants": [ { "src": ["autogroup:member"], "dst": ["autogroup:member"], "allow": ["dial"] } ] }`
	for name, c := range map[string]struct {
		pushes []func(world *testPushedWorld)
		by     bridge.MemberRole
		want   string
	}{
		"an IT admin's": {by: bridge.MemberRole_MEMBER_ROLE_OWNER, want: testAclSavePolicyA,
			pushes: []func(world *testPushedWorld){func(world *testPushedWorld) { world.pushPolicy(itAdmin, itAdmins) }}},
		"an IT admin's, by an IT admin's writer": {by: itAdmin, want: testAclSavePolicyA,
			pushes: []func(world *testPushedWorld){func(world *testPushedWorld) { world.pushPolicy(itAdmin, itAdmins) }}},
		"a Network admin's between": {by: bridge.MemberRole_MEMBER_ROLE_OWNER, want: testAclSavePolicyB, pushes: []func(world *testPushedWorld){
			func(world *testPushedWorld) { world.pushPolicy(itAdmin, itAdmins) },
			func(world *testPushedWorld) { world.pushPolicy(networkAdmin, testAclSavePolicyB) },
			func(world *testPushedWorld) { world.pushPolicy(itAdmin, itAdmins) },
		}},
		// the policy of a base long gone, put back
		"an older one put back": {by: bridge.MemberRole_MEMBER_ROLE_OWNER, want: testAclSavePolicyB, pushes: []func(world *testPushedWorld){
			func(world *testPushedWorld) { world.pushPolicy(networkAdmin, testAclSavePolicyB) },
			func(world *testPushedWorld) { world.pushPolicy(itAdmin, testAclSavePolicyA) },
		}},
	} {
		world := newTestPushedWorld(t)
		for _, push := range c.pushes {
			push(world)
		}
		if _, err := world.writer(world.devices[c.by], world.client, nil, 0.5, nil).PublishBase(world.ctx, false); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if policy := world.policy(); policy != c.want {
			t.Errorf("%s: the policy in force is %s", name, policy)
		}
		if held, _ := world.client.State().HeadSettings(); !held.GetMailStrict() {
			t.Errorf("%s: the settings in force are %v", name, held)
		}
		if fork := world.client.Fork(); fork != nil {
			t.Errorf("%s: the reader stopped: %v", name, fork)
		}
	}
}

// Who may no longer change the policy by the time the base is made has pushed it for nothing: the policy of a Network
// admin who is a Member by then is left out as an IT admin's is.
func TestAPolicyIsLeftOutOnceItsPusherLostTheRole(t *testing.T) {
	world := newTestPushedWorld(t)
	world.pushPolicy(bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN, testAclSavePolicyB)
	world.demote()
	world.caughtUp(world.client)
	if _, err := world.ownerWriter.PublishBase(world.ctx, true); err != nil {
		t.Fatal(err)
	}
	if policy := world.policy(); policy != testAclSavePolicyA {
		t.Errorf("the policy in force is %s", policy)
	}
}

// A device that is suspended once it pushed a policy, or whose person is, has pushed it for nothing: nobody's next base
// publishes it, though its member still has the role.
func TestAPolicyIsLeftOutOnceItsPusherIsSuspended(t *testing.T) {
	for name, subject := range map[string]func(device testWriterDevice) sidecar.Id{
		"the device": func(device testWriterDevice) sidecar.Id { return device.sidecarId },
		"the person": func(device testWriterDevice) sidecar.Id { return device.memberId },
	} {
		world := newTestPushedWorld(t)
		world.pushPolicy(bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN, testAclSavePolicyB)
		suspend := world.statement(world.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
			Header: world.header(), Subject: subject(world.devices[bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN]).Bytes(), SuspendId: testWriterId("suspended").Bytes(),
		})
		if _, err := world.api.AppendStatement(world.ctx, world.networkId, suspend); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		world.caughtUp(world.client)
		if _, err := world.ownerWriter.PublishBase(world.ctx, true); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if policy := world.policy(); policy != testAclSavePolicyA {
			t.Errorf("%s: the policy in force is %s", name, policy)
		}
	}
}

// The Owner saves over an IT admin's pushed policy while the log moves on, once under the plan and once with another
// device's base in between: their change lands each time, and the IT admin's policy never.
func TestAnOwnersChangeOutlastsAMovedTip(t *testing.T) {
	for name, between := range map[string]func(world *testPushedWorld){
		"an entry": func(world *testPushedWorld) {},
		"a base": func(world *testPushedWorld) {
			// the other device's own client, which knows the entry
			client := world.testWriterWorld.client()
			world.caughtUp(client)
			if _, err := world.writer(world.devices[bridge.MemberRole_MEMBER_ROLE_ADMIN], client, nil, 0.5, nil).PublishBase(world.ctx, true); err != nil {
				t.Errorf("the Admin's base: %v", err)
			}
		},
	} {
		world := newTestPushedWorld(t)
		world.pushPolicy(bridge.MemberRole_MEMBER_ROLE_IT_ADMIN, testAclSavePolicyB)
		follower := world.testWriterWorld.client()
		world.caughtUp(follower)
		publisher := &testRecordSignerPublisher{publisher: world.publisher(), before: func() {
			if _, err := world.admitMember("a member meanwhile"); err != nil {
				t.Error(err)
			}
			between(world)
		}}
		state := world.client.State()
		held, _ := state.HeadSettings()
		settings := proto.Clone(held).(*protocol.ServiceSettings)
		settings.RecordRequired = true
		record := world.statement(world.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, settings)
		if _, err := world.writer(world.owner, follower, publisher, 0.5, nil).SaveHead(world.ctx, func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
			return head.WithFile(sidecar.ConfigHeadServiceSettingsPath, record)
		}); err != nil {
			t.Errorf("%s in between: %v", name, err)
			continue
		}
		if policy := world.policy(); policy != testAclSavePolicyA {
			t.Errorf("%s in between: the policy in force is %s", name, policy)
		}
		if held, _ := world.client.State().HeadSettings(); !held.GetRecordRequired() {
			t.Errorf("%s in between: the Owner's change is lost: %v", name, held)
		}
	}
}

// A Network admin who becomes an IT admin while their policy save is under way is told that nothing was saved. No base
// of theirs lands, and the next one leaves the policy out.
func TestAPolicySaveEndsWhenItsAuthorLosesTheRole(t *testing.T) {
	world := newTestPushedWorld(t)
	device := world.devices[bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN]
	follower := world.testWriterWorld.client()
	world.caughtUp(follower)
	publisher := &testRecordSignerPublisher{publisher: world.publisher(), before: func() { world.demote(device) }}
	writer := world.writer(device, follower, publisher, 0.5, nil)
	_, err := sidecar.AclSave(world.ctx, writer, world.plan(testAclSavePolicyB))
	if !errors.Is(err, sidecar.ErrConfigWriterRoleChanged) || !errors.Is(err, sidecar.ErrConfigBaseChange) || errors.Is(err, sidecar.ErrConfigBaseLeft) {
		t.Errorf("the save answers %v", err)
	}
	if policy := world.policy(); policy != testAclSavePolicyA {
		t.Errorf("the policy in force is %s", policy)
	}
	world.caughtUp(follower)
	if _, err := writer.PublishBase(world.ctx, true); err != nil {
		t.Errorf("their next fold: %v", err)
	}
	if head, _ := world.head(); !bytes.Equal(head.File(sidecar.ConfigHeadPolicyPath), []byte(testAclSavePolicyA)) || world.policy() != testAclSavePolicyA {
		t.Errorf("the next head holds their policy")
	}
}
