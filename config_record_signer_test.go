//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Who signs the records a config head holds (DESIGN §7.9's records table): ServiceSettings an Owner or an Admin,
// VersioningRules a Network admin too. Every config writer's device can write a head, and a base whose head holds a
// record by another signer stops every reader as a fork, so a device whose member holds another role signs none, and no
// writer pushes one.

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// An IT admin's device files no record of a config head: each save is refused with the head as it was.
func TestAnItAdminFilesNoHeadsRecord(t *testing.T) {
	testOnlyItsSignersFileAHeadsRecord(t, bridge.MemberRole_MEMBER_ROLE_IT_ADMIN, false)
}

// A Network admin's device files the versioning rules and no other record.
func TestANetworkAdminFilesTheVersioningRulesAlone(t *testing.T) {
	testOnlyItsSignersFileAHeadsRecord(t, bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN, true)
}

// The four saves of a record on the hosted device of a member of the role: each lands or is refused with the head as
// it was, and the network's readers follow on either way.
func testOnlyItsSignersFileAHeadsRecord(t *testing.T, role bridge.MemberRole, versioning bool) {
	t.Helper()
	workers, on := protocol.DirectoryWorkersMode_DIRECTORY_WORKERS_MODE_OFF, true
	world := newTestCarryFollowWorld(t)
	network := world.networks[0]
	reader := world.host(network, nil)
	readers := world.standing(reader, network)
	running, client := testHostedRoleDevice(t, world, role)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	for _, save := range []struct {
		name    string
		lands   bool
		refusal error
		save    func() error
	}{
		{name: "the versioning rules", lands: versioning, refusal: sidecar.ErrVersioningRulesSigner, save: func() error {
			return running.SaveVersioningRules(ctx, sidecar.ConfigPlatformVersioningRules(), sidecar.SidecarActConfirmed)
		}},
		{name: "the directory's settings", refusal: sidecar.ErrServiceSettingsSigner, save: func() error {
			_, err := running.SaveDirectoryServiceSettings(ctx, &sidecar.DirectoryServiceSettingsChange{Workers: &workers}, sidecar.SidecarActConfirmed)
			return err
		}},
		{name: "the network's settings", refusal: sidecar.ErrServiceSettingsSigner, save: func() error {
			_, err := running.SaveServiceSettings(ctx, &sidecar.ServiceSettingsChange{MailStrict: &on}, sidecar.SidecarActConfirmed)
			return err
		}},
		{name: "a scope", refusal: sidecar.ErrServiceSettingsSigner, save: func() error {
			_, err := running.SaveTeamScope(ctx, &sidecar.TeamScopeBinding{Label: "crew", MemberId: network.Owner().MemberId}, sidecar.SidecarActConfirmed)
			return err
		}},
	} {
		version := network.Heads().Version()
		err := save.save()
		if save.lands && err != nil || !save.lands && !errors.Is(err, save.refusal) {
			t.Errorf("%s files %s: %v", role, save.name, err)
		}
		if after := network.Heads().Version(); (version < after) != save.lands {
			t.Errorf("%s files %s: the head went from %d to %d", role, save.name, version, after)
		}
	}
	world.standing(reader, network)
	for _, follower := range []*sidecar.ConfigClient{client, readers} {
		if fork := follower.Fork(); fork != nil {
			t.Errorf("%s: a reader stopped: %v", role, fork)
		}
	}
}

// A writer asked to save a record by a signer readers refuse pushes no head, whatever built the edit, nor one by a signer
// who may that its own member may not change; that signer's own writer lands it, and a later writer carries it although
// its own device could not sign it.
func TestAWriterPushesNoRecordReadersRefuse(t *testing.T) {
	world := newTestAclSaveWorld(t)
	devices := world.roleDevices()
	itDevice, networkDevice := devices[bridge.MemberRole_MEMBER_ROLE_IT_ADMIN], devices[bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN]
	itWriter := world.writer(itDevice, world.client, nil, 0.5, nil)
	file := func(writer *sidecar.ConfigWriter, signer testWriterDevice, path string, signedType bridge.SignedType, record proto.Message) error {
		world.caughtUp(world.client)
		signed := world.statement(signer, signedType, record)
		_, err := writer.SaveHead(world.ctx, func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
			return head.WithFile(path, signed)
		})
		return err
	}
	rules := sidecar.ConfigPlatformVersioningRules()
	for _, c := range []struct {
		name       string
		signer     testWriterDevice
		path       string
		signedType bridge.SignedType
		record     proto.Message
	}{
		{name: "an IT admin's versioning rules", signer: itDevice, path: sidecar.ConfigHeadVersioningRulesPath,
			signedType: bridge.SignedType_SIGNED_VERSIONING_RULES, record: rules},
		{name: "a Network admin's settings", signer: networkDevice, path: sidecar.ConfigHeadServiceSettingsPath,
			signedType: bridge.SignedType_SIGNED_SERVICE_SETTINGS, record: &protocol.ServiceSettings{MailStrict: true}},
	} {
		_, version := world.head()
		if err := file(world.ownerWriter, c.signer, c.path, c.signedType, c.record); !errors.Is(err, sidecar.ErrConfigHeadMismatch) {
			t.Errorf("%s: %v", c.name, err)
		}
		if _, after := world.head(); after != version {
			t.Errorf("%s moved the head from %d to %d", c.name, version, after)
		}
	}
	_, version := world.head()
	if err := file(itWriter, networkDevice, sidecar.ConfigHeadVersioningRulesPath, bridge.SignedType_SIGNED_VERSIONING_RULES, rules); !errors.Is(err, sidecar.ErrConfigBaseChange) || errors.Is(err, sidecar.ErrConfigBaseLeft) {
		t.Errorf("a Network admin's versioning rules, filed by an IT admin's writer: %v", err)
	}
	if _, after := world.head(); after != version {
		t.Errorf("an IT admin's writer moved the head from %d to %d", version, after)
	}
	networkWriter := world.writer(networkDevice, world.client, nil, 0.5, nil)
	if err := file(networkWriter, networkDevice, sidecar.ConfigHeadVersioningRulesPath, bridge.SignedType_SIGNED_VERSIONING_RULES, rules); err != nil {
		t.Fatalf("a Network admin's versioning rules: %v", err)
	}
	if _, err := world.admitMember("a later member"); err != nil {
		t.Fatal(err)
	}
	world.caughtUp(world.client)
	if _, err := itWriter.PublishBase(world.ctx, true); err != nil {
		t.Errorf("an IT admin's fold over the rules: %v", err)
	}
	if held, known := world.caughtUp(world.client).VersioningRules(); !known || !proto.Equal(held, rules) {
		t.Errorf("the readers hold %v (known %t)", held, known)
	}
}

// A device whose role signs no record pushes a head holding two of its own and publishes no base, as a changed build
// can. The next edit starts from the records in force: an admin's save, which keeps the settings it does not change,
// signs none of that device's, and the base it publishes stops no reader. A fold over such a head lands the same way.
func TestAnEditStartsFromTheRecordsInForce(t *testing.T) {
	// its ServiceSettings records are the test's own, so the network holds no feature a fresh record would clear
	sidecar.WithAuthFeaturesImplementedForTest(t, 0, nil)
	world := newTestAclSaveWorld(t)
	itDevice := world.roleDevices()[bridge.MemberRole_MEMBER_ROLE_IT_ADMIN]
	settingsOf := func(signer testWriterDevice, settings *protocol.ServiceSettings) []byte {
		return world.statement(signer, bridge.SignedType_SIGNED_SERVICE_SETTINGS, settings)
	}
	save := func(settings *protocol.ServiceSettings) *protocol.ServiceSettings {
		var current *protocol.ServiceSettings
		world.caughtUp(world.client)
		if _, err := world.ownerWriter.SaveHead(world.ctx, func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
			held, _, err := head.ServiceSettings()
			if err != nil {
				return nil, err
			}
			current = held
			if head.HasFile(sidecar.ConfigHeadVersioningRulesPath) {
				t.Error("the edit starts from the IT admin's versioning rules")
			}
			return head.WithFile(sidecar.ConfigHeadServiceSettingsPath, settingsOf(world.owner, settings))
		}); err != nil {
			t.Fatalf("the owner's settings: %v", err)
		}
		return current
	}
	push := func() {
		ref := world.heads.For(itDevice.sidecarId, itDevice.key)
		head, version, _, err := ref.CurrentConfigHead(world.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for path, record := range map[string][]byte{
			sidecar.ConfigHeadServiceSettingsPath: settingsOf(itDevice, &protocol.ServiceSettings{SelfAdmit: protocol.SelfAdmitMode_SELF_ADMIT_MODE_OFF}),
			sidecar.ConfigHeadVersioningRulesPath: world.statement(itDevice, bridge.SignedType_SIGNED_VERSIONING_RULES, sidecar.ConfigPlatformVersioningRules()),
		} {
			if head, err = head.WithFile(path, record); err != nil {
				t.Fatal(err)
			}
		}
		prepared, err := ref.PrepareConfigHead(world.ctx, head, version)
		if err != nil {
			t.Fatal(err)
		}
		if err := ref.CommitConfigHead(world.ctx, prepared); err != nil {
			t.Fatal(err)
		}
	}
	inForce := func(want *protocol.ServiceSettings) {
		t.Helper()
		state := world.caughtUp(world.client)
		if held, known := state.HeadSettings(); !known || !proto.Equal(held, want) {
			t.Errorf("the settings in force are %v (known %t), not %v", held, known, want)
		}
		if held, known := state.VersioningRules(); !known || held != nil {
			t.Errorf("the versioning rules in force are %v (known %t)", held, known)
		}
	}
	first := &protocol.ServiceSettings{MailStrict: true}
	save(first)
	inForce(first)
	push()
	second := &protocol.ServiceSettings{MailStrict: true, RecordRequired: true}
	if current := save(second); !proto.Equal(current, first) {
		t.Errorf("the owner's edit starts from %v, not the settings in force", current)
	}
	inForce(second)
	push()
	if _, err := world.ownerWriter.PublishBase(world.ctx, true); err != nil {
		t.Fatalf("a fold over the pushed head: %v", err)
	}
	inForce(second)
}

// A network with an IT admin, whose device pushes heads that no base names, as a changed build does.
type testLeftOutWorld struct {
	*configFollowWorld
	network *sidecartest.AdmissionNet
	// the hosted Owner's device
	running    *sidecar.Sidecar
	client     *sidecar.ConfigClient
	itDevice   *sidecartest.AdmissionDevice
	itMemberId sidecar.Id
	// the version it pushed last
	pushed uint64
}

// The world with a pushed head which holds settings with self_admit off that the IT admin's device signed.
func newTestLeftOutWorld(t *testing.T) *testLeftOutWorld {
	t.Helper()
	world := newTestItAdminWorld(t)
	world.push(func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		// the network's settings with self_admit off, which keep its features: api would refuse a base that clears one
		settings := &protocol.ServiceSettings{}
		if held, _, err := head.ServiceSettings(); err != nil {
			return nil, err
		} else if held != nil {
			settings = proto.Clone(held).(*protocol.ServiceSettings)
		}
		settings.AuthFeatures |= world.client.State().Settings().GetAuthFeatures()
		settings.SelfAdmit = protocol.SelfAdmitMode_SELF_ADMIT_MODE_OFF
		return head.WithFile(sidecar.ConfigHeadServiceSettingsPath, world.network.Sign(world.itDevice, bridge.SignedType_SIGNED_SERVICE_SETTINGS, settings))
	})
	return world
}

func newTestItAdminWorld(t *testing.T) *testLeftOutWorld {
	t.Helper()
	world := newTestCarryFollowWorld(t)
	network := world.networks[0]
	owner := network.Owner()
	running := world.host(network, nil)
	client := world.standing(running, network)
	itMemberId := network.AdmitMember(owner, "the IT admin", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	adminSet := network.AdminSet([]sidecar.Id{owner.MemberId}, nil, 0)
	adminSet.ItAdmins = [][]byte{itMemberId.Bytes()}
	network.MustLand(network.Sign(owner, bridge.SignedType_SIGNED_ADMIN_SET, adminSet))
	itDevice := network.Device("the IT admin's laptop", itMemberId)
	network.AdmitDevice(owner, itDevice, 0)
	world.standing(running, network)
	return &testLeftOutWorld{configFollowWorld: world, network: network, running: running, client: client, itDevice: itDevice, itMemberId: itMemberId}
}

// Pushes the head edit makes of the ref's newest by the IT admin's device.
func (self *testLeftOutWorld) push(edit func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error)) {
	self.t.Helper()
	self.pushed = testPushHead(self.t, self.ctx, self.network.Heads().For(self.itDevice.SidecarId, self.itDevice.Key), edit)
}

// Pushes the head edit makes of ref's newest, and publishes no base. Answers its version.
func testPushHead(t *testing.T, ctx context.Context, ref sidecar.ConfigHeadRef, edit func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error)) uint64 {
	t.Helper()
	head, version, _, err := ref.CurrentConfigHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if head, err = edit(head); err != nil {
		t.Fatal(err)
	}
	push, err := ref.PrepareConfigHead(ctx, head, version)
	if err != nil {
		t.Fatal(err)
	}
	if err := ref.CommitConfigHead(ctx, push); err != nil {
		t.Fatal(err)
	}
	return push.Version
}

// Whether records are the IT admin's settings alone.
func (self *testLeftOutWorld) names(records []*sidecar.ConfigLeftOutRecord) bool {
	return self.namesEach(records, sidecar.ConfigHeadServiceSettingsPath)
}

// Whether records are those the IT admin's device pushed last, in this order.
func (self *testLeftOutWorld) namesEach(records []*sidecar.ConfigLeftOutRecord, paths ...string) bool {
	return slices.EqualFunc(records, paths, func(record *sidecar.ConfigLeftOutRecord, path string) bool {
		return record.Record == path && record.ConfigVersion == self.pushed && record.SignerId == self.itDevice.SidecarId &&
			record.MemberId != nil && *record.MemberId == self.itMemberId
	})
}

// The person whose save left another device's record out is told which and whose it was, and the change audit names it
// under the head that left it out, after a restart too; a save with nothing to leave out tells of none.
func TestASaveNamesTheRecordItLeftOut(t *testing.T) {
	world := newTestLeftOutWorld(t)
	network, running, client := world.network, world.running, world.client
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	save := func() []*sidecar.ConfigLeftOutRecord {
		t.Helper()
		on := !client.State().TeamSettings().MailStrict
		leftOut, err := running.ConfigSaveLeftOut(func() error {
			_, err := running.SaveServiceSettings(ctx, &sidecar.ServiceSettingsChange{MailStrict: &on}, sidecar.SidecarActConfirmed)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return leftOut
	}
	names := func(when string, records []*sidecar.ConfigLeftOutRecord) {
		t.Helper()
		if !world.names(records) {
			t.Fatalf("%s: %d records left out: %+v", when, len(records), records)
		}
	}
	audit := func(when string, running *sidecar.Sidecar) {
		t.Helper()
		entries, err := running.AclLog()
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, entry := range entries {
			if entry.ConfigVersion == world.pushed+1 {
				names(when, entry.LeftOut)
				found = true
			} else if len(entry.LeftOut) != 0 {
				t.Errorf("%s: head %d leaves out %+v", when, entry.ConfigVersion, entry.LeftOut)
			}
		}
		if !found {
			t.Errorf("%s: no entry names head %d", when, world.pushed+1)
		}
	}
	leftOut := save()
	if !client.State().SelfAdmit() {
		t.Error("the save took the IT admin's self_admit")
	}
	names("the save", leftOut)
	if again := save(); len(again) != 0 {
		t.Errorf("a save over the network's own records leaves out %+v", again)
	}
	audit("the change audit", running)
	if err := world.instance.Restart(); err != nil {
		t.Fatal(err)
	}
	running = world.instance.Sidecar(network.NetworkId())
	world.standing(running, network)
	audit("the change audit after a restart", running)
}

// A base publisher that calls before ahead of the first base it hands on, as an entry of another device lands between
// a writer's plan and its base.
type testRecordSignerPublisher struct {
	publisher sidecar.ConfigBasePublisher
	before    func()
}

func (self *testRecordSignerPublisher) PublishConfigBase(ctx context.Context, base *sidecar.ConfigBasePublish) (*bridge.AuthPin, error) {
	if before := self.before; before != nil {
		self.before = nil
		before()
	}
	return self.publisher.PublishConfigBase(ctx, base)
}

// The owner makes every admin a member, but those of itAdmins an IT admin.
func (self *testAclSaveWorld) demote(itAdmins ...testWriterDevice) {
	self.t.Helper()
	adminSet := &protocol.AdminSet{Header: self.header(), Owners: [][]byte{self.owner.memberId.Bytes()}}
	for _, device := range itAdmins {
		adminSet.ItAdmins = append(adminSet.ItAdmins, device.memberId.Bytes())
	}
	statement := self.statement(self.owner, bridge.SignedType_SIGNED_ADMIN_SET, adminSet)
	if _, err := self.api.AppendStatement(self.ctx, self.networkId, statement); err != nil {
		self.t.Fatal(err)
	}
}

// The signer's role is taken after their save pushed its head and before its base lands: the save tells them so and
// publishes no base, which every reader would refuse, no reader stops, and the next base leaves the record out.
func TestARoleTakenDuringASaveStopsNoReader(t *testing.T) {
	// its ServiceSettings records are the test's own, so the network holds no feature a fresh record would clear
	sidecar.WithAuthFeaturesImplementedForTest(t, 0, nil)
	for _, c := range []struct {
		role       bridge.MemberRole
		path       string
		signedType bridge.SignedType
		record     proto.Message
		// whether the signer is an IT admin afterwards, who still writes config heads, or a member
		itAdmin bool
		refusal []error
		text    string
	}{
		{role: bridge.MemberRole_MEMBER_ROLE_ADMIN, path: sidecar.ConfigHeadServiceSettingsPath,
			signedType: bridge.SignedType_SIGNED_SERVICE_SETTINGS, record: &protocol.ServiceSettings{MailStrict: true}, itAdmin: true,
			refusal: []error{sidecar.ErrConfigWriterRoleChanged, sidecar.ErrServiceSettingsSigner},
			text:    "your role changed while this was being saved, so nothing was saved"},
		{role: bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN, path: sidecar.ConfigHeadVersioningRulesPath,
			signedType: bridge.SignedType_SIGNED_VERSIONING_RULES, record: sidecar.ConfigPlatformVersioningRules(), itAdmin: true,
			refusal: []error{sidecar.ErrConfigWriterRoleChanged, sidecar.ErrVersioningRulesSigner},
			text:    "your role changed while this was being saved, so nothing was saved"},
		{role: bridge.MemberRole_MEMBER_ROLE_ADMIN, path: sidecar.ConfigHeadServiceSettingsPath,
			signedType: bridge.SignedType_SIGNED_SERVICE_SETTINGS, record: &protocol.ServiceSettings{MailStrict: true},
			refusal: []error{sidecar.ErrConfigWriterNotWriter}, text: "look whether the change is in force"},
	} {
		world := newTestAclSaveWorld(t)
		device := world.roleDevices()[c.role]
		follower := world.testWriterWorld.client()
		world.caughtUp(follower)
		publisher := &testRecordSignerPublisher{publisher: world.publisher(), before: func() {
			if c.itAdmin {
				world.demote(device)
			} else {
				world.demote()
			}
		}}
		writer := world.writer(device, follower, publisher, 0.5, nil)
		signed := world.statement(device, c.signedType, c.record)
		_, version := world.head()
		_, err := writer.SaveHead(world.ctx, func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
			return head.WithFile(c.path, signed)
		})
		if err == nil || !strings.Contains(err.Error(), c.text) {
			t.Errorf("%s's save answers %v", c.role, err)
		}
		for _, refusal := range c.refusal {
			if !errors.Is(err, refusal) {
				t.Errorf("%s's save answers %v, which is no %v", c.role, err, refusal)
			}
		}
		if _, after := world.head(); after != version+1 {
			t.Errorf("%s's save moved the head from %d to %d", c.role, version, after)
		}
		world.caughtUp(world.client)
		world.caughtUp(follower)
		if _, err := world.ownerWriter.PublishBase(world.ctx, true); err != nil {
			t.Errorf("the owner's fold over %s's head: %v", c.role, err)
		}
		for _, client := range []*sidecar.ConfigClient{world.client, follower} {
			state := world.caughtUp(client)
			settings, settingsKnown := state.HeadSettings()
			rules, rulesKnown := state.VersioningRules()
			if !settingsKnown || settings != nil || !rulesKnown || rules != nil {
				t.Errorf("%s's record is in force: %v, %v", c.role, settings, rules)
			}
		}
	}
}

// An Admin's settings pushed with no base yet, which the owner's fold carries, and the Admin is made an IT admin before
// that fold lands: the fold plans anew without them, lands, and stops no reader.
func TestAFoldLeavesOutARecordWhoseSignerLosesTheRole(t *testing.T) {
	// its ServiceSettings records are the test's own, so the network holds no feature a fresh record would clear
	sidecar.WithAuthFeaturesImplementedForTest(t, 0, nil)
	world := newTestAclSaveWorld(t)
	device := world.roleDevices()[bridge.MemberRole_MEMBER_ROLE_ADMIN]
	ref := world.heads.For(device.sidecarId, device.key)
	head, version, _, err := ref.CurrentConfigHead(world.ctx)
	if err != nil {
		t.Fatal(err)
	}
	signed := world.statement(device, bridge.SignedType_SIGNED_SERVICE_SETTINGS, &protocol.ServiceSettings{MailStrict: true})
	if head, err = head.WithFile(sidecar.ConfigHeadServiceSettingsPath, signed); err != nil {
		t.Fatal(err)
	}
	push, err := ref.PrepareConfigHead(world.ctx, head, version)
	if err != nil {
		t.Fatal(err)
	}
	if err := ref.CommitConfigHead(world.ctx, push); err != nil {
		t.Fatal(err)
	}
	follower := world.testWriterWorld.client()
	world.caughtUp(follower)
	publisher := &testRecordSignerPublisher{publisher: world.publisher(), before: func() { world.demote(device) }}
	writer := world.writer(world.owner, follower, publisher, 0.5, nil)
	if _, err := writer.PublishBase(world.ctx, true); err != nil {
		t.Errorf("the owner's fold: %v", err)
	}
	for _, client := range []*sidecar.ConfigClient{world.client, follower} {
		if settings, known := world.caughtUp(client).HeadSettings(); !known || settings != nil {
			t.Errorf("the settings are in force: %v (known %t)", settings, known)
		}
	}
}
