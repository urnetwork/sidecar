//go:build !sidecar_http && !js && !ios_extension

// The admin inbox on the devices of a Team (mail_client_apps.go, mail_component_group.go, mail_inbox_own.go): every
// Owner and Admin has it as an inbox of theirs, with its own settings and its messages referenced from their mailbox,
// and another member has none of it, though they may read that the address is there.

package sidecar

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One device's parts in a Team whose mail tag is tag.
type testMailAdminInboxParts struct {
	*mailClientTestParts
	sidecarId Id
	tag       Id
}

// The device's repos, in a Team whose mail indexer's tag is the test's.
func (self *testMailAdminInboxParts) repos(args *MailReposArgs) *MailRepos {
	repos := self.world.repos.repos(self.sidecarId)
	repos.mailIndexerTag = func(*AclState) (Id, bool) { return self.tag, true }
	return repos
}

// The device's mail settings over the world's one repo.
func (self *testMailAdminInboxParts) config(repoId Id, args *MailConfigArgs) (*MailConfig, error) {
	args.Authority = self.world.configAuthority
	config := newMailConfig(&mailConfigTestStore{repo: self.world.configRepo, sidecarId: self.sidecarId}, args)
	self.world.t.Cleanup(config.Close)
	return config, nil
}

// A device's client at the network's state now.
func testMailAdminInboxClient(t *testing.T, world *mailClientTestWorld, sidecarId Id, tag Id) *MailClient {
	t.Helper()
	client, err := NewMailClient(&MailClientArgs{NetworkId: testNetworkId, SidecarId: sidecarId, Store: newMailClientFixtureStore(t), Log: world.log})
	if err != nil {
		t.Fatal(err)
	}
	engine := NewAclEngine(sidecarId, nil, nil, nil)
	if err := engine.Install(world.repos.state(), nil); err != nil {
		t.Fatal(err)
	}
	client.partsOverride = &testMailAdminInboxParts{mailClientTestParts: &mailClientTestParts{world: world}, sidecarId: sidecarId, tag: tag}
	client.Bind(&MailBinding{Engine: engine, Network: testMailIngestNetwork, Gate: world.gate, Api: world.api})
	t.Cleanup(client.Close)
	return client
}

// The admins' inbox is read by every admin's device and by no ordinary member's, and the device that made it takes its
// mail in.
func TestMailClientAdminInboxIsEveryAdminsOwn(t *testing.T) {
	world := newMailClientTestWorld(t)
	fixture := world.repos.fixture
	adminMemberId, adminId := fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_ADMIN)
	otherMemberId, otherId := fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	tag := fixture.tag(world.member)
	fixture.repo(protocol.RepoKind_REPO_KIND_TEAM_RECORD, Id{})
	world.repos.rebuild()
	owner := testMailAdminInboxClient(t, world, world.device, tag)
	if _, err := owner.Enable(t.Context()); err != nil {
		t.Fatal(err)
	}
	for memberId, deviceId := range map[Id]Id{adminMemberId: adminId, otherMemberId: otherId} {
		if _, err := world.repos.repos(deviceId).EnsureMailbox(t.Context(), memberId); err != nil {
			t.Fatal(err)
		}
	}
	owner = testMailAdminInboxClient(t, world, world.device, tag)
	if inbox, err := owner.AdminInbox(t.Context()); err != nil || inbox.State != MailAdminInboxAbsent || !inbox.MayCreate || inbox.Reads {
		t.Fatalf("before the act: %+v, %v", inbox, err)
	}
	changed := func() <-chan struct{} {
		owner.stateLock.Lock()
		defer owner.stateLock.Unlock()
		return owner.changed
	}()
	lookup, err := owner.CreateAdminInbox(t.Context(), &MailCreateAdminInboxArgs{Confirmed: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-changed:
	default:
		t.Error("making the inbox left the component waiting for its next check")
	}
	inboxId := lookup.MailboxRepoId
	name, quiet := "The office", false
	update := &MailInboxPreferenceUpdate{Address: lookup.Address, DisplayName: &name, Notify: &quiet}
	for _, device := range []struct {
		name      string
		sidecarId Id
		reads     bool
		role      mailGroupRole
	}{
		{name: "the owner's, which made it", sidecarId: world.device, reads: true, role: mailGroupRole{ingest: true, reference: true}},
		{name: "another admin's", sidecarId: adminId, reads: true, role: mailGroupRole{reference: true}},
		{name: "an ordinary member's", sidecarId: otherId},
	} {
		client := testMailAdminInboxClient(t, world, device.sidecarId, tag)
		inbox, err := client.AdminInbox(t.Context())
		if err != nil || inbox.State != MailAdminInboxStanding || inbox.RepoId != inboxId || inbox.Reads != device.reads || inbox.MayCreate {
			t.Errorf("%s: %+v, %v", device.name, inbox, err)
		}
		binding, _, err := client.bound()
		if err != nil {
			t.Fatal(err)
		}
		roles, _, ok := client.mailGroupRoles(t.Context(), binding)
		if role, found := roles[inboxId]; !ok || found != device.reads || role != device.role {
			t.Errorf("%s has the role %+v (%t, %t), want %+v", device.name, role, found, ok, device.role)
		}
		err = client.SetInboxSettings(t.Context(), update)
		if (err == nil) != device.reads {
			t.Errorf("%s sets the inbox's name: %v", device.name, err)
		}
		if people, err := client.People(t.Context()); err != nil || slices.ContainsFunc(people, func(person *MailPerson) bool {
			return slices.Contains(person.Addresses, lookup.Address)
		}) {
			t.Errorf("%s lists the Team's admin@ as one person's address: %v", device.name, err)
		}
	}
}
