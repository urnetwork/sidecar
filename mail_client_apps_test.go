//go:build !sidecar_http && !js && !ios_extension

// mail_client_apps.go on the in-memory stand-ins MailRepos, MailConfig and MailVault test against: a member's removal
// from a group, its record first and its RepoRevoke after, a call cut short finished by the same call again, and a
// device that may not change the record removing nobody; the groups and people lists, and removal through MailClient;
// and a vault update that changes only the fields it names, over a racing device's write, keeping the TOTP secret.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// group-rm takes the member out of the record, then files the RepoRevoke that ends its reader grant; a revocation
// that failed after the record changed is filed by the same call again, with no second version of the record; a
// member removed already changes and files nothing; and a device that may not change the record removes nobody.
func TestMailReposGroupRemoveDropsTheRecordThenTheGrant(t *testing.T) {
	world := newMailReposTestWorld(t)
	_, adminDevice := world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	_, memberDevice := world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.rebuild()
	ctx := context.Background()
	groupId := evsTestId("the group a member leaves")
	if err := world.file(adminDevice, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{RepoId: groupId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: protocol.RepoInbox_REPO_INBOX_GROUP}); err != nil {
		t.Fatal(err)
	}
	world.setKeyed(adminDevice, groupId, true)
	mailcfg := newMailConfigTestRepo()
	authority := newMailConfigTestAuthority()
	authority.grant(adminDevice, "*")
	authority.grant(memberDevice, "*")
	authority.own(groupId, adminDevice)
	admin := newMailConfigTestDevice(t, mailcfg, authority, adminDevice, nil)
	member := newMailConfigTestDevice(t, mailcfg, authority, memberDevice, nil)
	adminRepos := world.repos(adminDevice)
	if _, err := admin.config.CreateAddress(ctx, &MailCreateAddressArgs{LocalPart: "team", Kind: protocol.MailAddressKind_MAIL_ADDRESS_GROUP, MailboxRepoId: groupId}); err != nil {
		t.Fatal(err)
	}
	leaving := evsTestId("the member who leaves")
	staying := evsTestId("the member who stays")
	for _, memberId := range []Id{leaving, staying} {
		if err := adminRepos.AddGroupMember(ctx, admin.config, "team", memberId); err != nil {
			t.Fatal(err)
		}
	}
	path := testMailConfigAddressPath(t, "team@acme.root.example")
	reads := func(memberId Id) bool {
		return mailRepoGrantStands(world.state().Repo(groupId), memberId, protocol.RepoGrantRole_REPO_GRANT_ROLE_READER)
	}
	held := func() []Id {
		t.Helper()
		memberIds, _, err := admin.config.GroupMembers(ctx, "team")
		if err != nil {
			t.Fatal(err)
		}
		return memberIds
	}

	// a device that may not change the group's record removes nobody and files nothing
	versions := mailcfg.versionCount(path)
	if err := world.repos(memberDevice).RemoveGroupMember(ctx, member.config, "team", leaving); !errors.Is(err, ErrMailConfigNotOwner) {
		t.Fatalf("another member's group-rm: %v", err)
	}
	if mailcfg.versionCount(path) != versions || world.filedCount(bridge.SignedType_SIGNED_REPO_REVOKE) != 0 || !reads(leaving) || !slices.Contains(held(), leaving) {
		t.Fatal("a refused group-rm changed something")
	}

	// the revocation fails after the record changed: the member is out of the record and still reads
	world.failStatement = errors.New("the log is away")
	if err := adminRepos.RemoveGroupMember(ctx, admin.config, "team", leaving); err == nil {
		t.Fatal("a group-rm whose revocation failed answered done")
	}
	if slices.Contains(held(), leaving) || !slices.Contains(held(), staying) || !reads(leaving) {
		t.Fatalf("after the cut: members %v, the leaver reads %v", held(), reads(leaving))
	}
	// the same call again files it, writing no second version of the record
	versions = mailcfg.versionCount(path)
	if err := adminRepos.RemoveGroupMember(ctx, admin.config, "team", leaving); err != nil {
		t.Fatal(err)
	}
	if mailcfg.versionCount(path) != versions || reads(leaving) || !reads(staying) || world.filedCount(bridge.SignedType_SIGNED_REPO_REVOKE) != 1 {
		t.Fatalf("the finished group-rm: %d versions, the leaver reads %v, the stayer %v", mailcfg.versionCount(path), reads(leaving), reads(staying))
	}
	// a member removed already: nothing written, nothing filed
	if err := adminRepos.RemoveGroupMember(ctx, admin.config, "team", leaving); err != nil ||
		mailcfg.versionCount(path) != versions || world.filedCount(bridge.SignedType_SIGNED_REPO_REVOKE) != 1 {
		t.Fatalf("a member removed twice: %v", err)
	}
	// no such group, and no member named
	if err := adminRepos.RemoveGroupMember(ctx, admin.config, "nobody", staying); !errors.Is(err, ErrMailConfigAddressAbsent) {
		t.Fatalf("a group-rm of no group: %v", err)
	}
	if err := adminRepos.RemoveGroupMember(ctx, admin.config, "team", Id{}); !errors.Is(err, ErrMailReposInvalid) {
		t.Fatalf("a group-rm naming no member: %v", err)
	}
}

// A group admin's removal advances its drop key before the next SMTP deposit.
// Retrying after a rotation failure still works with the reader grant gone.
func TestMailReposGroupRemovalRestoresDropKeyOnRetry(t *testing.T) {
	ctx := t.Context()
	world := newMailReposTestWorld(t)
	_, managerDevice := world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	leaving, leavingDevice := world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.rebuild()
	groupId := evsTestId("group drop key after removal")
	if err := world.file(managerDevice, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		RepoId: groupId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: protocol.RepoInbox_REPO_INBOX_GROUP,
	}); err != nil {
		t.Fatal(err)
	}
	if world.fixture.view.IsConfigWriter(managerDevice) ||
		!aclTestRights(world.state(), managerDevice, groupId, AclTokenAudienceEvs).Has(AclEvsWrite) {
		t.Fatal("the group manager must write only on the authority of their repo admin grant")
	}
	authority := newMailConfigTestAuthority()
	authority.grant(managerDevice, "*")
	authority.own(groupId, managerDevice)
	config := newMailConfigTestDevice(t, newMailConfigTestRepo(), authority, managerDevice, nil).config
	if _, err := config.CreateAddress(ctx, &MailCreateAddressArgs{LocalPart: "bookings", Kind: protocol.MailAddressKind_MAIL_ADDRESS_GROUP, MailboxRepoId: groupId}); err != nil {
		t.Fatal(err)
	}
	repos := world.repos(managerDevice)
	if err := repos.AddGroupMember(ctx, config, "bookings", leaving); err != nil {
		t.Fatal(err)
	}
	if !aclTestRights(world.state(), leavingDevice, groupId, AclTokenAudienceEvs).Has(AclEvsRead) {
		t.Fatal("the departing member did not start as a reader")
	}
	file := repos.fileStatement
	repos.fileStatement = func(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
		if err := file(ctx, kind, body); err != nil {
			return err
		}
		if kind == bridge.SignedType_SIGNED_REPO_REVOKE {
			// The test ACL folds the revoke; publish the holder watermark at its signed position.
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			next := &configStateBuilder{state: &ConfigState{n: world.fixture.position, aclRows: world.fixture.rows}}
			configSetShrunkAt(next, func(repoId Id) bool { return repoId == groupId })
			world.fixture.rows = next.state.aclRows
			world.fixture.view.pin = next.state.Pin()
			world.current = world.fixture.state(t)
		}
		return nil
	}
	interrupted := errors.New("the key service is temporarily unavailable")
	keys := &mailGroupRemovalTestGkm{
		world: world, repoId: groupId, auth: world.state().Pin(), generation: 1, failNextWrite: interrupted,
	}
	repos.gkm = keys
	if _, err := keys.DropKey(ctx, groupId); err != nil {
		t.Fatalf("the initial drop key: %v", err)
	}
	if err := repos.RemoveGroupMember(ctx, config, "bookings", leaving); !errors.Is(err, interrupted) {
		t.Fatalf("an interrupted group key rotation must be reported after revocation: %v", err)
	}
	if aclTestRights(world.state(), leavingDevice, groupId, AclTokenAudienceEvs).Has(AclEvsRead) {
		t.Fatal("the key service failure restored the reader grant")
	}
	if len(world.state().Repo(groupId).GetRevokes()) != 0 {
		t.Fatal("the group admin's revoke left a config writer's standing revoke")
	}
	if _, err := keys.DropKey(ctx, groupId); !errors.Is(err, ErrGkmWait) {
		t.Fatalf("the old key still accepted deposits after revocation: %v", err)
	}
	if err := repos.RemoveGroupMember(ctx, config, "bookings", leaving); err != nil {
		t.Fatalf("finishing the drop key rotation after revocation: %v", err)
	}
	dropKey, err := keys.DropKey(ctx, groupId)
	if err != nil || dropKey.Generation != 2 || world.filedCount(bridge.SignedType_SIGNED_REPO_REVOKE) != 1 ||
		aclTestRights(world.state(), leavingDevice, groupId, AclTokenAudienceEvs).Has(AclEvsRead) {
		t.Fatalf("the next deposit did not get the covering key while the member stayed revoked: %v", err)
	}
	if err := repos.RemoveGroupMember(ctx, config, "bookings", leaving); err != nil || keys.writeCalls != 2 ||
		world.filedCount(bridge.SignedType_SIGNED_REPO_REVOKE) != 1 {
		t.Fatalf("repeating a completed removal performed more work: %v", err)
	}
}

// The depositor sees the group key only while it covers the holder watermark.
type mailGroupRemovalTestGkm struct {
	gkmRefusingClient
	world         *mailReposTestWorld
	repoId        Id
	auth          *bridge.AuthPin
	generation    uint64
	failNextWrite error
	writeCalls    int
}

func (self *mailGroupRemovalTestGkm) CurrentRepoKey(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	if repoId != self.repoId {
		return nil, ErrGkmNoRepo
	}
	return &EvsRepoKey{repoId: repoId, generation: self.generation, auth: self.auth}, nil
}

func (self *mailGroupRemovalTestGkm) DropKey(ctx context.Context, repoId Id) (*GkmDropKey, error) {
	if repoId != self.repoId {
		return nil, ErrGkmNoRepo
	}
	if self.auth.GetVersion() < self.world.state().Repo(repoId).GetHoldersShrunkAt() {
		return nil, ErrGkmWait
	}
	return &GkmDropKey{RepoId: repoId, Generation: self.generation}, nil
}

func (self *mailGroupRemovalTestGkm) EnsureWritable(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	if repoId != self.repoId {
		return nil, ErrGkmNoRepo
	}
	self.writeCalls++
	if err := self.failNextWrite; err != nil {
		self.failNextWrite = nil
		return nil, err
	}
	self.auth = self.world.state().Pin()
	self.generation++
	return self.CurrentRepoKey(ctx, repoId)
}

// A conflict keeps the replacement's membership and the original's grant,
// even when the replacement has no member for the removal to change.
func TestMailReposGroupRemoveRefusesReplacementOnRetry(t *testing.T) {
	for _, alreadyMember := range []bool{false, true} {
		fixture := newMailGroupReplacementTest(t)
		ctx := t.Context()
		if err := fixture.repos.AddGroupMember(ctx, fixture.config, "team", fixture.memberId); err != nil {
			t.Fatal(err)
		}
		var replacementMembers []Id
		if alreadyMember {
			replacementMembers = []Id{fixture.memberId}
		}
		versionCount := fixture.mailcfg.versionCount(fixture.path)
		fixture.mailcfg.beforeWrite = func() { fixture.replace(t, replacementMembers) }
		if err := fixture.repos.RemoveGroupMember(ctx, fixture.config, "team", fixture.memberId); !errors.Is(err, ErrMailConfigGroupChanged) {
			t.Fatalf("group-rm retried on a replacement with existing member %t: %v", alreadyMember, err)
		}
		members, repoId, err := fixture.config.GroupMembers(ctx, "team")
		if err != nil || repoId != fixture.replacementRepoId || !slices.Equal(members, replacementMembers) ||
			fixture.mailcfg.versionCount(fixture.path) != versionCount+2 ||
			fixture.world.filedCount(bridge.SignedType_SIGNED_REPO_REVOKE) != 0 ||
			!mailRepoGrantStands(fixture.world.state().Repo(fixture.groupRepoId), fixture.memberId, protocol.RepoGrantRole_REPO_GRANT_ROLE_READER) {
			t.Fatal("a refused removal changed the replacement or revoked the original grant")
		}
	}
}

// Mailcfg can retain the earlier group after an unauthorized removal.
// A held record cannot authorize a new revoke, even on a membership no-op.
func TestMailReposGroupRemoveRefusesAHeldRecord(t *testing.T) {
	for _, stillManages := range []bool{true, false} {
		fixture := newMailGroupReplacementTest(t)
		ctx := t.Context()
		// The record is already clear, leaving only the grant half of an
		// interrupted removal.
		if err := fixture.world.file(fixture.adminDeviceId, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
			RepoId: fixture.groupRepoId.Bytes(), Subject: fixture.memberId.Bytes(),
			Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
		}); err != nil {
			t.Fatal(err)
		}
		if _, repoId, err := fixture.config.GroupMembers(ctx, "team"); err != nil || repoId != fixture.groupRepoId {
			t.Fatal("the original group was not read")
		}
		fixture.mailcfg.commit(fixture.path, evsTestId("unauthorized group record signer"), nil)
		if !stillManages {
			fixture.authority.own(fixture.groupRepoId)
		}
		if err := fixture.repos.RemoveGroupMember(ctx, fixture.config, "team", fixture.memberId); !errors.Is(err, ErrMailConfigGroupChanged) {
			t.Fatalf("a held group record with ownership %t: %v", stillManages, err)
		}
		if fixture.mailcfg.writeCount != 0 || fixture.mailcfg.versionCount(fixture.path) != 2 ||
			fixture.world.filedCount(bridge.SignedType_SIGNED_REPO_REVOKE) != 0 ||
			!mailRepoGrantStands(fixture.world.state().Repo(fixture.groupRepoId), fixture.memberId, protocol.RepoGrantRole_REPO_GRANT_ROLE_READER) {
			t.Fatal("a held group record produced a membership write or revocation")
		}
	}
}

// App-facing mail calls apply to a matching group and refuse a stale repo.
func TestMailClientGroupWritesUseSelectedRepo(t *testing.T) {
	ctx := t.Context()
	world := newMailClientTestWorld(t)
	otherId, _ := world.repos.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.repos.rebuild()
	world.client = world.newClient()
	world.enable()
	repo, err := world.client.CreateGroup(ctx, &MailCreateGroupArgs{LocalPart: "team", Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	groupRepoId := repo.RepoId()
	world.configAuthority.own(groupRepoId, world.device)
	path := testMailConfigAddressPath(t, "team@acme.root.example")
	staleRepoId := evsTestId("stale group repo")
	versionCount := world.configRepo.versionCount(path)
	grantCount := world.repos.filedCount(bridge.SignedType_SIGNED_REPO_GRANT)
	gates, runs := world.gate.counts()
	for _, err := range []error{
		world.client.AddGroupMemberForRepo(ctx, "team", staleRepoId, otherId),
		world.client.RemoveGroupMemberForRepo(ctx, "team", staleRepoId, otherId),
		world.client.DeleteGroupAddress(ctx, "team", staleRepoId, MailConfigActionArgs{}),
	} {
		if !errors.Is(err, ErrMailConfigGroupChanged) {
			t.Fatalf("a stale repo reached a group write: %v", err)
		}
	}
	if err := world.client.AddGroupMemberForRepo(ctx, "team", Id{}, otherId); !errors.Is(err, ErrMailReposInvalid) {
		t.Fatalf("an add with an empty expected repo: %v", err)
	}
	if err := world.client.RemoveGroupMemberForRepo(ctx, "team", Id{}, otherId); !errors.Is(err, ErrMailReposInvalid) {
		t.Fatalf("a removal with an empty expected repo: %v", err)
	}
	if err := world.client.DeleteGroupAddress(ctx, "team", Id{}, MailConfigActionArgs{}); !errors.Is(err, ErrMailConfigInvalid) {
		t.Fatalf("a delete with an empty expected repo: %v", err)
	}
	if afterGates, afterRuns := world.gate.counts(); afterGates != gates || afterRuns != runs ||
		world.configRepo.versionCount(path) != versionCount ||
		world.repos.filedCount(bridge.SignedType_SIGNED_REPO_GRANT) != grantCount ||
		world.repos.filedCount(bridge.SignedType_SIGNED_REPO_REVOKE) != 0 {
		t.Fatal("a mismatched group write reached the gate, store or access log")
	}
	if err := world.client.AddGroupMemberForRepo(ctx, "team", groupRepoId, otherId); err != nil {
		t.Fatal(err)
	}
	if err := world.client.RemoveGroupMemberForRepo(ctx, "team", groupRepoId, otherId); err != nil {
		t.Fatal(err)
	}
	if world.repos.filedCount(bridge.SignedType_SIGNED_REPO_GRANT) != grantCount+1 ||
		world.repos.filedCount(bridge.SignedType_SIGNED_REPO_REVOKE) != 1 {
		t.Fatal("the selected group's add and removal did not file both statements")
	}
	if err := world.client.DeleteGroupAddress(ctx, "team", groupRepoId, MailConfigActionArgs{}); err != nil {
		t.Fatal(err)
	}
	if groups, err := world.client.Groups(ctx); err != nil || len(groups) != 0 || !mailRepoStands(world.repos.state().Repo(groupRepoId)) {
		t.Fatal("group deletion did not retire only its address")
	}
}

// Groups lists a group with its members, its repo and that this device manages it; People lists every member with
// its role, the one this device is, and the addresses delivering to its mailbox; RemoveGroupMember through the client
// takes the member out of the record and its grant away.
func TestMailClientListsGroupsAndPeopleAndRemovesAMember(t *testing.T) {
	ctx := t.Context()
	world := newMailClientTestWorld(t)
	other, _ := world.repos.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.repos.rebuild()
	world.client = world.newClient()
	world.enable()
	if _, err := world.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "bo"}); err != nil {
		t.Fatal(err)
	}
	repo, err := world.client.CreateGroup(ctx, &MailCreateGroupArgs{LocalPart: "team", Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	groupId := repo.RepoId()
	world.configAuthority.own(groupId, world.device)
	if err := world.client.AddGroupMember(ctx, "team", other); err != nil {
		t.Fatal(err)
	}

	groups, err := world.client.Groups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 {
		t.Fatalf("%d groups", len(groups))
	}
	group := groups[0]
	if group.Address != "team@acme.root.example" || group.LocalPart != "team" || group.RepoId != groupId ||
		!slices.Equal(group.MemberIds, []Id{other}) || !group.Known || !group.Manages {
		t.Fatalf("the group %+v", group)
	}

	people, err := world.client.People(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byMember := map[Id]*MailPerson{}
	for _, person := range people {
		byMember[person.MemberId] = person
	}
	me, them := byMember[world.member], byMember[other]
	if len(people) != 2 || me == nil || them == nil {
		t.Fatalf("people %+v", people)
	}
	if !me.Me || me.Role != bridge.MemberRole_MEMBER_ROLE_OWNER || !slices.Contains(me.Addresses, testMailIngestRecipient) {
		t.Fatalf("this device's member %+v", me)
	}
	if them.Me || them.Role != bridge.MemberRole_MEMBER_ROLE_MEMBER || len(them.Addresses) != 0 {
		t.Fatalf("the other member %+v", them)
	}

	if err := world.client.RemoveGroupMember(ctx, "team", other); err != nil {
		t.Fatal(err)
	}
	groups, err = world.client.Groups(ctx)
	if err != nil || len(groups) != 1 || len(groups[0].MemberIds) != 0 {
		t.Fatalf("groups after the removal %+v, %v", groups, err)
	}
	if mailRepoGrantStands(world.repos.state().Repo(groupId), other, protocol.RepoGrantRole_REPO_GRANT_ROLE_READER) {
		t.Fatal("the removed member still reads the group's repo")
	}

	// a group this device does not manage reads so, and its removal refuses
	world.configAuthority.own(groupId)
	groups, err = world.client.Groups(ctx)
	if err != nil || len(groups) != 1 || groups[0].Manages {
		t.Fatalf("a group this device does not manage %+v, %v", groups, err)
	}
	if err := world.client.RemoveGroupMember(ctx, "team", world.member); !errors.Is(err, ErrMailConfigNotOwner) {
		t.Fatalf("a removal by a device that does not manage the group: %v", err)
	}
}

// A device that changes a group has its component look at once, since evs hints it of no push of its own: the group a
// daemon just made is that daemon's to ingest, and waited for the next CheckInterval.
func TestMailClientGroupWritesHaveTheComponentLookAtOnce(t *testing.T) {
	ctx := t.Context()
	world := newMailClientTestWorld(t)
	other, _ := world.repos.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.repos.rebuild()
	world.client = world.newClient()
	world.enable()
	looks := func(what string, act func() error) {
		t.Helper()
		changed := func() <-chan struct{} {
			world.client.stateLock.Lock()
			defer world.client.stateLock.Unlock()
			return world.client.changed
		}()
		if err := act(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		select {
		case <-changed:
		default:
			t.Errorf("%s left the component waiting", what)
		}
	}
	looks("making a group", func() error {
		repo, err := world.client.CreateGroup(ctx, &MailCreateGroupArgs{LocalPart: "team", Confirmed: true})
		if err == nil {
			world.configAuthority.own(repo.RepoId(), world.device)
		}
		return err
	})
	looks("adding a member", func() error { return world.client.AddGroupMember(ctx, "team", other) })
	looks("removing a member", func() error { return world.client.RemoveGroupMember(ctx, "team", other) })
}

// Rotating a site's password writes the one it replaces into the entry's notes on a line of its own under the day,
// beside its place in the history; the same password again, and a password changed without a rotation, write no line.
func TestMailVaultRotatedPasswordIsDatedInTheNotes(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	ctx := context.Background()
	update := func(entryId Id, password string, rotate bool) *protocol.VaultEntry {
		t.Helper()
		entry, err := world.client.UpdateVaultEntry(ctx, &MailVaultEntryUpdate{EntryId: entryId, Password: &password, Rotate: rotate})
		if err != nil {
			t.Fatal(err)
		}
		return entry
	}
	notes := "the account for the kitchen\n"
	first := "the first password"
	entry, err := world.client.UpdateVaultEntry(ctx, &MailVaultEntryUpdate{Password: &first, Notes: &notes, Rotate: true})
	if err != nil || entry.GetNotes() != notes {
		t.Fatalf("a new entry has nothing to rotate: %v, %v", entry, err)
	}
	entryId, err := IdFromBytes(entry.GetEntryId())
	if err != nil {
		t.Fatal(err)
	}
	day := world.clock.Now().Format(time.DateOnly)
	want := "the account for the kitchen\n" + day + " old password: the first password"
	if entry := update(entryId, "the second password", true); entry.GetNotes() != want || !slices.Equal(entry.GetPasswordHistory(), []string{first}) {
		t.Fatalf("a rotation's notes %q and history %q", entry.GetNotes(), entry.GetPasswordHistory())
	}
	if entry := update(entryId, "the second password", true); entry.GetNotes() != want {
		t.Fatalf("a rotation to the same password wrote %q", entry.GetNotes())
	}
	if entry := update(entryId, "the third password", false); entry.GetNotes() != want {
		t.Fatalf("a change that is no rotation wrote %q", entry.GetNotes())
	}
	want += "\n" + day + " old password: the third password"
	if entry := update(entryId, "the fourth password", true); entry.GetNotes() != want {
		t.Fatalf("a second rotation's notes %q", entry.GetNotes())
	}
}

// An update changes only the fields it names: the password joins the history, the TOTP secret the caller never read
// stays, and another device's change landing between the update's read and its write stands beside it. A cleared
// TOTP goes, a new one replaces it, a zero id makes a new entry, and a device that is not consented changes nothing.
func TestMailVaultUpdateChangesOnlyTheNamedFields(t *testing.T) {
	ctx := context.Background()
	store := newMailVaultTestStore()
	phone := newMailVaultTestDevice(t, store, testMailVaultDeviceId, nil)
	desktop := newMailVaultTestDevice(t, store, testMailVaultOtherId, nil)
	original := testMailVaultEntry("shop@otter-4821.acme.root.example", "the first password")
	entry, err := phone.vault.PutVaultEntry(ctx, original)
	if err != nil {
		t.Fatal(err)
	}
	entryId, _ := IdFromBytes(entry.GetEntryId())

	store.beforeWrite = func() {
		if _, err := desktop.vault.UpdateVaultEntry(ctx, entryId, func(current *protocol.VaultEntry) (*protocol.VaultEntry, error) {
			current.Title = "a title from the desktop"
			return current, nil
		}); err != nil {
			t.Errorf("the desktop's update: %v", err)
		}
	}
	written, err := phone.vault.UpdateVaultEntry(ctx, entryId, func(current *protocol.VaultEntry) (*protocol.VaultEntry, error) {
		current.Notes = "a note from the phone"
		current.Password = "the second password"
		return current, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if written.GetNotes() != "a note from the phone" || written.GetTitle() != "a title from the desktop" ||
		written.GetPassword() != "the second password" || !slices.Equal(written.GetPasswordHistory(), []string{"the first password"}) ||
		!proto.Equal(written.GetTotp(), original.GetTotp()) || written.GetUsername() != original.GetUsername() {
		t.Fatalf("the update over a racing write %v", written)
	}

	// cleared, then replaced
	cleared, err := phone.vault.UpdateVaultEntry(ctx, entryId, func(current *protocol.VaultEntry) (*protocol.VaultEntry, error) {
		current.Totp = nil
		return current, nil
	})
	if err != nil || cleared.GetTotp() != nil || cleared.GetPassword() != "the second password" {
		t.Fatalf("a cleared one-time auth %v, %v", cleared, err)
	}
	totp := &protocol.VaultTotp{Secret: []byte("another synthetic secret"), Algorithm: protocol.VaultTotpAlgorithm_VAULT_TOTP_SHA256, Digits: 8, Period: 60}
	replaced, err := phone.vault.UpdateVaultEntry(ctx, entryId, func(current *protocol.VaultEntry) (*protocol.VaultEntry, error) {
		current.Totp = totp
		return current, nil
	})
	if err != nil || !proto.Equal(replaced.GetTotp(), totp) {
		t.Fatalf("a new one-time auth %v, %v", replaced, err)
	}
	// a one-time auth out of shape is refused, naming nothing it held
	if _, err := phone.vault.UpdateVaultEntry(ctx, entryId, func(current *protocol.VaultEntry) (*protocol.VaultEntry, error) {
		current.Totp = &protocol.VaultTotp{Secret: []byte("no digits")}
		return current, nil
	}); !errors.Is(err, ErrMailVaultEntryInvalid) {
		t.Fatalf("a one-time auth out of shape: %v", err)
	}

	// a zero id makes a new entry
	fresh, err := phone.vault.UpdateVaultEntry(ctx, Id{}, func(current *protocol.VaultEntry) (*protocol.VaultEntry, error) {
		if current != nil {
			t.Error("a new entry's change saw an entry")
		}
		return &protocol.VaultEntry{Address: "news@heron-1207.acme.root.example", Title: "a newsletter"}, nil
	})
	if err != nil || len(fresh.GetEntryId()) != 16 || fresh.GetState() != protocol.VaultEntryState_VAULT_ENTRY_LIVE || fresh.GetCreated() == 0 {
		t.Fatalf("a new entry %v, %v", fresh, err)
	}

	// only the owner's consented devices change an entry
	desktop.authority.set(testMailVaultOtherId, testMailVaultOwnerId, false)
	if _, err := desktop.vault.UpdateVaultEntry(ctx, entryId, func(current *protocol.VaultEntry) (*protocol.VaultEntry, error) {
		t.Error("a device that is not consented read an entry")
		return current, nil
	}); !errors.Is(err, ErrMailVaultNotConsented) {
		t.Fatalf("a device that is not consented: %v", err)
	}
}
