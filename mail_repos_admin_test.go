//go:build !ios_extension

// The admin inbox (mail_repos_admin.go) on a state built by §8's own statement rules: a personal network's admin@
// delivers to its Owner's mailbox and a Team's to one repo its Owners and Admins alone read; nobody makes it without a
// yes, a decision or the standing; and the same act finishes one cut short, moves a personal network's to its Team's,
// makes one removed again, and ends the way in of a creator who is an admin no longer.

package sidecar

import (
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One network's mailcfg and the devices that act on it.
type mailAdminInboxTest struct {
	world     *mailReposTestWorld
	mailcfg   *mailConfigTestRepo
	authority *mailConfigTestAuthority
	// the Team's tag:mail, zero on a personal network
	tag Id
}

// One device's repos and mailcfg.
type mailAdminInboxTestDevice struct {
	repos  *MailRepos
	config *mailConfigTestDevice
}

// A network's mail with nothing set up yet.
func newMailAdminInboxTest(t *testing.T) *mailAdminInboxTest {
	t.Helper()
	return &mailAdminInboxTest{world: newMailReposTestWorld(t), mailcfg: newMailConfigTestRepo(), authority: newMailConfigTestAuthority()}
}

// A device of the network, which policy lets create any address.
func (self *mailAdminInboxTest) device(t *testing.T, sidecarId Id) *mailAdminInboxTestDevice {
	t.Helper()
	self.authority.grant(sidecarId, "*")
	repos := self.world.repos(sidecarId)
	repos.mailIndexerTag = func(*AclState) (Id, bool) { return self.tag, self.tag != (Id{}) }
	return &mailAdminInboxTestDevice{repos: repos, config: newMailConfigTestDevice(t, self.mailcfg, self.authority, sidecarId, nil)}
}

// Makes the network a Team's, with its mail tag.
func (self *mailAdminInboxTest) makeTeam(ownerMemberId Id) {
	self.tag = self.world.fixture.tag(ownerMemberId)
	self.world.fixture.repo(protocol.RepoKind_REPO_KIND_TEAM_RECORD, Id{})
	self.world.rebuild()
}

// The act, confirmed.
func (self *mailAdminInboxTestDevice) create(t *testing.T) (*MailAddressLookup, error) {
	t.Helper()
	return self.repos.CreateAdminInbox(t.Context(), self.config.config, &MailCreateAdminInboxArgs{Confirmed: true})
}

// How far the inbox is on this device, and whether it may act.
func (self *mailAdminInboxTestDevice) want(t *testing.T, what string, state MailAdminInboxState, repoId Id, mayCreate bool) {
	t.Helper()
	self.config.sync(t)
	inbox, err := self.repos.AdminInbox(t.Context(), self.config.config)
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	if inbox.Address != "admin@acme.root.example" || inbox.State != state || inbox.RepoId != repoId || inbox.MayCreate != mayCreate {
		t.Fatalf("%s: %+v, want %s at %s, may create %t", what, inbox, state, repoId, mayCreate)
	}
}

// A personal network with its Owner's mailbox: the mailbox and a device of the Owner that made it.
func (self *mailAdminInboxTest) personal(t *testing.T) (ownerMemberId Id, phone Id, mailboxId Id) {
	t.Helper()
	ownerMemberId, phone = self.world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	self.world.fixture.configRepo(phone, ownerMemberId)
	self.world.rebuild()
	repo, err := self.world.repos(phone).EnsureMailbox(t.Context(), ownerMemberId)
	if err != nil {
		t.Fatal(err)
	}
	self.authority.own(repo.RepoId(), phone)
	return ownerMemberId, phone, repo.RepoId()
}

// On a personal network the Owner's confirmed act points admin@ at the Owner's mailbox, once a person decided, and
// postmaster@ and abuse@ arrive there with it. It files no statement and makes no repo, and done again does nothing.
func TestMailAdminInboxOfAPersonalNetworkIsTheOwnersMailbox(t *testing.T) {
	network := newMailAdminInboxTest(t)
	ownerMemberId, phoneId, mailboxId := network.personal(t)
	workerId := network.world.fixture.device(ownerMemberId, phoneId.Bytes())
	network.world.fixture.admission(workerId).Row.Capabilities |= uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	network.world.rebuild()
	phone, worker := network.device(t, phoneId), network.device(t, workerId)
	filed := len(network.world.filed)

	phone.want(t, "before the act", MailAdminInboxAbsent, Id{}, true)
	worker.want(t, "on a device that may not write", MailAdminInboxAbsent, Id{}, false)
	if _, err := phone.repos.CreateAdminInbox(t.Context(), phone.config.config, &MailCreateAdminInboxArgs{}); !errors.Is(err, ErrMailAdminInboxUnconfirmed) {
		t.Fatalf("without a person's yes: %v", err)
	}
	if _, err := worker.create(t); !errors.Is(err, ErrMailAdminInboxAuthority) {
		t.Fatalf("by a device that may not write: %v", err)
	}
	// the address is public, so a person decides it (I-8), and nothing takes its mail meanwhile
	pending := &ApprovalPendingError{}
	phone.config.gate.pending = true
	if _, err := phone.create(t); !errors.As(err, &pending) || len(network.mailcfg.standingPaths()) != 0 {
		t.Fatalf("while a person decides: %v", err)
	}
	phone.config.gate.pending = false
	lookup, err := phone.create(t)
	if err != nil || !lookup.Known || lookup.Address != "admin@acme.root.example" || lookup.MailboxRepoId != mailboxId ||
		lookup.Kind != protocol.MailAddressKind_MAIL_ADDRESS_ADMIN {
		t.Fatalf("the act: %+v, %v", lookup, err)
	}
	for _, address := range []string{"admin@acme.root.example", "postmaster@acme.root.example", "abuse@acme.root.example"} {
		if lookup := phone.config.resolve(t, address); !lookup.Known || lookup.MailboxRepoId != mailboxId {
			t.Errorf("%s delivers to %+v", address, lookup)
		}
	}
	phone.want(t, "after the act", MailAdminInboxStanding, mailboxId, false)
	if repoId, err := phone.repos.NetworkMailKeyRepo(t.Context(), phone.config.config); err != nil || repoId != mailboxId {
		t.Errorf("the network mail key's repo: %s, %v", repoId, err)
	}
	asked, ran := phone.config.gate.counts()
	if _, err := phone.create(t); err != nil {
		t.Fatal(err)
	}
	if askedAgain, ranAgain := phone.config.gate.counts(); askedAgain != asked || ranAgain != ran {
		t.Errorf("the act done again asked the gate %d times and ran %d effects", askedAgain-asked, ranAgain-ran)
	}
	if len(network.world.filed) != filed || len(network.world.creations) != 1 {
		t.Errorf("the act filed %v and made %d repos", network.world.filed[filed:], len(network.world.creations)-1)
	}
}

// An admin@ a person removed is made again by the act: the first use's outcome speaks for a record that stands no more,
// so the gate runs the creation again rather than answer it done.
func TestMailAdminInboxIsMadeAgainAfterItsRemoval(t *testing.T) {
	network := newMailAdminInboxTest(t)
	_, phoneId, mailboxId := network.personal(t)
	phone := network.device(t, phoneId)
	if _, err := phone.create(t); err != nil {
		t.Fatal(err)
	}
	if err := phone.config.config.DeleteAddress(t.Context(), &MailDeleteAddressArgs{LocalPart: "admin"}); err != nil {
		t.Fatal(err)
	}
	phone.want(t, "after its removal", MailAdminInboxAbsent, Id{}, true)
	_, ran := phone.config.gate.counts()
	if lookup, err := phone.create(t); err != nil || !lookup.Known || lookup.MailboxRepoId != mailboxId {
		t.Fatalf("made again: %+v, %v", lookup, err)
	}
	if _, ranAgain := phone.config.gate.counts(); ranAgain != ran+1 {
		t.Errorf("the second creation ran %d effects", ranAgain-ran)
	}
	phone.want(t, "made again", MailAdminInboxStanding, mailboxId, false)
}

// A Team's admin@ is one signed admin inbox: its indexers deposit there, its Owners' and Admins' devices read it, and no
// other member does. A creation cut short is finished under its first id, the record last, and only an Owner's or Admin's
// device that writes the network's config makes it.
func TestMailAdminInboxOfATeamIsReadByItsAdminsAlone(t *testing.T) {
	network := newMailAdminInboxTest(t)
	ownerMemberId, ownerId := network.world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	_, adminId := network.world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_ADMIN)
	_, memberDeviceId := network.world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	// a network admin writes config and is no reader of the admin inbox (autogroup:admin)
	_, networkAdminId := network.world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN)
	network.makeTeam(ownerMemberId)
	indexerId := network.world.fixture.agent(ownerMemberId, network.tag)
	// what a network without a document gives its members on every general repo, as a Team has until its first one is saved
	network.world.fixture.rule([]Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)}, []*protocol.AclTarget{aclWildcardRepoTarget()},
		protocol.AclAction_ACL_ACTION_WRITE, protocol.AclAction_ACL_ACTION_ADMIN)
	plainId, _ := network.world.fixture.repo(protocol.RepoKind_REPO_KIND_GENERAL, Id{})
	network.world.rebuild()
	owner, admin, member, networkAdmin := network.device(t, ownerId), network.device(t, adminId), network.device(t, memberDeviceId), network.device(t, networkAdminId)

	for name, device := range map[string]*mailAdminInboxTestDevice{"a member": member, "a network admin": networkAdmin} {
		device.want(t, name+", before the act", MailAdminInboxAbsent, Id{}, false)
		if _, err := device.create(t); !errors.Is(err, ErrMailAdminInboxAuthority) {
			t.Fatalf("the act by %s: %v", name, err)
		}
	}
	if len(network.world.creations) != 0 || len(network.world.filed) != 0 {
		t.Fatal("a refused act reached the log")
	}
	admin.want(t, "before the act", MailAdminInboxAbsent, Id{}, true)
	cut := errors.New("the process stopped before the repo was keyed")
	network.world.failCreation = cut
	if _, err := admin.create(t); !errors.Is(err, cut) || len(network.mailcfg.standingPaths()) != 0 {
		t.Fatalf("a creation cut short: %v", err)
	}
	owner.want(t, "cut short", MailAdminInboxUnfinished, Id{}, true)
	network.world.failStatement = errors.New("the log is away")
	if _, err := admin.create(t); err == nil || len(network.mailcfg.standingPaths()) != 0 {
		t.Fatalf("a grant the log did not take: %v", err)
	}
	lookup, err := admin.create(t)
	if err != nil || !lookup.Known {
		t.Fatalf("the act finished: %+v, %v", lookup, err)
	}
	inboxId := lookup.MailboxRepoId
	if network.world.filedCount(bridge.SignedType_SIGNED_REPO_CREATE) != 1 || network.world.creations[0].Inbox != protocol.RepoInbox_REPO_INBOX_ADMIN {
		t.Fatalf("the repos made: %+v", network.world.creations)
	}
	state := network.world.state()
	if repo := state.Repo(inboxId); repo.GetInbox() != protocol.RepoInbox_REPO_INBOX_ADMIN || len(repo.GetGrants()) != 2 {
		t.Fatalf("the inbox: %+v", repo)
	}
	if rights := aclTestRights(state, memberDeviceId, plainId, AclTokenAudienceEvs); !rights.Has(AclEvsRead | AclEvsAdmin) {
		t.Fatalf("the rule over every repo gives a member %b on a plain one, so this test shows nothing", rights)
	}
	for name, reader := range map[string]struct {
		sidecarId Id
		rights    AclEvsRights
	}{
		"the owner's device":       {sidecarId: ownerId, rights: AclEvsRead},
		"an ordinary member's":     {sidecarId: memberDeviceId, rights: 0},
		"a network admin's":        {sidecarId: networkAdminId, rights: 0},
		"the Team's mail indexer":  {sidecarId: indexerId, rights: AclEvsDeposit},
		"the admin's that made it": {sidecarId: adminId, rights: AclEvsRead | AclEvsWrite | AclEvsAdmin | AclEvsDeposit},
	} {
		if rights := aclTestRights(state, reader.sidecarId, inboxId, AclTokenAudienceEvs); rights != reader.rights {
			t.Errorf("%s holds %b on the inbox, want %b", name, rights, reader.rights)
		}
	}
	for name, device := range map[string]*mailAdminInboxTestDevice{"the owner": owner, "the admin": admin, "a member": member} {
		device.want(t, name+", after the act", MailAdminInboxStanding, inboxId, false)
	}
	// done again, by either: nothing filed, nothing asked
	filed := len(network.world.filed)
	for _, device := range []*mailAdminInboxTestDevice{owner, admin} {
		if again, err := device.create(t); err != nil || again.MailboxRepoId != inboxId {
			t.Fatalf("the act done again: %+v, %v", again, err)
		}
	}
	if len(network.world.filed) != filed || network.world.filedCount(bridge.SignedType_SIGNED_REPO_CREATE) != 1 {
		t.Errorf("the act done again filed %v", network.world.filed[filed:])
	}

	// deleted, it is made no second time (§8.8)
	row := proto.Clone(network.world.fixture.rows).(*protocol.AclRows)
	index := slices.IndexFunc(row.Repos, func(repo *protocol.AclRepo) bool { return slices.Equal(repo.GetRepoId(), inboxId.Bytes()) })
	row.Repos[index].Deletion = &protocol.AclRepoDeletionRow{DeletionId: NewId().Bytes(), DeletedAt: 99}
	network.world.fixture.rows = row
	network.world.rebuild()
	if _, err := owner.create(t); !errors.Is(err, ErrMailAdminInboxDeleted) {
		t.Errorf("the act on a deleted inbox: %v", err)
	}
}

// A personal network that becomes a Team keeps its admin@ record until the Owner moves it: another Admin's act is
// refused, since the record is not theirs to remove, and the Owner's then removes it and makes the Team's, two actions a
// person decides, the Team's inbox standing before the old record goes.
func TestMailAdminInboxMovesToTheTeamByTheOwnersAct(t *testing.T) {
	network := newMailAdminInboxTest(t)
	ownerMemberId, phoneId, mailboxId := network.personal(t)
	phone := network.device(t, phoneId)
	if _, err := phone.create(t); err != nil {
		t.Fatal(err)
	}
	_, adminId := network.world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_ADMIN)
	network.makeTeam(ownerMemberId)
	admin := network.device(t, adminId)

	phone.want(t, "once a Team", MailAdminInboxUnfinished, mailboxId, true)
	admin.want(t, "to another admin", MailAdminInboxUnfinished, mailboxId, false)
	if _, err := admin.create(t); !errors.Is(err, ErrMailConfigNotOwner) {
		t.Fatalf("another admin's act: %v", err)
	}
	if lookup := phone.config.resolve(t, "abuse@acme.root.example"); !lookup.Known || lookup.MailboxRepoId != mailboxId {
		t.Fatalf("after the refusal abuse@ delivers to %+v", lookup)
	}
	_, ran := phone.config.gate.counts()
	lookup, err := phone.create(t)
	if err != nil || !lookup.Known || lookup.MailboxRepoId == mailboxId {
		t.Fatalf("the owner's act: %+v, %v", lookup, err)
	}
	if _, ranAgain := phone.config.gate.counts(); ranAgain != ran+2 {
		t.Errorf("the move ran %d outward actions, want its removal and its creation", ranAgain-ran)
	}
	if network.world.filedCount(bridge.SignedType_SIGNED_REPO_CREATE) != 2 {
		t.Errorf("the move made %d repos beside the mailbox", network.world.filedCount(bridge.SignedType_SIGNED_REPO_CREATE)-1)
	}
	for name, device := range map[string]*mailAdminInboxTestDevice{"the owner": phone, "another admin": admin} {
		device.want(t, name+", moved", MailAdminInboxStanding, lookup.MailboxRepoId, false)
	}
}

// The device that made the inbox loses every right in it with its member's role, at that very position and before anyone
// acts: it reads nothing, and its admin row, which still stands, grants, deletes and names nothing. The act by an Owner's or
// Admin's device then removes the row, a repo admin itself first where that was the last, and the next finds nothing to do.
func TestMailAdminInboxEndsAFormerAdminsWayIn(t *testing.T) {
	network := newMailAdminInboxTest(t)
	ownerMemberId, ownerId := network.world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	adminMemberId, adminId := network.world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_ADMIN)
	network.makeTeam(ownerMemberId)
	owner, admin := network.device(t, ownerId), network.device(t, adminId)
	lookup, err := admin.create(t)
	if err != nil {
		t.Fatal(err)
	}
	inboxId := lookup.MailboxRepoId
	network.world.fixture.view.members[adminMemberId].Role = bridge.MemberRole_MEMBER_ROLE_MEMBER
	delete(network.world.fixture.view.configWriters, adminId)
	network.world.rebuild()
	demoted := network.world.state()
	if staleIds, kept := mailAdminInboxStaleAdmins(demoted, demoted.Repo(inboxId)); !slices.Equal(staleIds, []Id{adminId}) || kept {
		t.Fatalf("the former admin's row left with its role, so this test shows nothing: %v", staleIds)
	}
	for _, audience := range []AclTokenAudience{AclTokenAudienceEvs, AclTokenAudienceGkm} {
		if rights := aclTestRights(demoted, adminId, inboxId, audience); rights != 0 {
			t.Errorf("the former admin holds %b at %v once its role changed", rights, audience)
		}
	}
	memberSubject := network.world.fixture.member(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	network.world.rebuild()
	for what, act := range map[string]struct {
		signedType bridge.SignedType
		body       proto.Message
	}{
		"a RepoAdmin":  {signedType: bridge.SignedType_SIGNED_REPO_ADMIN, body: &protocol.RepoAdmin{RepoId: inboxId.Bytes(), SidecarId: adminId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD}},
		"a RepoGrant":  {signedType: bridge.SignedType_SIGNED_REPO_GRANT, body: &protocol.RepoGrant{RepoId: inboxId.Bytes(), Subject: memberSubject.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER}},
		"a RepoDelete": {signedType: bridge.SignedType_SIGNED_REPO_DELETE, body: &protocol.RepoDelete{RepoId: inboxId.Bytes(), DeletionId: NewId().Bytes()}},
	} {
		if err := network.world.file(adminId, act.signedType, act.body); !errors.Is(err, ErrConfigAuthority) {
			t.Errorf("the former admin files %s: %v", what, err)
		}
	}
	owner.want(t, "after the demotion", MailAdminInboxUnfinished, inboxId, true)
	if _, err := admin.create(t); !errors.Is(err, ErrMailAdminInboxAuthority) {
		t.Fatalf("the former admin's act: %v", err)
	}
	if _, err := owner.create(t); err != nil {
		t.Fatal(err)
	}
	state := network.world.state()
	if rights := aclTestRights(state, adminId, inboxId, AclTokenAudienceEvs); rights != 0 {
		t.Errorf("the former admin still holds %b", rights)
	}
	if rights := aclTestRights(state, ownerId, inboxId, AclTokenAudienceEvs); !rights.Has(AclEvsRead | AclEvsAdmin) {
		t.Errorf("the owner's device holds %b", rights)
	}
	owner.want(t, "repaired", MailAdminInboxStanding, inboxId, false)
	filed := len(network.world.filed)
	if _, err := owner.create(t); err != nil || len(network.world.filed) != filed {
		t.Errorf("the act after the repair filed %v: %v", network.world.filed[filed:], err)
	}
}

// The same through the network's own log, for whoever checks what a device signed: the admin who made the inbox erases,
// drops and re-forms its keys only up to the AdminSet that takes the role away, while its row stands throughout. In an
// ordinary repo it made, it stays repo admin.
func TestMailAdminInboxsFormerAdminSignsNothingOfItsRepo(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("admin inbox")
	inboxId, plainId := testConfigId("the admin inbox"), testConfigId("an ordinary repo")
	net.mustPost(admin, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: inboxId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: protocol.RepoInbox_REPO_INBOX_ADMIN,
	})
	net.mustPost(admin, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: plainId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	check := func(when string, repoId Id, counts bool) {
		t.Helper()
		state := net.log.State()
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(state.Repo(repoId).GetAdmins(), func(row *protocol.AclRepoAdminRow) bool {
			return slices.Equal(row.GetSidecarId(), admin.sidecarId.Bytes()) && AclRepoAdminStands(row)
		}) {
			t.Fatalf("%s: the admin's row does not stand, so this shows nothing", when)
		}
		if got := EvsRepoAdminIn(state, repoId, admin.sidecarId); got != counts {
			t.Errorf("%s: a push checks it as the repo's admin: %t", when, got)
		}
		if got := acl.RepoAdminCounts(repoId, admin.sidecarId); got != counts {
			t.Errorf("%s: its row counts: %t", when, got)
		}
		if err := GkmFormSignerAllowed(state, repoId, admin.sidecarId); (err == nil) != counts || err != nil && !errors.Is(err, ErrGkmNotWriter) {
			t.Errorf("%s: it forms the repo's group: %v", when, err)
		}
	}
	check("the inbox while an Admin", inboxId, true)
	check("the ordinary repo while an Admin", plainId, true)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}})
	check("the inbox once a member", inboxId, false)
	check("the ordinary repo once a member", plainId, true)
}

// A Team scope has no admin inbox of its own: the read says so and offers nothing, and the act is refused.
func TestMailAdminInboxIsNoTeamScopes(t *testing.T) {
	network := newMailAdminInboxTest(t)
	_, phoneId, _ := network.personal(t)
	phone := network.device(t, phoneId)
	phone.config.config.scope = "studio"
	inbox, err := phone.repos.AdminInbox(t.Context(), phone.config.config)
	if err != nil || inbox.Address != "" || inbox.State != MailAdminInboxAbsent || inbox.MayCreate {
		t.Fatalf("a scope's: %+v, %v", inbox, err)
	}
	if _, err := phone.create(t); !errors.Is(err, ErrMailReposInvalid) || len(network.mailcfg.standingPaths()) != 0 {
		t.Fatalf("the act in a scope: %v", err)
	}
}
