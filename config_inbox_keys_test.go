//go:build !sidecar_http && !js && !ios_extension

package sidecar

// Which shared inboxes a removal, a change of roles or a sign-out may leave without a reader or without their keys:
// what the person reads before they sign, and that nothing is signed until they did.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A shared inbox a device of the test network makes, the admin inbox read by every Owner and Admin.
func (self *testConfigNet) inbox(creator testConfigDevice, label string, kind protocol.RepoInbox) Id {
	self.t.Helper()
	repoId := testConfigId(label)
	self.mustPost(creator, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: self.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: kind,
	})
	if kind == protocol.RepoInbox_REPO_INBOX_ADMIN {
		self.mustPost(creator, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
			Header: self.header(), RepoId: repoId.Bytes(), Subject: AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN).Bytes(),
			Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
		})
	}
	return repoId
}

// Which inboxes a removal takes a reader of, as each device that stays sees them: its own where it goes on reading,
// others where only somebody else does, and nobody where the removed devices were the only ones. A repo that is no
// inbox is no row, and neither is an inbox the removed devices never read.
func TestInboxesLosingDevicesTellsWhoGoesOnReading(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("leaving admin")
	member, first := net.consentedMember("staying member")
	adminInbox := net.inbox(admin, "the admin inbox", protocol.RepoInbox_REPO_INBOX_ADMIN)
	alone := net.inbox(admin, "a group of one", protocol.RepoInbox_REPO_INBOX_GROUP)
	shared := net.inbox(admin, "a group of two", protocol.RepoInbox_REPO_INBOX_GROUP)
	net.mustPost(admin, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
		Header: net.header(), RepoId: shared.Bytes(), Subject: member.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
	})
	net.inbox(first, "another person's group", protocol.RepoInbox_REPO_INBOX_GROUP)
	net.mustPost(admin, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: testConfigId("no inbox").Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	state := net.log.State()
	leaving := []Id{admin.sidecarId}
	for _, seen := range []struct {
		name  string
		ownId Id
		want  map[Id]string
	}{
		{name: "the owner", ownId: net.owner.sidecarId, want: map[Id]string{adminInbox: inboxKeysHere, alone: InboxKeysNobody, shared: InboxKeysOthers}},
		{name: "the group's other reader", ownId: first.sidecarId, want: map[Id]string{adminInbox: InboxKeysOthers, alone: InboxKeysNobody, shared: inboxKeysHere}},
	} {
		got := map[Id]string{}
		for _, inbox := range state.inboxesLosingDevices(leaving, nil, seen.ownId) {
			got[inbox.RepoId] = inbox.Keys
		}
		if len(got) != len(seen.want) {
			t.Errorf("%s sees %v, want %v", seen.name, got, seen.want)
		}
		for repoId, keys := range seen.want {
			if got[repoId] != keys {
				t.Errorf("%s sees %s as %q, want %q", seen.name, repoId, got[repoId], keys)
			}
		}
	}
}

// The removal of the only reader of a group: held, with nothing signed, naming the inbox; signed all the same by a
// person who read what is lost.
func TestSignMemberRevokeIsHeldForAnInboxsKeys(t *testing.T) {
	net, member, first, _ := newTestConfigMemberRemoveNet(t)
	groupId := net.inbox(first, "the leaving member's group", protocol.RepoInbox_REPO_INBOX_GROUP)
	sidecar, _, deltaApi, _ := newTestMemberRemoveSidecar(t, net)
	ctx := context.Background()
	held := &InboxKeysError{}
	if _, err := sidecar.SignMemberRevoke(ctx, member, testMemberRevokePlanId(t, sidecar, member), SidecarActConfirmed, nil); !errors.Is(err, ErrInboxKeysLost) || !errors.As(err, &held) ||
		len(held.Inboxes) != 1 || held.Inboxes[0].RepoId != groupId || held.Inboxes[0].Keys != InboxKeysNobody {
		t.Fatalf("the removal of a group's only reader: %v", err)
	}

	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("a held removal posted %d statements", len(posts))
	}

	if _, err := sidecar.SignMemberRevokeWith(ctx, &MemberRemoveArgs{MemberId: member, Origin: SidecarActConfirmed, LoseInboxes: true}); err != nil {
		t.Fatalf("a removal by a person who read what is lost: %v", err)
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 1 {
		t.Fatalf("posted %d statements", len(posts))
	}
}

// An Owner takes an Admin's role away before the admin inbox's key reached the Owner's device: held, with nothing signed,
// until the key is here or the Owner read what may be lost. A role that keeps the member an admin looks for no key.
func TestChangeMemberRoleIsHeldForTheAdminInboxsKeys(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("demoted admin")
	adminInbox := net.inbox(admin, "the admin inbox", protocol.RepoInbox_REPO_INBOX_ADMIN)
	net.inbox(admin, "the admin's own group", protocol.RepoInbox_REPO_INBOX_GROUP)
	sidecar, _, deltaApi := newTestMemberRoleSidecar(t, net, net.owner)
	sidecar.revokePlans.settings = defaultSidecarRevokePlanSettings()
	sidecar.revokePlans.settings.inboxKeyWait = 0
	looks := 0
	keyErr := ErrGkmUnavailable
	sidecar.revokePlans.inboxKeyHeld = func(ctx context.Context, repoId Id) error {
		looks += 1
		return keyErr
	}
	change := func(loseInboxes bool) error {
		_, err := sidecar.ChangeMemberRole(t.Context(), &MemberRoleArgs{
			MemberId: admin.memberId, Role: testRoleMember, Origin: SidecarActConfirmed, LoseInboxes: loseInboxes,
		})
		return err
	}
	held := &InboxKeysError{}
	if err := change(false); !errors.As(err, &held) || len(held.Inboxes) != 1 || held.Inboxes[0].RepoId != adminInbox || held.Inboxes[0].Keys != InboxKeysWaiting {
		t.Fatalf("a role taken away before the key came: %v", err)
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("a held change posted %d statements", len(posts))
	}
	if plan, err := sidecar.PlanMemberRole(t.Context(), admin.memberId, testRoleMember); err != nil || plan.Held() == nil {
		t.Errorf("the plan does not say what holds the change: %+v, %v", plan, err)
	}
	if looks != 2 {
		t.Errorf("looked for the key %d times", looks)
	}
	if plan, err := sidecar.PlanMemberRole(t.Context(), admin.memberId, bridge.MemberRole_MEMBER_ROLE_OWNER); err != nil || len(plan.Inboxes) != 0 || looks != 2 {
		t.Errorf("a role that goes on reading the inbox: %+v after %d looks, %v", plan, looks, err)
	}
	if err := change(true); err != nil || len(deltaApi.postsSoFar()) != 1 {
		t.Fatalf("a change by a person who read what is lost: %d statements, %v", len(deltaApi.postsSoFar()), err)
	}

	sidecar, _, deltaApi = newTestMemberRoleSidecar(t, net, net.owner)
	sidecar.revokePlans.inboxKeyHeld = func(ctx context.Context, repoId Id) error { return nil }
	if err := change(false); err != nil || len(deltaApi.postsSoFar()) != 1 {
		t.Fatalf("a change with the key here: %d statements, %v", len(deltaApi.postsSoFar()), err)
	}
}

// The Team's record is read by role (§8.5), and its maker's own row ends with the role that let it file it (§8.8), so the
// first Owner's laptop may be the only one that holds its keys as the Team is handed on. A new Owner whose device has none
// yet takes nobody's role away before they came: held, with nothing signed, until the key is here or the Owner read what
// may be lost. A role that goes on reading the record holds nothing, and neither does the end of one while another
// device's row keeps the device an admin of it.
func TestChangeMemberRoleIsHeldForTheTeamRecordsKeys(t *testing.T) {
	net := newTestConfigNet(t)
	maker := net.admitAdmin("the record's maker")
	recordId := testConsentRowsRepo(net, maker, "the Team's record", protocol.RepoKind_REPO_KIND_TEAM_RECORD)
	sidecar, _, deltaApi := newTestMemberRoleSidecar(t, net, net.owner)
	sidecar.revokePlans.settings = defaultSidecarRevokePlanSettings()
	sidecar.revokePlans.settings.inboxKeyWait = 0
	looks := []Id{}
	keyErr := ErrGkmUnavailable
	sidecar.revokePlans.inboxKeyHeld = func(ctx context.Context, repoId Id) error {
		looks = append(looks, repoId)
		return keyErr
	}
	change := func(loseInboxes bool) error {
		_, err := sidecar.ChangeMemberRole(t.Context(), &MemberRoleArgs{
			MemberId: maker.memberId, Role: testRoleMember, Origin: SidecarActConfirmed, LoseInboxes: loseInboxes,
		})
		return err
	}
	held := &InboxKeysError{}
	if err := change(false); !errors.As(err, &held) || len(held.Inboxes) != 1 || held.Inboxes[0].RepoId != recordId || held.Inboxes[0].Keys != InboxKeysWaiting {
		t.Fatalf("the maker's role taken away before the key came: %v", err)
	}
	if row := held.Inboxes[0]; row.Kind() != InboxKindRecord || !strings.Contains(row.Notice(), "the Team's record "+recordId.String()+": its keys have not reached this device yet") {
		t.Errorf("the person reads of a %s: %q", row.Kind(), row.Notice())
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("a held change posted %d statements", len(posts))
	}
	if len(looks) != 1 || looks[0] != recordId {
		t.Errorf("looked for the keys of %v", looks)
	}
	for _, role := range []bridge.MemberRole{testRoleAuditor, testRoleOwner} {
		if plan, err := sidecar.PlanMemberRole(t.Context(), maker.memberId, role); err != nil || len(plan.Inboxes) != 0 || len(looks) != 1 {
			t.Errorf("a change to %s, who reads the record too: %+v after %d looks, %v", role, plan, len(looks), err)
		}
	}
	keyErr = nil
	if err := change(false); err != nil || len(deltaApi.postsSoFar()) != 1 {
		t.Fatalf("a change with the key here: %d statements, %v", len(deltaApi.postsSoFar()), err)
	}

	sidecar, _, deltaApi = newTestMemberRoleSidecar(t, net, net.owner)
	sidecar.revokePlans.inboxKeyHeld = func(ctx context.Context, repoId Id) error { return ErrGkmUnavailable }
	if err := change(true); err != nil || len(deltaApi.postsSoFar()) != 1 {
		t.Fatalf("a change by a person who read what is lost: %d statements, %v", len(deltaApi.postsSoFar()), err)
	}

	member, first := net.consentedMember("an admin of the record by another's word")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{member.Bytes()},
	})
	net.repoAdmin(net.owner, recordId, first.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
	move := MemberRoleMove{MemberId: member, Role: testRoleAdmin, NewRole: testRoleMember}
	if rows := net.log.State().inboxesLosingRoles(net.owner.sidecarId, move); len(rows) != 0 {
		t.Errorf("an admin of the record whose row another device filed goes on reading it: %+v", rows[0])
	}
}

// A removal, a device's revocation and a sign-out take the record's keys along as they do an inbox's: here where this
// device goes on reading it, others where only somebody else does, and nobody where the leaving devices were the only
// ones. A member who only deposits in it takes nothing.
func TestInboxesLosingDevicesNamesTheTeamRecord(t *testing.T) {
	net := newTestConfigNet(t)
	// the maker's own row in the record counts while its device writes the config and is consented
	maker := aclTestConsentedAdmin(net, "the record's maker")
	recordId := testConsentRowsRepo(net, maker, "the Team's record", protocol.RepoKind_REPO_KIND_TEAM_RECORD)
	_, depositor := net.consentedMember("a member who deposits")
	state := net.log.State()
	for _, seen := range []struct {
		name    string
		leaving []Id
		ownId   Id
		want    string
	}{
		{name: "the maker leaves, as the owner sees it", leaving: []Id{maker.sidecarId}, ownId: net.owner.sidecarId, want: inboxKeysHere},
		{name: "the maker leaves, as a member sees it", leaving: []Id{maker.sidecarId}, ownId: depositor.sidecarId, want: InboxKeysOthers},
		{name: "both readers leave", leaving: []Id{maker.sidecarId, net.owner.sidecarId}, ownId: depositor.sidecarId, want: InboxKeysNobody},
		{name: "a member leaves", leaving: []Id{depositor.sidecarId}, ownId: net.owner.sidecarId},
	} {
		rows := state.inboxesLosingDevices(seen.leaving, nil, seen.ownId)
		if seen.want == "" {
			if len(rows) != 0 {
				t.Errorf("%s: %+v", seen.name, rows[0])
			}
			continue
		}
		if len(rows) != 1 || rows[0].RepoId != recordId || !rows[0].Record || rows[0].Keys != seen.want {
			t.Errorf("%s: %d rows, want the record's keys %s", seen.name, len(rows), seen.want)
		}
	}
	sidecar, _, _ := newTestMemberRoleSidecar(t, net, net.owner)
	sidecar.revokePlans.inboxKeyHeld = func(ctx context.Context, repoId Id) error { return ErrGkmUnavailable }
	if items := sidecar.previewInboxKeys(t.Context(), &DeviceRevokePlan{SidecarId: maker.sidecarId}); len(items) != 1 ||
		items[0].Kind != DeviceRevokeKindInbox || items[0].Name != "record waiting" {
		t.Errorf("the plan of the maker's lost laptop: %+v", items)
	}
	net.mustPost(maker, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
		Header: net.header(), RepoId: recordId.Bytes(), DeletionId: testConfigId("its deletion").Bytes(),
	})
	if rows := net.log.State().inboxesLosingDevices([]Id{maker.sidecarId}, nil, net.owner.sidecarId); len(rows) != 0 {
		t.Errorf("a record that was deleted loses keys: %+v", rows[0])
	}
}

// The device that goes on reading an inbox waits for its key, and holds the removal once it did not come.
func TestInboxKeysAfterWaitsForTheKeyOnItsWay(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("leaving admin")
	adminInbox := net.inbox(admin, "the admin inbox", protocol.RepoInbox_REPO_INBOX_ADMIN)
	sidecar, _, _, _ := newTestMemberRemoveSidecar(t, net)
	sidecar.stateLock.Lock()
	sidecar.identity.SidecarId = net.owner.sidecarId
	sidecar.stateLock.Unlock()
	// the wait ends by the key alone, however slow the machine
	sidecar.clock = RealClock{}
	sidecar.revokePlans.settings = defaultSidecarRevokePlanSettings()
	sidecar.revokePlans.settings.inboxKeyWait, sidecar.revokePlans.settings.inboxKeyPoll = time.Hour, time.Millisecond
	looks := 0
	sidecar.revokePlans.inboxKeyHeld = func(ctx context.Context, repoId Id) error {
		looks += 1
		if looks < 3 {
			return ErrGkmUnavailable
		}
		return nil
	}
	state := net.log.State()
	inboxes, err := sidecar.inboxKeysAfter(t.Context(), state, []Id{admin.sidecarId}, nil, sidecar.inboxKeyWait())
	if err != nil || len(inboxes) != 0 || looks != 3 {
		t.Fatalf("a key that came at the third look: %+v after %d looks: %v", inboxes, looks, err)
	}
	sidecar.revokePlans.inboxKeyHeld = func(ctx context.Context, repoId Id) error { return ErrGkmUnavailable }
	inboxes, err = sidecar.inboxKeysAfter(t.Context(), state, []Id{admin.sidecarId}, nil, 0)
	if err != nil || len(inboxes) != 1 || inboxes[0].RepoId != adminInbox || inboxes[0].Keys != InboxKeysWaiting || inboxKeysHold(inboxes) == nil {
		t.Fatalf("a key that did not come: %+v %v", inboxes, err)
	}
	// which of the two it was this device can't tell, so the person reads both
	if notice := inboxes[0].Notice(); !strings.Contains(notice, "have not reached this device yet, or the key server did not answer") {
		t.Fatalf("the person reads %q", notice)
	}

	// a key server that never answers ends neither the wait of a removal nor the one look of a device's revocation with an
	// error: the person reads what may be lost
	sidecar.revokePlans.settings.inboxKeyLook = time.Millisecond
	sidecar.revokePlans.inboxKeyHeld = func(ctx context.Context, repoId Id) error {
		<-ctx.Done()
		return ctx.Err()
	}
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(10*time.Second))
	defer cancel()
	for _, wait := range []time.Duration{time.Millisecond, 0} {
		inboxes, err = sidecar.inboxKeysAfter(ctx, state, []Id{admin.sidecarId}, nil, wait)
		if err != nil || len(inboxes) != 1 || inboxes[0].RepoId != adminInbox || inboxes[0].Keys != InboxKeysWaiting {
			t.Fatalf("a key server that does not answer for %v: %+v %v", wait, inboxes, err)
		}
	}
	cancel()
	if _, err := sidecar.inboxKeysAfter(ctx, state, []Id{admin.sidecarId}, nil, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("a plan nobody waits for: %v", err)
	}
	// a device's plan is still read then, as an app reads one that took its time at the cloud: it names what may be lost
	if items := sidecar.previewInboxKeys(ctx, &DeviceRevokePlan{SidecarId: admin.sidecarId}); len(items) != 1 || items[0].Kind != DeviceRevokeKindInbox || items[0].Name != "admin waiting" {
		t.Fatalf("a device's plan whose time is over: %+v", items)
	}
}

// A device signing itself out hands each shared inbox's keys on first, and its review names the inboxes nobody else
// reads and those no other device is known to hold the keys of; the person's confirmation is of those rows.
func TestLogoutInboxesNamesTheKeysNobodyElseHolds(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("signing out")
	adminInbox := net.inbox(admin, "the admin inbox", protocol.RepoInbox_REPO_INBOX_ADMIN)
	alone := net.inbox(admin, "a group of one", protocol.RepoInbox_REPO_INBOX_GROUP)
	sidecar, _, _, _ := newTestMemberRemoveSidecar(t, net)
	if sidecar.ctx == nil {
		sidecar.ctx = t.Context()
	}
	handedOn := []Id{}
	taken := false
	sidecar.revokePlans.inboxKeyHandOn = func(ctx context.Context, repoId Id) (bool, error) {
		handedOn = append(handedOn, repoId)
		return taken, nil
	}
	review := func() *SidecarLogoutReview {
		return &SidecarLogoutReview{SidecarId: admin.sidecarId, Inboxes: sidecar.logoutInboxes(net.log.State(), admin.sidecarId)}
	}
	keysOf := func(review *SidecarLogoutReview) map[Id]string {
		keys := map[Id]string{}
		for _, inbox := range review.Inboxes {
			keys[inbox.RepoId] = inbox.Keys
		}
		return keys
	}
	before := review()
	if keys := keysOf(before); len(keys) != 2 || keys[adminInbox] != InboxKeysUnhanded || keys[alone] != InboxKeysNobody {
		t.Fatalf("the review before anybody took the keys: %v", keys)
	}
	if len(handedOn) != 1 || handedOn[0] != adminInbox {
		t.Errorf("handed on the keys of %v", handedOn)
	}
	taken = true
	after := review()
	if keys := keysOf(after); len(keys) != 1 || keys[alone] != InboxKeysNobody {
		t.Fatalf("the review once the owner holds the admin inbox's keys: %v", keys)
	}
	if before.digest(1) == after.digest(1) {
		t.Error("a review that loses one inbox fewer confirms the same")
	}
}

// Another admin who is asked to sign a removal, or a change of roles, reads on their own device which shared inboxes may
// lose their keys once it lands: the group only the removed member reads, and the admin inbox while its key has not
// reached the cosigner. It is shown and holds nothing, and what the cosign signs is the same.
func TestMemberProposalsNameTheInboxesTheyMayLose(t *testing.T) {
	// what the second admin's device reads of the one change the owner proposed
	read := func(team *testConfigTeam, keyErr error) map[Id]string {
		t.Helper()
		cosigner, _, _ := newTestMemberRoleSidecar(t, team.testConfigNet, team.adminB)
		cosigner.revokePlans.inboxKeyHeld = func(ctx context.Context, repoId Id) error { return keyErr }
		open, err := cosigner.MemberProposals()
		if err != nil {
			t.Fatal(err)
		}
		proposals, err := cosigner.ReadMemberProposals(t.Context())
		if err != nil || len(proposals) != 1 || len(open) != 1 || !proposals[0].MaySign || proposals[0].Effect != open[0].Effect || len(open[0].Inboxes) != 0 {
			t.Fatalf("the open changes: %+v, %v", proposals, err)
		}
		inboxes := map[Id]string{}
		for _, inbox := range proposals[0].Inboxes {
			inboxes[inbox.RepoId] = inbox.Keys
		}
		return inboxes
	}

	team := newTestConfigTeam(t)
	adminInbox := team.inbox(team.owner, "the admin inbox", protocol.RepoInbox_REPO_INBOX_ADMIN)
	verdict, _ := team.propose(team.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT,
		&protocol.MemberAdmit{Header: team.header(), MemberId: team.adminC.memberId.Bytes(), Role: testRoleMember})
	if verdict.Refusal != nil {
		t.Fatal(verdict.Refusal)
	}
	if inboxes := read(team, nil); len(inboxes) != 0 {
		t.Errorf("a role taken away with the key here: %v", inboxes)
	}
	if inboxes := read(team, ErrGkmUnavailable); len(inboxes) != 1 || inboxes[adminInbox] != InboxKeysWaiting {
		t.Errorf("a role taken away before the key came: %v", inboxes)
	}

	team = newTestConfigTeam(t)
	team.inbox(team.owner, "the admin inbox", protocol.RepoInbox_REPO_INBOX_ADMIN)
	ownGroup := team.inbox(team.adminC, "the leaving admin's own group", protocol.RepoInbox_REPO_INBOX_GROUP)
	verdict, _ = team.propose(team.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE,
		&bridge.MemberRevoke{Header: team.header(), MemberId: team.adminC.memberId.Bytes()})
	if verdict.Refusal != nil {
		t.Fatal(verdict.Refusal)
	}
	if inboxes := read(team, nil); len(inboxes) != 1 || inboxes[ownGroup] != InboxKeysNobody {
		t.Errorf("a removal of the one who reads a group's inbox alone: %v", inboxes)
	}
}

// A key server that does not answer never keeps an open change from the admin who is asked to sign it: the look ends
// after its bound for all the changes together, and an inbox it could not tell of reads as on its way.
func TestMemberProposalsAreShownWhileNoKeyIsFound(t *testing.T) {
	team := newTestConfigTeam(t)
	adminInbox := team.inbox(team.owner, "the admin inbox", protocol.RepoInbox_REPO_INBOX_ADMIN)
	verdict, _ := team.propose(team.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT,
		&protocol.MemberAdmit{Header: team.header(), MemberId: team.adminC.memberId.Bytes(), Role: testRoleMember})
	if verdict.Refusal != nil {
		t.Fatal(verdict.Refusal)
	}
	// a device's state is the log's as it opens
	cosigner, _, _ := newTestMemberRoleSidecar(t, team.testConfigNet, team.adminB)
	cosigner.revokePlans.settings = defaultSidecarRevokePlanSettings()
	cosigner.revokePlans.settings.inboxKeyLook = time.Millisecond
	cosigner.revokePlans.inboxKeyHeld = func(ctx context.Context, repoId Id) error {
		<-ctx.Done()
		return ctx.Err()
	}
	proposals, err := cosigner.ReadMemberProposals(t.Context())
	if err != nil || len(proposals) != 1 || !proposals[0].MaySign {
		t.Fatalf("the open changes: %+v, %v", proposals, err)
	}
	if inboxes := proposals[0].Inboxes; len(inboxes) != 1 || inboxes[0].RepoId != adminInbox || inboxes[0].Keys != InboxKeysWaiting {
		t.Errorf("an inbox no key was found of: %+v", inboxes)
	}
	left, leave := context.WithCancel(t.Context())
	leave()
	if _, err := cosigner.ReadMemberProposals(left); !errors.Is(err, context.Canceled) {
		t.Errorf("a list nobody waits for: %v", err)
	}
}
