//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"context"
	"errors"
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
	if _, err := sidecar.SignMemberRevoke(ctx, member, SidecarActConfirmed, nil); !errors.Is(err, ErrInboxKeysLost) || !errors.As(err, &held) ||
		len(held.Inboxes) != 1 || held.Inboxes[0].RepoId != groupId || held.Inboxes[0].Keys != InboxKeysNobody {
		t.Fatalf("the removal of a group's only reader: %v", err)
	}

	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("a held removal posted %d statements", len(posts))
	}

	if _, err := sidecar.RemoveMember(ctx, &MemberRemoveArgs{MemberId: member, Origin: SidecarActConfirmed, LoseInboxes: true}); err != nil {
		t.Fatalf("a removal by a person who read what is lost: %v", err)
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 1 {
		t.Fatalf("posted %d statements", len(posts))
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
