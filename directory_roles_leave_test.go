//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An Admin who left the group may hold the only keys of the admin inbox: a device that doesn't have them leaves the role to
// one that does, for KeysWait from when the provider said it, and takes it then all the same. An own role waits for nothing.
func TestALeftAdminWaitsForTheInboxsKeys(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("an admin who left")
	net.inbox(admin, "the admin inbox", protocol.RepoInbox_REPO_INBOX_ADMIN)
	sidecar, _, deltaApi := newTestMemberRoleSidecar(t, net, net.owner)
	sidecar.revokePlans.settings = defaultSidecarRevokePlanSettings()
	sidecar.revokePlans.settings.inboxKeyWait = 0
	keyErr := ErrGkmUnavailable
	sidecar.revokePlans.inboxKeyHeld = func(ctx context.Context, repoId Id) error { return keyErr }
	role, settings := ConfigFollowRole{BuiltIn: bridge.MemberRole_MEMBER_ROLE_ADMIN}, DefaultDirectoryRolesSettings()
	left := func(ago time.Duration) *DirectoryGroupPerson {
		return &DirectoryGroupPerson{MemberId: admin.memberId, SinceMillis: sidecar.clock.Now().Add(-ago).UnixMilli()}
	}
	held := &InboxKeysError{}
	for _, ago := range []time.Duration{0, settings.KeysWait - time.Minute} {
		if err := sidecar.holdDirectoryLeave(t.Context(), role, left(ago), settings); !errors.As(err, &held) {
			t.Errorf("%s after they left: %v", ago, err)
		}
	}
	if err := sidecar.holdDirectoryLeave(t.Context(), role, left(settings.KeysWait), settings); err != nil {
		t.Errorf("after the wait: %v", err)
	}
	if err := sidecar.holdDirectoryLeave(t.Context(), ConfigFollowRole{RoleId: Id{9}}, left(0), settings); err != nil {
		t.Errorf("an own role: %v", err)
	}
	keyErr = nil
	if err := sidecar.holdDirectoryLeave(t.Context(), role, left(0), settings); err != nil {
		t.Errorf("with the key here: %v", err)
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Errorf("a look signed %d statements", len(posts))
	}
}

// The device signs one RoleLeave on the RoleFollow that stands, with nobody's press, and nothing for an Admin whose going
// would change how many signatures are asked, for the Owner, or for a role that follows no group.
func TestADeviceTakesARoleFromWhoLeft(t *testing.T) {
	net := newTestRoleRights(t)
	admin := ConfigFollowRole{BuiltIn: bridge.MemberRole_MEMBER_ROLE_ADMIN}
	net.signed(bridge.SignedType_SIGNED_ROLE_FOLLOW, net.roleFollow(admin, testFollowGroup), net.adminB, net.adminC)
	sidecar, _, deltaApi := newTestMemberRoleSidecar(t, net.testConfigNet, net.owner)
	for name, refused := range map[string]struct {
		role     ConfigFollowRole
		memberId Id
	}{
		"an Admin who counts": {role: admin, memberId: net.adminC.memberId},
		"the Owner":           {role: admin, memberId: net.ownerMemberId},
		"a role by hand":      {role: ConfigFollowRole{BuiltIn: bridge.MemberRole_MEMBER_ROLE_AUDITOR}, memberId: net.adminC.memberId},
	} {
		if err := sidecar.signRoleLeave(t.Context(), refused.role, refused.memberId); !errors.Is(err, ErrConfigRule) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("refused acts posted %d statements", len(posts))
	}

	fourth, _ := net.person("fourth")
	net.signed(bridge.SignedType_SIGNED_ADMIN_SET, net.adminSet(0, fourth), net.owner, net.adminB)
	sidecar, _, deltaApi = newTestMemberRoleSidecar(t, net.testConfigNet, net.owner)
	if err := sidecar.signRoleLeave(t.Context(), admin, fourth); err != nil {
		t.Fatal(err)
	}
	if _, signedType := postedTestStatement(t, deltaApi); signedType != bridge.SignedType_SIGNED_ROLE_LEAVE {
		t.Errorf("posted %v", signedType)
	}
}

// Nothing but a person who goes out of a group is saved without a person's yes.
func TestAnAutomaticSaveOnlyTakesPeopleOut(t *testing.T) {
	net := newTestConfigNet(t)
	sidecar, _, deltaApi := newTestMemberRoleSidecar(t, net, net.owner)
	edits := []*AclPolicyEdit{{Act: AclPolicyEditPersonRemove, Group: "group:support", Email: "dana@team-test.example"}, {Act: AclPolicyEditPersonAdd, Group: "group:support", Email: "eve@team-test.example"}}
	if removed, err := sidecar.removeFromPolicyGroups(t.Context(), edits); removed != 0 || !errors.Is(err, ErrSidecarActMode) {
		t.Errorf("an addition among them: %d, %v", removed, err)
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Errorf("posted %d statements", len(posts))
	}
}

// The devices' own save takes who left out of the role and turns no address moves on, where a person's same change would.
func TestAnAutomaticSaveTurnsNoAddressMovesOn(t *testing.T) {
	for _, unasked := range []bool{false, true} {
		team := newTestTeamRoleNet(t)
		team.person("cleo")
		team.person("dana")
		add, err := team.plan(&testRoleChange{name: "contractors", new: true, addresses: "32.0/24", addPeople: []string{"cleo@acme.example", "dana@acme.example"}})
		if err != nil {
			t.Fatal(err)
		}
		team.land(add)
		leave, err := team.planWith(&TeamAddressMoves{Ready: true}, &testRoleChange{name: "contractors", removePeople: []string{"cleo@acme.example"}})
		if err != nil {
			t.Fatal(err)
		}
		if unasked {
			leave.unasked()
		}
		team.land(leave)
		if on := team.net.log.State().AuthFeatureOn(AuthFeatureAddressMoves); on == unasked {
			t.Errorf("saved by nobody's word %t: address moves on %t", unasked, on)
		}
		source, err := team.head.ReadFile(ConfigHeadPolicyPath)
		if err != nil || strings.Contains(string(source), "cleo@acme.example") || !strings.Contains(string(source), "dana@acme.example") {
			t.Errorf("the group's people afterwards, %v: %s", err, source)
		}
	}
}
