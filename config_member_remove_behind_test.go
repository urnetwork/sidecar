//go:build !sidecar_http && !js && !ios_extension

// The member removal of a device whose log ends early (DESIGN 7), beside config_member_remove_test.go: in a file of its
// own, since the inbox keys it reads are made by config_inbox_keys_test.go, which the browser's legs and the iOS
// extension's do not build.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A device that was away while another admitted a member reads the log to its end before it says that the log holds no
// such member: on that word alone the server ends what the member has, their inbox keys unlooked for and no MemberRevoke
// owed. It says so of nobody while it can't read.
func TestMemberRemovalOfOneThisLogLacksReadsItsEndFirst(t *testing.T) {
	ctx := context.Background()
	world := newTestConfigClientWorld(t)
	admin, client := testServiceSettingsSidecar(t, world, "owner laptop", world.net.ownerMemberId)
	member, first := world.net.consentedMember("admitted elsewhere")
	groupId := world.net.inbox(first, "their group", protocol.RepoInbox_REPO_INBOX_GROUP)
	if client.State().Member(member) != nil {
		t.Fatal("the device was told of the member")
	}
	world.publish()
	plan, err := admin.PlanMemberRevokeWithKeys(ctx, member)
	if err != nil || !slices.Equal(plan.DeviceIds, []Id{first.sidecarId}) || len(plan.Inboxes) != 1 || plan.Inboxes[0].RepoId != groupId {
		t.Fatalf("a member admitted since: %+v, %v", plan, err)
	}
	if _, err := admin.PlanMemberRevokeWithKeys(ctx, testConfigId("nobody")); !errors.Is(err, ErrMemberPlanNoMember) {
		t.Errorf("one the log does not hold: %v", err)
	}
	if _, err := admin.SignMemberRevoke(ctx, testConfigId("nobody"), "", SidecarActConfirmed, nil); !errors.Is(err, ErrMemberPlanNoMember) {
		t.Errorf("one the log does not hold, signed: %v", err)
	}

	held := func(why string) {
		for _, loses := range []bool{false, true} {
			_, err := admin.SignMemberRevokeWith(ctx, &MemberRemoveArgs{MemberId: testConfigId("nobody"), Origin: SidecarActConfirmed, LoseInboxes: loses})
			if !errors.Is(err, ErrMemberPlanBehind) || errors.Is(err, ErrMemberPlanNoMember) {
				t.Errorf("%s, inboxes lost %v: %v", why, loses, err)
			}
		}
	}
	swapLast := func(entry []byte) []byte {
		world.projection.stateLock.Lock()
		defer world.projection.stateLock.Unlock()
		last := &world.projection.entries[len(world.projection.entries)-1]
		entry, *last = *last, entry
		return entry
	}
	last := swapLast([]byte{0xff})
	held("a log that can't be read")
	swapLast(last)
	if _, err := admin.PlanMemberRevokeWithKeys(ctx, testConfigId("nobody")); !errors.Is(err, ErrMemberPlanNoMember) {
		t.Errorf("the log read again: %v", err)
	}
	client.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: client.State().Pin().GetVersion() + 1})
	held("a log that ends before what a hint named")
}
