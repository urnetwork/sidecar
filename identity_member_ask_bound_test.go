//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

package sidecar

import (
	"errors"
	"testing"

	"github.com/urnetwork/connect"
)

// A host without a sign-in of the person's, as a page's Worker, asks as the member that this device's own token names, and
// asks nothing where it names nobody.
func TestAJoinWithoutASignInIsOfTheEnrolledMember(t *testing.T) {
	bearer, inviteId := testMemberInviteBearer(t)
	fragment := testMemberInviteFragment(t, newTestConfigNet(t))
	text, err := FormatMemberInvite(bearer, fragment)
	if err != nil {
		t.Fatal(err)
	}
	invite := func() *MemberInvite {
		parsed, err := ParseMemberInvite(text, nil)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	member := testTokenOwner{userId: NewId(), memberId: NewId()}
	world := newRunningMemberTestWorld(t, NewSidecarMemoryBackend(), member)
	// whether this api takes it or not, the device keeps what it asked
	posted := world.sidecar.AskToJoinAsBound(t.Context(), invite())
	ask, err := world.sidecar.memberAsk()
	if err != nil || ask == nil {
		t.Fatalf("the device keeps %+v, %v; the post: %v", ask, err, posted)
	}
	connect.AssertEqual(t, ask.MemberId, member.memberId)
	identity := world.sidecar.currentIdentity()
	if err := VerifyMemberInviteJoin(fragment, &MemberInviteJoin{
		NetworkId: identity.NetworkId, InviteId: inviteId, SidecarId: identity.SidecarId, IdentityPublicKey: identity.IdentityPublicKey, MemberId: member.memberId,
	}, ask.Mac); err != nil {
		t.Fatalf("the person who sent the invitation can't check the join: %v", err)
	}

	unnamed := newRunningMemberTestWorld(t, NewSidecarMemoryBackend(), testTokenOwner{})
	if err := unnamed.sidecar.AskToJoinAsBound(t.Context(), invite()); !errors.Is(err, ErrSidecarNoIdentity) {
		t.Fatalf("a token of nobody's asks: %v", err)
	}
	if ask, err := unnamed.sidecar.memberAsk(); err != nil || ask != nil {
		t.Fatalf("it keeps %+v, %v", ask, err)
	}
}
