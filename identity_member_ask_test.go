//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/connect"
)

// When a join that waits is due again: soon after a post api did not take, later with each further one, up to an hour,
// and long after one it took.
func TestAJoinIsDueLaterWithEachPostThatApiDoesNotTake(t *testing.T) {
	clock := newTestEnvelopeClock()
	settings := DefaultSidecarSettings()
	sidecar := &Sidecar{clock: clock, settings: settings}
	at := clock.Now().UnixMilli()
	missed, taken := &sidecarMemberAsk{TriedAtMs: at}, &sidecarMemberAsk{TriedAtMs: at, SentAtMs: at}
	for _, test := range []struct {
		ask         *sidecarMemberAsk
		missedCount int
		wait        time.Duration
	}{
		{&sidecarMemberAsk{}, 0, 0},
		{&sidecarMemberAsk{TriedAtMs: at + time.Hour.Milliseconds()}, 0, 0},
		{missed, 0, time.Minute},
		{missed, 1, 2 * time.Minute},
		{missed, 5, 32 * time.Minute},
		{missed, 6, time.Hour},
		{missed, 1000, time.Hour},
		{taken, 0, 6 * time.Hour},
		{taken, 3, 6 * time.Hour},
	} {
		wait := sidecar.memberAskWait(test.ask, test.missedCount)
		if diff := test.wait - wait; diff < 0 || time.Millisecond < diff {
			t.Errorf("%+v after %d: due in %s, want %s", test.ask, test.missedCount, wait, test.wait)
		}
	}
	connect.AssertEqual(t, settings.MemberJoinRetryInterval, time.Minute)
}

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
