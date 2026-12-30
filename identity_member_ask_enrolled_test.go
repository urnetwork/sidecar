//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

package sidecar

import (
	"context"
	"sync"
	"testing"

	"github.com/urnetwork/connect"
)

// A leg that holds the run loop's pass between its read of an enrolled identity and its taking of it.
type testHeldPassLeg struct {
	sidecarLeg
	once     sync.Once
	waiting  chan struct{}
	released chan struct{}
}

func (self *testHeldPassLeg) keepsConnectIdentity() bool {
	self.once.Do(func() { close(self.waiting) })
	<-self.released
	return self.sidecarLeg.keepsConnectIdentity()
}

// A person who joins a team by its link asks to be let in as soon as the enrollment has answered, which can be before
// the run loop holds the new identity: the ask waits for it.
func TestAJoinRightAfterTheEnrollmentWaitsForTheIdentity(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
	defer cancel()
	bearer, _ := testMemberInviteBearer(t)
	text, err := FormatMemberInvite(bearer, testMemberInviteFragment(t, newTestConfigNet(t)))
	if err != nil {
		t.Fatal(err)
	}
	invite, err := ParseMemberInvite(text, nil)
	if err != nil {
		t.Fatal(err)
	}

	world := newTestEnrollWorld(t)
	leg := &testHeldPassLeg{sidecarLeg: world.sidecar.leg, waiting: make(chan struct{}), released: make(chan struct{})}
	var once sync.Once
	release := func() { once.Do(func() { close(leg.released) }) }
	// before the sidecar's close, which waits for its loop
	t.Cleanup(release)
	world.sidecar.leg = leg
	if err := world.enroll(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-leg.waiting:
	case <-ctx.Done():
		t.Fatal("the run loop never read the enrolled identity")
	}
	if identity := world.sidecar.Identity(); identity != nil {
		t.Fatalf("the held pass has brought the identity already: %+v", identity)
	}

	memberId := NewId()
	asking := &testWaitedContext{Context: ctx, waited: make(chan struct{})}
	asked := make(chan error, 1)
	go func() { asked <- world.sidecar.AskToJoin(asking, invite, memberId, false) }()
	select {
	case <-asking.waited:
	case err := <-asked:
		t.Fatalf("the ask right after the enrollment ended before the identity was there: %v", err)
	}
	release()
	// whether this api takes it or not, the device keeps what it asked
	posted := <-asked
	ask, err := world.sidecar.memberAsk()
	if err != nil || ask == nil {
		t.Fatalf("the device keeps %+v, %v; the post: %v", ask, err, posted)
	}
	connect.AssertEqual(t, ask.MemberId, memberId)
	connect.AssertEqual(t, ask.SidecarId, world.sidecar.Identity().SidecarId)
}
