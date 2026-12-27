//go:build !sidecar_http && !js && !ios_extension

package sidecar

// A send beside a policy whose detail is still on its way, over the mail client that the other builds leave out.

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// A send whose From the policy does not allow yet waits for the policy's detail before it is refused, for a device that has
// just started holds the network's state and not the grants that name its addresses (MAILDNS-10).
func TestMailSendAsksThePolicyAgainOnceItsDetailIsHere(t *testing.T) {
	world, parts, _ := newMailSendTestWorld(t)
	net := newTestConfigNet(t)
	followerClock, clock := newTestConfigClock(), newTestConfigClock()
	head, err := NewConfigHead(map[string][]byte{ConfigHeadGenesisPath: net.signedGenesis})
	if err != nil {
		t.Fatal(err)
	}
	unavailable := fmt.Errorf("%w: the store does not answer yet", ErrConfigHeadUnavailable)
	reader := &aclTestHeadReader{head: head, read: make(chan struct{}, 8)}
	reader.fail.Store(&unavailable)
	settings := DefaultAclSettings()
	settings.Clock, settings.Log = followerClock, NewNoopLogger()
	// the head's retry is then the one wait on this clock
	settings.AckInterval = 0
	engine := NewAclEngine(net.owner.sidecarId, nil, nil, nil)
	follower, err := NewAclFollower(t.Context(), &AclFollowerArgs{
		Source: &aclTestFollowSource{state: net.log.State()}, Engine: engine, Heads: reader, Settings: settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(follower.Close)
	retry := aclTestArmed(t, followerClock)
	client := world.client
	binding, _, err := client.bound()
	if err != nil {
		t.Fatal(err)
	}
	copied := *binding
	copied.Engine = engine
	client.Bind(&copied)
	device := &Sidecar{}
	device.configFollower.Store(&SidecarConfigFollower{
		state: NewMonitorValue(SidecarConfigFollowerStanding), aclEngine: engine, aclFollower: follower,
	})
	client.sidecar, client.clock = device, clock
	// the seat is taken here, so the policy's detail is all the send can wait for
	client.settings.SeatTimeout = 0
	client.settings.EnableBindTimeout = 13 * time.Second
	allow := func(allowed bool) {
		parts.stateLock.Lock()
		defer parts.stateLock.Unlock()
		parts.maySend = map[string]bool{world.device.String() + " " + testMailSendFrom: allowed}
	}
	allow(false)

	planned := make(chan error, 1)
	go func() {
		plan, err := client.planSendFrom(t.Context(), testMailSendFrom, "", []string{"someone@outside.example"})
		if err == nil && plan.fromAddress != testMailSendFrom {
			err = fmt.Errorf("the plan is from %q", plan.fromAddress)
		}
		planned <- err
	}()
	// the send waits on the clock, or was answered without the detail
	select {
	case <-clock.armed:
	case err := <-planned:
		t.Fatalf("a send ahead of the policy's detail is answered %v", err)
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatal("a send neither waits nor ends")
	}
	allow(true)
	reader.fail.Store(nil)
	followerClock.Advance(retry)
	select {
	case err := <-planned:
		if err != nil {
			t.Fatalf("with the policy's detail here the send is answered %v", err)
		}
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatal("the send still waits with the policy's detail here")
	}
	// a From that the policy never allows is refused by its detail
	allow(false)
	if _, err := client.planSendFrom(t.Context(), testMailSendFrom, "", []string{"someone@outside.example"}); !errors.Is(err, ErrMailSendFromRefused) {
		t.Fatalf("a From the policy refuses is answered %v", err)
	}
}
