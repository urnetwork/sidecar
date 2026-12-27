//go:build !sidecar_http && !js

package sidecar

// A dialer's own policy check on a Community network (socket_own_policy.go).

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// On a network whose log is in its own store the service answers every member's Find, so the dialer asks its own config
// first: denied alike with a listener and with none, having asked the service nothing. On a network whose log api holds
// the service judges the dial, and the dialer's own state says nothing.
func TestSocketDialAsksItsOwnPolicyOnACommunityNetwork(t *testing.T) {
	for _, c := range []struct {
		name      string
		ownPolicy bool
		mayDial   bool
		listener  bool
		want      error
		findCount int
	}{
		{name: "denied with a listener", ownPolicy: true, listener: true, want: ErrSocketDenied},
		{name: "denied with none", ownPolicy: true, want: ErrSocketDenied},
		{name: "granted with a listener", ownPolicy: true, mayDial: true, listener: true, findCount: 1},
		{name: "granted with none", ownPolicy: true, mayDial: true, want: ErrSocketNoListener, findCount: 1},
		{name: "the service's to judge", listener: true, findCount: 1},
	} {
		listener := newTestDialListener("worker")
		fixture := newTestDialFixture(t, listener)
		fixture.service.answers = [][]*testDialListener{{listener}}
		if !c.listener {
			// the service refuses a name nobody listens on, and never answers it with no ticket
			fixture.service.refusals = []*SocketError{{Code: SocketErrorCodeNoListener}}
		}
		sidecarId := testSocketId("dialer sidecar")
		fixture.dialer.ownPolicy = c.ownPolicy
		fixture.dialer.sidecarId = sidecarId
		fixture.policy.dial[sidecarId] = c.mayDial
		conn, err := fixture.dial(testDialName)
		if conn != nil {
			conn.Close()
		}
		if !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
		if finds := len(fixture.service.findArgs()); finds != c.findCount {
			t.Errorf("%s: the dialer asked the service %d times, not %d", c.name, finds, c.findCount)
		}
	}
}

// A device whose own config gives it no listen on the name registers nothing.
func TestSocketListenAsksItsOwnPolicyOnACommunityNetwork(t *testing.T) {
	fixture := newTestListenFixture(t)
	fixture.component.ownPolicy = func() bool { return true }
	fixture.policy.set(func(policy *testSocketPolicy) { policy.listen = map[Id]bool{} })
	address, err := ParseSocketAddress("db/primary")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.component.listen(t.Context(), address, nil, false); !errors.Is(err, ErrSocketDenied) {
		t.Fatalf("a listen with no grant: %v", err)
	}
	if asked := len(fixture.service.pages); asked != 0 {
		t.Errorf("the refused listen sent %d pages", asked)
	}
}

// The listener ends with its streams once its device's config takes the grant back, and once the grant's time is up
// with no newer config. The service, which knows neither, still holds the registration.
func TestSocketListenEndsWithItsGrantOnACommunityNetwork(t *testing.T) {
	for _, c := range []struct {
		name string
		end  func(fixture *testListenFixture)
	}{
		{name: "taken back", end: func(fixture *testListenFixture) {
			fixture.policy.set(func(policy *testSocketPolicy) { policy.listen = map[Id]bool{} })
			fixture.component.PolicyChanged()
		}},
		{name: "at its end", end: func(fixture *testListenFixture) {
			fixture.policy.set(func(policy *testSocketPolicy) { policy.listenEnd = fixture.clock.Now().Add(10 * time.Second) })
			fixture.component.PolicyChanged()
			fixture.clock.advance(10 * time.Second)
		}},
	} {
		fixture := newTestListenFixture(t)
		fixture.component.ownPolicy = func() bool { return true }
		listener := fixture.listen(t, "db/primary", nil)
		stream, err := fixture.open(listener, fixture.request(fixture.ticket(t, listener, nil)))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if conn, err := listener.AcceptSocket(t.Context()); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		} else {
			defer conn.Close()
		}
		c.end(fixture)
		if _, err := listener.AcceptSocket(context.Background()); !errors.Is(err, net.ErrClosed) {
			t.Errorf("%s: the listener answered %v", c.name, err)
		}
		_, err = stream.Read(make([]byte, 1))
		var resetErr *socketStreamResetError
		if !errors.As(err, &resetErr) || resetErr.Code != protocol.StreamResetCode_RST_REVOKED {
			t.Errorf("%s: the open stream ended with %v", c.name, err)
		}
	}
}
