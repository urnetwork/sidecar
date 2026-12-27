//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Public names on a cloud computer (tls_publish_container.go, tls_names_container.go).

package sidecar

import (
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
)

// A cloud computer names a port of its agents' container and nothing else that its daemon could dial, and only while it
// has internet access. Any other computer is held to nothing here.
func TestTlsPublishContainerHold(t *testing.T) {
	inside := netip.MustParseAddr("10.88.0.2")
	unknown := errors.New("not known")
	for _, c := range []struct {
		name     string
		address  netip.Addr
		target   string
		internet bool
		err      error
		want     string
		refusal  error
	}{
		{name: "the container's own 127.0.0.1", address: inside, target: "127.0.0.1:8080", internet: true, want: "10.88.0.2:8080"},
		{name: "its IPv6 loopback", address: inside, target: "[::1]:8080", internet: true, want: "10.88.0.2:8080"},
		{name: "its address", address: inside, target: "10.88.0.2:8080", internet: true, want: "10.88.0.2:8080"},
		{name: "the daemon's side", address: inside, target: "10.88.0.1:22", internet: true, refusal: ErrTlsPublishInvalid},
		{name: "another computer", address: inside, target: "192.0.2.7:80", internet: true, refusal: ErrTlsPublishInvalid},
		{name: "a container with no address", target: "127.0.0.1:8080", internet: true, refusal: ErrTlsPublishInvalid},
		{name: "no internet access", address: inside, target: "127.0.0.1:8080", refusal: ErrTlsPublishNoInternet},
		{name: "an access that isn't known", address: inside, target: "127.0.0.1:8080", err: unknown, refusal: ErrTlsPublishUnavailable},
	} {
		container := &TlsPublishContainer{Address: c.address, Internet: func() (bool, error) { return c.internet, c.err }}
		plan := &tlsPublishPlan{localAddress: netip.MustParseAddrPort(c.target)}
		err := container.hold(plan)
		if c.refusal == nil && (err != nil || plan.localAddress.String() != c.want) || c.refusal != nil && !errors.Is(err, c.refusal) {
			t.Errorf("%s: %s, %v", c.name, plan.localAddress, err)
		}
	}
	plan := &tlsPublishPlan{localAddress: netip.MustParseAddrPort("192.0.2.7:80")}
	if err := (*TlsPublishContainer)(nil).hold(plan); err != nil || plan.localAddress.String() != "192.0.2.7:80" {
		t.Errorf("another computer's own publish: %s, %v", plan.localAddress, err)
	}
}

// Of the listeners that the enclave reads, a name sees the container's that a connection from outside it reaches.
func TestTlsPublishContainerSockets(t *testing.T) {
	inside, other := netip.MustParseAddr("10.88.0.2"), netip.MustParseAddr("10.88.0.6")
	container := &TlsPublishContainer{Address: inside}
	socket := func(port uint16, container netip.Addr, bind string, v6Only bool) *ListenersSocket {
		return &ListenersSocket{Port: port, ContainerAddress: container, Bind: netip.MustParseAddr(bind), V6Only: v6Only, Pid: 7}
	}
	read := []*ListenersSocket{
		socket(1, inside, "0.0.0.0", false), socket(2, inside, "::", false), socket(3, inside, "10.88.0.2", false),
		socket(4, inside, "127.0.0.1", false), socket(5, inside, "::", true), socket(6, other, "0.0.0.0", false), socket(7, netip.Addr{}, "0.0.0.0", false),
	}
	reached := container.sockets(read)
	if len(reached) != 3 {
		t.Fatalf("%d sockets reached", len(reached))
	}
	for i, one := range reached {
		if one.Port != uint16(i+1) || one.Bind != inside || one.ContainerAddress.IsValid() || one.Pid != 0 || read[i].Pid != 7 {
			t.Errorf("%+v", one)
		}
	}
	if all := (*TlsPublishContainer)(nil).sockets(read); len(all) != len(read) {
		t.Errorf("another computer sees %d of %d", len(all), len(read))
	}
}

// With its internet access off a cloud computer opens no name and says why, and the names that it had end, an app's and
// the terminal's, with their grants.
func TestTlsNamesEndWithTheInternetAccess(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	internet := atomic.Bool{}
	internet.Store(true)
	address := world.backend.services[world.port].address
	world.publisher.container = &TlsPublishContainer{Address: address, Internet: func() (bool, error) { return internet.Load(), nil }}
	world.publish(t)
	world.backend.approve()
	world.until(t, TlsNameOpen)
	if _, err := world.publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: "127.0.0.1:" + netip.AddrPortFrom(address, uint16(world.port)).String()[len(address.String())+1:]}); err != nil {
		t.Fatal(err)
	}

	internet.Store(false)
	world.names.runOrders(world.names.endWithoutInternet)
	ended := world.until(t, TlsNameEnded)
	if ended.Ended != TlsNameEndNoInternet {
		t.Errorf("%+v", ended)
	}
	testAwaitDone(t, "the terminal's name to end too", func() bool { return len(world.publisher.list()) == 0 && len(world.revoked()) == 2 })
	if again, err := world.names.publish(t.Context(), world.ask()); err != nil || again.Problem != TlsNameProblemNoInternet {
		t.Errorf("a name with no internet access: %+v, %v", again, err)
	}
}
