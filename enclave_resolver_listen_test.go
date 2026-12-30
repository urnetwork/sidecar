//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The enclave's resolver on real loopback sockets, where it listens for a container. Not in a browser's build: a page has
// no container and opens no socket, and Go's js network gives packets and connections one set of ports, so nothing there
// listens for both on the same one. What it answers is proven in every build (enclave_resolver_test.go).

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Private names go to the overlay's resolver as they came and back as it answered, under none as under any mode and
// over either transport, and are never looked up in public; the listener answers the container alone.
func TestEnclaveResolverSendsPrivateNamesToTheOverlay(t *testing.T) {
	overlayWorld := newTestEnclaveResolverWorld(t, WebFetchEnclaveModeAuto)
	overlayWorld.setAnswer(func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
	})
	loopback := netip.MustParseAddrPort("127.0.0.1:0")
	overlay, overlayAt := listenTestEnclaveResolver(t, overlayWorld.resolver, loopback.Addr())
	defer overlay.Close()

	world := newTestEnclaveResolverWorld(t, "")
	world.stateLock.Lock()
	world.private = &EnclaveResolverPrivate{Resolver: overlayAt, Zones: []string{"net.example", "80.100.in-addr.arpa"}}
	world.stateLock.Unlock()
	service, at := listenTestEnclaveResolver(t, world.resolver, loopback.Addr())
	want := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	for _, network := range []string{"udp", "tcp"} {
		message, addrs := askTestEnclaveResolver(t, network, at, "desk.net.example.")
		if message.RCode != dnsmessage.RCodeSuccess || !slices.Equal(addrs, want) {
			t.Fatalf("over %s a private name was answered %v %v", network, message.RCode, addrs)
		}
		if message, _ := askTestEnclaveResolver(t, network, at, "www.shop.example."); message.RCode != dnsmessage.RCodeRefused {
			t.Fatalf("over %s a public name was answered %v", network, message.RCode)
		}
	}
	if !slices.Equal(overlayWorld.looked(), []string{"desk.net.example", "desk.net.example"}) || len(world.looked()) != 0 {
		t.Fatalf("the overlay was asked %v, the public %v", overlayWorld.looked(), world.looked())
	}
	service.Close()
	awaitTestEnclaveResolver(t, service.Done, "a closed service still answers")

	// an asker that is not the container: its connection closes with no answer
	other, otherAt := listenTestEnclaveResolver(t, world.resolver, netip.MustParseAddr("192.0.2.77"))
	defer other.Close()
	connection, err := net.Dial("tcp", otherAt.String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(testEnclaveResolverTimeout))
	_ = writeEnclaveResolverTcp(connection, testEnclaveResolverQuestion(t, "desk.net.example.", dnsmessage.TypeA, 0))
	if answer, err := readEnclaveResolverTcp(connection, enclaveResolverTcpByteCount); err == nil {
		t.Fatalf("another asker was answered %x", answer)
	}
}

// Listens for client on a loopback port of its own. The system gives a port that is free for packets, which a listener of
// another program may still hold for connections: then another port is asked for, a few times over.
func listenTestEnclaveResolver(t *testing.T, resolver *EnclaveResolver, client netip.Addr) (*EnclaveResolverService, netip.AddrPort) {
	t.Helper()
	for left := 32; ; left -= 1 {
		packets, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		connections, err := net.Listen("tcp", packets.LocalAddr().String())
		if err == nil {
			return resolver.serve(packets, connections, client), netip.MustParseAddrPort(packets.LocalAddr().String())
		}
		packets.Close()
		if !errors.Is(err, syscall.EADDRINUSE) || left == 0 {
			t.Fatal(err)
		}
	}
}

// The answer at resolver to a question of name's address, over network.
func askTestEnclaveResolver(t *testing.T, network string, resolver netip.AddrPort, name string) (*dnsmessage.Message, []netip.Addr) {
	t.Helper()
	connection, err := net.Dial(network, resolver.String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(testEnclaveResolverTimeout))
	question := testEnclaveResolverQuestion(t, name, dnsmessage.TypeA, 0)
	if network == "tcp" {
		if err := writeEnclaveResolverTcp(connection, question); err != nil {
			t.Fatal(err)
		}
		answer, err := readEnclaveResolverTcp(connection, enclaveResolverTcpByteCount)
		if err != nil {
			t.Fatal(err)
		}
		return testEnclaveResolverAnswer(t, answer)
	}
	if _, err := connection.Write(question); err != nil {
		t.Fatal(err)
	}
	answer := make([]byte, 4096)
	count, err := connection.Read(answer)
	if err != nil {
		t.Fatal(err)
	}
	return testEnclaveResolverAnswer(t, answer[:count])
}
