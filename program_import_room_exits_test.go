//go:build !ios_extension && !sidecar_http && !js

// How a setup's lookups and connections leave through the enclave's own exits (§43.9): over an egress that holds few
// sessions and has the next wait for one.

package sidecar_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/urnetwork/sidecar"
)

// The host an approved setup reaches, and where it stands.
const testImportExitsHost = "registry.example"

var testImportExitsAddr = netip.MustParseAddr("192.0.2.80")

// The exits of an egress that holds two sessions at most, to a host that serves each connection with serve.
func newTestImportExits(t *testing.T, serve func(conn net.Conn)) (*testEgressWorld, *sidecar.SidecarEgress, *sidecar.ProgramImportExits) {
	t.Helper()
	world := newTestEgressWorld(t)
	world.doh.answer(testImportExitsHost, testImportExitsAddr)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				serve(conn)
			}()
		}
	}()
	world.publicDial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
	}
	egress := world.egress(func(settings *sidecar.FetchSettings) { settings.EgressWindowMaxCount = 2 }, nil)
	return world, egress, sidecar.NewProgramImportExitsForTest(egress)
}

// Holds every session the egress has room for, which fails where something still holds one. The answer gives one back.
func holdTestImportExits(t *testing.T, egress *sidecar.SidecarEgress) func() {
	t.Helper()
	sessions := []*sidecar.SidecarEgressSession{}
	for range egress.Settings().EgressWindowMaxCount {
		session, err := egress.Session(t.Context(), &sidecar.SidecarEgressSessionArgs{Egress: sidecar.AclComputeEgressAuto})
		if err != nil {
			t.Fatalf("a session of the egress is still held: %v", err)
		}
		t.Cleanup(func() { session.Close() })
		sessions = append(sessions, session)
	}
	return func() { sessions[0].Close() }
}

// What a client of the test's host sends and is sent.
func tradeTestImportExits(conn net.Conn) error {
	if _, err := conn.Write([]byte("hello")); err != nil {
		return err
	}
	body, err := io.ReadAll(conn)
	if err == nil && string(body) != "package bytes" {
		err = fmt.Errorf("it carried %q", body)
	}
	return err
}

// The other side of tradeTestImportExits.
func serveTestImportExits(conn net.Conn) {
	var hello [5]byte
	if _, err := io.ReadFull(conn, hello[:]); err == nil {
		conn.Write([]byte("package bytes"))
	}
}

// A package manager opens many more connections at once than the enclave's egress holds sessions. Each carries its bytes,
// the log calls no approved host refused, and no session outlives them.
func TestProgramImportGateSharesItsSessions(t *testing.T) {
	const connections = 6
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var arrived atomic.Int64
	all := make(chan struct{})
	_, egress, exits := newTestImportExits(t, func(conn net.Conn) {
		// none is served before every one is there
		if arrived.Add(1) == connections {
			close(all)
		}
		select {
		case <-all:
			serveTestImportExits(conn)
		case <-ctx.Done():
		}
	})
	gate := sidecar.NewImportGateForTest(t, exits, testImportExitsHost)
	code, addresses := gate.Ask(t, testImportExitsHost)
	if code != dnsmessage.RCodeSuccess || len(addresses) != 1 {
		t.Fatal(code, addresses)
	}
	results := make(chan error, connections)
	for range connections {
		go func() {
			results <- func() error {
				conn, err := gate.Connect(addresses[0])
				if err != nil {
					return err
				}
				defer conn.Close()
				return tradeTestImportExits(conn)
			}()
		}()
	}
	for range connections {
		if err := <-results; err != nil {
			t.Errorf("a connection beside others: %v", err)
			cancel()
		}
	}
	if usage := gate.End(); !slices.Equal(usage, []sidecar.ProgramImportUsage{{Host: testImportExitsHost, Bytes: connections * 18}}) {
		t.Errorf("the setup's log is %+v", usage)
	}
	holdTestImportExits(t, egress)
}

// A program that ends its sending once it has asked gets the answer of a host that waits for that end, through the
// enclave's own egress, and its connection leaves no session held.
func TestProgramImportGatePassesAHalfCloseOn(t *testing.T) {
	_, egress, exits := newTestImportExits(t, func(conn net.Conn) {
		if asked, err := io.ReadAll(conn); err == nil && string(asked) == "hello" {
			conn.Write([]byte("package bytes"))
		}
	})
	gate := sidecar.NewImportGateForTest(t, exits, testImportExitsHost)
	code, addresses := gate.Ask(t, testImportExitsHost)
	if code != dnsmessage.RCodeSuccess || len(addresses) != 1 {
		t.Fatal(code, addresses)
	}
	conn, err := gate.Connect(addresses[0])
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if body, err := io.ReadAll(conn); err != nil || string(body) != "package bytes" {
		t.Errorf("the answer to a program that only asked was %q, %v", body, err)
	}
	if usage := gate.End(); !slices.Equal(usage, []sidecar.ProgramImportUsage{{Host: testImportExitsHost, Bytes: 18}}) {
		t.Errorf("the setup's log is %+v", usage)
	}
	holdTestImportExits(t, egress)
}

// A lookup the egress has no session for says nothing of its name: the resolver failed, the log calls no host refused,
// and the next question is answered. A name with no address does not exist, as before.
func TestProgramImportGateLookupWithoutSession(t *testing.T) {
	_, egress, exits := newTestImportExits(t, serveTestImportExits)
	gate := sidecar.NewImportGateForTest(t, exits, testImportExitsHost, "missing.example")
	release := holdTestImportExits(t, egress)
	if code, addresses := gate.Ask(t, testImportExitsHost); code != dnsmessage.RCodeServerFailure || len(addresses) != 0 {
		t.Errorf("a lookup with no session was answered %v %v", code, addresses)
	}
	release()
	if code, addresses := gate.Ask(t, testImportExitsHost); code != dnsmessage.RCodeSuccess || len(addresses) != 1 {
		t.Errorf("the next lookup was answered %v %v", code, addresses)
	}
	if code, addresses := gate.Ask(t, "missing.example"); code != dnsmessage.RCodeNameError || len(addresses) != 0 {
		t.Errorf("a name with no address was answered %v %v", code, addresses)
	}
	if usage := gate.End(); !slices.Equal(usage, []sidecar.ProgramImportUsage{{Host: "missing.example", Denied: true}}) {
		t.Errorf("the setup's log is %+v", usage)
	}
}

// What a connection could not reach through one exit, the next tries through another, and what still uses the first
// goes on. Where no session is left for another exit the first serves on.
func TestProgramImportExitsLeaveAFailedExit(t *testing.T) {
	world, egress, exits := newTestImportExits(t, serveTestImportExits)
	first, second := world.links.exits[0], sidecar.NewId()
	world.links.exits = append(world.links.exits, second)
	reach := world.publicDial
	var refuses atomic.Bool
	world.publicDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if refuses.Load() {
			return nil, errors.New("planted: the host is out of reach")
		}
		return reach(ctx, network, address)
	}
	dial := func() (net.Conn, error) {
		return exits.DialPublic(t.Context(), testImportExitsHost, []netip.Addr{testImportExitsAddr})
	}
	mustDial := func(what string, exit sidecar.Id) net.Conn {
		t.Helper()
		conn, err := dial()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		dials := world.exitDials()
		if last := dials[len(dials)-1]; !strings.HasPrefix(last, exit.String()+" ") {
			t.Fatalf("%s left by %s, want %s", what, last, exit)
		}
		return conn
	}
	fail := func() {
		t.Helper()
		refuses.Store(true)
		defer refuses.Store(false)
		if conn, err := dial(); err == nil {
			conn.Close()
			t.Fatal("a host out of reach was dialed")
		}
	}
	conns := []net.Conn{mustDial("the first connection", first), mustDial("one beside it", first)}
	fail()
	conns = append(conns, mustDial("the one after a failure", second), mustDial("the next", second))
	// both sessions are held, so no third exit is tried
	fail()
	conns = append(conns, mustDial("one with no session left", second))
	for at, conn := range conns {
		if err := tradeTestImportExits(conn); err != nil {
			t.Errorf("connection %d: %v", at, err)
		}
		conn.Close()
		conn.Close()
	}
	holdTestImportExits(t, egress)
}
