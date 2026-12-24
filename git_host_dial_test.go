//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

// A way out that reaches a test host: what it was asked for, and how many windows are open.
type testGitHostWayOut struct {
	ServiceEgressDialSession
	server     *testGitHostServer
	resolveErr error
	dialErr    error
	addrs      []netip.Addr
	asked      []*ServiceEgressDialArgs
	dialed     []string
	openCount  int
}

func (self *testGitHostWayOut) Session(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	self.asked = append(self.asked, args)
	self.openCount += 1
	return self, nil
}

func (self *testGitHostWayOut) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if self.addrs != nil {
		return self.addrs, nil
	}
	return []netip.Addr{netip.MustParseAddr("192.0.2.7")}, self.resolveErr
}

func (self *testGitHostWayOut) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	self.dialed = append(self.dialed, netip.AddrPortFrom(addrs[0], port).String())
	if self.dialErr != nil {
		return nil, self.dialErr
	}
	return self.server.dial(ctx, host, int(port))
}

func (self *testGitHostWayOut) Close() error {
	self.openCount -= 1
	return nil
}

// A session leaves by the way the person chose, which ends with it. A way that fails, a name that leads into a private
// network and a port that isn't carried end it, and no other way is tried.
func TestGitHostDial(t *testing.T) {
	world := newTestGitHostWorld(t, "acme/app.git")
	refusal := func(code SidecarEgressCode) error {
		return sidecarServiceEgressError(sidecarEgressRefusal(code, nil, "refused"))
	}
	for _, vector := range []struct {
		name       string
		choiceErr  error
		resolveErr error
		dialErr    error
		want       error
	}{
		{name: "reached"},
		{name: "nothing may go out", choiceErr: errors.New("none"), want: ErrGitHostUnreachable},
		{name: "a private address", resolveErr: refusal(SidecarEgressCodeAddressRefused), want: ErrGitHostUnreachable},
		{name: "a port that isn't carried", dialErr: refusal(SidecarEgressCodePortRefused), want: ErrGitHostPort},
		{name: "an exit that doesn't answer", dialErr: refusal(SidecarEgressCodeTimeout), want: ErrGitHostUnreachable},
	} {
		way := &testGitHostWayOut{server: world.server, resolveErr: vector.resolveErr, dialErr: vector.dialErr}
		chosen := &ServiceEgressDialArgs{Egress: AclComputeEgressAuto}
		args := *world.args
		args.Address = "git@code.example:acme/app.git"
		args.Dial = (&gitHostEgress{dialer: way, choice: func() (*ServiceEgressDialArgs, error) { return chosen, vector.choiceErr }}).Dial
		session, err := gitHostOpen(context.Background(), &args)
		if err != vector.want {
			t.Errorf("%s: %v", vector.name, err)
		}
		if err == nil {
			if way.openCount != 1 || way.dialed[0] != "192.0.2.7:443" {
				t.Errorf("%s: %d windows, dialed %q", vector.name, way.openCount, way.dialed)
			}
			session.Close()
			session.Close()
		}
		if way.openCount != 0 || 1 < len(way.asked) || len(way.asked) == 1 && way.asked[0] != chosen {
			t.Errorf("%s: %d windows left, %d asked for", vector.name, way.openCount, len(way.asked))
		}
	}
}

// No answer to a host's name that names this device or its network is dialed, not even beside a good one, whatever the
// way out says of it.
func TestGitHostDialAddresses(t *testing.T) {
	world := newTestGitHostWorld(t, "acme/app.git")
	for _, text := range []string{
		"127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1", "0.0.0.0", "::", "169.254.169.254", "fe80::1", "::ffff:169.254.169.254",
		"10.0.0.1", "172.16.0.1", "192.168.1.1", "fd00::1", "100.64.0.1", "224.0.0.1", "ff02::1",
	} {
		for _, beside := range [][]netip.Addr{{}, {netip.MustParseAddr("192.0.2.7")}} {
			way := &testGitHostWayOut{server: world.server, addrs: append(beside, netip.MustParseAddr(text))}
			egress := &gitHostEgress{dialer: way, choice: func() (*ServiceEgressDialArgs, error) {
				return &ServiceEgressDialArgs{Egress: AclComputeEgressAuto}, nil
			}}
			if _, err := egress.Dial(t.Context(), "code.example", 443); !errors.Is(err, ErrGitHostUnreachable) || len(way.dialed) != 0 || way.openCount != 0 {
				t.Errorf("%s: %v, dialed %q, %d windows left", text, err, way.dialed, way.openCount)
			}
		}
	}
	way := &testGitHostWayOut{server: world.server, addrs: []netip.Addr{}}
	egress := &gitHostEgress{dialer: way, choice: func() (*ServiceEgressDialArgs, error) { return &ServiceEgressDialArgs{}, nil }}
	if _, err := egress.Dial(t.Context(), "code.example", 443); !errors.Is(err, ErrGitHostUnreachable) || way.openCount != 0 {
		t.Errorf("no address: %v", err)
	}
}
