//go:build !ios_extension && !sidecar_http && !js && !windows

package sidecar

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// A device's own connection that reaches a test host.
type testGitHostOwnWay struct {
	testGitHostWayOut
	owned []string
}

func (self *testGitHostOwnWay) Session(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	if _, err := self.testGitHostWayOut.Session(ctx, args); err != nil {
		return nil, err
	}
	return self, nil
}

func (self *testGitHostOwnWay) dialGitHost(ctx context.Context, port uint16, addrs []netip.Addr) (net.Conn, error) {
	self.owned = append(self.owned, netip.AddrPortFrom(addrs[0], port).String())
	if self.dialErr != nil {
		return nil, self.dialErr
	}
	return self.server.dial(ctx, "own", int(port))
}

// A person's own server on port 22 in world, as the ways out see it: the ordinary one carries no such port.
func testGitHostOwnServer(world *testGitHostWorld, egress AclComputeEgress) (ordinary *testGitHostWayOut, own *testGitHostOwnWay, row *GitHostConfirmed, route *ServiceEgressDialArgs) {
	world.authority.access.Repositories[0].Address = GitHostAddress{User: "git", Host: "git.own.example", Path: "/srv/app.git"}
	row = &GitHostConfirmed{HostName: "git.own.example", Pins: []GitHostKeyPin{testGitHostPin(world.server.hostKey.PublicKey())}}
	world.authority.access.Hosts = []*GitHostConfirmed{row}
	ordinary = &testGitHostWayOut{server: world.server, dialErr: sidecarServiceEgressError(sidecarEgressRefusal(SidecarEgressCodePortRefused, nil, "refused"))}
	own = &testGitHostOwnWay{testGitHostWayOut: testGitHostWayOut{server: world.server}}
	route = &ServiceEgressDialArgs{Egress: egress}
	ways := &gitHostEgress{dialer: ordinary, own: own, choice: func() (*ServiceEgressDialArgs, error) { return route, nil }}
	world.args.Dial, world.args.DialOwn = ways.Dial, ways.DialOwn
	return ordinary, own, row, route
}

const testGitHostOwnAddress = "git@git.own.example:/srv/app.git"

// Port 22 is reached over the device's own connection once the person's row of that host says so, and in no other way:
// not because the ordinary one failed, nor by a word given for another port or host, nor once the row is gone.
func TestGitHostOwnConnection(t *testing.T) {
	world := newTestGitHostWorld(t, "srv/app.git")
	ordinary, own, row, _ := testGitHostOwnServer(world, AclComputeEgressAuto)
	if session, err := world.open(testGitHostOwnAddress); session != nil || !errors.Is(err, ErrGitHostPort) || len(own.asked) != 0 {
		t.Fatalf("before the person said so: %v, %d own windows", err, len(own.asked))
	}
	row.OwnConnection = true
	session, err := world.open(testGitHostOwnAddress)
	if err != nil {
		t.Fatal(err)
	}
	if len(ordinary.asked) != 1 || !slices.Equal(own.owned, []string{"192.0.2.7:22"}) || len(own.dialed) != 0 || own.asked[0].Egress != AclComputeEgressDirect || own.openCount != 1 {
		t.Errorf("%d ordinary windows, dialed %q and %q for %+v", len(ordinary.asked), own.owned, own.dialed, own.asked[0])
	}
	session.Close()
	if own.openCount != 0 {
		t.Errorf("%d own windows left", own.openCount)
	}

	// their word for one port is none for another; what the first host sent makes the run ask about any other
	world.run.tainted = false
	world.authority.access.Repositories[0].Address.Port = 222
	world.authority.access.Hosts = append(world.authority.access.Hosts, &GitHostConfirmed{HostName: "git.own.example:222", Pins: row.Pins})
	if session, err := world.open("ssh://git@git.own.example:222/srv/app.git"); session != nil || !errors.Is(err, ErrGitHostPort) || len(own.owned) != 1 {
		t.Errorf("another port: %v, dialed %q", err, own.owned)
	}
	world.authority.access.Repositories[0].Address.Port = 0

	// a cloud computer is another machine than the one the page spoke of
	world.args.CloudComputer, world.authority.access.Repositories[0].CloudComputers = true, true
	if session, err := world.open(testGitHostOwnAddress); session != nil || !errors.Is(err, ErrGitHostPort) || len(own.owned) != 1 {
		t.Errorf("a cloud computer: %v, dialed %q", err, own.owned)
	}
	world.args.CloudComputer = false

	// an own connection that fails is not followed by the ordinary way
	own.dialErr = sidecarServiceEgressError(sidecarEgressRefusal(SidecarEgressCodeUnreachable, nil, "planted"))
	asked := len(ordinary.asked)
	if session, err := world.open(testGitHostOwnAddress); session != nil || !errors.Is(err, ErrGitHostUnreachable) || len(ordinary.asked) != asked {
		t.Errorf("a host that doesn't answer: %v, %d more ordinary windows", err, len(ordinary.asked)-asked)
	}
	own.dialErr = nil

	// the word goes with the host
	world.authority.access.Hosts = nil
	if session, err := world.open(testGitHostOwnAddress); session != nil || !errors.Is(err, ErrGitHostPort) || len(own.owned) != 2 {
		t.Errorf("a host taken off the list: %v, dialed %q", err, own.owned)
	}
}

// A browser has no own connection, whatever another device of the person's was allowed: such a port is refused by a name
// that asks nobody to allow it, and every other port is reached as ever.
func TestGitHostOwnConnectionNever(t *testing.T) {
	world := newTestGitHostWorld(t, "srv/app.git")
	ordinary, own, row, route := testGitHostOwnServer(world, AclComputeEgressAuto)
	ways := &gitHostEgress{dialer: ordinary, own: own, choice: func() (*ServiceEgressDialArgs, error) { return route, nil }, ownNever: true}
	world.args.Dial, world.args.DialOwn = ways.Dial, ways.DialOwn
	for _, row.OwnConnection = range []bool{false, true} {
		if session, err := world.open(testGitHostOwnAddress); session != nil || !errors.Is(err, ErrGitHostOwnNever) || len(own.asked) != 0 {
			t.Errorf("allowed %v: %v, %d own windows", row.OwnConnection, err, len(own.asked))
		}
		address := &GitHostAddress{User: "git", Host: "git.own.example", Path: "/srv/app.git"}
		if _, err := probeGitHostKey(t.Context(), ways.Dial, address, DefaultGitHostSettings()); !errors.Is(err, ErrGitHostOwnNever) {
			t.Errorf("a look at its key: %v", err)
		}
	}
	if err := ways.OwnAllowed(); !errors.Is(err, ErrGitHostOwnNever) {
		t.Errorf("its yes: %v", err)
	}
	ordinary.dialErr = nil
	conn, err := ways.Dial(t.Context(), "git.own.example", 443)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

// A team whose policy sends git through its exit has no own connection, and a policy that doesn't read has none either:
// both as they stand at the dial, whatever the row says.
func TestGitHostOwnConnectionOfATeam(t *testing.T) {
	world := newTestGitHostWorld(t, "srv/app.git")
	_, own, row, route := testGitHostOwnServer(world, AclComputeEgressDirect)
	row.OwnConnection = true
	session, err := world.open(testGitHostOwnAddress)
	if err != nil {
		t.Fatal(err)
	}
	session.Close()
	route.Egress, route.Exit = AclComputeEgressExits, "tag:exit"
	if session, err := world.open(testGitHostOwnAddress); session != nil || !errors.Is(err, ErrGitHostOwnOff) || len(own.asked) != 1 {
		t.Errorf("a team with its own exit: %v, %d own windows", err, len(own.asked))
	}
	route.Egress = "another"
	if session, err := world.open(testGitHostOwnAddress); session != nil || !errors.Is(err, ErrGitHostOwnOff) || len(own.asked) != 1 {
		t.Errorf("a way out this build doesn't know: %v, %d own windows", err, len(own.asked))
	}
	unread := &gitHostEgress{own: own, choice: func() (*ServiceEgressDialArgs, error) { return nil, ErrComputePolicyUnread }}
	if _, err := unread.DialOwn(t.Context(), "git.own.example", 22); !errors.Is(err, ErrComputePolicyUnread) || len(own.asked) != 1 {
		t.Errorf("a policy that isn't read: %v, %d own windows", err, len(own.asked))
	}
}

// The own connection takes no port the ways out carry, no answer that leads into this device or its network, and no
// session that isn't the device's own.
func TestGitHostOwnConnectionRefuses(t *testing.T) {
	world := newTestGitHostWorld(t, "srv/app.git")
	choice := func() (*ServiceEgressDialArgs, error) {
		return &ServiceEgressDialArgs{Egress: AclComputeEgressAuto}, nil
	}
	for _, port := range []int{80, 443, 2222, 65536, -1} {
		own := &testGitHostOwnWay{testGitHostWayOut: testGitHostWayOut{server: world.server}}
		if _, err := (&gitHostEgress{own: own, choice: choice}).DialOwn(t.Context(), "git.own.example", port); !errors.Is(err, ErrGitHostPort) || len(own.asked) != 0 {
			t.Errorf("port %d: %v, %d own windows", port, err, len(own.asked))
		}
	}
	for _, text := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "169.254.169.254", "fe80::1", "10.0.0.1", "192.168.1.1", "fd00::1", "100.64.0.1", "0.0.0.0"} {
		for _, beside := range [][]netip.Addr{{}, {netip.MustParseAddr("192.0.2.7")}} {
			own := &testGitHostOwnWay{testGitHostWayOut: testGitHostWayOut{server: world.server, addrs: append(beside, netip.MustParseAddr(text))}}
			if _, err := (&gitHostEgress{own: own, choice: choice}).DialOwn(t.Context(), "git.own.example", 22); !errors.Is(err, ErrGitHostUnreachable) || len(own.owned) != 0 || own.openCount != 0 {
				t.Errorf("%s: %v, dialed %q, %d windows left", text, err, own.owned, own.openCount)
			}
		}
	}
	other := &testGitHostWayOut{server: world.server}
	if _, err := (&gitHostEgress{own: other, choice: choice}).DialOwn(t.Context(), "git.own.example", 22); !errors.Is(err, ErrGitHostUnreachable) || len(other.dialed) != 0 || other.openCount != 0 {
		t.Errorf("another way's window: %v, dialed %q", err, other.dialed)
	}
	if _, err := (&gitHostEgress{choice: choice}).DialOwn(t.Context(), "git.own.example", 22); !errors.Is(err, ErrGitHostPort) {
		t.Errorf("a device without one: %v", err)
	}
}

// The device's own connection itself: a git host's port is dialed pinned, a private address on it is not, and every
// other caller of the same window is held to the ways out's ports as before.
func TestServiceEgressDirectGitHost(t *testing.T) {
	dialed := []string{}
	near, far := net.Pipe()
	defer far.Close()
	direct, err := NewServiceEgressDirect(&ServiceEgressDirectArgs{Ctx: t.Context(), Network: testEgressNoNetwork{},
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			dialed = append(dialed, network+" "+address)
			return near, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	session, err := direct.Session(t.Context(), &ServiceEgressDialArgs{Egress: AclComputeEgressDirect})
	if err != nil {
		t.Fatal(err)
	}
	own, is := session.(gitHostOwnSession)
	if !is {
		t.Fatal("the direct route has no dial for a git host")
	}
	public := []netip.Addr{netip.MustParseAddr("192.0.2.9")}
	if _, err := session.DialPinned(t.Context(), "git.own.example", 22, public); SidecarEgressCodeOf(err) != SidecarEgressCodePortRefused || len(dialed) != 0 {
		t.Errorf("another caller: %v, dialed %q", err, dialed)
	}
	for _, text := range []string{"127.0.0.1", "169.254.1.1", "192.168.1.1"} {
		if _, err := own.dialGitHost(t.Context(), 22, append(slices.Clone(public), netip.MustParseAddr(text))); !errors.Is(err, ErrServiceEgressAddressRefused) || len(dialed) != 0 {
			t.Errorf("%s: %v, dialed %q", text, err, dialed)
		}
	}
	if conn, err := own.dialGitHost(t.Context(), 22, public); err != nil || conn != near || !slices.Equal(dialed, []string{"tcp 192.0.2.9:22"}) {
		t.Errorf("%v, dialed %q", err, dialed)
	}
	session.Close()
	if _, err := own.dialGitHost(t.Context(), 22, public); !errors.Is(err, ErrServiceEgressUnavailable) || len(dialed) != 1 {
		t.Errorf("after the end: %v, dialed %q", err, dialed)
	}
}

// No code but the git host's own files names the dial that takes any port.
func TestGitHostOwnConnectionCallers(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil || len(names) == 0 {
		t.Skip("no source beside the test")
	}
	naming, holders := regexp.MustCompile(`\b(dialGitHost|DialOwn|dialOwn)\b`), []string{}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		source, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if naming.Match(source) {
			holders = append(holders, name)
		}
	}
	if want := []string{"git_host_dial.go", "git_host_open.go", "git_host_own.go", "git_host_setup.go", "git_host_source.go", "oauth_egress_direct.go"}; !slices.Equal(holders, want) {
		t.Errorf("%q name it, not %q", holders, want)
	}
}

// The person's word for a host is kept with its row for all their devices, taken only for a port that needs it, taken
// back by confirming the host without it, and gone with the row.
func TestGitHostSetupOwnConnection(t *testing.T) {
	_, _, phone, laptop := newTestGitHostSetup(t)
	address, pin := &GitHostAddress{User: "git", Host: "git.own.example", Path: "/srv/app"}, testGitHostPin(newTestGitHostKey(t).PublicKey())
	stands := func(device *testGitHostSetupDevice) bool {
		t.Helper()
		access, err := device.setup.Access(t.Context(), address)
		if err != nil {
			t.Fatal(err)
		}
		return access.ownConnection(address.HostName())
	}
	if err := phone.setup.ConfirmHost(t.Context(), true, address, pin, true); err != nil {
		t.Fatal(err)
	}
	if !stands(phone) || !stands(laptop) {
		t.Error("the person's word isn't kept for both devices")
	}
	// they are asked for a repository there only while the team leaves them that connection
	phone.makeKey(t, "")
	var teamErr error
	phone.setup.ownAllowed = func() error { return teamErr }
	if err := phone.setup.Ready(t.Context(), address); err != nil {
		t.Errorf("a host with the person's word: %v", err)
	}
	teamErr = ErrGitHostOwnOff
	if err := phone.setup.Ready(t.Context(), address); !errors.Is(err, ErrGitHostOwnOff) {
		t.Errorf("a team with its own exit: %v", err)
	}
	teamErr = nil
	carried := &GitHostAddress{User: "git", Host: "git.own.example", Port: 2222, Path: "/srv/app"}
	if err := phone.setup.ConfirmHost(t.Context(), true, carried, pin, true); !errors.Is(err, ErrGitHostOwnUnneeded) {
		t.Errorf("a port the ways out carry: %v", err)
	}
	if err := laptop.setup.ConfirmHost(t.Context(), true, address, pin, false); err != nil || stands(phone) {
		t.Errorf("taken back on the other device: %v", err)
	}
	if err := phone.setup.Ready(t.Context(), address); !errors.Is(err, ErrGitHostPort) {
		t.Errorf("without the person's word: %v", err)
	}
	if err := phone.setup.ConfirmHost(t.Context(), true, address, pin, true); err != nil || !stands(laptop) {
		t.Errorf("given again: %v", err)
	}
	if err := laptop.setup.RemoveHost(t.Context(), true, address.HostName()); err != nil || stands(phone) {
		t.Errorf("a removed host: %v", err)
	}
}
