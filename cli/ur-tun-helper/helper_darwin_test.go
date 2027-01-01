// The helper over a real socket and a kernel that only writes down what it is asked, in folders of the test's own. No
// test needs root, and none changes the computer.

package main

import (
	"bytes"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	routing "golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar/tunhelper"
)

const testTunnelIndex = 90

func TestMain(m *testing.M) {
	log.SetOutput(io.Discard)
	os.Exit(m.Run())
}

// A kernel with a table of its own, which refuses what xnu does (route.c's ifa_ifwithroute_common_locked): a route into
// the tunnel while that has no address of the route's family. asked is each change in order, "+" on and "-" off.
type testKernel struct {
	held      []heldRoute
	addresses []netip.Addr
	asked     []string
	// what it refuses to put on or take off, nil for nothing
	refuse func(route route, on bool) bool
	// why its table doesn't read, nil where it does
	unreadable error
	// the end of the tunnel's pipe the test keeps
	packets *os.File
}

func (self *testKernel) open() (*os.File, string, int, error) {
	device, packets, err := os.Pipe()
	self.packets = packets
	return device, "utun9", testTunnelIndex, err
}

// The interface by which a program reaches address, or a socket that is bound to the interface bound where that isn't 0,
// or the error that it hears, for which IPv6 has another than IPv4 (in6_src.c's selectroute). This is xnu's own way (route.c's rt_lookup_common), whose code gave the same for
// each of this file's addresses, run as a program over the same tables. A bound socket takes the best route of all if that
// leaves by its interface, else the best one of its interface's own, which none of these tables has, else the default
// route by its interface. For that one xnu looks up 0.0.0.0 or ::, and takes the best route it meets.
func (self *testKernel) way(address netip.Addr, bound int) (int, error) {
	best := func(address netip.Addr) int {
		best := heldRoute{}
		for _, held := range self.held {
			if held.usable() && held.To.Contains(address) && (best.Index == 0 || best.To.Bits() < held.To.Bits()) {
				best = held
			}
		}
		return best.Index
	}
	way := best(address)
	if 0 < way && (bound == 0 || way == bound) {
		return way, nil
	}
	unspecified, none := netip.IPv6Unspecified(), unix.EHOSTUNREACH
	if address.Is4() {
		unspecified, none = netip.IPv4Unspecified(), unix.ENETUNREACH
	}
	if 0 < bound && best(unspecified) == bound {
		return bound, nil
	}
	return 0, none
}

func (self *testKernel) address(name string, address netip.Addr, on bool) error {
	at := slices.Index(self.addresses, address)
	switch {
	case on:
		self.addresses = append(self.addresses, address)
	case at < 0:
		return unix.EADDRNOTAVAIL
	default:
		self.addresses = slices.Delete(self.addresses, at, at+1)
	}
	return nil
}

func (self *testKernel) route(route route, on bool) error {
	sign := map[bool]string{true: "+", false: "-"}[on]
	self.asked = append(self.asked, sign+route.To.String())
	if self.refuse != nil && self.refuse(route, on) {
		return unix.EPERM
	}
	at := slices.IndexFunc(self.held, func(held heldRoute) bool { return held.To == route.To && held.usable() })
	if on {
		lean := slices.IndexFunc(self.addresses, func(address netip.Addr) bool { return address.Is4() == route.To.Addr().Is4() })
		if route.Index == testTunnelIndex && lean < 0 {
			return unix.ENETUNREACH
		}
		if 0 <= at {
			return unix.EEXIST
		}
		// programs use the address that its interface has now, whatever that has later
		from := netip.Addr{}
		if route.Index == testTunnelIndex {
			from = self.addresses[lean]
		} else if way := slices.IndexFunc(self.held, func(held heldRoute) bool { return held.Index == route.Index }); 0 <= way {
			from = self.held[way].from
		}
		route.From = netip.Addr{}
		self.held = append(self.held, heldRoute{route: route, from: from, flags: unix.RTF_UP | unix.RTF_STATIC})
		return nil
	}
	if at < 0 || !self.held[at].is(route) {
		return unix.ESRCH
	}
	self.held = slices.Delete(self.held, at, at+1)
	return nil
}

func (self *testKernel) lean(route route, address netip.Addr) error {
	at := slices.IndexFunc(self.held, func(held heldRoute) bool { return held.is(route) })
	if at < 0 {
		return unix.ESRCH
	}
	self.held[at].from = address
	return nil
}

// The routes into the tunnel for which programs would use an address that it no longer has.
func (self *testKernel) stale() []route {
	stale := []route{}
	for _, held := range self.held {
		if held.Index == testTunnelIndex && !slices.Contains(self.addresses, held.from) {
			stale = append(stale, held.route)
		}
	}
	return stale
}

func (self *testKernel) table() ([]heldRoute, error) {
	return slices.Clone(self.held), self.unreadable
}

// Interfaces 4 and 5 are networks', and the others tunnels.
func (self *testKernel) links() ([]int, []int, error) {
	tunnels := []int{testTunnelIndex}
	for _, held := range self.held {
		if held.Index != 4 && held.Index != 5 && !slices.Contains(tunnels, held.Index) {
			tunnels = append(tunnels, held.Index)
		}
	}
	return []int{4, 5}, tunnels, nil
}

func (self *testKernel) has(to string) bool {
	return slices.ContainsFunc(self.held, func(held heldRoute) bool { return held.To == netip.MustParsePrefix(to) })
}

// A computer on a network of its own: a default route by 192.0.2.1 on interface 4, and that link.
func newTestKernel(more ...heldRoute) *testKernel {
	return &testKernel{held: append([]heldRoute{
		testHeld("0.0.0.0/0", "192.0.2.1", 4, 0), testHeld("192.0.2.0/24", "", 4, 0),
	}, more...)}
}

func testHeld(to string, gateway string, index int, flags int) heldRoute {
	held := heldRoute{route: route{To: netip.MustParsePrefix(to), Index: index}, flags: unix.RTF_UP | flags}
	if gateway != "" {
		held.Gateway = netip.MustParseAddr(gateway)
	}
	return held
}

func newTestHelper(t *testing.T, kernel *testKernel) *helper {
	// the test is no ur that we signed
	return &helper{
		uid: uint32(os.Getuid()), ownBuild: true, root: uint32(os.Getuid()), kernel: kernel,
		runDirectory: t.TempDir(), namesDirectory: t.TempDir(),
	}
}

// ur's end of a helper's connection, and what serve ended with.
type testCaller struct {
	t     *testing.T
	conn  *testSocket
	ended chan error
}

func callTestHelper(t *testing.T, helper *helper) *testCaller {
	t.Helper()
	directory, err := os.MkdirTemp("/tmp", "ur-th")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(directory, "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	client, server := testSockets(conn, accepted)
	caller := &testCaller{t: t, conn: client, ended: make(chan error, 1)}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		defer accepted.Close()
		caller.ended <- helper.serve(server)
	}()
	t.Cleanup(func() { client.Close(); <-stopped })
	return caller
}

func (self *testCaller) send(message any) {
	self.t.Helper()
	wire, err := tunhelper.Encode(message)
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := self.conn.Write(wire); err != nil {
		self.t.Fatal(err)
	}
}

// Opens a tunnel, and answers the descriptor that came with it.
func (self *testCaller) open() *os.File {
	self.t.Helper()
	self.send(&tunhelper.Hello{Protocol: tunhelper.Protocol, Open: true})
	header, rights := make([]byte, 4), make([]byte, unix.CmsgSpace(4))
	_, rightsByteCount, _, _, err := self.conn.ReadMsgUnix(header, rights)
	if err != nil {
		self.t.Fatal(err)
	}
	welcome := &tunhelper.Welcome{}
	if err := tunhelper.Read(io.MultiReader(bytes.NewReader(header), self.conn), welcome); err != nil {
		self.t.Fatal(err)
	}
	if welcome.Device != "utun9" || welcome.Protocol != tunhelper.Protocol || welcome.Build != tunhelper.Build {
		self.t.Fatalf("welcome %+v", welcome)
	}
	messages, err := unix.ParseSocketControlMessage(rights[:rightsByteCount])
	if err != nil || len(messages) != 1 {
		self.t.Fatalf("%d messages beside the welcome, %v", len(messages), err)
	}
	fds, err := unix.ParseUnixRights(&messages[0])
	if err != nil || len(fds) != 1 {
		self.t.Fatalf("%d descriptors, %v", len(fds), err)
	}
	return os.NewFile(uintptr(fds[0]), "tunnel")
}

func (self *testCaller) set(wanted *tunhelper.Set) *tunhelper.Done {
	self.t.Helper()
	self.send(wanted)
	done := &tunhelper.Done{}
	if err := tunhelper.Read(self.conn, done); err != nil {
		self.t.Fatal(err)
	}
	return done
}

func (self *testCaller) end() error {
	self.t.Helper()
	self.conn.Close()
	return self.wait()
}

func (self *testCaller) wait() error {
	self.t.Helper()
	select {
	case err := <-self.ended:
		return err
	case <-time.After(30 * time.Second):
		self.t.Fatal("the helper goes on")
		return nil
	}
}

// An address of the tunnel's own for IPv6, as ur gives it one whenever default traffic is wanted.
var testOwnIpv6 = netip.MustParseAddr("fd12:3456:789a::1")

func testSet() *tunhelper.Set {
	return &tunhelper.Set{
		Addresses: []netip.Addr{netip.MustParseAddr("100.72.3.7"), testOwnIpv6},
		Routes:    []netip.Prefix{netip.MustParsePrefix("100.72.0.0/16")},
		Zones:     []string{"plum.ur.network", "72.100.in-addr.arpa"},
		Resolver:  netip.MustParseAddr("100.72.0.53"),
	}
}

// Nothing of ours is on: the table is as it was, and no file is left.
func requireNothingLeft(t *testing.T, helper *helper, before []heldRoute) {
	t.Helper()
	kernel := helper.kernel.(*testKernel)
	if !slices.Equal(kernel.held, before) || 0 < len(kernel.addresses) {
		t.Fatalf("left on: %v %v", kernel.held, kernel.addresses)
	}
	for _, directory := range []string{helper.runDirectory, helper.namesDirectory} {
		if entries, err := os.ReadDir(directory); err != nil || 0 < len(entries) {
			t.Fatalf("left in %s: %v %v", directory, entries, err)
		}
	}
}

func TestTunnelFromOpenToEnd(t *testing.T) {
	kernel := newTestKernel()
	before := slices.Clone(kernel.held)
	helper := newTestHelper(t, kernel)
	caller := callTestHelper(t, helper)
	device := caller.open()
	defer device.Close()

	done := caller.set(testSet())
	if !reflect.DeepEqual(done, &tunhelper.Done{Names: true}) {
		t.Fatalf("done %+v", done)
	}
	if !kernel.has("100.72.0.0/16") || !slices.Equal(kernel.addresses, testSet().Addresses) {
		t.Fatalf("on: %v %v", kernel.held, kernel.addresses)
	}
	name, err := os.ReadFile(filepath.Join(helper.namesDirectory, "plum.ur.network"))
	if err != nil || !strings.HasSuffix(string(name), "\nnameserver 100.72.0.53\n") || !strings.HasPrefix(string(name), "# ur tun ") {
		t.Fatalf("%q %v", name, err)
	}

	// the descriptor is the tunnel's: what goes in comes out of it, and it is the only one, so its close is seen
	if _, err := kernel.packets.Write([]byte("packet")); err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, 16)
	if count, err := device.Read(packet); err != nil || string(packet[:count]) != "packet" {
		t.Fatalf("%q %v", packet[:count], err)
	}
	device.Close()
	if _, err := kernel.packets.Write([]byte("packet")); !errors.Is(err, unix.EPIPE) {
		t.Fatalf("the helper kept a descriptor: %v", err)
	}

	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
	requireNothingLeft(t, helper, before)
}

func TestHelloAloneOpensNothing(t *testing.T) {
	helper := newTestHelper(t, newTestKernel())
	caller := callTestHelper(t, helper)
	// a later ur says a later protocol, and is told this one's
	caller.send(&tunhelper.Hello{Protocol: tunhelper.Protocol + 6})
	welcome := &tunhelper.Welcome{}
	if err := tunhelper.Read(caller.conn, welcome); err != nil {
		t.Fatal(err)
	}
	if *welcome != (tunhelper.Welcome{Protocol: tunhelper.Protocol, Build: tunhelper.Build}) {
		t.Fatalf("welcome %+v", welcome)
	}
	if err := caller.wait(); err != nil {
		t.Fatal(err)
	}
	if helper.kernel.(*testKernel).packets != nil {
		t.Fatal("a tunnel was opened")
	}
}

func TestAnotherAccountIsNotHeard(t *testing.T) {
	helper := newTestHelper(t, newTestKernel())
	helper.uid += 1
	caller := callTestHelper(t, helper)
	if err := caller.wait(); err == nil || !strings.Contains(err.Error(), "another account") {
		t.Fatalf("ended with %v", err)
	}
	if _, err := caller.conn.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("it was answered: %v", err)
	}
}

// The test's own program, which nobody signed, is told so and gets nothing.
func TestOnlyOurUrIsHeard(t *testing.T) {
	helper := newTestHelper(t, newTestKernel())
	helper.ownBuild = false
	caller := callTestHelper(t, helper)
	caller.send(&tunhelper.Hello{Protocol: tunhelper.Protocol, Open: true})
	welcome := &tunhelper.Welcome{}
	if err := tunhelper.Read(caller.conn, welcome); err != nil || !welcome.Refused || welcome.Device != "" {
		t.Fatalf("welcome %+v, %v", welcome, err)
	}
	if err := caller.wait(); !errors.Is(err, errNotOurs) || helper.kernel.(*testKernel).packets != nil {
		t.Fatalf("ended with %v", err)
	}
}

func TestOurSignatureIsAllOfIt(t *testing.T) {
	// a release's flags, as the kernel gives them for a Developer ID program under the hardened runtime
	const flags = 0x22015311
	ours := signature{flags: flags, category: categoryDeveloperId, team: "6BGU69Q742", name: "network.ur.cli"}
	if !ours.ours() {
		t.Fatal("ours isn't")
	}
	for name, change := range map[string]func(signed *signature){
		"no signature":             func(signed *signature) { *signed = signature{} },
		"changed since it started": func(signed *signature) { signed.flags &^= csValid },
		"no hardened runtime":      func(signed *signature) { signed.flags &^= csRuntime },
		"open to a debugger":       func(signed *signature) { signed.flags |= csGetTaskAllow },
		"a debugger was let in":    func(signed *signature) { signed.flags |= csDebugged },
		"signed for development":   func(signed *signature) { signed.category = 3 },
		"signed by nobody":         func(signed *signature) { signed.category = 10 },
		"another team's":           func(signed *signature) { signed.team = "H7V7XYVQ7D" },
		"no team's":                func(signed *signature) { signed.team = "" },
		"our engine":               func(signed *signature) { signed.name = "network.ur.cli.engine" },
	} {
		signed := ours
		if change(&signed); signed.ours() {
			t.Errorf("%s: ours", name)
		}
	}
}

// The real kernel's word: the program that wrote last, Apple's own shell here, and nobody once it has ended.
func TestKernelNamesTheOneWhoWroteLast(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	files := []*os.File{os.NewFile(uintptr(fds[0]), "ours"), os.NewFile(uintptr(fds[1]), "theirs")}
	defer files[1].Close()
	passed, err := net.FileConn(files[0])
	files[0].Close()
	if err != nil {
		t.Fatal(err)
	}
	conn := passed.(*net.UnixConn)
	defer conn.Close()
	shell := exec.Command("/bin/bash", "-c", "printf m; read answer")
	shell.Stdout = files[1]
	stdin, err := shell.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := shell.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	signed, err := signatureOf(conn)
	if err != nil || signed.name != "com.apple.bash" || signed.category != 1 || signed.team != "" || signed.flags&csValid == 0 || signed.ours() {
		t.Errorf("the shell is %+v, %v", signed, err)
	}
	stdin.Close()
	shell.Wait()
	if signed, err := signatureOf(conn); err == nil {
		t.Errorf("a program that ended is %+v", signed)
	}
}

func TestOutOfBoundsEndsTheTunnel(t *testing.T) {
	for name, ask := range map[string]func(caller *testCaller){
		"no hello":       func(caller *testCaller) { caller.send(testSet()) },
		"no protocol":    func(caller *testCaller) { caller.send(&tunhelper.Hello{Open: true}) },
		"a second hello": func(caller *testCaller) { caller.open(); caller.send(&tunhelper.Hello{Protocol: 1, Open: true}) },
		"a public address": func(caller *testCaller) {
			caller.open()
			caller.set(testSet())
			caller.send(&tunhelper.Set{Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.9")}})
		},
		"a default route as a route": func(caller *testCaller) {
			caller.open()
			caller.set(testSet())
			caller.send(&tunhelper.Set{Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1")}})
		},
		"a file elsewhere": func(caller *testCaller) {
			caller.open()
			caller.send(&tunhelper.Set{Zones: []string{"../x.ur.network"}, Resolver: netip.MustParseAddr("100.72.0.53")})
		},
	} {
		kernel := newTestKernel()
		before := slices.Clone(kernel.held)
		helper := newTestHelper(t, kernel)
		caller := callTestHelper(t, helper)
		ask(caller)
		if err := caller.wait(); err == nil {
			t.Errorf("%s: it ended as if asked to", name)
		}
		requireNothingLeft(t, helper, before)
	}
}

func TestSetChangesOnlyTheDifference(t *testing.T) {
	kernel := newTestKernel()
	helper := newTestHelper(t, kernel)
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	caller.set(testSet())
	kernel.asked = nil
	caller.set(testSet())
	if 0 < len(kernel.asked) {
		t.Fatalf("the same again asked %v", kernel.asked)
	}
	wanted := testSet()
	wanted.Routes = []netip.Prefix{netip.MustParsePrefix("100.73.0.0/16")}
	wanted.Zones = wanted.Zones[:1]
	wanted.Resolver = netip.MustParseAddr("100.73.0.53")
	wanted.Addresses = wanted.Addresses[:1]
	caller.set(wanted)
	if !slices.Equal(kernel.asked, []string{"-100.72.0.0/16", "+100.73.0.0/16"}) || !slices.Equal(kernel.addresses, wanted.Addresses) {
		t.Fatalf("asked %v, addresses %v", kernel.asked, kernel.addresses)
	}
	if entries, _ := os.ReadDir(helper.namesDirectory); len(entries) != 1 {
		t.Fatalf("names %v", entries)
	}
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
}

func TestWhatOthersHaveStaysTheirs(t *testing.T) {
	kernel := newTestKernel(
		testHeld("10.0.0.0/8", "", 7, 0),
		testHeld("172.16.5.0/24", "", 7, unix.RTF_IFSCOPE),
		testHeld("100.64.0.0/10", "", 8, 0),
		testHeld("100.73.0.0/16", "", 8, 0),
		// a VPN whose default route comes in parts
		testHeld("192.0.0.0/2", "", 9, 0),
	)
	before := slices.Clone(kernel.held)
	helper := newTestHelper(t, kernel)
	os.WriteFile(filepath.Join(helper.namesDirectory, "plum.ur.network"), []byte("nameserver 192.0.2.53\n"), 0o644)
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	wanted := testSet()
	for _, to := range []string{"10.1.0.0/16", "172.16.5.0/24", "100.73.0.0/16", "192.168.9.0/24", "192.0.2.0/24"} {
		wanted.Routes = append(wanted.Routes, netip.MustParsePrefix(to))
	}
	done := caller.set(wanted)
	// inside another's 10.0.0.0/8, another's very range, and the computer's own link
	if done.LeftCount != 3 || done.FailedCount != 0 || done.Names {
		t.Fatalf("done %+v", done)
	}
	for to, on := range map[string]bool{"10.1.0.0/16": false, "172.16.5.0/24": true, "100.72.0.0/16": true, "192.168.9.0/24": true} {
		if slices.ContainsFunc(kernel.held, func(held heldRoute) bool {
			return held.To == netip.MustParsePrefix(to) && held.Index == testTunnelIndex
		}) != on {
			t.Errorf("%s: %v", to, !on)
		}
	}
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
	if name, _ := os.ReadFile(filepath.Join(helper.namesDirectory, "plum.ur.network")); string(name) != "nameserver 192.0.2.53\n" {
		t.Fatalf("another's file is %q", name)
	}
	if !slices.Equal(kernel.held, before) {
		t.Fatalf("the table is %v", kernel.held)
	}
}

// An address where the computer's link or another tunnel reaches would answer in that host's place.
func TestAddressTakesNoHostsPlace(t *testing.T) {
	kernel := newTestKernel(testHeld("192.168.1.0/24", "", 4, 0), testHeld("100.64.0.0/10", "", 8, 0), testHeld("100.72.3.9/32", "", 8, 0))
	helper := newTestHelper(t, kernel)
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	wanted := testSet()
	for _, address := range []string{"192.168.1.1", "100.72.3.9", "10.4.4.4"} {
		wanted.Addresses = append(wanted.Addresses, netip.MustParseAddr(address))
	}
	if done := caller.set(wanted); done.FailedCount != 2 {
		t.Fatalf("done %+v", done)
	}
	if !slices.Equal(kernel.addresses, []netip.Addr{netip.MustParseAddr("100.72.3.7"), testOwnIpv6, netip.MustParseAddr("10.4.4.4")}) {
		t.Fatalf("on: %v", kernel.addresses)
	}
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
}

// A link where the helper writes or reads leads it nowhere, whoever could put one there.
func TestFilesFollowNoLink(t *testing.T) {
	helper := newTestHelper(t, newTestKernel())
	elsewhere := filepath.Join(t.TempDir(), "elsewhere")
	list := `[{"to":"192.0.2.0/24","gateway":"","index":4}]`
	if err := os.WriteFile(elsewhere, []byte(list), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, link := range []string{
		filepath.Join(helper.namesDirectory, "."+leftPrefix+helper.owner()),
		filepath.Join(helper.namesDirectory, "plum.ur.network"),
		helper.leftPath(strconv.Itoa(int(helper.uid)) + ".77"),
	} {
		if err := os.Symlink(elsewhere, link); err != nil {
			t.Fatal(err)
		}
	}
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	if done := caller.set(testSet()); done.Names {
		t.Fatal("a name went on over another's link")
	}
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
	if content, err := os.ReadFile(elsewhere); err != nil || string(content) != list {
		t.Fatalf("a link was followed: %q %v", content, err)
	}
	if asked := helper.kernel.(*testKernel).asked; slices.Contains(asked, "-192.0.2.0/24") {
		t.Fatalf("a linked list was obeyed: %v", asked)
	}
}

func TestDefaultTrafficGoesRoundForTheComputersOwn(t *testing.T) {
	kernel := newTestKernel(testHeld("::/0", "fe80::1", 4, 0))
	before := slices.Clone(kernel.held)
	helper := newTestHelper(t, kernel)
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	wanted := testSet()
	wanted.DefaultTraffic = true
	for _, address := range []string{
		"198.51.100.53", "2001:db8::53", // resolvers past the default route: each goes round
		"192.0.2.1", "192.0.2.9", "127.0.0.1", "fe80::1", "100.72.9.9", // its own gateway, its link, itself, and the tunnel's
	} {
		wanted.Keep = append(wanted.Keep, netip.MustParseAddr(address))
	}
	if done := caller.set(wanted); !reflect.DeepEqual(done, &tunhelper.Done{Names: true, DefaultTraffic: tunhelper.DefaultOn}) {
		t.Fatalf("done %+v", done)
	}
	if !slices.Equal(kernel.asked, []string{
		"+100.72.0.0/16", "+198.51.100.53/32", "+2001:db8::53/128",
		"+1.0.0.0/8", "+2.0.0.0/7", "+4.0.0.0/6", "+8.0.0.0/5", "+16.0.0.0/4", "+32.0.0.0/3", "+64.0.0.0/2", "+128.0.0.0/1",
		"+40::/10", "+80::/9", "+100::/8", "+200::/7", "+400::/6", "+800::/5", "+1000::/4", "+2000::/3", "+4000::/2", "+8000::/1",
	}) {
		t.Fatalf("asked %v", kernel.asked)
	}
	// the same again finds its own ways round in the table, and changes nothing
	kernel.asked = nil
	caller.set(wanted)
	if 0 < len(kernel.asked) {
		t.Fatalf("the same again asked %v", kernel.asked)
	}

	// another network: the ways round follow its gateway
	kernel.held[0] = testHeld("0.0.0.0/0", "203.0.113.1", 5, 0)
	before[0] = kernel.held[0]
	caller.set(wanted)
	if !slices.Equal(kernel.asked, []string{"-198.51.100.53/32", "+198.51.100.53/32"}) {
		t.Fatalf("asked %v", kernel.asked)
	}
	if !slices.ContainsFunc(kernel.held, func(held heldRoute) bool {
		return held.To.String() == "198.51.100.53/32" && held.Gateway.String() == "203.0.113.1" && held.Index == 5
	}) {
		t.Fatalf("the table is %v", kernel.held)
	}

	// off again, with the parts before the ways round
	kernel.asked = nil
	wanted.DefaultTraffic = false
	if done := caller.set(wanted); done.DefaultTraffic != "" {
		t.Fatalf("done %+v", done)
	}
	if !slices.Equal(kernel.asked, []string{
		"-8000::/1", "-4000::/2", "-2000::/3", "-1000::/4", "-800::/5", "-400::/6", "-200::/7", "-100::/8", "-80::/9", "-40::/10",
		"-128.0.0.0/1", "-64.0.0.0/2", "-32.0.0.0/3", "-16.0.0.0/4", "-8.0.0.0/5", "-4.0.0.0/6", "-2.0.0.0/7", "-1.0.0.0/8",
		"-2001:db8::53/128", "-198.51.100.53/32",
	}) {
		t.Fatalf("asked %v", kernel.asked)
	}
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
	requireNothingLeft(t, helper, before)
}

// The root cause of a resolver that nobody reached once an interface had been down: the kernel deletes the routes by its
// address then (xnu's rip_ctlinput, PRC_IFDOWN), ours among them, and with the same network back the helper compared what
// is wanted with its own memory alone. What the table no longer has goes on again.
func TestNetworkThatCameBackGetsItsWaysRoundAgain(t *testing.T) {
	kernel := newTestKernel()
	before := slices.Clone(kernel.held)
	helper := newTestHelper(t, kernel)
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	wanted := testSet()
	wanted.DefaultTraffic, wanted.Keep = true, []netip.Addr{netip.MustParseAddr("198.51.100.53")}
	way := func(held heldRoute) bool { return held.To == netip.MustParsePrefix("198.51.100.53/32") }
	if done := caller.set(wanted); done.DefaultTraffic != tunhelper.DefaultOn || !slices.ContainsFunc(kernel.held, way) {
		t.Fatalf("%+v, on: %v", done, kernel.held)
	}
	kernel.held = slices.DeleteFunc(kernel.held, way)
	// a cached route reads the same but for its flags, and is not it
	kernel.held = append(kernel.held, testHeld("198.51.100.53/32", "192.0.2.1", 4, unix.RTF_WASCLONED))
	before = append(before, kernel.held[len(kernel.held)-1])
	kernel.asked = nil
	if done := caller.set(wanted); done.DefaultTraffic != tunhelper.DefaultOn || done.LeftCount != 0 || done.FailedCount != 0 {
		t.Fatalf("%+v", done)
	}
	if !slices.Equal(kernel.asked, []string{"+198.51.100.53/32"}) {
		t.Fatalf("asked %q", kernel.asked)
	}
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
	requireNothingLeft(t, helper, before)
}

// The root cause of the owner's third try, 2026-12-29: ur's own sockets are bound to the computer's interface, to go round
// the tunnel, and with the default route in halves they reached nothing. xnu looks for a bound socket's default route at
// 0.0.0.0, and the half 0.0.0.0/1 is there (testKernel's way). So no part of ours holds it. All but 0.0.0.0/8 and ::/10
// goes into the tunnel, among it 64:ff9b::/96, by which a network with IPv6 alone reaches IPv4's hosts.
func TestBoundSocketsGoRoundTheTunnel(t *testing.T) {
	kernel := newTestKernel(testHeld("::/0", "fe80::1", 4, 0))
	caller := callTestHelper(t, newTestHelper(t, kernel))
	defer caller.open().Close()
	wanted := testSet()
	wanted.DefaultTraffic = true
	if done := caller.set(wanted); done.DefaultTraffic != tunhelper.DefaultOn {
		t.Fatalf("done %+v", done)
	}
	inside := []string{"64:ff9b::1", "64:ff9b:1::1", "2001:db8::1", "255.255.255.254", "198.51.100.1"}
	for bit := 0; bit < 8; bit++ {
		// the first and the last of each range of 0.0.0.0/0 that begins with a set bit
		inside = append(inside, fmt.Sprintf("%d.0.0.0", 1<<bit), fmt.Sprintf("%d.255.255.255", 2<<bit-1))
	}
	for bit := 6; bit < 16; bit++ {
		inside = append(inside, fmt.Sprintf("%x::", 1<<bit), fmt.Sprintf("%x:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 2<<bit-1))
	}
	for _, text := range inside {
		address := netip.MustParseAddr(text)
		if way, err := kernel.way(address, 0); way != testTunnelIndex {
			t.Errorf("a program reaches %s by %d, %v", text, way, err)
		}
		if way, err := kernel.way(address, 4); way != 4 {
			t.Errorf("a socket bound to 4 reaches %s by %d, %v", text, way, err)
		}
	}
	for _, text := range []string{"0.255.255.255", "::1:0:0:1", "3f:ffff::"} {
		if way, err := kernel.way(netip.MustParseAddr(text), 0); way != 4 {
			t.Errorf("a program reaches %s by %d, %v", text, way, err)
		}
	}
}

// The root cause of a resolver that nobody would reach on another network whose gateway has the same address, as many
// homes' do: the way round read as the one wanted, and went on having programs call from the first network's address.
func TestNetworkWithTheSameGatewayGetsNewWaysRound(t *testing.T) {
	kernel := newTestKernel()
	kernel.held[0].from = netip.MustParseAddr("192.0.2.9")
	caller := callTestHelper(t, newTestHelper(t, kernel))
	defer caller.open().Close()
	wanted := testSet()
	wanted.DefaultTraffic, wanted.Keep = true, []netip.Addr{netip.MustParseAddr("198.51.100.53")}
	caller.set(wanted)
	kernel.asked = nil
	caller.set(wanted)
	if 0 < len(kernel.asked) {
		t.Fatalf("on the same network it asked %v", kernel.asked)
	}
	kernel.held[0].from = netip.MustParseAddr("192.0.2.77")
	caller.set(wanted)
	if !slices.Equal(kernel.asked, []string{"-198.51.100.53/32", "+198.51.100.53/32"}) {
		t.Fatalf("on the next network it asked %v", kernel.asked)
	}
}

// The root cause of the owner's second try, 2026-12-29: xnu takes no route into an interface that has no address of the
// route's family, so IPv6's half of the default route never went into a tunnel that has an IPv4 address alone. On a
// computer with IPv6 all of it then stays off, so that no IPv6 leaves beside the tunnel, and the answer and the log say
// which route it was and what the kernel said. An IPv6 address of the tunnel's own is all it takes (ur gives it one:
// TestTunHelperGivesTheTunnelAnAddressOfEachFamily).
func TestDefaultTrafficNeedsAnAddressOfEachFamily(t *testing.T) {
	written := &bytes.Buffer{}
	log.SetOutput(written)
	defer log.SetOutput(io.Discard)
	helper := newTestHelper(t, newTestKernel(testHeld("::/0", "fe80::1", 4, 0)))
	kernel := helper.kernel.(*testKernel)
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	wanted := testSet()
	wanted.DefaultTraffic = true
	both := wanted.Addresses
	for _, c := range []struct {
		addresses      []netip.Addr
		defaultTraffic string
		why            string
	}{
		{addresses: both[:1], defaultTraffic: tunhelper.DefaultRefused, why: "IPv6's default route, 10: network is unreachable"},
		{addresses: both, defaultTraffic: tunhelper.DefaultOn},
		{
			addresses: both[1:], defaultTraffic: tunhelper.DefaultRefused,
			why: "IPv4's default route, 8: network is unreachable; IPv4's route, 1: network is unreachable",
		},
	} {
		// each from nothing: a route that is on stays on when its address goes
		wanted.Addresses = nil
		caller.set(&tunhelper.Set{})
		wanted.Addresses = c.addresses
		written.Reset()
		done := caller.set(wanted)
		if done.DefaultTraffic != c.defaultTraffic || done.Why() != c.why {
			t.Errorf("%v: %s, %q", c.addresses, done.DefaultTraffic, done.Why())
		}
		on := slices.ContainsFunc(kernel.held, func(held heldRoute) bool { return held.To.String() == "128.0.0.0/1" })
		if on != (c.defaultTraffic == tunhelper.DefaultOn) {
			t.Errorf("%v: the table is %v", c.addresses, kernel.held)
		}
		if said := written.String(); (c.why != "") != strings.Contains(said, "macOS refused "+c.why+"\n") {
			t.Errorf("%v: the log says %q", c.addresses, said)
		}
		// the same again is no line more
		lineCount := strings.Count(written.String(), "\n")
		if caller.set(wanted); strings.Count(written.String(), "\n") != lineCount {
			t.Errorf("%v: asked twice, the log says %q", c.addresses, written.String())
		}
	}
}

// The root cause of a program that would call from an address its computer has no more: xnu has it use the address that
// its route leans on, and leaves the route as it is when that address goes. The tunnel's routes lean on one that stays
// first, so none is without at any moment, and none is taken off for it.
func TestRoutesLeanOnAnAddressThatStays(t *testing.T) {
	kernel := newTestKernel()
	helper := newTestHelper(t, kernel)
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	wanted := testSet()
	wanted.DefaultTraffic = true
	caller.set(wanted)
	kernel.asked = nil
	wanted.Addresses = []netip.Addr{netip.MustParseAddr("100.72.9.9"), testOwnIpv6}
	if done := caller.set(wanted); done.FailedCount != 0 || done.DefaultTraffic != tunhelper.DefaultOn {
		t.Fatalf("done %+v", done)
	}
	if stale := kernel.stale(); 0 < len(stale) || 0 < len(kernel.asked) {
		t.Fatalf("stale: %v, asked %q", stale, kernel.asked)
	}
}

// The root cause of traffic beside the tunnel each time a computer changes its network: between the two it has no default
// route, the helper took that for a reason to let default traffic go, and the next network carried it until ur's next set.
func TestNothingLeavesBesideTheTunnelBetweenTwoNetworks(t *testing.T) {
	kernel := newTestKernel(testHeld("::/0", "fe80::1", 4, 0))
	helper := newTestHelper(t, kernel)
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	wanted := testSet()
	wanted.DefaultTraffic, wanted.Keep = true, []netip.Addr{netip.MustParseAddr("198.51.100.53")}
	requireInside := func(when string) {
		t.Helper()
		for _, text := range []string{"203.0.113.9", "2001:db8::1"} {
			if way, err := kernel.way(netip.MustParseAddr(text), 0); way != testTunnelIndex {
				t.Errorf("%s, a program reaches %s by %d, %v", when, text, way, err)
			}
		}
	}
	set := func(when string, failedCount int) {
		t.Helper()
		if done := caller.set(wanted); done.DefaultTraffic != tunhelper.DefaultOn || done.FailedCount != failedCount {
			t.Fatalf("%s: done %+v", when, done)
		}
		requireInside(when)
	}
	set("on the first network", 0)
	// an interface that goes down takes every route by it along (xnu's rip_ctlinput, PRC_IFDOWN)
	kernel.held = slices.DeleteFunc(kernel.held, func(held heldRoute) bool { return held.Index == 4 })
	requireInside("with no network")
	set("after a set with no network", 0)
	before := []heldRoute{testHeld("0.0.0.0/0", "192.0.2.1", 5, 0), testHeld("::/0", "fe80::1", 5, 0)}
	kernel.held = append(kernel.held, before...)
	requireInside("with the next network, before ur hears of it")
	set("after ur's next set", 0)
	if way, err := kernel.way(wanted.Keep[0], 0); way != 5 {
		t.Errorf("the kept address goes by %d, %v", way, err)
	}
	kernel.unreadable = unix.ENOBUFS
	set("with a table that doesn't read", 1)
	kernel.unreadable = nil
	wanted.DefaultTraffic = false
	caller.set(wanted)
	if way, err := kernel.way(netip.MustParseAddr("203.0.113.9"), 0); way != 5 {
		t.Errorf("with default traffic off, a program goes by %d, %v", way, err)
	}
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
	requireNothingLeft(t, helper, before)
}

func TestDefaultTrafficIsAllOrNothing(t *testing.T) {
	refuse := func(refused ...string) func(route route, on bool) bool {
		return func(route route, on bool) bool { return on && slices.Contains(refused, route.To.String()) }
	}
	ipv6 := testHeld("::/0", "fe80::1", 4, 0)
	for name, c := range map[string]struct {
		more           []heldRoute
		refuse         func(route route, on bool) bool
		noDefault      bool
		defaultTraffic string
		// what a person reads of it
		why string
	}{
		"no way out":               {noDefault: true, defaultTraffic: tunhelper.DefaultNoDefaultRoute},
		"another VPN's half":       {more: []heldRoute{testHeld("128.0.0.0/1", "", 9, 0)}, defaultTraffic: tunhelper.DefaultHalfInUse},
		"another VPN's IPv6 half":  {more: []heldRoute{testHeld("::/1", "", 9, 0)}, defaultTraffic: tunhelper.DefaultHalfInUse},
		"another VPN's first half": {more: []heldRoute{testHeld("0.0.0.0/1", "", 9, 0)}, defaultTraffic: tunhelper.DefaultHalfInUse},
		// narrower than the tunnel's own part around it, so it wins
		"a part of another VPN's":       {more: []heldRoute{testHeld("192.0.0.0/2", "", 9, 0)}, defaultTraffic: tunhelper.DefaultHalfInUse},
		"a narrow part of another's":    {more: []heldRoute{testHeld("12.0.0.0/7", "", 9, 0)}, defaultTraffic: tunhelper.DefaultHalfInUse},
		"an IPv6 part of another's":     {more: []heldRoute{testHeld("c000::/3", "", 9, 0)}, defaultTraffic: tunhelper.DefaultHalfInUse},
		"a part for one interface":      {more: []heldRoute{testHeld("192.0.0.0/2", "", 9, unix.RTF_IFSCOPE)}, defaultTraffic: tunhelper.DefaultOn},
		"multicast, which carries none": {more: []heldRoute{testHeld("224.0.0.0/4", "", 4, 0)}, defaultTraffic: tunhelper.DefaultOn},
		"a VPN of private IPv6":         {more: []heldRoute{testHeld("fc00::/7", "", 9, 0)}, defaultTraffic: tunhelper.DefaultOn},
		"a refused half": {
			refuse: refuse("128.0.0.0/1"), defaultTraffic: tunhelper.DefaultRefused,
			why: "IPv4's default route, 1: operation not permitted",
		},
		"IPv6 refused": {
			more: []heldRoute{ipv6}, refuse: refuse("8000::/1"), defaultTraffic: tunhelper.DefaultRefused,
			why: "IPv6's default route, 1: operation not permitted",
		},
		"IPv6 may arrive": {
			refuse: refuse("40::/10", "8000::/1"), defaultTraffic: tunhelper.DefaultRefused,
			why: "IPv6's default route, 2: operation not permitted",
		},
	} {
		kernel := newTestKernel(c.more...)
		if c.noDefault {
			kernel.held = kernel.held[1:]
		}
		before := slices.Clone(kernel.held)
		kernel.refuse = c.refuse
		helper := newTestHelper(t, kernel)
		caller := callTestHelper(t, helper)
		device := caller.open()
		wanted := testSet()
		wanted.DefaultTraffic = true
		wanted.Keep = []netip.Addr{netip.MustParseAddr("198.51.100.53")}
		done := caller.set(wanted)
		if done.LeftCount != 0 || done.FailedCount != 0 || !done.Names || done.DefaultTraffic != c.defaultTraffic || done.Why() != c.why {
			t.Errorf("%s: done %+v, %q", name, done, done.Why())
		}
		on := c.defaultTraffic == tunhelper.DefaultOn
		if kernel.has("198.51.100.53/32") != on || !kernel.has("100.72.0.0/16") || slices.ContainsFunc(kernel.held, func(held heldRoute) bool {
			return held.Index == testTunnelIndex && held.To.String() == "128.0.0.0/1"
		}) != on {
			t.Errorf("%s: the table is %v", name, kernel.held)
		}
		device.Close()
		if err := caller.end(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		requireNothingLeft(t, helper, before)
	}
}

func TestNextRunTakesOffWhatACrashLeft(t *testing.T) {
	kernel := newTestKernel()
	before := slices.Clone(kernel.held)
	helper := newTestHelper(t, kernel)
	dead, device, err := helper.open()
	if err != nil {
		t.Fatal(err)
	}
	device.Close()
	wanted := testSet()
	wanted.DefaultTraffic = true
	wanted.Keep = []netip.Addr{netip.MustParseAddr("198.51.100.53")}
	dead.set(wanted)

	// while it lives, another run of the same person's leaves its things alone
	hello := func() {
		caller := callTestHelper(t, helper)
		caller.send(&tunhelper.Hello{Protocol: 1})
		if err := caller.wait(); err != nil {
			t.Fatal(err)
		}
	}
	hello()
	if entries, _ := os.ReadDir(helper.namesDirectory); len(entries) != 2 || !kernel.has("198.51.100.53/32") {
		t.Fatalf("a living run lost its things: %v %v", entries, kernel.held)
	}

	// its death: the system closes its file, and the tunnel's own routes go with the daemon's descriptor
	dead.left.Close()
	kernel.held = slices.DeleteFunc(kernel.held, func(held heldRoute) bool { return held.Index == testTunnelIndex })
	kernel.addresses = nil
	hello()
	requireNothingLeft(t, helper, before)

	// a restart of the computer empties the folder of files, and leaves the names
	owner := strconv.Itoa(int(helper.uid)) + ".77"
	left := filepath.Join(helper.namesDirectory, "plum.ur.network")
	os.WriteFile(left, []byte(namePrefix+owner+nameSuffix+"\nnameserver 100.72.0.53\n"), 0o644)
	other := filepath.Join(helper.namesDirectory, "pear.ur.network")
	os.WriteFile(other, []byte(namePrefix+"99.77"+nameSuffix+"\nnameserver 100.72.0.53\n"), 0o644)
	hello()
	if _, err := os.Stat(left); err == nil {
		t.Fatal("a name with nobody behind it stays")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("another person's name went")
	}
}

// The root cause of a route that anybody in the group daemon could have had root take off: a file in /var/run named as a
// run's, that no run wrote. Only one that root owns names anything.
func TestPlantedFileTakesNoRouteOff(t *testing.T) {
	kernel := newTestKernel()
	before := slices.Clone(kernel.held)
	helper := newTestHelper(t, kernel)
	planted := helper.leftPath(strconv.Itoa(int(helper.uid)) + ".77")
	if err := os.WriteFile(planted, []byte(`[{"to":"0.0.0.0/0","gateway":"192.0.2.1","index":4}]`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// the test can't give the file to another account, so it takes itself for one
	helper.root += 1
	helper.clearLeft()
	if !slices.Equal(kernel.held, before) || 0 < len(kernel.asked) {
		t.Fatalf("asked %q, on: %v", kernel.asked, kernel.held)
	}
	if _, err := os.Stat(planted); err != nil {
		t.Fatal("another account's file went")
	}
	// Even a root-owned record must name a host bypass, never the host default.
	helper.root -= 1
	helper.clearLeft()
	if len(kernel.asked) != 0 {
		t.Fatalf("asked %q", kernel.asked)
	}
}

func TestRouteMessagesReadBack(t *testing.T) {
	for _, want := range []route{
		{To: netip.MustParsePrefix("100.72.0.0/16"), Index: 90},
		{To: netip.MustParsePrefix("0.0.0.0/1"), Index: 90},
		{To: netip.MustParsePrefix("8000::/1"), Index: 90},
		{To: netip.MustParsePrefix("100.72.3.7/32"), Index: 90},
		{To: netip.MustParsePrefix("198.51.100.53/32"), Gateway: netip.MustParseAddr("192.0.2.1"), Index: 4},
		{To: netip.MustParsePrefix("2001:db8::53/128"), Gateway: netip.MustParseAddr("2001:db8::1"), Index: 4},
		{To: netip.MustParsePrefix("2001:db8::53/128"), Gateway: netip.MustParseAddr("fe80::1"), Index: 4},
	} {
		wire, err := routeMessage(want, true, 77).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		messages, err := routing.ParseRIB(routing.RIBTypeRoute, wire)
		if err != nil || len(messages) != 1 {
			t.Fatalf("%v: %d messages, %v", want, len(messages), err)
		}
		message := messages[0].(*routing.RouteMessage)
		got, ok := parseRoute(message)
		if !ok || got.route != want || message.Type != unix.RTM_ADD {
			t.Errorf("%v reads back as %v", want, got)
		}
		// a link-local gateway carries its interface
		if gateway, ok := message.Addrs[unix.RTAX_GATEWAY].(*routing.Inet6Addr); ok && want.Gateway.IsLinkLocalUnicast() && gateway.ZoneID != 4 {
			t.Errorf("%v names interface %d", want, gateway.ZoneID)
		}
	}
}

// The root cause of a computer whose default route could go into the tunnel and away with it: the route that a change means
// may be gone, taken off by another program, and xnu then changes the default route instead. With the tunnel's scope it finds
// none but the tunnel's.
func TestAChangeStaysOnTheTunnel(t *testing.T) {
	for _, to := range []string{"192.0.2.7/32", "100.72.0.0/16", "128.0.0.0/1"} {
		message := leanMessage(route{To: netip.MustParsePrefix(to), Index: 4}, netip.MustParseAddr("100.72.3.7"), 77)
		if message.Type != unix.RTM_CHANGE || message.Flags&unix.RTF_IFSCOPE == 0 || message.Index != 4 {
			t.Errorf("%s: type %d, flags %#x, interface %d", to, message.Type, message.Flags, message.Index)
		}
	}
}

// What try-on-a-mac.sh shows of the helper's messages holds for a daemon that runs as root too: both write the same ones
// (TestTunDarwinWritesTheHelpersMessages).
func TestMessagesAreTheDaemonsToo(t *testing.T) {
	half, block := route{To: netip.MustParsePrefix("8000::/1"), Index: 4}, route{To: netip.MustParsePrefix("100.72.0.0/16"), Index: 4}
	way4 := route{To: netip.MustParsePrefix("198.51.100.53/32"), Gateway: netip.MustParseAddr("192.0.2.1"), Index: 4}
	way6 := route{To: netip.MustParsePrefix("2001:db8::53/128"), Gateway: netip.MustParseAddr("fe80::1"), Index: 4}
	written := ""
	for _, message := range []*routing.RouteMessage{
		routeMessage(half, true, 77), routeMessage(block, true, 77), routeMessage(way4, true, 77), routeMessage(way6, true, 77),
		routeMessage(way6, false, 77), leanMessage(block, netip.MustParseAddr("100.72.3.7"), 77),
	} {
		wire, err := message.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		written += fmt.Sprintf("%x\n", bytes.TrimRight(wire, "\x00"))
	}
	if want, err := os.ReadFile("../testdata/tun_darwin_messages.txt"); err != nil || written != string(want) {
		t.Fatalf("%v, wrote\n%s", err, written)
	}
}

// This Mac's own table reads, and has what every computer has.
func TestTableReads(t *testing.T) {
	held, err := (&darwinKernel{}).table()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(held, func(held heldRoute) bool { return held.To.Contains(netip.MustParseAddr("127.0.0.1")) }) {
		t.Fatalf("%d routes, none of this computer itself", len(held))
	}
}

func TestLogNamesNothingOfTheNetwork(t *testing.T) {
	written := &bytes.Buffer{}
	log.SetOutput(written)
	defer log.SetOutput(io.Discard)
	helper := newTestHelper(t, newTestKernel())
	caller := callTestHelper(t, helper)
	caller.open().Close()
	caller.set(testSet())
	caller.send(&tunhelper.Set{Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, Zones: []string{"plum.example"}})
	log.Printf("ended: %v", caller.wait())
	for _, private := range []string{"100.72", "0.0.0.0", "plum", "utun", "192.0.2"} {
		if strings.Contains(written.String(), private) {
			t.Errorf("the log has %q: %s", private, written)
		}
	}
	if !strings.Contains(written.String(), "a tunnel is open") {
		t.Fatalf("the log is %q", written)
	}
}

// The root cause of a log without end: only the last reason was known, so that two that took turns had a line each time.
func TestLogHasEachReasonOnce(t *testing.T) {
	written := &bytes.Buffer{}
	log.SetOutput(written)
	defer log.SetOutput(io.Discard)
	caller := callTestHelper(t, newTestHelper(t, newTestKernel(testHeld("::/0", "fe80::1", 4, 0))))
	caller.open().Close()
	wanted := testSet()
	wanted.DefaultTraffic = true
	both := wanted.Addresses
	for range 3 {
		for _, addresses := range [][]netip.Addr{both[:1], both[1:]} {
			caller.set(&tunhelper.Set{})
			wanted.Addresses = addresses
			caller.set(wanted)
		}
	}
	caller.end()
	if count := strings.Count(written.String(), "macOS refused "); count != 2 {
		t.Fatalf("%d lines for two reasons: %s", count, written)
	}
}

// The root cause of a log that grew for ever: every run added its lines to launchd's file, and nobody ended it.
func TestLogBeginsAnewWhereItIsLong(t *testing.T) {
	for _, c := range []struct {
		byteCount int
		want      int
	}{{byteCount: logMaxByteCount, want: logMaxByteCount + 6}, {byteCount: logMaxByteCount + 1, want: 6}} {
		path := filepath.Join(t.TempDir(), "log")
		if err := os.WriteFile(path, bytes.Repeat([]byte("."), c.byteCount), 0o600); err != nil {
			t.Fatal(err)
		}
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		boundLog(file)
		file.WriteString("ended\n")
		file.Close()
		if after, err := os.ReadFile(path); err != nil || len(after) != c.want || !bytes.HasSuffix(after, []byte("ended\n")) {
			t.Errorf("of %d bytes, %d are left, %v", c.byteCount, len(after), err)
		}
	}
}

// A person reads the log in the computer's own time, and sees which that is.
func TestLogHasTheComputersTime(t *testing.T) {
	before := time.Local
	defer func() { time.Local = before }()
	time.Local = time.FixedZone("", -6*60*60)
	written := &bytes.Buffer{}
	log.New(&dated{to: written}, "", 0).Print("a tunnel is open")
	stamp, rest, _ := strings.Cut(written.String(), " [")
	if at, err := time.Parse("2006-01-02 15:04:05 -07:00", stamp); err != nil || !strings.HasSuffix(stamp, " -06:00") ||
		time.Minute < time.Since(at) || rest != fmt.Sprintf("%d] a tunnel is open\n", os.Getpid()) {
		t.Fatalf("%q, %v", written, err)
	}
}

// What the program can do at all is what it imports: nothing that dials, listens on a network or starts a program.
func TestImportsAreTheListed(t *testing.T) {
	allowed := []string{
		"bytes", "encoding/binary", "encoding/json", "errors", "fmt", "io", "log", "net", "net/netip", "os", "os/signal",
		"path/filepath", "slices", "strconv", "strings", "sync", "syscall", "time", "unsafe",
		"golang.org/x/net/route", "golang.org/x/sys/unix", "github.com/urnetwork/sidecar/tunhelper",
	}
	for _, pattern := range []string{"*_darwin.go", "../../tunhelper/*.go"} {
		paths, _ := filepath.Glob(pattern)
		if len(paths) == 0 {
			t.Fatalf("no file at %s", pattern)
		}
		for _, path := range paths {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, imported := range file.Imports {
				if name, _ := strconv.Unquote(imported.Path.Value); !slices.Contains(allowed, name) {
					t.Errorf("%s imports %s", path, name)
				}
			}
			source, _ := os.ReadFile(path)
			for _, call := range []string{"net.Dial", "net.Listen", "os.StartProcess", "syscall.Exec", "syscall.ForkExec"} {
				if strings.Contains(string(source), call) {
					t.Errorf("%s calls %s", path, call)
				}
			}
		}
	}
}

// Use the same owner and directory for the live request, close and recovery.
func openReviewTunnel(t *testing.T) (*tunnel, *testKernel, *tunhelper.Set) {
	t.Helper()
	k := newTestKernel()
	h := newTestHelper(t, k)
	link, device, err := h.open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { device.Close(); k.packets.Close() })
	want := testSet()
	want.DefaultTraffic = true
	want.Keep = []netip.Addr{netip.MustParseAddr("198.51.100.53")}
	return link, k, want
}

// Losing a part invalidates the mode even if the old route collided on repair.
func TestFailedDefaultRepair(t *testing.T) {
	for _, replace := range []bool{false, true} {
		link, k, want := openReviewTunnel(t)
		if link.set(want).DefaultTraffic != tunhelper.DefaultOn {
			t.Fatal("setup")
		}
		lost := parts4[len(parts4)-1]
		if replace {
			lost = parts4[0]
		}
		k.held = slices.DeleteFunc(k.held, func(h heldRoute) bool { return h.To == lost })
		if replace {
			k.held = append(k.held, testHeld(lost.String(), "", 4, 0))
		} else {
			k.refuse = func(r route, on bool) bool { return on && r.To == lost }
		}
		if got := link.set(want); got.DefaultTraffic != tunhelper.DefaultRefused || got.FailedCount == 0 {
			t.Errorf("%s, got %+v", lost, got)
		}
		if index, _ := k.way(lost.Addr(), 0); index != 4 {
			t.Errorf("replacement via %d", index)
		}
		if index, _ := k.way(netip.MustParseAddr("2001:db8::7"), 0); index != link.index {
			t.Error("lost remaining coverage")
		}
		k.unreadable = unix.EIO
		if link.set(want).DefaultTraffic == tunhelper.DefaultOn {
			t.Error("reported on after failed repair")
		}
		k.unreadable, k.refuse = nil, nil
		k.held = slices.DeleteFunc(k.held, func(r heldRoute) bool { return r.To == lost })
		if link.set(want).DefaultTraffic != tunhelper.DefaultOn {
			t.Error("retry failed")
		}
		link.close()
	}
}

// A legal explicit route can also be the first part of a default.
func TestExplicitPartDoesNotConfirmDefault(t *testing.T) {
	link, k, want := openReviewTunnel(t)
	defer link.close()
	want.DefaultTraffic = false
	want.Routes = []netip.Prefix{parts4[0]}
	if got := link.set(want); got.FailedCount != 0 {
		t.Fatalf("%+v", got)
	}
	k.unreadable = unix.EIO
	if link.set(want).DefaultTraffic == tunhelper.DefaultOn {
		t.Fatal("one route claimed the default")
	}
}

// A host without an upstream route may become dual stack before the next request.
func TestIpv6CaptureBeforeNetworkArrives(t *testing.T) {
	link, k, want := openReviewTunnel(t)
	defer link.close()
	k.refuse = func(r route, on bool) bool { return on && r.To == netip.MustParsePrefix("2000::/3") }
	got := link.set(want)
	k.held = append(k.held, testHeld("::/0", "2001:db8::1", 4, 0))
	if index, _ := k.way(netip.MustParseAddr("2001:db8::7"), 0); index != 4 || got.DefaultTraffic != tunhelper.DefaultRefused {
		t.Fatalf("via %d, got %+v", index, got)
	}
}

// A transient refusal at both close and first recovery must leave enough for a second recovery.
func TestExternalRouteCleanupRetries(t *testing.T) {
	link, k, want := openReviewTunnel(t)
	if link.set(want).DefaultTraffic != tunhelper.DefaultOn {
		t.Fatal("setup")
	}
	k.refuse = func(r route, on bool) bool { return !on && r.Index == 4 }
	link.close()
	link.helper.clearLeft()
	if !k.has("198.51.100.53/32") {
		t.Fatal("missing fixture")
	}
	k.refuse = nil
	link.helper.clearLeft()
	if k.has("198.51.100.53/32") {
		t.Fatal("lost record")
	}
}

// Check the native request, including its union size. Refusals must reach the reconciliation loop.
func TestLiveIpv6Withdrawal(t *testing.T) {
	for _, address := range []netip.Addr{netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("2001:db8::8")} {
		err := removeIpv6("utun9", address, func(family int, command uint, r *in6Ifreq) error {
			if family != unix.AF_INET6 || command != 0x81206919 || unsafe.Sizeof(*r) != 288 || unix.ByteSliceToString(r.Name[:]) != "utun9" || r.Addr.Addr != address.As16() || r.Addr.Family != unix.AF_INET6 || r.Addr.Len != unix.SizeofSockaddrInet6 {
				t.Fatalf("request %x %+v", command, r)
			}
			return unix.EPERM
		})
		if !errors.Is(err, unix.EPERM) {
			t.Fatal(err)
		}
		if err := (&darwinKernel{}).address("", address, false); err == nil {
			t.Fatal("missing interface accepted")
		}
	}
}

// The journal must be writable before a bypass is installed.
func TestNoBypassWithoutRecoveryFile(t *testing.T) {
	link, k, want := openReviewTunnel(t)
	dir := link.helper.runDirectory
	link.helper.runDirectory = filepath.Join(dir, "missing")
	got := link.set(want)
	link.helper.runDirectory = dir
	defer link.close()
	if got.FailedCount == 0 || k.has("198.51.100.53/32") {
		t.Fatalf("unrecorded bypass %+v", got)
	}
}

// Stage both owners before the first publication and force the loser to clean up last.
func TestConcurrentResolverClaims(t *testing.T) {
	first := newTestHelper(t, newTestKernel())
	second := newTestHelper(t, newTestKernel())
	second.uid = first.uid + 1
	second.namesDirectory = first.namesDirectory
	directory, err := first.lockNames()
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	if other, err := os.OpenFile(second.namesDirectory, unix.O_RDONLY|unix.O_EXLOCK|unix.O_NONBLOCK, 0); err == nil {
		other.Close()
		t.Fatal("both owners acquired the directory")
	}
	zone := "test.example"
	path := filepath.Join(first.namesDirectory, zone)
	staged := func(h *helper) string {
		name := filepath.Join(h.namesDirectory, "."+h.owner())
		if err := writeNew(name, []byte(namePrefix+h.owner()+nameSuffix+"\n")); err != nil {
			t.Fatal(err)
		}
		return name
	}
	a, b := staged(first), staged(second)
	if err := publishName(a, path, false); err != nil {
		t.Fatal(err)
	}
	if err := publishName(b, path, false); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second claim %v", err)
	}
	os.Remove(a)
	os.Remove(b)
	directory.Close()
	loser := &tunnel{helper: second}
	if loser.setNames([]string{zone}, netip.MustParseAddr("192.0.2.53")) {
		t.Fatal("second owner took the zone")
	}
	loser.setNames(nil, netip.Addr{})
	if nameOwner(path) != first.owner() {
		t.Fatal("winner lost the zone")
	}
}

// A different program installed the same host route without our static flag.
func TestClosePreservesReplacementBypass(t *testing.T) {
	link, k, want := openReviewTunnel(t)
	link.set(want)
	for i := range k.held {
		if k.held[i].To.IsSingleIP() && k.held[i].Index == 4 {
			k.held[i].flags &^= unix.RTF_STATIC
		}
	}
	link.close()
	link.helper.clearLeft()
	if !k.has("198.51.100.53/32") {
		t.Fatal("deleted replacement")
	}
}

// A replacement first adds the new address. A refused withdrawal stays pending for the next snapshot.
type recordingAddresses struct {
	*testKernel
	removed []netip.Addr
}

// Use the native request builder for both withdrawals without modifying the host.
func (self *recordingAddresses) address(name string, addr netip.Addr, on bool) error {
	if !on && addr.Is6() {
		return removeIpv6(name, addr, func(_ int, _ uint, request *in6Ifreq) error {
			self.removed = append(self.removed, netip.AddrFrom16(request.Addr.Addr))
			if len(self.removed) == 1 {
				return unix.EPERM
			}
			return self.testKernel.address(name, addr, false)
		})
	}
	return self.testKernel.address(name, addr, on)
}

// A live interface loses both old and replacement addresses before its descriptor closes.
func TestIpv6ReplacementRetriesWithdrawal(t *testing.T) {
	link, k, _ := openReviewTunnel(t)
	defer link.close()
	recording := &recordingAddresses{testKernel: k}
	link.helper.kernel = recording
	a, b := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	link.set(&tunhelper.Set{Addresses: []netip.Addr{a}})
	if link.set(&tunhelper.Set{Addresses: []netip.Addr{b}}).FailedCount != 1 {
		t.Fatal("withdrawal was not retried")
	}
	link.set(&tunhelper.Set{Addresses: []netip.Addr{b}})
	link.set(&tunhelper.Set{})
	if len(k.addresses) != 0 || !slices.Equal(recording.removed, []netip.Addr{a, a, b}) {
		t.Fatalf("held %v, removed %v", k.addresses, recording.removed)
	}
}

func testPrefixes(texts ...string) []netip.Prefix { return prefixes(texts...) }

func testJoined(to string, address string) []heldRoute {
	held := testHeld(to, "", 4, 0)
	held.from = netip.MustParseAddr(address)
	return []heldRoute{held}
}

func testHandedOut(to string, router string) heldRoute {
	held := testHeld(to, router, 4, unix.RTF_STATIC)
	held.from = netip.MustParseAddr("192.0.2.2")
	return held
}

func testOfVpn(to string, index int) heldRoute { return testHeld(to, "", index, 0) }

func testWinsSingle(heldRoute) bool { return false }

// macOS finds no router whose address is in the tunnel, so what goes by it is lost, and counted.
const testSecondRouterLeftCount = 1

func newTestOwn(t *testing.T, vpn int, more ...heldRoute) *testOwn {
	t.Helper()
	own := &testOwn{t: t, kernel: newTestKernel(more...)}
	own.before = slices.Clone(own.kernel.held)
	own.helper = newTestHelper(t, own.kernel)
	own.caller = callTestHelper(t, own.helper)
	own.caller.open().Close()
	return own
}

func (self *testOwn) way(to string, bound int) int {
	way, _ := self.kernel.way(netip.MustParseAddr(to), bound)
	return way
}

func (self *testOwn) named() bool {
	entries, _ := os.ReadDir(self.helper.namesDirectory)
	return 0 < len(entries)
}
