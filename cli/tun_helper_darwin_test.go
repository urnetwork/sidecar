//go:build darwin

// ur tun by way of its root helper, over a helper of the test's own that answers on a real socket: what is asked of it,
// in which order beside the sockets' binding, and what happens when it ends. cli/ur-tun-helper has the real one's tests.

package cli

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/tunhelper"
)

// A helper that opens nothing and says what it is told to.
type testTunHelper struct {
	socketPath string

	stateLock sync.Mutex
	// each set as it came, and the connections it has
	sets  []*tunhelper.Set
	conns []*net.UnixConn
	calls int
	// what it answers a set, nil for all done
	answer func(wanted *tunhelper.Set) *tunhelper.Done
	// whether it takes this ur for none of ours
	refuses bool
}

func newTestTunHelper(t *testing.T) *testTunHelper {
	t.Helper()
	// t.TempDir's path is longer than a socket's may be
	directory, err := os.MkdirTemp("/tmp", "ur-th")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	self := &testTunHelper{socketPath: filepath.Join(directory, "s")}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: self.socketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			go self.serve(conn)
		}
	}()
	return self
}

func (self *testTunHelper) serve(conn *net.UnixConn) {
	defer conn.Close()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.calls += 1
	}()
	hello := &tunhelper.Hello{}
	if tunhelper.Read(conn, hello) != nil {
		return
	}
	welcome := &tunhelper.Welcome{Protocol: tunhelper.Protocol, Build: tunhelper.Build}
	if self.refuses {
		welcome.Refused = true
	}
	if !hello.Open || self.refuses {
		wire, _ := tunhelper.Encode(welcome)
		conn.Write(wire)
		return
	}
	welcome.Device = "utun99"
	wire, _ := tunhelper.Encode(welcome)
	device, packets, err := os.Pipe()
	if err != nil {
		return
	}
	defer packets.Close()
	conn.WriteMsgUnix(wire, unix.UnixRights(int(device.Fd())), nil)
	device.Close()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.conns = append(self.conns, conn)
	}()
	for {
		wanted := &tunhelper.Set{}
		if tunhelper.Read(conn, wanted) != nil || wanted.Check() != nil {
			return
		}
		done := &tunhelper.Done{Names: true}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.sets = append(self.sets, wanted)
			if wanted.DefaultTraffic {
				done.DefaultTraffic = tunhelper.DefaultOn
			}
			if self.answer != nil {
				done = self.answer(wanted)
			}
		}()
		wire, _ := tunhelper.Encode(done)
		conn.Write(wire)
	}
}

// Ends the connections it has, as a helper that died does.
func (self *testTunHelper) die() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, conn := range self.conns {
		conn.Close()
	}
	self.conns = nil
}

func (self *testTunHelper) last(t *testing.T) *tunhelper.Set {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.sets) == 0 {
		t.Fatal("the helper was asked nothing")
	}
	return self.sets[len(self.sets)-1]
}

func (self *testTunHelper) counts() (int, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.calls, len(self.conns)
}

// macOS' system over world's kernel and device, a person's, with helper to call.
func testTunHelperSystem(world *testDarwinWorld, helper *testTunHelper) *urTunHelperSystem {
	return &urTunHelperSystem{
		urTunDarwinSystem: world.system,
		privileged:        func() bool { return false },
		socketPath:        helper.socketPath,
		device: func(file *os.File) (tun.Device, error) {
			if _, err := file.Stat(); err != nil {
				return nil, err
			}
			file.Close()
			return world.device, nil
		},
	}
}

func openTestTunHelper(t *testing.T) (*testDarwinWorld, *testTunHelper, *urTunHelperInterface) {
	t.Helper()
	world, helper := newTestDarwinWorld(t), newTestTunHelper(t)
	opened, err := testTunHelperSystem(world, helper).Open("ur-test", connect.DefaultTunnelMtu)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { opened.Close() })
	return world, helper, opened.(*urTunHelperInterface)
}

func testPrefixes(texts ...string) []netip.Prefix {
	prefixes := []netip.Prefix{}
	for _, text := range texts {
		prefixes = append(prefixes, netip.MustParsePrefix(text))
	}
	return prefixes
}

// Each change sends all that is wanted, the changes before it too.
func TestTunHelperAsksForAllThatIsWanted(t *testing.T) {
	world, helper, iface := openTestTunHelper(t)
	if iface.Name() != "utun99" {
		t.Fatalf("named %s", iface.Name())
	}
	address := netip.MustParseAddr("100.70.1.7")
	if err := iface.SetAddresses([]netip.Addr{address}); err != nil {
		t.Fatal(err)
	}
	if left, err := iface.SetRoutes(testPrefixes("100.70.0.0/16")); len(left) != 0 || err != nil {
		t.Fatalf("left %v, %v", left, err)
	}
	resolver := netip.MustParseAddr("100.70.0.53")
	if step, err := iface.SetResolver(resolver, []string{"plum.ur.network", "70.100.in-addr.arpa"}); step != "" || err != nil {
		t.Fatalf("%q, %v", step, err)
	}
	if err := iface.SetTranslator(netip.MustParseAddr("fd12::1"), netip.MustParsePrefix("fd12:0:0:1::/96")); err != nil {
		t.Fatal(err)
	}
	want := &tunhelper.Set{
		Addresses: []netip.Addr{address, netip.MustParseAddr("fd12::1")},
		Routes:    testPrefixes("100.70.0.0/16", "fd12:0:0:1::/96"),
		Zones:     []string{"plum.ur.network", "70.100.in-addr.arpa"},
		Resolver:  resolver,
	}
	if got := helper.last(t); !reflect.DeepEqual(got, want) {
		t.Fatalf("asked for %+v", got)
	}
	// no command of this daemon's own touches the system
	if calls := world.kernel.take(); 0 < len(calls) {
		t.Fatalf("the daemon itself did %v", calls)
	}
}

// The helper says how many routes another interface has, and ur ifconfig says which: the table has them.
func TestTunHelperNamesTheRoutesThatAnotherHas(t *testing.T) {
	world, helper, iface := openTestTunHelper(t)
	other := iface.index + 1
	held := func(to string, index int, flags int) urTunDarwinRoute {
		return urTunDarwinRoute{dst: netip.MustParsePrefix(to), index: index, flags: unix.RTF_UP | flags}
	}
	// a carrier's range around the network's block, which the helper takes all the same, and what holds nothing
	world.kernel.table = []urTunDarwinRoute{
		held("0.0.0.0/0", other, 0), held("100.64.0.0/10", other, 0), held("100.70.0.0/16", iface.index, 0),
		held("100.71.0.0/16", other, unix.RTF_IFSCOPE), held("100.71.0.0/16", iface.index, 0),
		held("100.72.3.9/32", other, 0), held("10.0.0.0/8", other, 0),
	}
	routes := testPrefixes("100.70.0.0/16", "100.72.3.9/32", "100.71.0.0/16", "10.7.0.0/16")
	helper.answer = func(wanted *tunhelper.Set) *tunhelper.Done { return &tunhelper.Done{LeftCount: 2} }
	if left, err := iface.SetRoutes(routes); !slices.Equal(left, testPrefixes("100.72.3.9/32", "10.7.0.0/16")) || err != nil {
		t.Fatalf("left %v, %v", left, err)
	}
	// where the helper left none, the table isn't asked: another's route may have come since
	helper.answer = nil
	if left, err := iface.SetRoutes(routes); len(left) != 0 || err != nil {
		t.Fatalf("left %v, %v", left, err)
	}
}

// What is out of the helper's bounds would end the tunnel: it is left out, and named.
func TestTunHelperLeavesOutWhatItWouldRefuse(t *testing.T) {
	_, helper, iface := openTestTunHelper(t)
	if err := iface.SetAddresses([]netip.Addr{netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("100.70.1.7")}); err != nil {
		t.Fatal(err)
	}
	if left, err := iface.SetRoutes(testPrefixes("0.0.0.0/1", "100.70.0.0/16", "224.0.0.0/8")); !slices.Equal(left, testPrefixes("0.0.0.0/1", "224.0.0.0/8")) || err != nil {
		t.Fatalf("left %v, %v", left, err)
	}
	step, err := iface.SetResolver(netip.MustParseAddr("100.70.0.53"), []string{"plum.ur.network", "plum.example"})
	if err != nil || !strings.Contains(step, "/etc/resolver/plum.example") {
		t.Fatalf("%q, %v", step, err)
	}
	got := helper.last(t)
	if len(got.Addresses) != 1 || len(got.Routes) != 1 || !slices.Equal(got.Zones, []string{"plum.ur.network"}) {
		t.Fatalf("asked for %+v", got)
	}
	if err := got.Check(); err != nil {
		t.Fatal(err)
	}
}

// The daemon's own sockets are bound before default traffic is asked for and let go after it is off.
func TestTunHelperBindsBeforeDefaultTraffic(t *testing.T) {
	world, helper, iface := openTestTunHelper(t)
	bound := 0
	helper.answer = func(wanted *tunhelper.Set) *tunhelper.Done {
		bound = len(world.bindings)
		done := &tunhelper.Done{Names: true}
		if wanted.DefaultTraffic {
			done.DefaultTraffic = tunhelper.DefaultOn
		}
		return done
	}
	resolver := netip.MustParseAddr("198.51.100.53")
	if err := iface.SetCarved([]netip.Addr{resolver}); err != nil {
		t.Fatal(err)
	}
	if on, err := iface.SetExits(true); !on || err != nil {
		t.Fatalf("%v, %v", on, err)
	}
	if bound != 1 || <-world.bindings != [2]uint32{4, 4} {
		t.Fatal("default traffic was asked for before the binding")
	}
	<-world.kicks
	if got := helper.last(t); !got.DefaultTraffic || !slices.Equal(got.Keep, []netip.Addr{resolver}) {
		t.Fatalf("asked for %+v", got)
	}
	// the same again binds nothing anew and asks once more, for the helper to follow the default route
	if on, err := iface.SetExits(true); !on || err != nil || 0 < len(world.bindings)+len(world.kicks) {
		t.Fatalf("%v, %v", on, err)
	}
	if on, err := iface.SetExits(false); on || err != nil || helper.last(t).DefaultTraffic {
		t.Fatalf("%v, %v", on, err)
	}
	if bound != 0 || <-world.bindings != [2]uint32{0, 0} {
		t.Fatal("the binding went before default traffic did")
	}
}

// Where the helper holds default traffic, ur tun says why and the sockets are free again.
func TestTunHelperHoldsDefaultTraffic(t *testing.T) {
	for word, want := range map[string]error{
		tunhelper.DefaultHalfInUse:      errUrTunExitsHalfInUse,
		tunhelper.DefaultNoDefaultRoute: errUrTunExitsNoDefault,
		tunhelper.DefaultRefused:        nil,
		"a word of a later helper's":    nil,
	} {
		world, helper, iface := openTestTunHelper(t)
		helper.answer = func(wanted *tunhelper.Set) *tunhelper.Done {
			if wanted.DefaultTraffic {
				return &tunhelper.Done{DefaultTraffic: word}
			}
			return &tunhelper.Done{}
		}
		on, err := iface.SetExits(true)
		if on || err == nil || want != nil && !errors.Is(err, want) {
			t.Errorf("%s: %v, %v", word, on, err)
		}
		if helper.last(t).DefaultTraffic || <-world.bindings != [2]uint32{4, 4} || <-world.bindings != [2]uint32{0, 0} {
			t.Errorf("%s: something of it stays", word)
		}
	}
}

func TestTunHelperIsNotAskedByRoot(t *testing.T) {
	world, helper := newTestDarwinWorld(t), newTestTunHelper(t)
	system := testTunHelperSystem(world, helper)
	system.privileged = func() bool { return true }
	iface, err := system.Open("ur-test", connect.DefaultTunnelMtu)
	if err != nil {
		t.Fatal(err)
	}
	defer iface.Close()
	if _, ok := iface.(*urTunDarwinInterface); !ok {
		t.Fatalf("root's tunnel is a %T", iface)
	}
	if calls, _ := helper.counts(); calls != 0 {
		t.Fatal("root asked the helper")
	}
}

func TestTunHelperMissingIsAPrivilege(t *testing.T) {
	world, helper := newTestDarwinWorld(t), newTestTunHelper(t)
	system := testTunHelperSystem(world, helper)
	system.socketPath += "x"
	_, err := system.Open("ur-test", connect.DefaultTunnelMtu)
	if !errors.Is(err, errUrTunPrivilege) || !strings.Contains(err.Error(), urTunHelperRefusal) {
		t.Fatalf("open: %v", err)
	}
	// with nothing there, nothing is left of a past one either
	system.ClearPastEnd("ur-test")
	system.socketPath = helper.socketPath
	system.ClearPastEnd("ur-test")
	if calls, open := helper.counts(); calls != 1 || open != 0 {
		t.Fatalf("%d calls, %d tunnels", calls, open)
	}
}

// One's own build, at a helper that an ur of ours installed, hears which command puts that right.
func TestTunHelperTakesNoUrThatIsNotOurs(t *testing.T) {
	helper := newTestTunHelper(t)
	helper.refuses = true
	opened, err := testTunHelperSystem(newTestDarwinWorld(t), helper).Open("ur-test", connect.DefaultTunnelMtu)
	if opened != nil || !errors.Is(err, errUrTunHelperNotOurs) || !strings.Contains(err.Error(), "run its own ur tun helper install") {
		t.Fatalf("%v %v", opened, err)
	}
}

// A helper that ends takes the device with it, and whoever reads there learns why. One that ends since it was asked to
// is no loss.
func TestTunHelperLostEndsTheTunnel(t *testing.T) {
	_, helper, iface := openTestTunHelper(t)
	if err := iface.SetAddresses(nil); err != nil {
		t.Fatal(err)
	}
	helper.die()
	if _, err := iface.Read([][]byte{make([]byte, 64)}, make([]int, 1), 4); !errors.Is(err, errUrTunHelperLost) {
		t.Fatalf("read: %v", err)
	}
	if err := iface.SetAddresses(nil); !errors.Is(err, errUrTunHelperLost) {
		t.Fatalf("set: %v", err)
	}
	if err := iface.Close(); err != nil {
		t.Fatal(err)
	}
	if err := iface.SetAddresses(nil); !errors.Is(err, errUrTunClosed) {
		t.Fatalf("set once closed: %v", err)
	}
}

// The daemon brings a tunnel back whose helper ended, with nobody asked, until ur tun down.
func TestLostTunComesBack(t *testing.T) {
	world, helper := newTestDarwinWorld(t), newTestTunHelper(t)
	system := testTunHelperSystem(world, helper)
	system.device = func(file *os.File) (tun.Device, error) {
		file.Close()
		return newTestDarwinDevice(), nil
	}
	networkId := sidecar.NewId()
	bridges, _ := newTestUrBridgeDaemon(t, system, networkId, false)
	if _, err := bridges.tunUp(networkId, nil, nil); err != nil {
		t.Fatal(err)
	}
	first := bridges.tun
	helper.die()
	deadline := time.Now().Add(30 * time.Second)
	for {
		tun := func() *urTun {
			bridges.stateLock.Lock()
			defer bridges.stateLock.Unlock()
			return bridges.tun
		}()
		if tun != nil && tun != first {
			break
		}
		if deadline.Before(time.Now()) {
			t.Fatal("the tunnel did not come back")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !bridges.tunDown() || bridges.holdsTun() {
		t.Fatal("ur tun down ends it")
	}
	if _, open := helper.counts(); open != 1 {
		t.Fatalf("%d tunnels were opened after the first", open)
	}
}
