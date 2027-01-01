//go:build darwin || linux

// A helper of the test's own for ur's side on macOS and Linux: it answers on a real socket, opens nothing and does nothing.

package cli

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar/tunhelper"
)

// A helper that opens nothing and says what it is told to.
type testTunHelper struct {
	socketPath string
	// the tunnel's name
	device string

	stateLock sync.Mutex
	// each set as it came, and the connections it has
	sets  []*tunhelper.Set
	conns []*net.UnixConn
	calls int
	// what it answers a set, nil for all done
	answer func(wanted *tunhelper.Set) *tunhelper.Done
	// whether it takes this ur for none of ours
	refuses bool
	// its number
	build int
}

func newTestTunHelper(t *testing.T) *testTunHelper {
	t.Helper()
	// t.TempDir's path is longer than a socket's may be
	directory, err := os.MkdirTemp("/tmp", "ur-th")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	self := &testTunHelper{socketPath: filepath.Join(directory, "s"), device: "utun99", build: tunhelper.Build}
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
	welcome := &tunhelper.Welcome{Protocol: tunhelper.Protocol, Build: self.build}
	if self.refuses {
		welcome.Refused = true
	}
	if !hello.Open || self.refuses {
		wire, _ := tunhelper.Encode(welcome)
		conn.Write(wire)
		return
	}
	welcome.Device = self.device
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

func testPrefixes(texts ...string) []netip.Prefix {
	prefixes := []netip.Prefix{}
	for _, text := range texts {
		prefixes = append(prefixes, netip.MustParsePrefix(text))
	}
	return prefixes
}

// What the person hears is left to another interface is exactly that: the tunnel may have a range by its two halves, and
// another interface a part of one.
func TestTunHeldByOther(t *testing.T) {
	held := func(own bool, ranges ...string) []urTunHeldRoute {
		table := []urTunHeldRoute{}
		for _, to := range testPrefixes(ranges...) {
			table = append(table, urTunHeldRoute{to: to, own: own})
		}
		return table
	}
	for name, c := range map[string]struct {
		own    []string
		others []string
		want   bool
	}{
		"nobody has it":                       {nil, nil, false},
		"the tunnel alone":                    {[]string{"10.20.0.0/16"}, nil, false},
		"another alone":                       {nil, []string{"10.20.0.0/16"}, true},
		"both, by the same range":             {[]string{"10.20.0.0/16"}, []string{"10.20.0.0/16"}, false},
		"the tunnel by halves":                {[]string{"10.20.0.0/17", "10.20.128.0/17"}, []string{"10.20.0.0/16"}, false},
		"the tunnel by one half":              {[]string{"10.20.0.0/17"}, []string{"10.20.0.0/16"}, true},
		"another around it":                   {nil, []string{"10.0.0.0/8"}, true},
		"another around it, and the tunnel":   {[]string{"10.20.0.0/16"}, []string{"10.0.0.0/8"}, false},
		"another has a part":                  {[]string{"10.20.0.0/16"}, []string{"10.20.5.0/24"}, true},
		"another's part, by the tunnel's own": {[]string{"10.20.0.0/16", "10.20.5.0/25", "10.20.5.128/25"}, []string{"10.20.5.0/24"}, false},
		"another's is elsewhere":              {[]string{"10.20.0.0/16"}, []string{"10.21.0.0/16"}, false},
	} {
		if got := urTunHeldByOther(append(held(true, c.own...), held(false, c.others...)...), netip.MustParsePrefix("10.20.0.0/16")); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// What other interfaces have of the network's own ranges is news once, whatever it is, and nothing else is.
func TestTunHelperSeesWhatOthersHaveOfTheNetworksOwn(t *testing.T) {
	held, heldErr := []urTunHeldRoute{}, error(nil)
	iface := &urTunHelperInterface{host: &urTunHelperHost{heldRoutes: func(string) ([]urTunHeldRoute, error) { return held, heldErr }}}
	iface.SetOwn(testPrefixes("10.20.0.0/16", "0.0.0.0/0"))
	iface.translatorAddress, iface.translatorInstances = netip.MustParseAddr("fd12::1"), netip.MustParsePrefix("fd12:0:0:1::/96")
	for _, c := range []struct {
		name string
		own  string
		also string
		err  error
		want bool
	}{
		{name: "nothing yet"},
		{name: "a home's range, and the tunnel's own", own: "10.20.0.0/16", also: "192.168.1.0/24"},
		{name: "a part", own: "10.20.0.0/16", also: "10.20.5.0/24", want: true},
		{name: "the same again", own: "10.20.0.0/16", also: "10.20.5.0/24"},
		{name: "the tunnel's halves of it", own: "10.20.5.0/25", also: "10.20.5.0/24"},
		{name: "a table that doesn't read", err: errors.New("no table")},
		{name: "the part again", also: "10.20.5.0/24"},
		{name: "gone", want: true},
		{name: "a range around it", also: "10.0.0.0/8", want: true},
		{name: "the translator's", also: "fd12:0:0:1::/64", want: true},
	} {
		held, heldErr = []urTunHeldRoute{}, c.err
		if c.own != "" {
			held = append(held, urTunHeldRoute{to: netip.MustParsePrefix(c.own), own: true})
		}
		if c.also != "" {
			held = append(held, urTunHeldRoute{to: netip.MustParsePrefix(c.also)})
		}
		if got := iface.OwnChanged(); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
