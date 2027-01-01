//go:build darwin || linux

// A helper of the test's own for ur's side on macOS and Linux: it answers on a real socket, opens nothing and does nothing.

package cli

import (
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
	build      int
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
}

func newTestTunHelper(t *testing.T) *testTunHelper {
	t.Helper()
	// t.TempDir's path is longer than a socket's may be
	directory, err := os.MkdirTemp("/tmp", "ur-th")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	self := &testTunHelper{build: tunhelper.Build, socketPath: filepath.Join(directory, "s"), device: "utun99"}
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
