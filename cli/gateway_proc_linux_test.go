// The gateway's two readings of the kernel's connections on Linux (gateway_run_peer_linux.go, gateway_holder_linux.go),
// on this process's own sockets.

package cli

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar"
)

// Set in the copy of this program whose first thread is in an empty network of its own.
const testUrFirstThreadApartVariable = "UR_TEST_FIRST_THREAD_APART"

// The program's first thread runs the inits. Locked here, it stays with the main goroutine, and every test runs on
// another thread, in the network the program was started in.
func init() {
	if os.Getenv(testUrFirstThreadApartVariable) == "" {
		return
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		panic(err)
	}
}

// A runner's connection as another caller's, whose address no socket has.
type testUrGatewayStrangerConn struct {
	net.Conn
	remote net.Addr
}

func (self *testUrGatewayStrangerConn) RemoteAddr() net.Addr {
	return self.remote
}

// Asks both lookups of a loopback connection of this process: they name it, and nobody is named for a caller that no
// socket has, for one asked from another network, and for one that closed.
func testUrGatewayLookups(t *testing.T) {
	t.Helper()
	settings := sidecar.DefaultGatewaySettings()
	// a busy machine is no part of what this shows
	settings.HolderLookupTimeout = time.Minute
	peer, holder := urGatewayRunPeer(settings), urGatewayPortHolder(settings)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	caller, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer caller.Close()
	runner, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	if pid, err := peer(runner); err != nil || pid != os.Getpid() {
		t.Errorf("the caller is %d, %v, not this process, %d", pid, err, os.Getpid())
	}
	if text := holder(listener.Addr().String()); !strings.HasPrefix(text, fmt.Sprintf("pid %d ", os.Getpid())) {
		t.Errorf("the port's holder is %q, not this process, %d", text, os.Getpid())
	}

	refused := func(what string, conn net.Conn) {
		t.Helper()
		if pid, err := peer(conn); pid != 0 || !errors.Is(err, sidecar.ErrProcessUnknown) {
			t.Errorf("%s: the caller is %d, %v", what, pid, err)
		}
	}
	// the listener's own port is no caller's
	refused("a caller that no socket has", &testUrGatewayStrangerConn{Conn: runner, remote: listener.Addr()})
	if os.Geteuid() == 0 {
		asked := make(chan error, 1)
		go func() {
			// never unlocked, so the thread and its network end with it
			runtime.LockOSThread()
			err := unix.Unshare(unix.CLONE_NEWNET)
			if err == nil {
				refused("asked from another network", runner)
			}
			asked <- err
		}()
		if err := <-asked; err != nil {
			t.Error(err)
		}
	}
	if err := caller.Close(); err != nil {
		t.Fatal(err)
	}
	refused("a caller that closed", runner)
}

func TestUrGatewayLookupsNameTheCaller(t *testing.T) {
	testUrGatewayLookups(t)
}

// The same while the program's first thread is in another network, as the daemon's may be while it works in a
// container's: /proc/net shows that thread's.
func TestUrGatewayLookupsWhileTheFirstThreadIsApart(t *testing.T) {
	if os.Getenv(testUrFirstThreadApartVariable) == "" {
		if os.Geteuid() != 0 {
			t.Skip("needs root, which the room and a privileged Linux runner give")
		}
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		command := exec.CommandContext(t.Context(), executable, "-test.run=^"+t.Name()+"$", "-test.v")
		command.Env = append(os.Environ(), testUrFirstThreadApartVariable+"=1")
		output, err := command.CombinedOutput()
		if err != nil || !strings.Contains(string(output), "--- PASS: "+t.Name()) {
			t.Fatalf("%v\n%s", err, output)
		}
		return
	}
	first, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	own, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	if first == own {
		t.Fatal("the first thread is in this network too")
	}
	testUrGatewayLookups(t)
}
