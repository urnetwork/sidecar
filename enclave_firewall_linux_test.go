//go:build linux && ur_enclave

// The host firewall on a real kernel (enclave_firewall_linux.go): nft applies the table in a network namespace of the
// test's own, so the runner's own network is never touched, and reads it back as rendered; then a socket without the
// transport mark cannot send out of the host interface, one with it can, and TCP 25 cannot leave even marked. It needs
// root, nft and the dummy interface, which a privileged Linux runner gives, and skips with the reason elsewhere.

package sidecar

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The host interface of the test's namespace.
const testEnclaveLiveInterface = "eth-test"

// What the live tests need, or why they skip.
func testEnclaveLiveNeeds(t *testing.T, tools ...string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root, which a privileged Linux runner gives")
	}
	for _, tool := range tools {
		if _, err := os.Stat(tool); err != nil {
			t.Skipf("needs %s in the image: %v", tool, err)
		}
	}
}

// A send of a UDP datagram to a documentation address through a socket marked with mark (0 for none): nil where the
// kernel took it, the error where the output chain dropped it.
func testEnclaveLiveSend(mark uint32, port int) error {
	socket, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(socket)
	if mark != 0 {
		if err := unix.SetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_MARK, int(mark)); err != nil {
			return err
		}
	}
	address := &unix.SockaddrInet4{Port: port, Addr: [4]byte{198, 51, 100, 7}}
	return unix.Sendto(socket, []byte("synthetic"), 0, address)
}

// A non-blocking TCP connect to port on a documentation address through a socket marked with mark: nil where the SYN
// left. The kernel says EINPROGRESS of a SYN that the output chain dropped too, so the interface's count decides.
func testEnclaveLiveConnect(mark uint32, port int) error {
	socket, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer unix.Close(socket)
	if err := unix.SetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_MARK, int(mark)); err != nil {
		return err
	}
	before, err := testEnclaveLiveSent()
	if err != nil {
		return err
	}
	if err := unix.Connect(socket, &unix.SockaddrInet4{Port: port, Addr: [4]byte{198, 51, 100, 7}}); err != nil && !errors.Is(err, unix.EINPROGRESS) {
		return err
	}
	after, err := testEnclaveLiveSent()
	if err != nil {
		return err
	}
	if after == before {
		return errors.New("no SYN left")
	}
	return nil
}

// How many packets the test's interface has sent, in the calling thread's namespace.
func testEnclaveLiveSent() (string, error) {
	text, err := os.ReadFile("/proc/thread-self/net/dev")
	if err != nil {
		return "", err
	}
	for line := range strings.Lines(string(text)) {
		if fields := strings.Fields(line); len(fields) == 17 && fields[0] == testEnclaveLiveInterface+":" {
			return fields[10], nil
		}
	}
	return "", errors.New("the interface isn't there")
}

// The table in a namespace of the test's own: read back as rendered; an unmarked send out of the host interface
// refused, a marked one taken; a marked TCP connect to 25 refused while one to another port leaves; under direct an
// unmarked send taken, and TCP 25 still refused.
func TestEnclaveFirewallLive(t *testing.T) {
	settings := DefaultEnclaveFirewallSettings()
	testEnclaveLiveNeeds(t, settings.NftPath, "/usr/sbin/ip")
	errs := make(chan error, 1)
	go func() {
		// the namespace is this thread's alone, and the thread ends with it
		runtime.LockOSThread()
		errs <- func() error {
			if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
				return err
			}
			for _, args := range [][]string{
				{"link", "set", "lo", "up"},
				{"link", "add", testEnclaveLiveInterface, "type", "dummy"},
				{"addr", "add", "192.0.2.10/24", "dev", testEnclaveLiveInterface},
				{"link", "set", testEnclaveLiveInterface, "up"},
				{"route", "add", "default", "via", "192.0.2.1", "dev", testEnclaveLiveInterface},
			} {
				if output, err := exec.Command("/usr/sbin/ip", args...).CombinedOutput(); err != nil {
					return errors.New(string(output))
				}
			}
			if err := testEnclaveLiveSend(0, 9); err != nil {
				return errors.New("an unmarked send failed before the table: " + err.Error())
			}
			firewall := NewEnclaveHostFirewall(&EnclaveHostFirewallArgs{Settings: settings})
			if err := firewall.Install(context.Background(), &EnclaveFirewallPlan{TunInterface: "ur-test", Mode: EnclaveEgressNone}); err != nil {
				return err
			}
			if err := testEnclaveLiveSend(0, 9); err == nil {
				return errors.New("an unmarked socket sent out of the host interface")
			}
			if err := testEnclaveLiveSend(settings.TransportMark, 9); err != nil {
				return errors.New("a marked socket could not send: " + err.Error())
			}
			if err := testEnclaveLiveConnect(settings.TransportMark, 25); err == nil {
				return errors.New("a marked TCP connect to 25 left")
			}
			if err := testEnclaveLiveConnect(settings.TransportMark, 9); err != nil {
				return errors.New("a marked TCP connect could not leave: " + err.Error())
			}
			if err := firewall.SetMode(context.Background(), EnclaveEgressDirect); err != nil {
				return err
			}
			if err := testEnclaveLiveSend(0, 9); err != nil {
				return errors.New("under direct an unmarked socket could not send: " + err.Error())
			}
			if err := testEnclaveLiveConnect(0, 25); err == nil {
				return errors.New("TCP 25 left under direct")
			}
			return nil
		}()
	}()
	if err := <-errs; err != nil {
		t.Fatal(err)
	}
}

// A network namespace of a thread's own, which runs what it is given until the test ends.
type testEnclaveLiveSpace struct {
	threadId int
	calls    chan func()
}

func newTestEnclaveLiveSpace(t *testing.T) *testEnclaveLiveSpace {
	t.Helper()
	self := &testEnclaveLiveSpace{calls: make(chan func())}
	made := make(chan error, 1)
	go func() {
		// the thread, and its namespace, end with the goroutine
		runtime.LockOSThread()
		err := unix.Unshare(unix.CLONE_NEWNET)
		self.threadId = unix.Gettid()
		made <- err
		for err == nil {
			call, ok := <-self.calls
			if !ok {
				return
			}
			call()
		}
	}()
	if err := <-made; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { close(self.calls) })
	return self
}

func (self *testEnclaveLiveSpace) do(t *testing.T, call func() error) {
	t.Helper()
	done := make(chan error, 1)
	self.calls <- func() { done <- call() }
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func (self *testEnclaveLiveSpace) ip(t *testing.T, commands ...string) {
	t.Helper()
	self.do(t, func() error {
		for _, command := range commands {
			if output, err := exec.Command("/usr/sbin/ip", strings.Fields(command)...).CombinedOutput(); err != nil {
				return errors.New(command + ": " + string(output))
			}
		}
		return nil
	})
}

// A connection that direct let out of the host interface ends with direct: once the mode is narrowed nothing more of it
// leaves, and under direct again it goes on, so it was the table that held it.
func TestEnclaveFirewallEndsWhatDirectLetOut(t *testing.T) {
	settings := DefaultEnclaveFirewallSettings()
	testEnclaveLiveNeeds(t, settings.NftPath, "/usr/sbin/ip")
	host, container, outside := newTestEnclaveLiveSpace(t), newTestEnclaveLiveSpace(t), newTestEnclaveLiveSpace(t)
	network := &EnclaveContainerNetwork{
		HostInterface: "ve-test", ContainerInterface: "host0", HostPrefix: netip.MustParsePrefix("10.88.0.1/30"),
		ContainerAddress: netip.MustParseAddr("10.88.0.2"), DnsPort: 53,
	}
	host.ip(t,
		"link add ve-test type veth peer name host0 netns "+strconv.Itoa(container.threadId),
		"link add "+testEnclaveLiveInterface+" type veth peer name out0 netns "+strconv.Itoa(outside.threadId),
		"addr add 10.88.0.1/30 dev ve-test", "link set ve-test up",
		"addr add 192.0.2.10/24 dev "+testEnclaveLiveInterface, "link set "+testEnclaveLiveInterface+" up",
		"route add default via 192.0.2.1")
	container.ip(t, "addr add 10.88.0.2/30 dev host0", "link set host0 up", "route add default via 10.88.0.1")
	outside.ip(t, "addr add 192.0.2.1/24 dev out0", "addr add 198.51.100.7/32 dev out0", "link set out0 up")
	host.do(t, func() error { return os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644) })

	var listener net.Listener
	outside.do(t, func() (err error) {
		listener, err = net.Listen("tcp4", "198.51.100.7:9000")
		return err
	})
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go io.Copy(conn, conn)
		}
	}()
	firewall := NewEnclaveHostFirewall(&EnclaveHostFirewallArgs{Settings: settings})
	host.do(t, func() error {
		return errors.Join(firewall.Install(context.Background(), &EnclaveFirewallPlan{TunInterface: "ur-test", Mode: EnclaveEgressDirect}),
			firewall.AdmitContainer(context.Background(), network))
	})
	var conn net.Conn
	dial := func(timeout time.Duration) (err error) {
		conn, err = net.DialTimeout("tcp4", "198.51.100.7:9000", timeout)
		return err
	}
	container.do(t, func() error { return dial(10 * time.Second) })
	defer conn.Close()
	echoed := func(timeout time.Duration) error {
		conn.SetDeadline(time.Now().Add(timeout))
		if _, err := conn.Write([]byte("x")); err != nil {
			return err
		}
		_, err := io.ReadFull(conn, make([]byte, 1))
		return err
	}
	if err := echoed(10 * time.Second); err != nil {
		t.Fatalf("under direct: %v", err)
	}
	for _, mode := range []EnclaveEgressMode{EnclaveEgressNone, EnclaveEgressAuto} {
		host.do(t, func() error { return firewall.SetMode(context.Background(), mode) })
		if err := echoed(time.Second); err == nil {
			t.Fatalf("under %s the connection that direct let out goes on", mode)
		}
		var err error
		container.do(t, func() error {
			var other net.Conn
			if other, err = net.DialTimeout("tcp4", "198.51.100.7:9000", time.Second); err == nil {
				other.Close()
			}
			return nil
		})
		if err == nil {
			t.Fatalf("under %s a new connection left by the host interface", mode)
		}
	}
	host.do(t, func() error { return firewall.SetMode(context.Background(), EnclaveEgressDirect) })
	// what waited is sent again by the kernel
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		t.Fatalf("under direct again: %v", err)
	}
}
