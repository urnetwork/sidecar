//go:build linux && ur_enclave

// The egress modes over the enclave's own kernel (enclave/image/room-test.sh, which sets UR_TUN_TEST_DEVICE=room): the
// daemon's plan, its firewall, ur tun's device, routes and rules, and the kernel's forwarding are the real ones, changed
// as FollowEnclaveEgress changes them, with a process beyond the container's veth and one of the host as callers. The
// peers are doubles: a link that answers for the network, for auto's public exit and for the network's own exit, and a
// namespace that stands for the provider's network. No server, no config and no container are here.

package cli

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"
	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	testUrRoomNetwork  = "n"
	testUrRoomPublic   = "a"
	testUrRoomExit     = "e"
	testUrRoomProvider = "p"

	testUrRoomPeer    = "100.70.1.2:9000"
	testUrRoomOutside = "198.51.100.7:9000"
)

// What a provider's network answers on inside: its metadata service, one of its private addresses and Azure's platform.
var testUrRoomInside = []string{"169.254.169.254:80", "10.9.8.7:9000", "168.63.129.16:80"}

// A peer that answers each UDP packet with who it is.
type testUrRoomLink struct {
	testTunLink
	who   string
	links *testTunLinks
}

func (self *testUrRoomLink) SendPacket(source connect.TransferPath, provideMode protocol.ProvideMode, packet []byte, timeout time.Duration) bool {
	defer connect.MessagePoolReturn(packet)
	headerByteCount := int(packet[0]&0x0F) * 4
	if packet[0]>>4 != 4 || len(packet) < headerByteCount+9 || packet[9] != unix.IPPROTO_UDP {
		return true
	}
	reply := slices.Clone(packet)
	copy(reply[12:16], packet[16:20])
	copy(reply[16:20], packet[12:16])
	udp := reply[headerByteCount:]
	copy(udp[0:2], packet[headerByteCount+2:headerByteCount+4])
	copy(udp[2:4], packet[headerByteCount:headerByteCount+2])
	// no checksum, which IPv4 allows
	udp[6], udp[7] = 0, 0
	udp[8] = self.who[0]
	reply[10], reply[11] = 0, 0
	binary.BigEndian.PutUint16(reply[10:12], testTunChecksum(reply[:headerByteCount]))
	if receive := self.links.current(); receive != nil {
		receive(connect.TransferPath{}, protocol.ProvideMode_Network, nil, reply)
	}
	return true
}

// The bridge's mode as the daemon sets it, over the double.
type testUrRoomBridge struct{ *testTunBridge }

func (self *testUrRoomBridge) SetEnclaveEgress(mode bridge.BridgeEgressMode) error {
	self.setEgressMode(mode)
	return nil
}

type testUrRoomDestination struct {
	*testTunDestination
	link connect.UserNatClient
}

func (self *testUrRoomDestination) SetOn(on bool) {
	if on {
		self.set(self.link)
	} else {
		self.set(nil)
	}
}

// Runs do on a thread of its own in the namespace of name, "" for the host's.
func inTestUrRoom(name string, do func() error) error {
	if name == "" {
		return do()
	}
	ended := make(chan error, 1)
	go func() {
		// never unlocked, so the thread ends with it
		runtime.LockOSThread()
		space, err := os.Open(filepath.Join("/run/netns", name))
		if err == nil {
			defer space.Close()
			if err = unix.Setns(int(space.Fd()), unix.CLONE_NEWNET); err == nil {
				err = do()
			}
		}
		ended <- err
	}()
	return <-ended
}

// A caller's open flow to address.
type testUrRoomFlow struct{ conn net.Conn }

func openTestUrRoomFlow(t *testing.T, space string, address string) *testUrRoomFlow {
	t.Helper()
	flow := &testUrRoomFlow{}
	if err := inTestUrRoom(space, func() (err error) {
		flow.conn, err = net.Dial("udp4", address)
		return err
	}); err != nil {
		t.Fatalf("%q to %s: %v", space, address, err)
	}
	t.Cleanup(func() { flow.conn.Close() })
	return flow
}

// Who answers it now, "" for nobody.
func (self *testUrRoomFlow) answers() string {
	answer := make([]byte, 64)
	for range 3 {
		if _, err := self.conn.Write([]byte("?")); err != nil {
			// the firewall refuses the host's own sends at once
			if errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENETUNREACH) {
				return ""
			}
			continue
		}
		self.conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		if n, err := self.conn.Read(answer); err == nil && 0 < n {
			return string(answer[:1])
		}
	}
	return ""
}

func TestUrEnclaveEgressInTheRoom(t *testing.T) {
	requireTunContainer(t, "room")
	ctx := t.Context()
	settings := sidecar.DefaultEnclaveEgressSettings()
	tunInterface := urTunDeviceName("test", testUrTunSettings().DeviceNameByteCount)

	// the provider's network behind the host's interface, and a container's veth
	for _, line := range []string{
		"netns add provider", "netns add agents",
		"link add up0 type veth peer name out0 netns provider",
		"addr add 192.0.2.10/24 dev up0", "link set up0 up", "route add default via 192.0.2.1",
		"-n provider addr add 192.0.2.1/24 dev out0", "-n provider link set out0 up", "-n provider addr add 198.51.100.7/32 dev out0",
		"-n provider addr add 169.254.169.254/32 dev out0", "-n provider addr add 10.9.8.7/32 dev out0", "-n provider addr add 168.63.129.16/32 dev out0",
		"link add ve-ur-agents type veth peer name host0 netns agents",
		"addr add 10.88.0.1/30 dev ve-ur-agents", "link set ve-ur-agents up",
		"-n agents addr add 10.88.0.2/30 dev host0", "-n agents link set host0 up", "-n agents route add default via 10.88.0.1",
	} {
		if out, err := exec.CommandContext(ctx, "/usr/sbin/ip", strings.Fields(line)...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %v %s", line, err, out)
		}
	}
	// the container system's own setting for its veth
	if err := os.WriteFile("/proc/sys/net/ipv4/conf/ve-ur-agents/forwarding", []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, address := range append([]string{testUrRoomOutside}, testUrRoomInside...) {
		var provider net.PacketConn
		if err := inTestUrRoom("provider", func() (err error) {
			provider, err = net.ListenPacket("udp4", address)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { provider.Close() })
		go func() {
			asked := make([]byte, 64)
			for {
				_, from, err := provider.ReadFrom(asked)
				if err != nil {
					return
				}
				provider.WriteTo([]byte(testUrRoomProvider), from)
			}
		}()
	}

	firewall := sidecar.NewEnclaveHostFirewall(nil)
	if err := firewall.Install(ctx, &sidecar.EnclaveFirewallPlan{TunInterface: tunInterface, Mode: sidecar.EnclaveEgressNone}); err != nil {
		t.Fatal(err)
	}
	if err := firewall.AdmitContainer(ctx, &sidecar.EnclaveContainerNetwork{
		HostInterface: "ve-ur-agents", ContainerInterface: "host0", HostPrefix: netip.MustParsePrefix("10.88.0.1/30"),
		ContainerAddress: netip.MustParseAddr("10.88.0.2"), DnsPort: 53,
	}); err != nil {
		t.Fatal(err)
	}

	links := &testTunLinks{}
	network, exit := &testUrRoomLink{who: testUrRoomNetwork, links: links}, &testUrRoomLink{who: testUrRoomExit, links: links}
	tunBridge := &testUrRoomBridge{testTunBridge: newTestTunBridge()}
	tunBridge.route = func(packet []byte) connect.UserNatClient {
		if packet[0]>>4 != 4 {
			return nil
		}
		if netip.AddrFrom4([4]byte(packet[16:20])) == netip.MustParseAddrPort(testUrRoomPeer).Addr() {
			return network
		}
		if tunBridge.Status().EgressMode == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS {
			return exit
		}
		return nil
	}
	tunBridge.setEgressMode(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE)
	destination := &testUrRoomDestination{testTunDestination: newTestTunDestination(nil), link: &testUrRoomLink{who: testUrRoomPublic, links: links}}
	networkId := sidecar.NewId()
	bridges := newUrBridgeDaemon(ctx, &urBridgeDaemonArgs{Instance: "test", System: newUrTunLinuxSystem(testUrTunSettings(), nil), Settings: testUrTunSettings()})
	defer bridges.close()
	if _, err := bridges.addNetwork(&urBridgeNetwork{
		networkId: networkId, bridge: tunBridge, links: links, destination: destination,
		paired: func() bool { return true }, componentSettings: sidecar.DefaultBridgeComponentSettings(),
	}); err != nil {
		t.Fatal(err)
	}
	resolver := &testUrEnclaveEgressSwitch{parts: &testUrEnclaveEgressParts{}, name: "resolver"}
	plan, err := sidecar.NewEnclaveEgressPlan(&sidecar.EnclaveEgressPlanArgs{Settings: settings, Firewall: firewall, Tun: &urEnclaveEgressTun{
		destination: destination, resolver: resolver,
		forward: func(tunInterface string, direct bool) error {
			return sidecar.EnclaveEgressForward(settings, tunInterface, direct)
		},
		bridge: func() (urEnclaveEgressBridge, error) { return tunBridge, nil },
		tunUp: func(change *urTunChoiceChange) (*urTunStatus, error) {
			return bridges.tunUp(networkId, nil, change)
		},
	}})
	if err != nil {
		t.Fatal(err)
	}

	// a flow of each caller that was opened under the mode before, for the one after
	open := map[string]*testUrRoomFlow{}
	for i, step := range []struct {
		mode    sidecar.EnclaveEgressMode
		outside string
	}{
		{sidecar.EnclaveEgressNone, ""},
		{sidecar.EnclaveEgressAuto, testUrRoomPublic},
		{sidecar.EnclaveEgressNone, ""},
		{sidecar.EnclaveEgressExits, testUrRoomExit},
		{sidecar.EnclaveEgressAuto, testUrRoomPublic},
		{sidecar.EnclaveEgressDirect, testUrRoomProvider},
		{sidecar.EnclaveEgressNone, ""},
		{sidecar.EnclaveEgressDirect, testUrRoomProvider},
		{sidecar.EnclaveEgressExits, testUrRoomExit},
		{sidecar.EnclaveEgressNone, ""},
	} {
		at := fmt.Sprintf("step %d, %s", i, step.mode)
		applyCtx, cancel := context.WithTimeout(ctx, time.Minute)
		state := &sidecar.EnclaveEgressState{Mode: step.mode}
		if step.mode == sidecar.EnclaveEgressExits {
			state.Exit = "exit-a"
		}
		err := plan.Apply(applyCtx, state)
		cancel()
		if err != nil {
			t.Fatalf("%s: %v", at, err)
		}
		if !urEnclaveEgressStands(bridges.tunStatus(), step.mode) {
			t.Errorf("%s: the tun holds %+v", at, bridges.tunStatus())
		}
		for _, space := range []string{"agents", ""} {
			if who := openTestUrRoomFlow(t, space, testUrRoomPeer).answers(); who != testUrRoomNetwork {
				t.Errorf("%s: from %q the network's peer is answered by %q", at, space, who)
			}
			flow := openTestUrRoomFlow(t, space, testUrRoomOutside)
			if who := flow.answers(); who != step.outside {
				t.Errorf("%s: from %q an address outside is answered by %q, not %q", at, space, who, step.outside)
			}
			// one that stayed open reaches nobody that the mode doesn't reach
			if earlier := open[space]; earlier != nil {
				if who := earlier.answers(); who != "" && who != step.outside {
					t.Errorf("%s: from %q the flow opened before is still answered by %q", at, space, who)
				}
			}
			open[space] = flow
			// under auto and exits the tun takes them, whose exit is no part of this test; past it nobody answers
			for _, address := range testUrRoomInside {
				if who := openTestUrRoomFlow(t, space, address).answers(); who == testUrRoomProvider || who != "" && step.outside == testUrRoomProvider {
					t.Errorf("%s: from %q the provider's %s is answered by %q", at, space, address, who)
				}
			}
		}
		// they are there all the while: the daemon's own transport, which carries its mark, is answered
		if who := testUrRoomMarked(t, testUrRoomInside[0]).answers(); who != testUrRoomProvider {
			t.Errorf("%s: the marked transport is answered by %q", at, who)
		}
	}
}

// A flow of the daemon's own transport.
func testUrRoomMarked(t *testing.T, address string) *testUrRoomFlow {
	t.Helper()
	dialer := &net.Dialer{Control: func(_ string, _ string, conn syscall.RawConn) error {
		var markErr error
		err := conn.Control(func(fd uintptr) {
			markErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(sidecar.DefaultEnclaveFirewallSettings().TransportMark))
		})
		return errors.Join(err, markErr)
	}}
	conn, err := dialer.DialContext(t.Context(), "udp4", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &testUrRoomFlow{conn: conn}
}
