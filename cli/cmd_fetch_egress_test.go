// The daemon's exit parts (cmd_fetch_egress.go; DESIGN-COMPUTE §22.4, QD-1467, QD-1478): the daemon composes the exit
// component on a network's Sidecar beside its exit dialer, whose OpenExit refuses while the network's bridge is not
// built and whose ExitAddresses answers only what an exit answered on the link, nothing for a link naming no exit or an
// ask that ended; over a bridge, OpenExit refuses a selector the rules in force resolve to nothing and a role with no
// identity or generation, building nothing; an exit link is a bridge link in ProvideMode_Network whose local NAT dials
// nothing; and the OS's interface addresses read as the component takes them. cmd_fetch_egress_hooks_test.go opens one
// to its exit.

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// A link that carries nothing and names exitClientId once named.
type testUrExitLink struct {
	exitClientId sidecar.Id
	named        bool
}

func (self *testUrExitLink) Source() connect.TransferPath {
	return connect.SourceId(connect.Id(self.exitClientId))
}

func (self *testUrExitLink) ProvideMode() connectprotocol.ProvideMode {
	return connectprotocol.ProvideMode_Network
}

func (self *testUrExitLink) SendPacket(source connect.TransferPath, provideMode connectprotocol.ProvideMode, packet []byte, timeout time.Duration) bool {
	return false
}

func (self *testUrExitLink) Exit() (sidecar.Id, string, bool, <-chan struct{}) {
	return self.exitClientId, "", self.named, make(chan struct{})
}

func (self *testUrExitLink) Close() {
}

// The daemon composes both parts on a network's Sidecar: the exit component's name is taken, OpenExit refuses naming the
// bridge not built, and ExitAddresses answers nothing for no link, a link naming no exit, or an ask whose ctx ended.
func TestUrFetchExitsInstalled(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	engines := enginenet.NewEngines(t, net, nil)
	networkId := sidecar.NewId()
	engines.OpenNetwork(networkId)
	instance, err := net.StartInstance("exit", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	running, err := instance.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	installUrFetchExits(running, sidecar.NewNoopLogger())
	if remove, err := running.AddComponent(&testUrNamedComponent{name: "exit-addresses"}); err == nil {
		remove()
		t.Fatal("the daemon's composition added no exit component")
	}
	dialer := &urFetchExitDialer{running: running}
	if _, err := dialer.OpenExit(ctx, "tag:exit", nil); !errors.Is(err, errUrFetchExitNoBridge) {
		t.Errorf("OpenExit with no bridge built: %v", err)
	}
	if _, known := dialer.ExitAddresses(ctx, nil); known {
		t.Errorf("addresses for no link")
	}
	if _, known := dialer.ExitAddresses(ctx, &testUrExitLink{exitClientId: sidecar.NewId()}); known {
		t.Errorf("addresses for a link naming no exit")
	}
	ended, end := context.WithCancel(ctx)
	end()
	if _, known := dialer.ExitAddresses(ended, &testUrExitLink{exitClientId: sidecar.NewId(), named: true}); known {
		t.Errorf("addresses for an ask that ended")
	}
}

// The OS's interface addresses read without error, each valid, unzoned and unmapped, as the exit component takes them.
func TestUrExitInterfaceAddresses(t *testing.T) {
	addrs, err := urExitInterfaceAddresses()
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range addrs {
		if !addr.IsValid() || addr.Zone() != "" || addr != addr.Unmap() {
			t.Errorf("an interface address %v", addr)
		}
	}
}

// A device role's compute exits, its decision and its change callbacks, which a test edits.
type testUrExitLinkSource struct {
	stateLock sync.Mutex
	links     map[string][]*bridge.BridgeRuleLink
	decision  device.PostureDecision
	callbacks []func()
}

func (self *testUrExitLinkSource) ComputeExitLinks(selector string) []*bridge.BridgeRuleLink {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.links[selector]
}

func (self *testUrExitLinkSource) AddChangeCallback(callback func()) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.callbacks = append(self.callbacks, callback)
	return func() {}
}

func (self *testUrExitLinkSource) Decision() device.PostureDecision {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.decision
}

// Sets selector's links and calls every change callback, as a publish does.
func (self *testUrExitLinkSource) set(selector string, links []*bridge.BridgeRuleLink) {
	callbacks := func() []func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.links[selector] = links
		return append([]func(){}, self.callbacks...)
	}()
	for _, callback := range callbacks {
		callback()
	}
}

// A link's client that records what it is sent and when it closes.
type testUrExitClient struct {
	stateLock sync.Mutex
	sent      []testUrExitSend
	closed    chan struct{}
	closeOnce sync.Once
	// told of each send, never blocking; nil for none
	sends chan struct{}
}

type testUrExitSend struct {
	source      connect.TransferPath
	provideMode connectprotocol.ProvideMode
	packet      []byte
}

// Takes the packet, as a link does: a copy kept, the buffer returned to the pool, and a send noted on sends.
func (self *testUrExitClient) SendPacket(source connect.TransferPath, provideMode connectprotocol.ProvideMode, packet []byte, timeout time.Duration) bool {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.sent = append(self.sent, testUrExitSend{source: source, provideMode: provideMode, packet: bytes.Clone(packet)})
	}()
	connect.MessagePoolReturn(packet)
	if self.sends != nil {
		select {
		case self.sends <- struct{}{}:
		default:
		}
	}
	return true
}

// The packets sent so far, oldest first.
func (self *testUrExitClient) sentPackets() []testUrExitSend {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]testUrExitSend{}, self.sent...)
}

func (self *testUrExitClient) Close() {
	self.closeOnce.Do(func() { close(self.closed) })
}

func (self *testUrExitClient) Shuffle() {}

func (self *testUrExitClient) SecurityPolicyStats(reset bool) connect.SecurityPolicyStats {
	return connect.SecurityPolicyStats{}
}

func (self *testUrExitClient) SetLocalSecurityBypass(localSecurityBypass bool) {}

// What the stand-in host was asked to build, and the delegation its sign gave.
type testUrExitBuild struct {
	target       connect.Id
	subject      connect.Id
	shareAliases []netip.Prefix
	signed       []byte
	signErr      error
	receive      connect.ReceivePacketFunction
	client       *testUrExitClient
}

// The stand-in host: each build signs one window client as connect's generator would, and answers a recording client.
type testUrExitHost struct {
	receive        connect.ReceivePacketFunction
	windowClientId connect.Id
	windowKey      ed25519.PublicKey
	builds         chan *testUrExitBuild
}

func (self *testUrExitHost) NewBridgeLink(ctx context.Context, target connect.Id, subject connect.Id, shareAliases []netip.Prefix,
	sign func(windowClientId connect.Id, windowClientPublicKey []byte, notAfter time.Time) ([]byte, error),
) (connect.UserNatClient, error) {
	build := &testUrExitBuild{target: target, subject: subject, shareAliases: shareAliases, receive: self.receive,
		client: &testUrExitClient{closed: make(chan struct{}), sends: make(chan struct{}, 1)}}
	build.signed, build.signErr = sign(self.windowClientId, self.windowKey, time.Now().Add(time.Hour))
	self.builds <- build
	return build.client, nil
}

// An Ed25519 ClientKey from a label (identity keys come from bridge.TestSigningKey).
func testUrExitKey(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(seed[:])
}

// OpenExit refuses a selector the rules resolve to nothing, a role whose decision names no identity, and a host with no
// client generation, and the bridge's absence before any of them; none builds a link.
func TestUrFetchExitLinkRefusesWhatItCannotOpen(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	exitId := sidecar.NewId()
	exitLink := &bridge.BridgeRuleLink{
		TargetClientId: sidecar.NewId().Bytes(), TargetSidecarId: exitId.Bytes(),
		TargetIdentityKeySha256: sidecartest.SigningKeyHashOf(bridge.TestSigningKey("refused exit").PublicKey()), Weight: 1,
	}
	selector := "sidecar:" + exitId.String()
	enforcing := device.PostureDecision{State: device.PostureEnforcingDocument, NetworkId: sidecar.NewId().Bytes(), SidecarId: sidecar.NewId().Bytes()}
	builds := make(chan *testUrExitBuild, 8)
	open := func(links map[string][]*bridge.BridgeRuleLink, decision device.PostureDecision, generation bool, asked string) error {
		host := newUrBridgeHost(ctx, nil)
		if generation {
			host.setGeneration(&urBridgeGeneration{sourceClientId: connect.NewId()})
		}
		exitLinks := &urFetchExitLinks{ctx: ctx, source: &testUrExitLinkSource{links: links, decision: decision}, host: host,
			settings: device.DefaultBridgeSettings(), log: sidecar.NewNoopLogger(),
			newHost: func(receive connect.ReceivePacketFunction) device.BridgeHost {
				return &testUrExitHost{builds: builds}
			}}
		opened, err := (&urFetchExitDialer{links: exitLinks}).OpenExit(ctx, asked, nil)
		if err == nil {
			opened.Close()
		}
		return err
	}
	held := map[string][]*bridge.BridgeRuleLink{selector: {exitLink}}
	other := "sidecar:" + sidecar.NewId().String()
	if err := open(map[string][]*bridge.BridgeRuleLink{other: {exitLink}}, enforcing, true, other); !errors.Is(err, errUrFetchExitUnresolved) {
		t.Errorf("wrong target: %v", err)
	}
	if err := open(map[string][]*bridge.BridgeRuleLink{selector: {exitLink, exitLink}}, enforcing, true, selector); !errors.Is(err, errUrFetchExitUnresolved) {
		t.Errorf("ambiguous exit: %v", err)
	}
	if err := open(held, enforcing, true, "tag:elsewhere"); !errors.Is(err, errUrFetchExitUnresolved) {
		t.Errorf("a selector the rules resolve to nothing: %v", err)
	}
	if err := open(map[string][]*bridge.BridgeRuleLink{}, enforcing, true, selector); !errors.Is(err, errUrFetchExitUnresolved) {
		t.Errorf("rules with no compute exit: %v", err)
	}
	if err := open(held, device.PostureDecision{State: device.PostureEnforcingDocument}, true, selector); !errors.Is(err, errUrFetchExitUnresolved) {
		t.Errorf("a role naming no identity: %v", err)
	}
	if err := open(held, enforcing, false, selector); !errors.Is(err, errUrFetchExitUnresolved) {
		t.Errorf("a host with no client generation: %v", err)
	}
	if _, err := (&urFetchExitDialer{}).OpenExit(ctx, selector, nil); !errors.Is(err, errUrFetchExitNoBridge) {
		t.Errorf("no bridge: %v", err)
	}
	select {
	case build := <-builds:
		t.Fatalf("a refused open built a link to %s", build.target)
	default:
	}
}

// An exit link is a bridge link's settings in ProvideMode_Network, a fixed window of one, with a local NAT whose every
// dial fails, so nothing of the window leaves from the device's own stack (IC-7); its host takes no share link.
func TestUrFetchExitLinkDialsNothingLocally(t *testing.T) {
	provideMode, settings, err := urBridgeLinkSettings(device.DefaultBridgeSettings(), nil)
	if err != nil {
		t.Fatal(err)
	}
	urFetchExitLinkTune(settings)
	if provideMode != connectprotocol.ProvideMode_Network || settings.DefaultPerformanceProfile == nil ||
		settings.DefaultPerformanceProfile.WindowSize.FixedWindowSize != 1 || !settings.DefaultPerformanceProfile.PostQuantumEncryption {
		t.Fatalf("the link's mode %v and profile %+v", provideMode, settings.DefaultPerformanceProfile)
	}
	if settings.LocalDialContextSettings == nil {
		t.Fatal("the link's local NAT dials by the host's own stack")
	}
	if _, err := settings.LocalDialContextSettings.DialContext(context.Background(), "tcp", "192.0.2.1:443"); !errors.Is(err, errUrFetchExitNoLocalRoute) {
		t.Fatalf("a local dial: %v", err)
	}
	host := &urFetchExitHost{host: newUrBridgeHost(context.Background(), nil)}
	if _, err := host.NewBridgeLink(context.Background(), connect.NewId(), connect.NewId(), []netip.Prefix{}, nil); !errors.Is(err, errUrBridgeHostRefused) {
		t.Fatalf("a share link: %v", err)
	}
	if _, err := host.NewBridgeLink(context.Background(), connect.NewId(), connect.NewId(), nil, nil); !errors.Is(err, errUrBridgeHostRefused) {
		t.Fatalf("a link with no client generation: %v", err)
	}
}
