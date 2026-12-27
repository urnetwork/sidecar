// The enclave daemon's egress modes over its tun (enclave_egress_tun.go) on ur tun's fakes, T1: DESIGN-COMPUTE §11.8's
// Default egress row and §22.8 (ENC-1, IMP-10, IMP-11, PAR-15). Each mode moves the bridge's gate, the destination and
// the default routes together and off again; what did not take is an error the closed state follows; and a fetch under
// exits finds the enclave's own exits, for the exit its route names and no other.

package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A window whose end the test reads.
type testEnclaveWindow struct {
	testTunLink
	closed chan struct{}
}

func (self *testEnclaveWindow) Close() { close(self.closed) }

// What the kernel was told to forward: for the tun's device, and for the host's own interfaces.
type testEnclaveForward struct {
	device string
	direct bool
}

// An enclave daemon's tun over a fake bridge whose rules carry rulesMode, which the gate opens at that mode alone.
type testEnclaveTunWorld struct {
	tun       *urEnclaveEgressTun
	bridges   *urBridgeDaemon
	system    *testTunSystem
	tunBridge *testTunBridge
	rulesMode bridge.BridgeEgressMode
	windows   []*testEnclaveWindow
	windowErr error
	forwarded []testEnclaveForward
	// the bridge answers no mode, as one that is no enclave's
	refuses   bool
	forwardIs error
}

func newTestEnclaveTunWorld(t *testing.T, rulesMode bridge.BridgeEgressMode) *testEnclaveTunWorld {
	t.Helper()
	self := &testEnclaveTunWorld{system: newTestTunSystem(), tunBridge: newTestTunBridge(), rulesMode: rulesMode}
	self.gate(testTunNone)
	destination := newUrEnclaveDestination(func() (connect.UserNatClient, error) {
		if self.windowErr != nil {
			return nil, self.windowErr
		}
		window := &testEnclaveWindow{closed: make(chan struct{})}
		self.windows = append(self.windows, window)
		return window, nil
	})
	networkId := sidecar.NewId()
	self.bridges = newUrBridgeDaemon(context.Background(), &urBridgeDaemonArgs{
		Instance: "test",
		System:   self.system,
		Settings: testUrTunSettings(),
	})
	t.Cleanup(self.bridges.close)
	if _, err := self.bridges.addNetwork(&urBridgeNetwork{
		networkId:         networkId,
		bridge:            self.tunBridge,
		links:             &testTunLinks{},
		paired:            func() bool { return true },
		componentSettings: sidecar.DefaultBridgeComponentSettings(),
		destination:       destination,
		enclave:           &urEnclaveBridge{gate: self.gate, destination: destination},
	}); err != nil {
		t.Fatal(err)
	}
	self.tun = &urEnclaveEgressTun{networkId: networkId, forward: func(tunInterface string, direct bool) error {
		self.forwarded = append(self.forwarded, testEnclaveForward{device: tunInterface, direct: direct})
		return self.forwardIs
	}}
	return self
}

// device.Bridge.SetEnclaveEgress over the rules' mode.
func (self *testEnclaveTunWorld) gate(mode bridge.BridgeEgressMode) bool {
	self.tunBridge.stateLock.Lock()
	defer self.tunBridge.stateLock.Unlock()
	status := &self.tunBridge.status
	status.EgressMode, status.EgressExitCount, status.DefaultEgressRequired = testTunNone, 0, false
	if mode == self.rulesMode {
		status.EgressMode = mode
		if mode == testTunExits {
			status.EgressExitCount, status.DefaultEgressRequired = 1, true
		}
	}
	return !self.refuses
}

// Brings the tun up as the daemon's join does and hands it to the adapter.
func (self *testEnclaveTunWorld) up(t *testing.T) {
	t.Helper()
	off := false
	if _, err := self.bridges.tunUp(self.tun.networkId, nil, &urTunChoiceChange{DefaultEgress: &off, RouteLocal: &off}); err != nil {
		t.Fatal(err)
	}
	self.tun.setBridges(self.bridges)
}

// Whether the tun is closed: none of its default routes on, the gate shut and every window ended.
func (self *testEnclaveTunWorld) checkClosed(t *testing.T, when string) {
	t.Helper()
	status := self.bridges.tunStatus()
	if status.DefaultRoute || status.DefaultEgress || status.RouteLocal || status.EgressMode != string(sidecar.EnclaveEgressNone) {
		t.Fatalf("%s the tun reads %+v", when, status)
	}
	for i, window := range self.windows {
		select {
		case <-window.closed:
		default:
			t.Fatalf("%s window %d is open", when, i)
		}
	}
}

func TestEnclaveEgressTunOpensAndClosesEachMode(t *testing.T) {
	world := newTestEnclaveTunWorld(t, testTunAuto)
	if err := world.tun.SetEgressMode(t.Context(), sidecar.EnclaveEgressNone); !errors.Is(err, sidecar.ErrEnclaveEgressNotApplied) {
		t.Fatalf("a mode with no tun: %v", err)
	}
	world.up(t)
	if err := world.tun.SetDefaultEgress(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	world.checkClosed(t, "at the start")
	if !world.tun.EgressModeStands(sidecar.EnclaveEgressNone) || !world.tun.EgressModeStands(sidecar.EnclaveEgressDirect) ||
		world.tun.EgressModeStands(sidecar.EnclaveEgressAuto) {
		t.Fatal("the closed tun stands as another mode")
	}
	if err := world.tun.SetDefaultEgress(t.Context(), true); !errors.Is(err, sidecar.ErrEnclaveEgressNotApplied) {
		t.Fatalf("default egress on with no mode: %v", err)
	}
	world.checkClosed(t, "after a refusal")

	if err := world.tun.SetEgressMode(t.Context(), sidecar.EnclaveEgressAuto); err != nil {
		t.Fatal(err)
	}
	status := world.bridges.tunStatus()
	if !status.DefaultRoute || !status.Destination || status.RouteLocal || !world.tun.EgressModeStands(sidecar.EnclaveEgressAuto) {
		t.Fatalf("under auto the tun reads %+v", status)
	}
	if len(world.windows) != 1 || !slices.Equal(world.forwarded, []testEnclaveForward{{device: status.Device}}) {
		t.Fatalf("under auto %d windows opened, %v forwards", len(world.windows), world.forwarded)
	}

	// the config moves to exits: the closed gate stands as no mode until exits is applied
	world.rulesMode = testTunExits
	world.gate(testTunAuto)
	if world.tun.EgressModeStands(sidecar.EnclaveEgressAuto) {
		t.Fatal("auto stands under rules that carry exits")
	}
	if err := world.tun.SetEgressMode(t.Context(), sidecar.EnclaveEgressExits); err != nil {
		t.Fatal(err)
	}
	status = world.bridges.tunStatus()
	// its destination is the network's exit now, and auto's window has closed
	if !status.DefaultRoute || !status.Destination || status.RouteLocal || !world.tun.EgressModeStands(sidecar.EnclaveEgressExits) {
		t.Fatalf("under exits the tun reads %+v", status)
	}
	select {
	case <-world.windows[0].closed:
	default:
		t.Fatal("auto's window is open under exits")
	}

	for _, mode := range []sidecar.EnclaveEgressMode{sidecar.EnclaveEgressDirect, sidecar.EnclaveEgressExits, sidecar.EnclaveEgressNone} {
		if err := world.tun.SetEgressMode(t.Context(), mode); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if mode != sidecar.EnclaveEgressExits {
			world.checkClosed(t, "under "+string(mode))
		}
	}
	// the host's own interfaces forward under direct alone: after it they are turned off before another mode opens
	forwarded := []testEnclaveForward{
		{device: status.Device}, {device: status.Device}, {device: status.Device, direct: true}, {device: status.Device}, {device: status.Device},
	}
	if !slices.Equal(world.forwarded, forwarded) {
		t.Fatalf("the kernel forwards %+v, not %+v", world.forwarded, forwarded)
	}
}

// Each thing a mode needs that is missing is its error, and closing then takes everything off.
func TestEnclaveEgressTunRefusesAModeThatDidNotTake(t *testing.T) {
	refused := errors.New("refused by the test")
	for _, test := range []struct {
		name   string
		mode   sidecar.EnclaveEgressMode
		rules  bridge.BridgeEgressMode
		spoil  func(world *testEnclaveTunWorld)
		reason string
	}{
		{name: "rules of another mode", mode: sidecar.EnclaveEgressAuto, rules: testTunExits, reason: "the bridge's rules in force carry none, not auto"},
		{name: "exits the rules do not carry", mode: sidecar.EnclaveEgressExits, rules: testTunAuto, reason: "the bridge's rules in force carry none, not exits"},
		{name: "a window that will not open", mode: sidecar.EnclaveEgressAuto, rules: testTunAuto,
			spoil: func(world *testEnclaveTunWorld) { world.windowErr = refused }, reason: "no way out opened"},
		{name: "a kernel that forwards nothing", mode: sidecar.EnclaveEgressExits, rules: testTunExits,
			spoil: func(world *testEnclaveTunWorld) { world.forwardIs = refused }, reason: "refused by the test"},
		{name: "routes the kernel refuses", mode: sidecar.EnclaveEgressExits, rules: testTunExits,
			spoil: func(world *testEnclaveTunWorld) {
				world.system.iface.stateLock.Lock()
				defer world.system.iface.stateLock.Unlock()
				world.system.iface.exitsErr = refused
			}, reason: "the default routes are held"},
	} {
		world := newTestEnclaveTunWorld(t, test.rules)
		world.up(t)
		if test.spoil != nil {
			test.spoil(world)
		}
		if err := world.tun.SetEgressMode(t.Context(), test.mode); err == nil || !strings.Contains(err.Error(), test.reason) {
			t.Fatalf("%s: %v", test.name, err)
		}
		if world.tun.EgressModeStands(test.mode) {
			t.Fatalf("%s: the mode stands", test.name)
		}
		if err := world.tun.SetDefaultEgress(t.Context(), false); err != nil {
			t.Fatalf("%s: closing: %v", test.name, err)
		}
		world.checkClosed(t, test.name)
	}
	// a pass that has ended still closes, and opens nothing
	world := newTestEnclaveTunWorld(t, testTunAuto)
	world.up(t)
	if err := world.tun.SetEgressMode(t.Context(), sidecar.EnclaveEgressAuto); err != nil {
		t.Fatal(err)
	}
	ended, end := context.WithCancel(t.Context())
	end()
	if err := world.tun.SetEgressMode(ended, sidecar.EnclaveEgressAuto); !errors.Is(err, context.Canceled) {
		t.Fatalf("an ended pass: %v", err)
	}
	world.checkClosed(t, "after an ended pass")
}

// A mode no daemon knows, a bridge that takes none and direct after the pass has ended open nothing; direct that the
// kernel refused is taken back with the next mode.
func TestUrEnclaveEgressTun(t *testing.T) {
	world := newTestEnclaveTunWorld(t, testTunAuto)
	world.up(t)
	if err := world.tun.SetEgressMode(t.Context(), sidecar.EnclaveEgressAuto); err != nil {
		t.Fatal(err)
	}
	if err := world.tun.SetEgressMode(t.Context(), "open"); !errors.Is(err, sidecar.ErrEnclaveEgressNotApplied) {
		t.Fatalf("a mode it doesn't know: %v", err)
	}
	world.checkClosed(t, "after a mode it doesn't know")

	world.refuses = true
	if err := world.tun.SetEgressMode(t.Context(), sidecar.EnclaveEgressAuto); !errors.Is(err, sidecar.ErrEnclaveEgressNotApplied) {
		t.Fatalf("a bridge that refuses: %v", err)
	}
	world.checkClosed(t, "after a bridge that refused")
	world.refuses = false

	ended, end := context.WithCancel(t.Context())
	end()
	world.forwarded = nil
	if err := world.tun.SetEgressMode(ended, sidecar.EnclaveEgressDirect); !errors.Is(err, context.Canceled) || len(world.forwarded) != 0 {
		t.Fatalf("direct after its end: %v, forwards %+v", err, world.forwarded)
	}

	world.forwardIs = errors.New("refused by the test")
	if err := world.tun.SetEgressMode(t.Context(), sidecar.EnclaveEgressDirect); err == nil {
		t.Fatal("direct on a kernel that forwards nothing")
	}
	world.forwardIs = nil
	if err := world.tun.SetDefaultEgress(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	device := world.bridges.tunStatus().Device
	if forwarded := []testEnclaveForward{{device: device, direct: true}, {device: device}}; !slices.Equal(world.forwarded, forwarded) {
		t.Fatalf("after a refused direct the kernel was told %+v, not %+v", world.forwarded, forwarded)
	}
}

// Each way a tun differs from the mode it was given is told, so that none of them passes for it.
func TestUrEnclaveTunThatHoldsAnotherModeDiffers(t *testing.T) {
	for name, c := range map[string]struct {
		mode    sidecar.EnclaveEgressMode
		status  urTunStatus
		differs bool
	}{
		"auto":                               {mode: sidecar.EnclaveEgressAuto, status: urTunStatus{EgressMode: "auto", DefaultEgress: true, DefaultRoute: true, Destination: true}},
		"none":                               {mode: sidecar.EnclaveEgressNone, status: urTunStatus{EgressMode: "none"}},
		"a state that names another mode":    {mode: sidecar.EnclaveEgressAuto, status: urTunStatus{EgressMode: "none", DefaultEgress: true, DefaultRoute: true, Destination: true}, differs: true},
		"a default route that another holds": {mode: sidecar.EnclaveEgressAuto, status: urTunStatus{EgressMode: "auto", DefaultEgress: true, Destination: true}, differs: true},
		"a default route that stays":         {mode: sidecar.EnclaveEgressNone, status: urTunStatus{EgressMode: "none", DefaultRoute: true}, differs: true},
		"the host's route in its place":      {mode: sidecar.EnclaveEgressAuto, status: urTunStatus{EgressMode: "auto", DefaultEgress: true, DefaultRoute: true, Destination: true, RouteLocal: true}, differs: true},
		"held exits":                         {mode: sidecar.EnclaveEgressExits, status: urTunStatus{EgressMode: "exits", DefaultEgress: true, DefaultRoute: true, ExitsHeld: true}, differs: true},
		"a sync that failed":                 {mode: sidecar.EnclaveEgressNone, status: urTunStatus{EgressMode: "none", SyncError: "refused"}, differs: true},
	} {
		if reason := urEnclaveTunDiffers(&c.status, c.mode); (reason != "") != c.differs {
			t.Errorf("%s: %q", name, reason)
		}
	}
}

// A bridge's enclave exits over the fetch links' own fake.
type testEnclaveExitSource struct {
	testUrExitLinkSource
	exits []*bridge.BridgeRuleLink
}

func (self *testEnclaveExitSource) EnclaveExitLinks() []*bridge.BridgeRuleLink { return self.exits }

func TestEnclaveExitLinksAreItsRoutesExitAlone(t *testing.T) {
	first, second := sidecar.NewId(), sidecar.NewId()
	links := []*bridge.BridgeRuleLink{{TargetSidecarId: first.Bytes()}, {TargetSidecarId: second.Bytes()}}
	exit := ""
	source := &urEnclaveExitLinkSource{urEnclaveExitSource: &testEnclaveExitSource{exits: links}, exit: func() string { return exit }}
	named := "sidecar:" + second.String()
	if found := source.ComputeExitLinks(named); len(found) != 0 {
		t.Fatalf("with no exit in force %d links", len(found))
	}
	exit = "sidecar:" + hex.EncodeToString(second.Bytes())
	if urEnclaveExitSelector(exit) != named {
		t.Fatalf("%s is spelled %s", exit, urEnclaveExitSelector(exit))
	}
	if found := source.ComputeExitLinks(named); !slices.Equal(found, links[1:]) {
		t.Fatalf("the route's own exit has %d links", len(found))
	}
	for _, other := range []string{"tag:exit", "sidecar:" + first.String()} {
		if found := source.ComputeExitLinks(other); len(found) != 0 {
			t.Fatalf("%s, which the route does not name, has %d links", other, len(found))
		}
	}
	exit = "tag:exit"
	if found := source.ComputeExitLinks("tag:exit"); !slices.Equal(found, links) {
		t.Fatalf("a tag's exits are %d links", len(found))
	}
}

func TestEnclavePrivateNamesAreTheTunsOwn(t *testing.T) {
	if urEnclavePrivateNames(nil) != nil || urEnclavePrivateNames(&urTunStatus{Resolver: "100.70.0.53"}) != nil ||
		urEnclavePrivateNames(&urTunStatus{Zones: []string{"net.example"}}) != nil {
		t.Fatal("private names with no tun, no zone or no resolver")
	}
	private := urEnclavePrivateNames(&urTunStatus{Resolver: "100.70.0.53", Zones: []string{"net.example"}})
	if private == nil || private.Resolver != netip.MustParseAddrPort("100.70.0.53:53") || !slices.Equal(private.Zones, []string{"net.example"}) {
		t.Fatalf("private names %+v", private)
	}
}
