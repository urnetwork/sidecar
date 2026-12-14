//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A hide past discovery's HideCount leaves the listeners' hook as it was (QD-1585; DESIGN-COMPUTE §26.6, D-LSTN-12;
// §17.7.1's Hiding): a daemon's listeners bound over discovery's one hide set as cli binds them, a listed port in the
// hook, and a hide of that port refused by `ur listeners hide`'s method and by `ur bridge discovery hide`'s.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A listeners world bound as a daemon binds it (BindListenersDaemon): its host's labels discovery's one hide set joined
// to the listeners' own, discovery keeping at most hideCount hides and telling the listeners of each change, as cli
// wires it (HidesChanged to HideSetChanged). Its device lists no sockets and publishes the maps the test sets.
type testListenersHideLimitWorld struct {
	listeners *testListenersWorld
	discovery *sidecar.BridgeDiscoveryComponent

	stateLock sync.Mutex
	// what discovery told the listeners: true for each hide, false for each unhide
	told []bool
}

// A world whose discovery set holds hides before the listeners bind, so their first write lists what the test maps.
func newTestListenersHideLimitWorld(t *testing.T, hideCount int, hides ...string) *testListenersHideLimitWorld {
	t.Helper()
	listeners := &testListenersWorld{
		t:         t,
		clock:     sidecartest.NewFakeClock(sidecartest.DefaultClockStart()),
		settings:  sidecar.DefaultListenersSettings(),
		sidecarId: sidecar.NewId(),
		acks:      &testListenersAcks{ack: testListenersPersonAck},
		network:   &testListenersNetwork{publishes: true},
		events:    make(chan *testListenersEvent, 256),
		claims:    make(chan struct{}, 16),
	}
	listeners.files = &testListenersFiles{world: listeners, results: make(chan error, 16)}
	root := sidecartest.NewFakeStore().Root()
	store := func(name string) sidecar.SidecarStore {
		directory, err := root.Directory(name, name)
		if err != nil {
			t.Fatal(err)
		}
		return directory
	}
	listenersStore, discoveryStore := store("listeners"), store("discovery")
	component, err := sidecar.NewListenersComponent(&sidecar.ListenersComponentArgs{
		SidecarId:       func() (sidecar.Id, bool) { return listeners.sidecarId, true },
		Settings:        listeners.settings,
		Clock:           listeners.clock,
		Store:           func() (sidecar.SidecarStore, error) { return listenersStore, nil },
		Acknowledgments: listeners.acks,
		Network:         listeners.network,
		Files:           listeners.files,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(component.Close)
	listeners.component = component
	world := &testListenersHideLimitWorld{listeners: listeners}
	settings := sidecar.DefaultBridgeDiscoverySettings()
	settings.HideCount = hideCount
	discovery, err := sidecar.NewBridgeDiscoveryComponent(&sidecar.BridgeDiscoveryArgs{
		SidecarId: listeners.sidecarId,
		Clock:     sidecartest.NewFakeClock(sidecartest.DefaultClockStart()),
		Settings:  settings,
		HidesChanged: func(hidden bool) {
			func() {
				world.stateLock.Lock()
				defer world.stateLock.Unlock()
				world.told = append(world.told, hidden)
			}()
			component.HideSetChanged(hidden)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(discovery.Close)
	discovery.LoadStateForTest(discoveryStore)
	world.discovery = discovery
	for _, value := range hides {
		if err := discovery.Set(sidecar.DaemonBridgeDiscoveryHide, value, false); err != nil {
			t.Fatalf("hide %s: %v", value, err)
		}
	}
	unbind, err := component.Bind(&sidecar.ListenersHost{
		Inputs: func() *sidecar.ListenersInputs {
			listeners.stateLock.Lock()
			defer listeners.stateLock.Unlock()
			return &sidecar.ListenersInputs{Maps: slices.Clone(listeners.maps)}
		},
		Sink:   &testListenersSink{world: listeners},
		Labels: sidecar.NewListenersDaemonLabelsForTest(component, discovery),
	})
	if err != nil {
		t.Fatal(err)
	}
	listeners.unbind = unbind
	t.Cleanup(unbind)
	ctx, cancel := context.WithTimeout(context.Background(), sidecar.ScaledForTest(30*time.Second))
	defer cancel()
	if err := component.AwaitAcknowledgmentsForTest(ctx); err != nil {
		t.Fatal(err)
	}
	return world
}

// What discovery has told the listeners so far.
func (self *testListenersHideLimitWorld) toldHides() []bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.told)
}

// The sealed settings' bytes as discovery's store holds them.
func (self *testListenersHideLimitWorld) sealed() []byte {
	self.listeners.t.Helper()
	data, err := self.discovery.SealedStateForTest()
	if err != nil {
		self.listeners.t.Fatal(err)
	}
	return data
}

// A hide past discovery's HideCount leaves the listeners' hook as it was (QD-1585): refused by `ur listeners hide`'s
// method and by `ur bridge discovery hide`'s, it writes nothing to the one hide set and tells the listeners nothing, so
// the port the hook lists stays listed through the builds that follow, with no removal reaching the sink and no write
// going out. Once the person's unhide makes room, the same hide takes the port out of the hook at once.
func TestListenersHidePastDiscoverysLimitLeavesTheHook(t *testing.T) {
	world := newTestListenersHideLimitWorld(t, 2, "445", "51820/udp")
	listeners := world.listeners
	tcp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP
	start := listeners.clock.Now()
	listeners.setMaps(8000)
	listeners.advanceTo(start.Add(listeners.settings.PublishDelay))
	if write := listeners.expect("write"); !slices.Equal(testListenersFilePorts(write.file), []uint32{8000}) {
		t.Fatalf("the first write: %v", write.file)
	}
	if set := listeners.expect("set"); !slices.Equal(set.ports, testListenersTcpPorts(8000)) {
		t.Fatalf("the hook took %v", set.ports)
	}
	sealed, told := world.sealed(), world.toldHides()
	if !slices.Equal(told, []bool{true, true}) {
		t.Fatalf("the listeners were told %v", told)
	}

	harness := false
	listenersMethods := testListenersDaemonMethods(listeners, &harness)
	discoveryMethods := map[string]*sidecar.DaemonMethod{}
	for _, method := range sidecar.NewDaemonBridgeDiscovery(&sidecar.DaemonBridgeDiscoveryArgs{
		Component: func(networkId sidecar.Id, running *sidecar.Sidecar) *sidecar.BridgeDiscoveryComponent {
			return world.discovery
		},
	}).Methods() {
		discoveryMethods[method.Name] = method
	}
	hides := []struct {
		path   string
		method *sidecar.DaemonMethod
		params any
	}{
		{
			path:   "ur listeners hide 8000",
			method: listenersMethods[sidecar.DaemonMethodListenersHide],
			params: &sidecar.DaemonListenersPortParams{Port: "8000"},
		},
		{
			path:   "ur bridge discovery hide 8000",
			method: discoveryMethods[sidecar.DaemonMethodBridgeDiscovery],
			params: &sidecar.DaemonBridgeDiscoveryParams{Setting: sidecar.DaemonBridgeDiscoveryHide, Value: "8000"},
		},
	}
	for _, hide := range hides {
		if _, err := testListenersDaemonCall(t, hide.method, hide.params, false, ""); !errors.Is(err, sidecar.ErrBridgeDiscoveryRefused) {
			t.Fatalf("%s past the limit: %v", hide.path, err)
		}
		// the builds that follow, at a change of the host's and through the schedule's next minute, read the set as
		// it was: a refused hide that was written anyway would take 8000 out of the hook here
		listeners.component.Changed()
		listeners.sync()
		listeners.advanceTo(listeners.clock.Now().Add(listeners.settings.PublishMinInterval))
		listeners.expectNothing(1)
		if !listeners.component.ListedSet().Holds(tcp, 8000) {
			t.Errorf("%s: the hook gave up 8000", hide.path)
		}
		if !bytes.Equal(world.sealed(), sealed) || world.discovery.HidesPort("tcp", 8000) {
			t.Errorf("%s: the sealed set changed", hide.path)
		}
		if got := world.toldHides(); !slices.Equal(got, told) {
			t.Errorf("%s: the listeners were told %v", hide.path, got)
		}
	}

	// the person's unhide of 445 makes room, which leaves the hook as it is
	if err := world.discovery.Set(sidecar.DaemonBridgeDiscoveryHide, "445", true); err != nil {
		t.Fatal(err)
	}
	listeners.sync()
	listeners.expectNothing(1)
	// now the same hide is taken, and 8000 leaves the hook at once, before the hide's write
	if _, err := testListenersDaemonCall(t, listenersMethods[sidecar.DaemonMethodListenersHide], &sidecar.DaemonListenersPortParams{Port: "8000"}, false, ""); err != nil {
		t.Fatalf("ur listeners hide 8000 with room: %v", err)
	}
	listeners.sync()
	if removal := listeners.expect("remove"); !slices.Equal(removal.ports, testListenersTcpPorts(8000)) {
		t.Fatalf("the hook gave up %v", removal.ports)
	}
	if write := listeners.expect("write"); len(write.file.GetEntries()) != 0 {
		t.Fatalf("the hide's write: %v", write.file)
	}
	if listeners.component.ListedSet().Holds(tcp, 8000) || !world.discovery.HidesPort("tcp", 8000) || bytes.Equal(world.sealed(), sealed) {
		t.Error("the hide with room did not take")
	}
	if got := world.toldHides(); !slices.Equal(got, []bool{true, true, false, true}) {
		t.Errorf("the listeners were told %v", got)
	}
}
