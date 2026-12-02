//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A TCP socket on addr:port its program holds, the OS naming it.
func testListenersProgramSocket(addr string, port uint16, program string) *sidecar.ListenersSocket {
	return &sidecar.ListenersSocket{
		Protocol: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP,
		Bind:     netip.MustParseAddr(addr),
		Port:     port,
		Inode:    uint64(port),
		Program:  program,
		Owner:    sidecar.ListenersOwnerProgram,
	}
}

// §26.6's each desktop's own list: an acknowledgment the person made on their phone leaves a desktop withheld device,
// claiming no address, until the person confirms its own first list there; then it publishes and claims its address,
// once.
func TestListenersComponentDesktopWaitsForItsOwnConfirmation(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{
		desktop: true,
		ack:     testListenersPersonAck,
		sockets: []*sidecar.ListenersSocket{testListenersProgramSocket("0.0.0.0", 5432, "postgres")},
	})
	start := world.clock.Now()
	world.advanceTo(start.Add(world.settings.PublishDelay))
	withheld := world.expect("write")
	if withheld.file.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE || len(withheld.file.GetEntries()) != 0 {
		t.Fatalf("before the confirmation: %v", withheld.file)
	}
	world.reread()
	world.expectNoClaim()
	world.expectNothing(1)
	if world.component.Confirmed() {
		t.Fatal("confirmed before the person's act")
	}

	status := world.component.Status()
	if !status.Bound || !status.ListsSockets || status.Confirmed || status.Network ||
		status.Withheld != protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE ||
		status.LandedWithheld != protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE || status.ListedCount != 0 {
		t.Fatalf("the status before the confirmation: %+v", status)
	}

	if err := world.component.Confirm(sidecar.SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	world.expectClaim()
	world.sync()
	world.advanceTo(start.Add(world.settings.PublishDelay + world.settings.PublishMinInterval))
	published := world.expect("write")
	if published.file.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED || !slices.Equal(testListenersFilePorts(published.file), []uint32{5432}) {
		t.Fatalf("after the confirmation: %v", published.file)
	}
	if set := world.expect("set"); !slices.Equal(set.ports, testListenersTcpPorts(5432)) {
		t.Fatalf("the hook took %v", set.ports)
	}
	// the address is claimed once
	world.reread()
	world.expectNoClaim()
	status = world.component.Status()
	if !status.Confirmed || status.Withheld != protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED ||
		status.LandedWithheld != protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED || status.ListedCount != 1 || status.Counts.Writes != 2 {
		t.Fatalf("the status after the confirmation: %+v", status)
	}
}

// A failed claim of the desktop's address is tried again once AddressClaimRetryInterval has passed, not before.
func TestListenersComponentRetriesAFailedClaim(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{desktop: true, ack: testListenersPersonAck})
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.claimErr = errors.New("no address is free")
	}()
	start := world.clock.Now()
	if err := world.component.Confirm(sidecar.SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	world.expectClaim()
	world.reread()
	world.expectNoClaim()
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.claimErr = nil
	}()
	world.advanceTo(start.Add(world.settings.AddressClaimRetryInterval))
	world.reread()
	world.expectClaim()
	world.reread()
	world.expectNoClaim()
}

// An app device lists no sockets, so it needs no confirmation and claims no address whatever its acknowledgments
// (owner decision 484), even with a claim bound.
func TestListenersComponentAppDeviceClaimsNoAddress(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{claims: true, ack: testListenersPersonAck})
	start := world.clock.Now()
	world.setMaps(8000)
	world.advanceTo(start.Add(world.settings.PublishDelay))
	if write := world.expect("write"); write.file.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED {
		t.Fatalf("an app device: %v", write.file)
	}
	world.expect("set")
	if err := world.component.Confirm(sidecar.SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	world.reread()
	world.expectNoClaim()
}

// A tagged sidecar publishes withheld network_ack until the network's acknowledgment stands, needing no person's
// confirmation, and claims no address.
func TestListenersComponentTaggedWaitsForTheNetworksAcknowledgment(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{
		desktop: true,
		ack:     sidecar.ListenersAck{Network: true},
		sockets: []*sidecar.ListenersSocket{testListenersProgramSocket("0.0.0.0", 8080, "nginx")},
	})
	start := world.clock.Now()
	world.advanceTo(start.Add(world.settings.PublishDelay))
	if withheld := world.expect("write"); withheld.file.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK_ACK {
		t.Fatalf("before the network's acknowledgment: %v", withheld.file)
	}
	world.acks.set(sidecar.ListenersAck{Network: true, Stands: true})
	world.reread()
	// a dump at once, which the next write lists from
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := world.component.DumpNow(ctx); err != nil {
		t.Fatal(err)
	}
	world.advanceTo(start.Add(world.settings.PublishDelay + world.settings.PublishMinInterval))
	published := world.expect("write")
	if published.file.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED || !slices.Equal(testListenersFilePorts(published.file), []uint32{8080}) {
		t.Fatalf("after the network's acknowledgment: %v", published.file)
	}
	world.expect("set")
	world.reread()
	world.expectNoClaim()
}

// A hidden device and one the listeners block leaves out each leave the hook at once and write their withholding at
// once; the device's unhide is the person's confirmed act alone, and its addition waits for its write.
func TestListenersComponentWithholdsAHiddenDeviceAndOneLeftOut(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{ack: testListenersPersonAck})
	start := world.clock.Now()
	world.setMaps(8000)
	world.advanceTo(start.Add(world.settings.PublishDelay))
	world.expect("write")
	world.expect("set")

	world.advanceTo(start.Add(world.settings.PublishDelay + time.Second))
	if err := world.component.HideDevice(sidecar.SidecarActMcp, false, true); err != nil {
		t.Fatalf("a hide from MCP: %v", err)
	}
	if removed := world.expect("remove"); !slices.Equal(removed.ports, testListenersTcpPorts(8000)) {
		t.Fatalf("removed %v", removed.ports)
	}
	if hidden := world.expect("write"); hidden.file.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_HIDDEN || len(hidden.file.GetEntries()) != 0 {
		t.Fatalf("the hidden device's write: %v", hidden.file)
	}
	if err := world.component.HideDevice(sidecar.SidecarActMcp, false, false); !errors.Is(err, sidecar.ErrListenersActRefused) {
		t.Fatalf("an unhide from MCP: %v", err)
	}
	world.sync()
	world.expectNothing(2)

	if err := world.component.HideDevice(sidecar.SidecarActConfirmed, false, false); err != nil {
		t.Fatal(err)
	}
	world.sync()
	world.expectNothing(2)
	world.advanceTo(start.Add(world.settings.PublishDelay + time.Second + world.settings.PublishMinInterval))
	if unhidden := world.expect("write"); !slices.Equal(testListenersFilePorts(unhidden.file), []uint32{8000}) {
		t.Fatalf("the unhide's write: %v", unhidden.file)
	}
	world.expect("set")

	// the document's listeners block leaves the device out
	func() {
		world.network.stateLock.Lock()
		defer world.network.stateLock.Unlock()
		world.network.publishes = false
	}()
	world.advanceTo(world.clock.Now().Add(world.settings.PublishMinInterval))
	world.component.Changed()
	if removed := world.expect("remove"); !slices.Equal(removed.ports, testListenersTcpPorts(8000)) {
		t.Fatalf("removed %v", removed.ports)
	}
	if left := world.expect("write"); left.file.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK {
		t.Fatalf("left out: %v", left.file)
	}
}

// Confirm, Label, Unhide and a device's unhide are the person's own confirmed act alone: MCP, a hook, an unconfirmed
// caller and one with a harness process among its ancestors are refused, and nothing is recorded; a hide is taken from
// any of them.
func TestListenersComponentRefusesActsNotThePersons(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{desktop: true, ack: testListenersPersonAck})
	tcp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP
	label := &sidecar.ListenersLabel{Text: "shop"}
	type act struct {
		origin  sidecar.SidecarActOrigin
		harness bool
	}
	refused := []act{{origin: sidecar.SidecarActMcp}, {origin: sidecar.SidecarActHook}, {origin: sidecar.SidecarActUnconfirmed},
		{origin: sidecar.SidecarActConfirmed, harness: true}}
	for _, by := range refused {
		if err := world.component.Confirm(by.origin, by.harness); !errors.Is(err, sidecar.ErrListenersActRefused) {
			t.Errorf("Confirm by %+v: %v", by, err)
		}
		if err := world.component.Label(by.origin, by.harness, tcp, 3000, label); !errors.Is(err, sidecar.ErrListenersActRefused) {
			t.Errorf("Label by %+v: %v", by, err)
		}
		if err := world.component.Unhide(by.origin, by.harness, tcp, 3000); !errors.Is(err, sidecar.ErrListenersActRefused) {
			t.Errorf("Unhide by %+v: %v", by, err)
		}
		if err := world.component.HideDevice(by.origin, by.harness, false); !errors.Is(err, sidecar.ErrListenersActRefused) {
			t.Errorf("HideDevice's unhide by %+v: %v", by, err)
		}
	}
	if world.component.Confirmed() {
		t.Error("a refused Confirm confirmed")
	}
	world.reread()
	world.expectNoClaim()
	if err := world.component.Hide(tcp, 3000); err != nil {
		t.Errorf("a hide: %v", err)
	}
	if err := world.component.Label(sidecar.SidecarActConfirmed, false, tcp, 3000, label); err != nil {
		t.Errorf("the person's label: %v", err)
	}
	if err := world.component.Unhide(sidecar.SidecarActConfirmed, false, tcp, 3000); err != nil {
		t.Errorf("the person's unhide: %v", err)
	}
}

// A map's port leaves the hook at once as the map ends, with no change the host announces, and its write follows on
// the schedule.
func TestListenersComponentMapLeavesTheHookAsItEnds(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{ack: testListenersPersonAck})
	start := world.clock.Now()
	ending := testListenersMap(8000)
	end := start.Add(10 * time.Minute)
	ending.Expires = end.UnixMilli()
	world.setRuleMaps(ending, testListenersMap(9000))
	world.advanceTo(start.Add(world.settings.PublishDelay))
	if write := world.expect("write"); !slices.Equal(testListenersFilePorts(write.file), []uint32{8000, 9000}) {
		t.Fatalf("the first write: %v", write.file)
	}
	world.expect("set")
	world.advanceTo(end.Add(-time.Second))
	world.expectNothing(1)
	world.advanceTo(end)
	if removed := world.expect("remove"); !slices.Equal(removed.ports, testListenersTcpPorts(8000)) {
		t.Fatalf("removed %v", removed.ports)
	}
	world.advanceTo(end.Add(world.settings.PublishDelay))
	if write := world.expect("write"); !slices.Equal(testListenersFilePorts(write.file), []uint32{9000}) {
		t.Fatalf("the write after the end: %v", write.file)
	}
}

// The host's unbind takes every listed port out of the hook: nothing keeps the set current after it.
func TestListenersComponentUnbindWithdrawsTheListedSet(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{ack: testListenersPersonAck})
	start := world.clock.Now()
	world.setMaps(8000, 9000)
	world.advanceTo(start.Add(world.settings.PublishDelay))
	world.expect("write")
	world.expect("set")
	world.unbind()
	if removed := world.expect("remove"); !slices.Equal(removed.ports, testListenersTcpPorts(8000, 9000)) {
		t.Fatalf("removed %v", removed.ports)
	}
	if set := world.component.ListedSet(); len(set.Entries) != 0 {
		t.Errorf("the set in force after the unbind: %v", set.Ports())
	}
	if _, err := world.component.DumpNow(t.Context()); !errors.Is(err, sidecar.ErrListenersUnbound) {
		t.Errorf("DumpNow unbound: %v", err)
	}
}

// DumpNow, the live ask's, dumps at once and answers the list as it would publish it, withheld before the
// confirmation, its own view beside it; a list it finds changed is written on the schedule. A withholding the device
// never wrote goes out at once, so a file an earlier run left listing entries is replaced without waiting.
func TestListenersComponentDumpNowAnswersTheListAsItWouldPublish(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{
		desktop: true,
		ack:     testListenersPersonAck,
		sockets: []*sidecar.ListenersSocket{testListenersProgramSocket("0.0.0.0", 5432, "postgres"), testListenersProgramSocket("127.0.0.1", 6379, "redis-server")},
	})
	start := world.clock.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if withheld := world.expect("write"); withheld.file.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE {
		t.Fatalf("the first write: %v", withheld.file)
	}
	// past the poll's least interval since the bind's dump, so the ask dumps at once
	world.advanceTo(start.Add(world.settings.DumpMinInterval))
	list, err := world.component.DumpNow(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if list.File.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE || len(list.File.GetEntries()) != 0 || len(list.Listed.Entries) != 0 {
		t.Fatalf("before the confirmation: %v %v", list.File, list.Listed.Ports())
	}
	if len(list.Own) != 1 || list.Own[0].GetPort() != 6379 || list.Own[0].GetOwnView() != protocol.ListenersOwnView_LISTENERS_OWN_VIEW_LOOPBACK {
		t.Fatalf("the own view: %v", list.Own)
	}
	if err := world.component.Confirm(sidecar.SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	world.expectClaim()
	world.discoverer.set([]*sidecar.ListenersSocket{testListenersProgramSocket("0.0.0.0", 5432, "postgres"), testListenersProgramSocket("0.0.0.0", 8080, "node"),
		testListenersProgramSocket("127.0.0.1", 6379, "redis-server")}, nil)
	world.advanceTo(world.clock.Now().Add(world.settings.DumpMinInterval))
	list, err = world.component.DumpNow(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if list.File.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED || !slices.Equal(testListenersFilePorts(list.File), []uint32{5432, 8080}) ||
		!slices.Equal(list.Listed.Ports(), testListenersTcpPorts(5432, 8080)) {
		t.Fatalf("after the confirmation: %v %v", list.File, list.Listed.Ports())
	}
	// nothing is written or listed to the hook yet: the write follows on the schedule, a minute after the first
	world.sync()
	world.expectNothing(1)
	world.advanceTo(start.Add(world.settings.PublishMinInterval - time.Second))
	world.expectNothing(1)
	world.advanceTo(start.Add(world.settings.PublishMinInterval))
	if write := world.expect("write"); !slices.Equal(testListenersFilePorts(write.file), []uint32{5432, 8080}) {
		t.Fatalf("the write: %v", write.file)
	}
	world.expect("set")
}

// A component with nothing bound lists nothing, answers no live ask, and refuses a second host while one is bound.
func TestListenersComponentBindsOneHost(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{ack: testListenersPersonAck})
	if _, err := world.component.Bind(&sidecar.ListenersHost{}); !errors.Is(err, sidecar.ErrListenersBound) {
		t.Fatalf("a second host: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	world.unbind()
	if _, err := world.component.DumpNow(ctx); !errors.Is(err, sidecar.ErrListenersUnbound) {
		t.Fatalf("an ask unbound: %v", err)
	}
	unbind, err := world.component.Bind(&sidecar.ListenersHost{})
	if err != nil {
		t.Fatalf("a host after the unbind: %v", err)
	}
	unbind()
	world.component.Close()
	if _, err := world.component.Bind(&sidecar.ListenersHost{}); !errors.Is(err, sidecar.ErrComputeComponentUnavailable) {
		t.Fatalf("a host after the close: %v", err)
	}
}

// A discoverer that counts its closes and says when it dumps.
type testListenersCountingDiscoverer struct {
	*testListenersDiscoverer
	closeCount atomic.Int32
	// takes a wake as each dump is made, where it holds none yet; nil for none
	dumped chan struct{}
}

func (self *testListenersCountingDiscoverer) Dump(ctx context.Context) ([]*sidecar.ListenersSocket, error) {
	sockets, err := self.testListenersDiscoverer.Dump(ctx)
	select {
	case self.dumped <- struct{}{}:
	default:
	}
	return sockets, err
}

func (self *testListenersCountingDiscoverer) Close() error {
	self.closeCount.Add(1)
	return self.testListenersDiscoverer.Close()
}

// The component's close and its host's later unbind end the binding once between them, so the host's discoverer is
// closed once: a second close of a netlink socket could close a descriptor the process has reused since.
func TestListenersComponentCloseThenUnbindClosesTheDiscovererOnce(t *testing.T) {
	discoverer := &testListenersCountingDiscoverer{testListenersDiscoverer: newTestListenersDiscoverer()}
	component, err := sidecar.NewListenersComponent(&sidecar.ListenersComponentArgs{
		SidecarId: func() (sidecar.Id, bool) { return sidecar.NewId(), true },
		Clock:     sidecartest.NewFakeClock(sidecartest.DefaultClockStart()),
	})
	if err != nil {
		t.Fatal(err)
	}
	unbind, err := component.Bind(&sidecar.ListenersHost{Discoverer: discoverer})
	if err != nil {
		t.Fatal(err)
	}
	component.Close()
	unbind()
	unbind()
	if count := discoverer.closeCount.Load(); count != 1 {
		t.Fatalf("the discoverer closed %d times", count)
	}
}

// A file writer whose every write lands.
type testListenersLandingFiles struct{}

func (self testListenersLandingFiles) WriteListenersFile(ctx context.Context, data []byte) error {
	return nil
}

// A hook that takes every set and every removal.
type testListenersTakingSink struct{}

func (self testListenersTakingSink) SetListed(set *sidecar.ListenersListedSet, generation uint64) error {
	return nil
}

func (self testListenersTakingSink) Remove(ports []sidecar.ListenersListedPort) error {
	return nil
}

// A desktop not bound yet whose fakes answer at once, for tests that bind it beside what reads it or closes it: its
// person's acknowledgment stands, its writes land, and its viewer's network is this device alone.
type testListenersBindWorld struct {
	t         *testing.T
	clock     *sidecartest.FakeClock
	settings  *sidecar.ListenersSettings
	sidecarId sidecar.Id
	component *sidecar.ListenersComponent
}

func newTestListenersBindWorld(t *testing.T) *testListenersBindWorld {
	t.Helper()
	world := &testListenersBindWorld{
		t:         t,
		clock:     sidecartest.NewFakeClock(sidecartest.DefaultClockStart()),
		settings:  sidecar.DefaultListenersSettings(),
		sidecarId: sidecar.NewId(),
	}
	store, err := sidecartest.NewFakeStore().Root().Directory("listeners", "listeners")
	if err != nil {
		t.Fatal(err)
	}
	component, err := sidecar.NewListenersComponent(&sidecar.ListenersComponentArgs{
		SidecarId:       func() (sidecar.Id, bool) { return world.sidecarId, true },
		Settings:        world.settings,
		Clock:           world.clock,
		Store:           func() (sidecar.SidecarStore, error) { return store, nil },
		Acknowledgments: &testListenersAcks{ack: testListenersPersonAck},
		Network:         &testListenersNetwork{publishes: true},
		Files:           testListenersLandingFiles{},
		ViewNetwork: &testListenersViewNetwork{config: &sidecar.ListenersViewConfig{
			ViewerMemberId: testListenersWorldMember,
			Devices:        []*sidecar.ListenersViewDevice{{SidecarId: world.sidecarId, ClientName: "this", MemberId: testListenersWorldMember}},
		}},
		ViewFiles: newTestListenersViewFiles(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(component.Close)
	world.component = component
	return world
}

// A host as a test hands it to Bind, what a bind does with it counted. Its tables hold a socket on every interface and
// one on loopback, its labels are its own, and its callbacks read the component, as a host's may.
type testListenersBindHost struct {
	host       *sidecar.ListenersHost
	discoverer *testListenersCountingDiscoverer
	labels     *sidecar.ListenersLabels
	// takes a wake as the address is claimed, where it holds none yet
	claimed      chan struct{}
	inputCount   atomic.Int32
	overlayCount atomic.Int32
}

// A host not bound yet.
func (self *testListenersBindWorld) newHost() *testListenersBindHost {
	self.t.Helper()
	store, err := sidecartest.NewFakeStore().Root().Directory("host", "host")
	if err != nil {
		self.t.Fatal(err)
	}
	labels, err := sidecar.OpenListenersLabels(store, self.settings)
	if err != nil {
		self.t.Fatal(err)
	}
	host := &testListenersBindHost{
		discoverer: &testListenersCountingDiscoverer{testListenersDiscoverer: newTestListenersDiscoverer(), dumped: make(chan struct{}, 1)},
		labels:     labels,
		claimed:    make(chan struct{}, 1),
	}
	host.discoverer.set([]*sidecar.ListenersSocket{testListenersProgramSocket("0.0.0.0", 5432, "postgres"),
		testListenersProgramSocket("127.0.0.1", 6379, "redis-server")}, nil)
	host.host = &sidecar.ListenersHost{
		Discoverer: host.discoverer,
		Inputs: func() *sidecar.ListenersInputs {
			host.inputCount.Add(1)
			self.component.ListedSet()
			return &sidecar.ListenersInputs{Maps: []*bridge.BridgeRuleMap{testListenersMap(8000)}}
		},
		Sink: testListenersTakingSink{},
		ClaimAddress: func(ctx context.Context) error {
			self.component.Status()
			select {
			case host.claimed <- struct{}{}:
			default:
			}
			return nil
		},
		Labels:   labels,
		OnListed: func(set *sidecar.ListenersListedSet) { self.component.ListedSet() },
		Overlay: func() bool {
			host.overlayCount.Add(1)
			return true
		},
	}
	return host
}

// Nothing of the host was started: its tables were neither dumped nor closed, so its caller closes them, and its inputs
// were never read.
func (self *testListenersBindHost) expectUntouched(t *testing.T, refused string) {
	t.Helper()
	_, dumpCount := self.discoverer.record()
	closeCount, inputCount := self.discoverer.closeCount.Load(), self.inputCount.Load()
	if dumpCount != 0 || closeCount != 0 || inputCount != 0 {
		t.Errorf("%s: the tables dumped %d times and closed %d, the inputs read %d", refused, dumpCount, closeCount, inputCount)
	}
}

// Every reader of the binding, one function each: the hook's set, the status, the counts, the changes that rebuild, the
// person's acts, the live ask's dump, the viewer's list with its own entries, reach and overlay, and a refresh of this
// device. Each is answered from a bound host or as none is bound, or refused as its publisher ends, and fails the test
// on anything else.
func (self *testListenersBindWorld) readers(ctx context.Context) []func() {
	t, component := self.t, self.component
	t.Helper()
	viewer, err := component.Viewer()
	if err != nil {
		t.Fatal(err)
	}
	tcp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP
	done := func(what string, err error) {
		if err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	asked := func(what string, err error) {
		if !errors.Is(err, sidecar.ErrListenersUnbound) && !errors.Is(err, sidecar.ErrComputeComponentUnavailable) {
			done(what, err)
		}
	}
	return []func(){
		func() {
			if set := component.ListedSet(); set == nil || set.Entries == nil {
				t.Error("no listed set")
			}
		},
		func() {
			if status := component.Status(); status == nil || status.Counts == nil {
				t.Errorf("the status %+v", status)
			}
		},
		func() {
			if counts := component.PublishCounts(); counts == nil {
				t.Error("no counts")
			}
		},
		func() { component.Changed() },
		func() { component.HideSetChanged(true) },
		func() { done("a confirmation", component.Confirm(sidecar.SidecarActConfirmed, false)) },
		func() {
			done("a label", component.Label(sidecar.SidecarActConfirmed, false, tcp, 5432, &sidecar.ListenersLabel{Text: "database"}))
		},
		func() {
			done("a hide", component.Hide(tcp, 5432))
			done("an unhide", component.Unhide(sidecar.SidecarActConfirmed, false, tcp, 5432))
		},
		func() {
			done("the device's hide", component.HideDevice(sidecar.SidecarActConfirmed, false, true))
			done("the device's unhide", component.HideDevice(sidecar.SidecarActConfirmed, false, false))
		},
		func() {
			_, err := component.DumpNow(ctx)
			asked("a dump now", err)
		},
		func() {
			_, err := viewer.List(ctx)
			done("the viewer's list", err)
		},
		func() { asked("a refresh of this device", viewer.Refresh(ctx, self.sidecarId)) },
	}
}

// A host's bind and unbind beside every reader of the binding, as the daemon's are beside discovery's loop, the bridge's
// changes, ur status and the control methods: whatever instant a reader reads at, it finds a host bound whole or none.
// Run with -race it also holds that a reader finds no part of a binding set after it. tip-check caught the other order
// at sidecar a6b43659: discovery's loop found the daemon's binding before its publisher was set.
func TestListenersComponentReadersBesideBindAndUnbind(t *testing.T) {
	world := newTestListenersBindWorld(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ended := make(chan struct{})
	var group sync.WaitGroup
	defer group.Wait()
	defer close(ended)
	for _, read := range world.readers(ctx) {
		group.Go(func() {
			for {
				select {
				case <-ended:
					return
				default:
				}
				read()
				// the binds have their turn on however few processors
				runtime.Gosched()
			}
		})
	}
	for range 50 {
		host := world.newHost()
		unbind, err := world.component.Bind(host.host)
		if err != nil {
			t.Fatalf("a bind: %v", err)
		}
		// past the poll's least interval, so the readers' dumps are not held back by a clock that stands still
		world.clock.Advance(world.settings.DumpMinInterval)
		if err := world.component.SyncForTest(ctx); err != nil {
			t.Fatalf("the bound publisher's passes: %v", err)
		}
		unbind()
		if closeCount := host.discoverer.closeCount.Load(); closeCount != 1 {
			t.Fatalf("the unbind closed the host's tables %d times", closeCount)
		}
	}
}

// The component's close beside a host's bind: the host is refused and left as it came, or bound whole, and the close
// then ends every part of it, its tables closed once, its own unbind after it finding nothing left to end.
func TestListenersComponentCloseBesideBind(t *testing.T) {
	for range 100 {
		world := newTestListenersBindWorld(t)
		host := world.newHost()
		started := make(chan struct{})
		var group sync.WaitGroup
		var unbind func()
		var err error
		group.Go(func() {
			<-started
			unbind, err = world.component.Bind(host.host)
		})
		group.Go(func() {
			<-started
			world.component.Close()
		})
		close(started)
		group.Wait()
		if err != nil {
			if !errors.Is(err, sidecar.ErrComputeComponentUnavailable) {
				t.Fatalf("a bind beside the close: %v", err)
			}
			host.expectUntouched(t, "a host the close refused")
			continue
		}
		if closeCount := host.discoverer.closeCount.Load(); closeCount != 1 {
			t.Fatalf("the close closed the bound host's tables %d times", closeCount)
		}
		unbind()
		if closeCount := host.discoverer.closeCount.Load(); closeCount != 1 {
			t.Fatalf("the host's unbind after the close closed its tables again: %d", closeCount)
		}
	}
}

// A refused host is left as it came: one refused because another is bound, because its poll does not start or because
// the component has closed has no part started, and nothing of it stays bound.
func TestListenersComponentLeavesARefusedHostAsItCame(t *testing.T) {
	world := newTestListenersBindWorld(t)
	bound := world.newHost()
	unbind, err := world.component.Bind(bound.host)
	if err != nil {
		t.Fatal(err)
	}
	second := world.newHost()
	if _, err := world.component.Bind(second.host); !errors.Is(err, sidecar.ErrListenersBound) {
		t.Fatalf("a second host: %v", err)
	}
	second.expectUntouched(t, "a host refused while another is bound")
	unbind()

	// a poll that does not start: settings gone out of their range since the component was made
	interval := world.settings.PollInterval
	world.settings.PollInterval = 0
	unpolled := world.newHost()
	if _, err := world.component.Bind(unpolled.host); err == nil {
		t.Fatal("a host whose poll does not start was bound")
	}
	unpolled.expectUntouched(t, "a host whose poll does not start")
	if status := world.component.Status(); status.Bound {
		t.Error("a host whose poll does not start stayed bound")
	}
	world.settings.PollInterval = interval
	unbind, err = world.component.Bind(unpolled.host)
	if err != nil {
		t.Fatalf("the host once its poll starts: %v", err)
	}
	unbind()

	world.component.Close()
	late := world.newHost()
	if _, err := world.component.Bind(late.host); !errors.Is(err, sidecar.ErrComputeComponentUnavailable) {
		t.Fatalf("a host after the close: %v", err)
	}
	late.expectUntouched(t, "a host refused after the close")
}
