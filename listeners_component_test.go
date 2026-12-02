//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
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
	// a dump at once, which the next write lists from however late the poller's first dump ran, or was cut, under load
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
	if withheld := world.expect("write"); withheld.file.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE {
		t.Fatalf("the first write: %v", withheld.file)
	}
	// past the poll's least interval since the bind's dump, so the ask dumps at once
	world.advanceTo(start.Add(world.settings.DumpMinInterval))
	list, err := world.component.DumpNow(t.Context())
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
	list, err = world.component.DumpNow(t.Context())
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

// A discoverer that counts its closes.
type testListenersCountingDiscoverer struct {
	*testListenersDiscoverer
	closeCount atomic.Int32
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
