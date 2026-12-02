//go:build !sidecar_http && !ios_extension

// The listeners' world (LSTN-M13-16; DESIGN-COMPUTE §26.5-§26.7, §18's Listeners row, §19.1's M13a exit): a BridgeNet
// whose hosts each run a real listeners component beside their real device.Bridge, so the network end to end decides a
// listed entry's flows as a daemon would.
//
//	tables    a fake discoverer a host's sockets are set on, its dumps the only OS input
//	hook      the component's sink is the host's own device.Bridge (SetListedPorts, RemoveListedPorts), and its viewer's
//	          reach device.BridgeListenerReach, as cli's daemon wiring adapts them (cmd_listeners_wire.go)
//	acts      the person's acknowledgment of listeners:publish stands and the desktop's first list is confirmed, so the
//	          host publishes; the listeners' own clock is the world's, apart from the Net's, which a test moves to the
//	          schedule's write; each write's file is parsed back and handed to the test in order (ListenersNetFiles)
//	address   the host's one non-loopback local address is a documentation address its upstream stands behind
//	          (BridgeNetHost.AddLan), so a flow the listeners rule admits is dialed there, never at 127.0.0.1, and reaches
//	          the upstream's listener; a socket is listed on the upstream's TCP port
//
// Waits are bounded by BridgeNetSettings.WaitTimeout: a write's on its channel; the hook's set, and a host's first read
// of its acknowledgments, by looking again each PollInterval, since neither raises anything when it changes. Safe for
// concurrent use.

package sidecartest

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
	sidecarprotocol "github.com/urnetwork/sidecar/protocol"
)

// The documentation address a listeners host takes as its one non-loopback local address.
var listenersNetLocalAddress = netip.MustParseAddr("192.0.2.80")

// The listeners' world over a BridgeNet.
type ListenersNet struct {
	bridgeNet *BridgeNet
	// the listeners' settings and clock, apart from the Net's
	Settings *sidecar.ListenersSettings
	Clock    *FakeClock
}

// The world over bridgeNet.
func NewListenersNet(bridgeNet *BridgeNet) *ListenersNet {
	return &ListenersNet{bridgeNet: bridgeNet, Settings: sidecar.DefaultListenersSettings(), Clock: NewFakeClock(DefaultClockStart())}
}

// Turns the network's listeners feature on, with its base (DESIGN-COMPUTE §16.6), where its first head did not: a network
// a release implementing the feature created has it on from its first base (config_bootstrap.go).
func (self *ListenersNet) TurnOnListeners() {
	self.bridgeNet.t.Helper()
	admission := self.bridgeNet.admission
	if state := admission.State(); state != nil && state.AuthFeatureOn(sidecar.AuthFeatureListeners) {
		return
	}
	admission.SetServiceSettings(&sidecarprotocol.ServiceSettings{AuthFeatures: uint32(sidecar.AuthFeatureListeners)})
}

// An untagged device of a new member's, outside the AdminSet: another member's device.
func (self *ListenersNet) AddMemberDevice(name string) *BridgeNetDevice {
	self.bridgeNet.t.Helper()
	_, device := self.bridgeNet.admission.ConsentedMember("listeners " + name)
	return self.bridgeNet.addDevice(name, device)
}

// The socket tables a host's discoverer answers.
type ListenersNetDiscoverer struct {
	stateLock sync.Mutex
	sockets   []*sidecar.ListenersSocket
	destroyed chan struct{}
}

// See sidecar.ListenersDiscoverer.
func (self *ListenersNetDiscoverer) Dump(ctx context.Context) ([]*sidecar.ListenersSocket, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.sockets), nil
}

// See sidecar.ListenersDiscoverer: every socket's owner is set with it.
func (self *ListenersNetDiscoverer) Owners(ctx context.Context, sockets []*sidecar.ListenersSocket) error {
	return nil
}

// See sidecar.ListenersDiscoverer: a socket's close is announced as Linux's destruction notice is.
func (self *ListenersNetDiscoverer) Destroyed() <-chan struct{} {
	return self.destroyed
}

// See sidecar.ListenersDiscoverer: Linux's default, 32768.
func (self *ListenersNetDiscoverer) EphemeralFirstPort() uint16 {
	return 32768
}

// See sidecar.ListenersDiscoverer.
func (self *ListenersNetDiscoverer) Close() error {
	return nil
}

// Sets what the next dump answers, announcing a destruction where a socket went.
func (self *ListenersNetDiscoverer) set(sockets []*sidecar.ListenersSocket) {
	gone := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		gone := len(sockets) < len(self.sockets)
		self.sockets = slices.Clone(sockets)
		return gone
	}()
	if gone {
		select {
		case self.destroyed <- struct{}{}:
		default:
		}
	}
}

// The hook's listed set over a host's device role, as cli's daemon wiring adapts it.
type listenersNetSink struct {
	bridge *device.Bridge
}

// The device role's port of a listed port.
func listenersNetDevicePort(port sidecar.ListenersListedPort) device.BridgeListedPort {
	protocolNumber := uint32(6)
	if port.Protocol == sidecarprotocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP {
		protocolNumber = 17
	}
	return device.BridgeListedPort{Protocol: protocolNumber, Port: port.Port}
}

// See sidecar.ListenersHookSink.
func (self *listenersNetSink) SetListed(set *sidecar.ListenersListedSet, generation uint64) error {
	ports := []device.BridgeListedPort{}
	for _, port := range set.Ports() {
		ports = append(ports, listenersNetDevicePort(port))
	}
	return self.bridge.SetListedPorts(ports, generation)
}

// See sidecar.ListenersHookSink.
func (self *listenersNetSink) Remove(ports []sidecar.ListenersListedPort) error {
	removed := []device.BridgeListedPort{}
	for _, port := range ports {
		removed = append(removed, listenersNetDevicePort(port))
	}
	return self.bridge.RemoveListedPorts(removed)
}

// The badges' reach by the hook's own code, as cli installs it.
func ListenersNetReach(query *sidecar.ListenersReachQuery) sidecar.ListenersReach {
	listed := []device.BridgeListedPort{}
	for _, port := range query.Listed.Ports() {
		listed = append(listed, listenersNetDevicePort(port))
	}
	protocolNumber := listenersNetDevicePort(sidecar.ListenersListedPort{Protocol: query.Protocol}).Protocol
	result := device.BridgeListenerReach(query.State, listed, connect.Id(query.Viewer), protocolNumber, query.Port, query.Now, nil)
	switch result.Verdict {
	case device.BridgeListenerReachAllowAll:
		return sidecar.ListenersReach{Verdict: sidecar.ListenersReachAllowAll}
	case device.BridgeListenerReachListenersRule:
		return sidecar.ListenersReach{Verdict: sidecar.ListenersReachListenersRule}
	case device.BridgeListenerReachRule:
		return sidecar.ListenersReach{Verdict: sidecar.ListenersReachRule, RuleId: result.GrantId}
	case device.BridgeListenerReachShared:
		return sidecar.ListenersReach{Verdict: sidecar.ListenersReachShared}
	}
	return sidecar.ListenersReach{Verdict: sidecar.ListenersReachBlocked}
}

// listeners:publish's acknowledgment, standing.
type listenersNetAcks struct{}

// See sidecar.ListenersAcknowledgments.
func (self *listenersNetAcks) Publish(ctx context.Context) (*sidecar.ListenersAck, error) {
	return &sidecar.ListenersAck{Stands: true}, nil
}

// The network's listeners block, publishing.
type listenersNetPolicy struct{}

// See sidecar.ListenersNetworkPolicy.
func (self *listenersNetPolicy) Publishes(now time.Time) (bool, error) {
	return true, nil
}

// The repo a host's file goes to: each write's file, in order.
type ListenersNetFiles struct {
	sidecarId sidecar.Id
	settings  *sidecar.ListenersSettings
	writes    chan *sidecarprotocol.ListenersFile
}

// See sidecar.ListenersFileWriter.
func (self *ListenersNetFiles) WriteListenersFile(ctx context.Context, data []byte) error {
	file, err := sidecar.ParseListenersFile(data, self.sidecarId, self.settings)
	if err != nil {
		return err
	}
	select {
	case self.writes <- file:
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

// A host's listeners (the file's comment).
type ListenersNetHost struct {
	listenersNet *ListenersNet
	Host         *BridgeNetHost
	Component    *sidecar.ListenersComponent
	Discoverer   *ListenersNetDiscoverer
	Files        *ListenersNetFiles
	unbind       func()
}

// Binds a listeners component on host, its person's acknowledgment standing and the desktop's first list confirmed,
// its sockets those given, each listed from the next dump.
func (self *ListenersNet) StartHost(host *BridgeNetHost, sockets ...*sidecar.ListenersSocket) *ListenersNetHost {
	t := self.bridgeNet.t
	t.Helper()
	host.Bridge.SetLocalAddresses([]netip.Addr{listenersNetLocalAddress})
	host.AddLan(listenersNetLocalAddress)
	store, err := NewFakeStore().Root().Directory("listeners", "listeners")
	if err != nil {
		t.Fatalf("the listeners store: %v", err)
	}
	sidecarId := host.Device.SidecarId()
	files := &ListenersNetFiles{sidecarId: sidecarId, settings: self.Settings, writes: make(chan *sidecarprotocol.ListenersFile, 64)}
	component, err := sidecar.NewListenersComponent(&sidecar.ListenersComponentArgs{
		SidecarId:       func() (sidecar.Id, bool) { return sidecarId, true },
		Settings:        self.Settings,
		Clock:           self.Clock,
		Store:           func() (sidecar.SidecarStore, error) { return store, nil },
		Acknowledgments: &listenersNetAcks{},
		Network:         &listenersNetPolicy{},
		Files:           files,
	})
	if err != nil {
		t.Fatalf("the listeners component: %v", err)
	}
	if err := component.Confirm(sidecar.SidecarActConfirmed, false); err != nil {
		t.Fatalf("the first list's confirmation: %v", err)
	}
	discoverer := &ListenersNetDiscoverer{sockets: slices.Clone(sockets), destroyed: make(chan struct{}, 1)}
	rules := func() *sidecar.ListenersInputs {
		inputs := &sidecar.ListenersInputs{LocalAddresses: []netip.Addr{listenersNetLocalAddress, host.Address}}
		if state := host.State(); state != nil {
			inputs.DaemonListeners = state.GetDaemonListeners()
		}
		if rules := host.Rules(); rules != nil {
			inputs.Maps = rules.GetMaps()
		}
		return inputs
	}
	unbind, err := component.Bind(&sidecar.ListenersHost{
		Discoverer: discoverer,
		Inputs:     rules,
		Sink:       &listenersNetSink{bridge: host.Bridge},
		Reach:      ListenersNetReach,
		Overlay:    func() bool { return true },
	})
	if err != nil {
		t.Fatalf("the listeners host: %v", err)
	}
	listenersHost := &ListenersNetHost{listenersNet: self, Host: host, Component: component, Discoverer: discoverer, Files: files, unbind: unbind}
	// the acknowledgments' first read, before which every build is withheld disclosure, so no write a test waits for
	// is one built before it, however late it runs under load
	if !self.waitUntil(func() bool {
		return component.Status().Withheld == sidecarprotocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED
	}) {
		listenersHost.Close()
		t.Fatalf("the listeners host never came to publish: %+v", component.Status())
	}
	return listenersHost
}

// Whether done holds within WaitTimeout, looking again each PollInterval: what it reads raises nothing when it changes.
func (self *ListenersNet) waitUntil(done func() bool) bool {
	settings := self.bridgeNet.settings
	deadline := time.Now().Add(settings.WaitTimeout)
	for {
		if done() {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		<-time.After(settings.PollInterval)
	}
}

// Ends the host's listeners, its listed set withdrawn from the hook.
func (self *ListenersNetHost) Close() {
	self.unbind()
	self.Component.Close()
}

// A TCP socket on 0.0.0.0 at port its program holds, the OS naming it.
func ListenersNetSocket(port uint16, program string) *sidecar.ListenersSocket {
	return &sidecar.ListenersSocket{
		Protocol: sidecarprotocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP,
		Bind:     netip.MustParseAddr("0.0.0.0"),
		Port:     port,
		Inode:    uint64(port),
		Program:  program,
		Owner:    sidecar.ListenersOwnerProgram,
	}
}

// Sets the host's sockets: a dump at once takes them, a closed one leaving the hook without a publish.
func (self *ListenersNetHost) SetSockets(sockets ...*sidecar.ListenersSocket) {
	self.Discoverer.set(sockets)
	self.Sync()
}

// A dump at once and the build that takes it, whose removals reach the hook without a publish (WaitListed waits for
// them): the list as the host would publish it.
func (self *ListenersNetHost) Sync() *sidecar.ListenersList {
	t := self.listenersNet.bridgeNet.t
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), self.listenersNet.bridgeNet.settings.WaitTimeout)
	defer cancel()
	// past the poll's least interval, so the dump is at once
	self.listenersNet.Clock.Advance(self.listenersNet.Settings.DumpMinInterval)
	list, err := self.Component.DumpNow(ctx)
	if err != nil {
		t.Fatalf("a dump: %v", err)
	}
	return list
}

// Moves the listeners clock past the schedule's next write and answers the file it wrote, whose additions reach the hook
// once it lands (WaitListed).
func (self *ListenersNetHost) Publish() *sidecarprotocol.ListenersFile {
	t := self.listenersNet.bridgeNet.t
	t.Helper()
	self.Sync()
	// a write the test did not wait for, a hide's at once, is not the one this answers
	for drained := false; !drained; {
		select {
		case <-self.Files.writes:
		default:
			drained = true
		}
	}
	self.listenersNet.Clock.Advance(self.listenersNet.Settings.PublishMinInterval)
	select {
	case file := <-self.Files.writes:
		return file
	case <-time.After(self.listenersNet.bridgeNet.settings.WaitTimeout):
		t.Fatal("no write")
		return nil
	}
}

// Waits until the device role's listed set satisfies done, looking again each PollInterval, within WaitTimeout: the
// hook raises nothing when the publisher hands it a set.
func (self *ListenersNetHost) WaitListed(done func(ports []device.BridgeListedPort) bool) bool {
	return self.listenersNet.waitUntil(func() bool { return done(self.Listed()) })
}

// The device role's listed set in force.
func (self *ListenersNetHost) Listed() []device.BridgeListedPort {
	ports, _ := self.Host.Bridge.ListedPorts()
	return ports
}

// A SYN as SendSyn's, from sourcePort at the window's address, so each one a test sends is a flow of its own, which the
// host's hook decides afresh.
func (self *BridgeNetWindow) SendSynFrom(sourcePort uint16, address netip.AddrPort) error {
	packet := bridgeNetSyn(netip.AddrPortFrom(self.source, sourcePort), address)
	pooled := connect.MessagePoolGet(len(packet))
	copy(pooled, packet)
	if !self.natClient.SendPacket(connect.SourceId(self.Client.ClientId), self.ProvideMode, pooled, self.bridgeNet.settings.SendTimeout) {
		connect.MessagePoolReturn(pooled)
		return errors.New("the window refused the SYN")
	}
	return nil
}
