//go:build !sidecar_http && !ios_extension

// The listeners' world (LSTN-M13-16; DESIGN-COMPUTE §26.5-§26.8, §18's Listeners row, §19.1's M13a exit): a BridgeNet
// whose hosts each run a real listeners component beside their real device.Bridge, so the network end to end decides a
// listed entry's flows as a daemon would.
//
//	tables    a fake discoverer a host's sockets are set on, its dumps the only OS input; a host's forwards, the
//	          daemon's own state, are set beside them (SetForwards)
//	hook      the component's sink is the host's own device.Bridge (SetListedPorts, RemoveListedPorts), and its viewer's
//	          reach device.BridgeListenerReach, as cli's daemon wiring adapts them (cmd_listeners_wire.go)
//	acts      the person's acknowledgment of listeners:publish stands and the desktop's first list is confirmed, so the
//	          host publishes; the listeners' own clock is the world's, apart from the Net's, which a test moves to the
//	          schedule's write; each write's file is parsed back and handed to the test in order (ListenersNetFiles)
//	network   the network's acknowledgment of listeners:publish, which each host's compile reads (HostSettings), stands
//	          once the network's head holds an entry for it in its block-alone compute record, as an Owner's
//	          `ur disclosures ack listeners:publish --network` saves one in a network with no document
//	          (AcknowledgeForNetwork): the owner's device signs the statement for real, and the world takes the entry
//	          without judging it, the stand-in for CTRUST's verifier (ComputeNetworkDisclosures.Stands)
//	address   the host's one non-loopback local address is a documentation address its upstream stands behind
//	          (BridgeNetHost.AddLan), so a flow the listeners rule admits is dialed there, never at 127.0.0.1, and reaches
//	          the upstream's listener; a socket is listed on the upstream's TCP port
//	tun       ur tun's writer into a host's tun (InstallTun): the hook then delivers what the listeners rule admits under
//	          rule 3, and the tun keeps each packet it is handed and answers a TCP SYN as the host's own stack would
//	          answer one reaching its tun, through Bridge.TakeDeliveredReplies, so a window's connection opens over the
//	          delivery alone
//	viewer    a real ListenersViewer of each device's (Viewer): the network's config as every device of the world
//	          holds it alike (sidecar.ListenersViewConfigOf) and each started host's last written file, its badges by
//	          the hook's own code (ListenersNetReach)
//
// Waits are bounded by BridgeNetSettings.WaitTimeout: a write's on its channel, the tun's packets on a monitor; the
// hook's set, and a host's first read of its acknowledgments, by looking again each PollInterval, since neither raises
// anything when it changes. Safe for concurrent use.

package sidecartest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
	sidecarprotocol "github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The documentation address a listeners host takes as its one non-loopback local address.
var listenersNetLocalAddress = netip.MustParseAddr("192.0.2.80")

// The listeners repo's privacy run (listeners_privacy_test.go): DESIGN-COMPUTE §26.11 under §18's Privacy row's guard,
// at M13a's exit.
var _ = RegisterPrivacyAssert("compute-guard", &PrivacyAssertTest{Repo: "sidecar", Package: "github.com/urnetwork/sidecar/sidecartest", Name: "TestListenersRepoLeaksNothing"})

// The version of listeners:publish's text the network's acknowledgment names (DESIGN-COMPUTE §26.6's version 1).
const listenersNetDisclosureVersion = 1

// The IP protocol numbers of a TCP and a UDP flow.
const (
	listenersNetProtocolTcp = 6
	listenersNetProtocolUdp = 17
)

// Tunables of the listeners' world beside the listeners' own settings.
type ListenersNetSettings struct {
	// How long a tagged sidecar the world admits stays admitted past the admission's clock: 30 days.
	TaggedLifetime time.Duration
	// The packets a host's tun keeps waiting for its answers to go back through the host's NAT (InstallTun): 64. A SYN
	// arriving past it is kept, and answered by no one, as a stack that dropped it.
	TunReplyQueueCount int
}

func DefaultListenersNetSettings() *ListenersNetSettings {
	return &ListenersNetSettings{
		TaggedLifetime:     30 * 24 * time.Hour,
		TunReplyQueueCount: 64,
	}
}

// The listeners' world over a BridgeNet.
type ListenersNet struct {
	bridgeNet *BridgeNet
	// the listeners' settings and clock, apart from the Net's
	Settings *sidecar.ListenersSettings
	Clock    *FakeClock
	// the world's own tunables
	NetSettings *ListenersNetSettings
	// the network's listeners repo as the world's viewers name it
	repoId sidecar.Id

	stateLock sync.Mutex
	// every host started, in order, whose last written file the viewers read
	hosts []*ListenersNetHost
}

// The world over bridgeNet.
func NewListenersNet(bridgeNet *BridgeNet) *ListenersNet {
	return &ListenersNet{
		bridgeNet:   bridgeNet,
		Settings:    sidecar.DefaultListenersSettings(),
		Clock:       NewFakeClock(DefaultClockStart()),
		NetSettings: DefaultListenersNetSettings(),
		repoId:      bridgeNet.admission.Id("listeners net repo"),
	}
}

// Turns the network's listeners feature on, with its base (DESIGN-COMPUTE §16.6), where its first head did not: a network
// a release implementing the feature created has it on from its first base (config_bootstrap.go).
func (self *ListenersNet) TurnOnListeners() {
	self.bridgeNet.t.Helper()
	self.turnOn(sidecar.AuthFeatureListeners)
}

// Turns features on with a base, keeping those on already, where any is off.
func (self *ListenersNet) turnOn(features sidecar.AuthFeature) {
	self.bridgeNet.t.Helper()
	admission := self.bridgeNet.admission
	if state := admission.State(); state != nil && state.AuthFeatureOn(features) {
		return
	}
	admission.SetServiceSettings(&sidecarprotocol.ServiceSettings{AuthFeatures: uint32(features)})
}

// An untagged device of a new member's, outside the AdminSet: another member's device.
func (self *ListenersNet) AddMemberDevice(name string) *BridgeNetDevice {
	self.bridgeNet.t.Helper()
	_, device := self.bridgeNet.admission.ConsentedMember("listeners " + name)
	return self.bridgeNet.addDevice(name, device)
}

// A sidecar tagged tagId, the owner's device admitting it for TaggedLifetime: a server, a CI runner or an agent. Its tag
// must be one the owner's member owns, by the head's tags file with no document (AdmissionNet.SetTagOwners) or by the
// document's tagOwners with one (AclTagAtom). A host compiles a device's client ids from the bindings it holds when it
// starts, so add the device before the hosts that should know it.
func (self *ListenersNet) AddTaggedDevice(name string, tagId sidecar.Id) *BridgeNetDevice {
	self.bridgeNet.t.Helper()
	admission := self.bridgeNet.admission
	tagged := admission.Device("listeners "+name, sidecar.Id{})
	notAfter := admission.Clock().Now().Add(self.NetSettings.TaggedLifetime).UnixMilli()
	admission.MustLand(admission.Sign(admission.Owner(), bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		admission.Admission(tagged, []sidecar.Id{tagId}, false, notAfter, 0)))
	return self.bridgeNet.addDevice(name, tagged)
}

// A host's settings for BridgeNet.StartHost at address, its compile reading the network's acknowledgment of
// listeners:publish as the world holds it (NetworkAck).
func (self *ListenersNet) HostSettings(address netip.Addr) *BridgeNetHostSettings {
	return &BridgeNetHostSettings{Address: address, ListenersNetworkAck: self.NetworkAck}
}

// The network's acknowledgment of listeners:publish as a compile reads it (the file's network row): standing, at the
// current version, once the head the network's tip names holds an entry for it in its compute record; nil before, and
// nil where the head does not read.
func (self *ListenersNet) NetworkAck(ctx context.Context) *sidecar.BridgeListenersNetworkAck {
	admission := self.bridgeNet.admission
	state := admission.State()
	if state == nil || state.Base() == nil {
		return nil
	}
	base := state.Base()
	head, err := admission.heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
	if err != nil {
		return nil
	}
	record := head.File(sidecar.ConfigHeadComputePath)
	if record == nil {
		return nil
	}
	block, err := sidecar.ParseAclComputeRecord(record)
	if err != nil {
		return nil
	}
	for _, disclosure := range block.Disclosures {
		if disclosure.Id == sidecar.ListenersDisclosureId {
			return &sidecar.BridgeListenersNetworkAck{}
		}
	}
	return nil
}

// ACL's own compile (AclAdmissionCompile), but for a network with no document whose head declares tag owners in its
// tags file (AdmissionNet.SetTagOwners): those laid over the compile's atoms, as the suite's stand-in compile lays
// them, so the network can admit the tagged sidecars DESIGN-COMPUTE §26.6 and §26.7 put there (CI runners, cloud agents,
// enclaves' root agents), which the implicit document's listeners rule names. The compile gives a tag an owner only from
// a document's tagOwners, so no network with no document admits a tagged sidecar today (question
// lstn-m13-12-no-document-tag-owners); this stands in for that, and only that. A head with a document is the compile's
// alone. Pure, as a compile must be.
func ListenersNetAclCompile(head *sidecar.ConfigHead, rows *sidecar.ConfigCompileRows) (*sidecarprotocol.AclRows, error) {
	compiled, err := AclAdmissionCompile(head, rows)
	if err != nil || head.File(sidecar.ConfigHeadPolicyPath) != nil {
		return compiled, err
	}
	tagsBytes := head.File(sidecar.ConfigHeadTagsPath)
	if tagsBytes == nil {
		return compiled, nil
	}
	declared := &sidecarprotocol.AclRows{}
	if err := proto.Unmarshal(tagsBytes, declared); err != nil {
		return nil, err
	}
	atoms := slices.DeleteFunc(slices.Clone(compiled.GetAtoms()), func(atom *sidecarprotocol.AclAtom) bool {
		return slices.ContainsFunc(declared.GetAtoms(), func(declaredAtom *sidecarprotocol.AclAtom) bool {
			return bytes.Equal(declaredAtom.GetAtom(), atom.GetAtom())
		})
	})
	for _, atom := range declared.GetAtoms() {
		atoms = append(atoms, proto.Clone(atom).(*sidecarprotocol.AclAtom))
	}
	slices.SortFunc(atoms, func(a *sidecarprotocol.AclAtom, b *sidecarprotocol.AclAtom) int {
		return bytes.Compare(a.GetAtom(), b.GetAtom())
	})
	compiled.Atoms = atoms
	return compiled, nil
}

// The owner acknowledges listeners:publish for the network, which has no document (§26.6's for the network): its
// device signs the disclosure-ack statement at the tip, and the writer saves it as the block-alone compute record's
// entry with its base, the compute_policy feature turned on first, since a compute block compiles only under it. Every
// host's next compile, which that base wants, reads it standing (NetworkAck). The position the record landed at.
func (self *ListenersNet) AcknowledgeForNetwork() uint64 {
	t := self.bridgeNet.t
	t.Helper()
	self.turnOn(sidecar.AuthFeatureComputePolicy)
	admission := self.bridgeNet.admission
	owner := admission.Owner()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&sidecarprotocol.DisclosureAck{
		NetworkId:    admission.NetworkId().Bytes(),
		DisclosureId: sidecar.ListenersDisclosureId,
		Version:      listenersNetDisclosureVersion,
		Locale:       "en",
		Revision:     listenersNetDisclosureVersion,
		MemberId:     owner.MemberId.Bytes(),
		SidecarId:    owner.SidecarId.Bytes(),
		AuthPin:      proto.Clone(admission.Tip()).(*bridge.AuthPin),
	})
	if err != nil {
		t.Fatal(err)
	}
	signedType := bridge.SignedType_SIGNED_DISCLOSURE_ACK
	signed, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.Signed{
		Body:      body,
		SignerId:  owner.SidecarId.Bytes(),
		Signature: ed25519.Sign(owner.Key, bridge.SignedBytes(sidecar.ComputeDisclosureAckPurpose, signedType, body)),
		Type:      uint32(signedType),
	})
	if err != nil {
		t.Fatal(err)
	}
	record, err := json.Marshal(map[string]any{"compute": map[string]any{
		"disclosures": map[string]string{sidecar.ListenersDisclosureId: base64.StdEncoding.EncodeToString(signed)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return admission.SaveHead(func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		return head.WithFile(sidecar.ConfigHeadComputePath, record)
	}).GetVersion()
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
	protocolNumber := uint32(listenersNetProtocolTcp)
	if port.Protocol == sidecarprotocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP {
		protocolNumber = listenersNetProtocolUdp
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

// The repo a host's file goes to: each write's file, in order, and the last written whole.
type ListenersNetFiles struct {
	sidecarId sidecar.Id
	settings  *sidecar.ListenersSettings
	writes    chan *sidecarprotocol.ListenersFile

	stateLock sync.Mutex
	// the last write's bytes, and how many writes landed
	last    []byte
	version uint64
}

// See sidecar.ListenersFileWriter.
func (self *ListenersNetFiles) WriteListenersFile(ctx context.Context, data []byte) error {
	file, err := sidecar.ParseListenersFile(data, self.sidecarId, self.settings)
	if err != nil {
		return err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.last = bytes.Clone(data)
		self.version += 1
	}()
	select {
	case self.writes <- file:
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

// The last write's bytes and its count, nil and 0 before the first.
func (self *ListenersNetFiles) Last() ([]byte, uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return bytes.Clone(self.last), self.version
}

// A host's listeners (the file's comment).
type ListenersNetHost struct {
	listenersNet *ListenersNet
	Host         *BridgeNetHost
	Component    *sidecar.ListenersComponent
	Discoverer   *ListenersNetDiscoverer
	Files        *ListenersNetFiles
	unbind       func()

	stateLock sync.Mutex
	// the daemon's forwards the host's builds read (SetForwards)
	forwards []*sidecar.ListenersForward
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
	listenersHost := &ListenersNetHost{listenersNet: self, Host: host, Component: component, Discoverer: discoverer, Files: files}
	inputs := func() *sidecar.ListenersInputs {
		inputs := &sidecar.ListenersInputs{LocalAddresses: []netip.Addr{listenersNetLocalAddress, host.Address}}
		if state := host.State(); state != nil {
			inputs.DaemonListeners = state.GetDaemonListeners()
		}
		if rules := host.Rules(); rules != nil {
			inputs.Maps = rules.GetMaps()
		}
		listenersHost.stateLock.Lock()
		defer listenersHost.stateLock.Unlock()
		inputs.Forwards = slices.Clone(listenersHost.forwards)
		return inputs
	}
	listenersHost.unbind, err = component.Bind(&sidecar.ListenersHost{
		Discoverer: discoverer,
		Inputs:     inputs,
		Sink:       &listenersNetSink{bridge: host.Bridge},
		Reach:      ListenersNetReach,
		Overlay:    func() bool { return true },
	})
	if err != nil {
		t.Fatalf("the listeners host: %v", err)
	}
	// the acknowledgments' first read, before which every build is withheld disclosure, so no write a test waits for
	// is one built before it, however late it runs under load
	if !self.waitUntil(func() bool {
		return component.Status().Withheld == sidecarprotocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED
	}) {
		listenersHost.Close()
		t.Fatalf("the listeners host never came to publish: %+v", component.Status())
	}
	self.stateLock.Lock()
	self.hosts = append(self.hosts, listenersHost)
	self.stateLock.Unlock()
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

// Sets the daemon's forwards the host's builds read, as DaemonBridges.Forwards lists them, and builds at once.
func (self *ListenersNetHost) SetForwards(forwards ...*sidecar.ListenersForward) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.forwards = slices.Clone(forwards)
	}()
	self.Sync()
}

// A dump at once and the build that takes it, whose removals reach the hook without a publish (WaitListed waits for
// them): the list as the host would publish it. The listeners clock moves past the poll's least interval first, and again
// while the poll holds the ask's dump back by it: a dump of its own, a destruction notice's or its first, may begin at
// the moved time ahead of the ask.
func (self *ListenersNetHost) Sync() *sidecar.ListenersList {
	t := self.listenersNet.bridgeNet.t
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), self.listenersNet.bridgeNet.settings.WaitTimeout)
	defer cancel()
	clock, interval := self.listenersNet.Clock, self.listenersNet.Settings.DumpMinInterval
	clock.Advance(interval)
	var list *sidecar.ListenersList
	var err error
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		list, err = self.Component.DumpNow(ctx)
	}()
	for waiting := true; waiting; {
		pending, added := clock.WatchTimers()
		if 0 < len(pending) && !clock.Now().Add(interval).Before(pending[0]) {
			clock.Advance(interval)
		}
		select {
		case <-ended:
			waiting = false
		case <-added:
		}
	}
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

// A viewer of the network's lists from viewer (the file's viewer row): a real ListenersViewer, on the listeners'
// clock, that can send into the overlay and asks no one live.
func (self *ListenersNet) Viewer(viewer *BridgeNetDevice) *sidecar.ListenersViewer {
	t := self.bridgeNet.t
	t.Helper()
	viewerId := viewer.SidecarId()
	listenersViewer, err := sidecar.NewListenersViewer(&sidecar.ListenersViewerArgs{
		ViewerId: func() (sidecar.Id, bool) { return viewerId, true },
		Settings: self.Settings,
		Clock:    self.Clock,
		Network:  &listenersNetViewNetwork{listenersNet: self},
		Files:    &listenersNetViewFiles{listenersNet: self},
		Reach:    func() sidecar.ListenersReachFunction { return ListenersNetReach },
		Overlay:  func() bool { return true },
	})
	if err != nil {
		t.Fatalf("the viewer: %v", err)
	}
	return listenersViewer
}

// The network's config as every device of the world holds it: the tip's state, the head its base names, the newest
// document's local policy and the config key, and the world's acknowledgment of listeners:publish.
type listenersNetViewNetwork struct {
	listenersNet *ListenersNet
}

// See sidecar.ListenersViewNetwork.
func (self *listenersNetViewNetwork) Config(ctx context.Context, viewerId sidecar.Id) (*sidecar.ListenersViewConfig, error) {
	bridgeNet := self.listenersNet.bridgeNet
	admission := bridgeNet.admission
	state := admission.State()
	if state == nil || state.Base() == nil {
		return nil, sidecar.ErrListenersNoState
	}
	base := state.Base()
	head, err := admission.heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
	if err != nil {
		return nil, err
	}
	return sidecar.ListenersViewConfigOf(&sidecar.ListenersViewSource{
		State:    state,
		Head:     head,
		AclLocal: bridgeNet.AclLocal(),
		RepoKeyAt: func(generation uint64) *sidecar.EvsRepoKey {
			if generation == bridgeNet.configKey.Generation() {
				return bridgeNet.configKey
			}
			return nil
		},
		NetworkAck: self.listenersNet.NetworkAck(ctx),
	}, viewerId)
}

// Each started host's last written file, its push signed by the host itself, at the count of its writes.
type listenersNetViewFiles struct {
	listenersNet *ListenersNet
}

// See sidecar.ListenersViewFiles.
func (self *listenersNetViewFiles) Read(ctx context.Context, known []sidecar.Id) (sidecar.Id, []*sidecar.ListenersFileRead, error) {
	self.listenersNet.stateLock.Lock()
	hosts := slices.Clone(self.listenersNet.hosts)
	self.listenersNet.stateLock.Unlock()
	reads := []*sidecar.ListenersFileRead{}
	for _, host := range hosts {
		data, version := host.Files.Last()
		if version == 0 {
			continue
		}
		hostId := host.Host.Device.SidecarId()
		reads = append(reads, &sidecar.ListenersFileRead{SidecarId: hostId, Data: data, Signer: hostId, Version: version})
	}
	return self.listenersNet.repoId, reads, nil
}

// See sidecar.ListenersViewFiles: a lease of nothing, since a test lists again after each write it waits for.
func (self *listenersNetViewFiles) Lease(changed func()) (func(), error) {
	return func() {}, nil
}

// ur tun's writer into a host's tun (the file's tun row). Safe for concurrent use.
type ListenersNetTun struct {
	bridge      *device.Bridge
	waitTimeout time.Duration
	replies     chan []byte
	cancel      context.CancelFunc
	done        chan struct{}

	stateLock sync.Mutex
	// every packet the host's NATs delivered, oldest first
	packets [][]byte
	// moves at each packet kept
	changes *connect.MonitorValue[int]
}

// Installs a tun on the host's device role as ur tun's writer (Bridge.SetDeliverer), so the hook delivers what the
// listeners rule admits under rule 3; the test's cleanup takes it off, which ends what it delivered, then stops its
// answers.
func (self *ListenersNetHost) InstallTun() *ListenersNetTun {
	t := self.listenersNet.bridgeNet.t
	t.Helper()
	ctx, cancel := context.WithCancel(self.listenersNet.bridgeNet.net.Context())
	tun := &ListenersNetTun{
		bridge:      self.Host.Bridge,
		waitTimeout: self.listenersNet.bridgeNet.settings.WaitTimeout,
		replies:     make(chan []byte, self.listenersNet.NetSettings.TunReplyQueueCount),
		cancel:      cancel,
		done:        make(chan struct{}),
		changes:     connect.NewMonitorValue(0),
	}
	go tun.answer(ctx)
	self.Host.Bridge.SetDeliverer(tun)
	return tun
}

// Takes the tun off its host, which ends the flows delivered to it, then stops its answers. Idempotent.
func (self *ListenersNetTun) Close() {
	self.bridge.SetDeliverer(nil)
	self.cancel()
	<-self.done
}

// See connect.EgressDeliverer: keeps the packet, and queues a TCP SYN's answer for the host's NATs.
func (self *ListenersNetTun) WritePacket(packet []byte) error {
	kept := bytes.Clone(packet)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.packets = append(self.packets, kept)
	}()
	self.changes.Update(func(count int) int { return count + 1 })
	if reply := listenersNetSynAck(kept); reply != nil {
		select {
		case self.replies <- reply:
		default:
		}
	}
	return nil
}

// Hands each queued answer to the host's NATs before any router, as ur tun's read loop does
// (Bridge.TakeDeliveredReplies), until ctx ends.
func (self *ListenersNetTun) answer(ctx context.Context) {
	defer close(self.done)
	for {
		select {
		case <-ctx.Done():
			return
		case reply := <-self.replies:
			kept := self.bridge.TakeDeliveredReplies([][]byte{connect.MessagePoolCopy(reply)})
			// an answer no flow took is routed nowhere here
			for _, packet := range kept {
				connect.MessagePoolReturn(packet)
			}
		}
	}
}

// Every packet the host's NATs delivered, oldest first, copies.
func (self *ListenersNetTun) Packets() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	packets := [][]byte{}
	for _, packet := range self.packets {
		packets = append(packets, bytes.Clone(packet))
	}
	return packets
}

// Waits until done holds for the packets delivered, within WaitTimeout; false when it never did.
func (self *ListenersNetTun) WaitPackets(done func(packets [][]byte) bool) bool {
	deadline := time.After(self.waitTimeout)
	for {
		_, changed := self.changes.Get()
		if done(self.Packets()) {
			return true
		}
		select {
		case <-changed:
		case <-deadline:
			return false
		}
	}
}

// An IPv4 TCP packet's source and destination and its flags, false for any other packet.
func ListenersNetTcp(packet []byte) (source netip.AddrPort, destination netip.AddrPort, flags byte, ok bool) {
	if len(packet) < 20 || packet[0]>>4 != 4 || packet[9] != listenersNetProtocolTcp {
		return netip.AddrPort{}, netip.AddrPort{}, 0, false
	}
	headerLength := int(packet[0]&0x0f) * 4
	if headerLength < 20 || len(packet) < headerLength+20 {
		return netip.AddrPort{}, netip.AddrPort{}, 0, false
	}
	tcp := packet[headerLength:]
	source = netip.AddrPortFrom(netip.AddrFrom4([4]byte(packet[12:16])), binary.BigEndian.Uint16(tcp[0:2]))
	destination = netip.AddrPortFrom(netip.AddrFrom4([4]byte(packet[16:20])), binary.BigEndian.Uint16(tcp[2:4]))
	return source, destination, tcp[13], true
}

// The TCP flags a SYN and its answer carry, and the sequence number a host's tun answers a SYN from.
const (
	listenersNetTcpSyn      = 0x02
	listenersNetTcpAck      = 0x10
	listenersNetTunSequence = 0x5a5a0001
)

// The answer a host's stack gives an IPv4 TCP SYN (no ACK) reaching its tun, a SYN-ACK from the SYN's destination with
// no options; nil for any other packet.
func listenersNetSynAck(packet []byte) []byte {
	source, destination, flags, ok := ListenersNetTcp(packet)
	if !ok || flags&(listenersNetTcpSyn|listenersNetTcpAck) != listenersNetTcpSyn {
		return nil
	}
	headerLength := int(packet[0]&0x0f) * 4
	sequence := binary.BigEndian.Uint32(packet[headerLength+4:])
	answer := bridgeNetSyn(destination, source)
	tcp := answer[20:]
	// the answer's own sequence, and the SYN's acknowledged
	binary.BigEndian.PutUint32(tcp[4:8], listenersNetTunSequence)
	binary.BigEndian.PutUint32(tcp[8:12], sequence+1)
	tcp[13] = listenersNetTcpSyn | listenersNetTcpAck
	binary.BigEndian.PutUint16(tcp[16:18], 0)
	sourceOctets := destination.Addr().As4()
	destinationOctets := source.Addr().As4()
	pseudo := append(append(append([]byte{}, sourceOctets[:]...), destinationOctets[:]...), 0, listenersNetProtocolTcp, 0, byte(len(tcp)))
	binary.BigEndian.PutUint16(tcp[16:18], bridgeNetChecksum(append(pseudo, tcp...)))
	return answer
}
