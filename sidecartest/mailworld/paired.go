//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

// FS-148's mail case on T2 (§15.4's paired mail; D-MAIL-19, D-MAIL-22; owner decision 816's answer 25; STORAGE-814 T60):
// a Community network with no store indexer whose devices hold islands, D the network's mail receiver, whose island
// holds the mail repos, and other devices whose islands hold none, each reading D's mailbox by D's remote mail where it
// is paired with D and answering MAIL_ON_RECEIVER where it is not.
//
//	mail      D's mail is M8World's (m8_world.go) under M9PolicySend, members listening on and sending as every
//	          alias: the network's mailbox and mailcfg on a real log, evs's engine, the router and the receiver's
//	          session, the owner's laptop's MailClient bound to it. That client is D's mail component here, and its
//	          repos stand on the world's host's local backend (FakeBlobs.UseLocal), as D's island store holds them on
//	          its own disk
//	islands   sidecartest's PairingNet on the same network id and clock: each device's island store, a real storage
//	          service over a FakeFs whose classifier judges every caller at its island's verified log, and the
//	          Sidecar's pairing engine and route, so D and E pair by `ur pair add`'s acts, a bit-5 admission landing in
//	          each island's log only once both persons confirmed, and unpair by `ur pair rm`'s
//	route     D's island store mounts POST /mail/v1/remote/<call> with StorageRoutePairedMail, answered by D's
//	          MailClient and judged by the Sidecar's own judge over D's island's pairings
//	          (sidecar.MailRemoteTestHandler): the store passes only a bit-5 paired peer to it, and the judge only one
//	          its island admits under the key the stream's Hello verified and its pairing engine does not refuse
//	list      §9.6's listeners list on smtp/25/mx as a device's place reads it: the receivers the world lists, D
//	          serving. Which device may listen is FS-137's (community.go)
//	devices   every other device's mail is a MailClient of its own, bound to its own island's verified state, which
//	          holds no mail repos, to a gate of its own (each act's approval decided on the device it starts on), and
//	          to the world's remote binding. Its evs client answers every request with an error and counts it: no
//	          call of a device whose island holds no mail repos reaches an evs
//	binding   the world's remote binding stands in for the Sidecar's (mail_remote_dial.go), which only a running
//	          Sidecar has: the place from the list, one serving before one that does not, then the lower sidecar_id,
//	          this device left out, remote where the device's island pairs with that receiver under the key the
//	          listing names and its engine does not refuse it, on_receiver naming it otherwise; with none listed, the
//	          last receiver read through while still paired, offline. A call is one stream from the device's island to
//	          D's store, as the pairing route's own streams are (PairingIsland.StreamTo), which opens on neither end
//	          while either is off the network (SetOffline): the device then reads EVS_HOLDER_OFFLINE naming D
//	shared    the row's twin (SharedStoreDevice): on Pro the devices share one store, so a device admitted to the
//	          network, a reader of its mailbox, holds no island and reads the mail repos itself through the same
//	          binding, its place local
//
// Readings and gaps, as the report names them: the mail's network and D's island share one network id, but D's mail
// client acts as M8World's owner's laptop, whose sidecar_id is not D's island's; the remote path reads neither, the route
// judging the peer by D's island's pairings and the calls naming repos by the receiver's own state. The paired
// device's check that the stream's Hello names the key its island admits D under (islandPairingDialedPeer) is the
// Sidecar's dial's, not this world's: PairingNet's streams verify keys at the receiving end. A device's mail directory
// is a FakeStore, so the cache's sealing at rest is the Sidecar's store's (§5.9), not shown here. D's revision moves
// with the acts it serves; its own ingest's hint is the mail component's, which no running Sidecar raises here.
// Nothing sleeps: every wait is a pairing engine's change, a timer on the shared clock or a call's answer.

package mailworld

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The receiver's listing's protocol on smtp/25/mx, as a receiver registers it.
const mailPairedListenProtocol = "smtp-starttls"

// What a MailPairedWorld is built with.
type MailPairedWorldSettings struct {
	// Every other device's remote mail settings: its poll, its cache's own cap; nil takes the defaults.
	Remote *sidecar.MailRemoteSettings
	// The pairing settings every island runs on; nil takes the defaults.
	Pairing *sidecar.SidecarStoragePairingSettings
}

// One call D's route served: the peer's sidecar_id, the call and the status it answered.
type MailPairedRouteCall struct {
	PeerId sidecar.Id
	Call   string
	Status int
}

// One device of the network and the island it holds (see the file header's devices row). D's Mail is M8World's
// owner's laptop's client; another device's is its own. A device on one shared store (SharedStoreDevice) holds no
// island, and its Island is nil.
type MailPairedDevice struct {
	world     *MailPairedWorld
	Name      string
	sidecarId sidecar.Id
	Island    *sidecartest.PairingIsland
	Mail      *sidecar.MailClient
	// Another device's: its mail component's directory, where its remote cache is kept, and its own gate. Nil for D.
	Store *sidecartest.FakeStore
	Gate  *M8Gate
	// Another device's: what its binding kept of the last receiver read through, and the receivers it forgot.
	remote *mailPairedRemote
	// Another device's: the evs requests its client sent, every one answered with an error.
	evs *mailPairedNoEvs
}

// The sidecar_id the device's island and its listing name, or its admission on one shared store.
func (self *MailPairedDevice) SidecarId() sidecar.Id {
	return self.sidecarId
}

// How many requests the device's evs client sent: zero for a device whose island holds no mail repos, every call of
// which goes to the receiver.
func (self *MailPairedDevice) EvsRequests() int {
	if self.evs == nil {
		return 0
	}
	return self.evs.count()
}

// The receivers the device's binding forgot, in order: each an unpairing's or a change of receiver's.
func (self *MailPairedDevice) Forgotten() []sidecar.Id {
	if self.remote == nil {
		return nil
	}
	self.remote.stateLock.Lock()
	defer self.remote.stateLock.Unlock()
	return slices.Clone(self.remote.forgotten)
}

// The remote cache's entry files in the device's mail directory: how many, and their bytes.
func (self *MailPairedDevice) CacheFiles() (int, int64) {
	if self.Store == nil {
		return 0, 0
	}
	count, byteCount := 0, int64(0)
	for _, path := range self.Store.Paths() {
		if !strings.Contains(path, "remote/e/") {
			continue
		}
		content, _ := self.Store.Contents(path)
		count += 1
		byteCount += int64(len(content))
	}
	return count, byteCount
}

// The device's mail directory's paths outside its remote cache: what else of the mail it keeps.
func (self *MailPairedDevice) OtherFiles() []string {
	if self.Store == nil {
		return nil
	}
	return slices.DeleteFunc(self.Store.Paths(), func(path string) bool { return strings.Contains(path, "remote/") })
}

// The world (see the file header). Safe for concurrent use.
type MailPairedWorld struct {
	t        testing.TB
	ctx      context.Context
	settings *MailPairedWorldSettings

	Net     *sidecartest.Net
	M8      *M8World
	Pairing *sidecartest.PairingNet
	// D: the network's mail receiver, whose island holds the mail repos.
	Receiver *MailPairedDevice

	stateLock sync.Mutex
	devices   []*MailPairedDevice
	// smtp/25/mx's listings, in the order they registered
	listed []*sidecar.SocketListenerInfo
	calls  []*MailPairedRouteCall
}

// The world on net: D's mail on M8World, D's island on a PairingNet of the same network, its remote mail route
// mounted, and D listed serving on smtp/25/mx. settings nil takes the defaults.
func NewMailPairedWorld(t testing.TB, net *sidecartest.Net, settings *MailPairedWorldSettings) *MailPairedWorld {
	t.Helper()
	if settings == nil {
		settings = &MailPairedWorldSettings{}
	}
	// D's island store: the mail repos on a disk of D's own, before evs's engine writes anything
	host := newMailPairedHost(t, net)
	// members listen on and send as every alias, and receive (M9PolicySend), so a paired device's same-network send
	// passes D's policy as D's own would
	m8 := NewM8World(t, net, &M8WorldSettings{Host: host, Policy: M9PolicySend})
	return newMailPairedWorldOn(t, net, settings, m8, m8.OwnerMail)
}

// The host's settings: the defaults, but a store request ends at 1,000 h, which no test reaches. D's follower reads
// mailcfg by itself, so a test's clock jump can find one of its reads on the way to the store. Past the default 10 s
// that read would be refused, and the follower would wait out evs's retry on the stopped clock, holding every Sync of
// D's behind it (MailWorldSettings.ProbeInterval has the same reason).
func mailPairedHostSettings() *sidecartest.FakeHostSettings {
	settings := sidecartest.DefaultFakeHostSettings()
	settings.Blobs.RequestTimeout = 1000 * time.Hour
	return settings
}

// D's island store's host: M8World's fake host, the mail repos on a disk of D's own (the file header's mail row).
func newMailPairedHost(t testing.TB, net *sidecartest.Net) *sidecartest.FakeHost {
	t.Helper()
	host := sidecartest.NewFakeHost(t.Context(), net.Clock(), nil, nil, mailPairedHostSettings())
	t.Cleanup(host.Redis.Close)
	if err := host.Blobs.UseLocal(nil); err != nil {
		t.Fatal(err)
	}
	return host
}

// The world over m8, D's mail client receiverMail on m8's mailbox: D's island on a PairingNet of m8's network, its
// remote mail route mounted over receiverMail, and D listed serving on smtp/25/mx.
func newMailPairedWorldOn(t testing.TB, net *sidecartest.Net, settings *MailPairedWorldSettings, m8 *M8World, receiverMail *sidecar.MailClient) *MailPairedWorld {
	t.Helper()
	pairing, err := sidecartest.NewPairingNet(m8.Context(), &sidecartest.PairingNetArgs{
		Clock: net.Clock(), Settings: settings.Pairing, NetworkId: m8.Admission.NetworkId(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pairing.Close)
	world := &MailPairedWorld{t: t, ctx: m8.Context(), settings: settings, Net: net, M8: m8, Pairing: pairing}

	island, err := pairing.Island("d")
	if err != nil {
		t.Fatal(err)
	}
	world.Receiver = &MailPairedDevice{world: world, Name: "D", sidecarId: island.SidecarId(), Island: island, Mail: receiverMail}
	world.devices = append(world.devices, world.Receiver)
	handler := sidecar.MailRemoteTestHandler(receiverMail, island.PairedPeers, func(peerId sidecar.Id) bool {
		return island.Pairing().PeerRefused(peerId)
	})
	if err := island.Service().Mount(sidecar.MailRemoteRoutePrefix, sidecar.StorageRoutePairedMail, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		recorder := &mailPairedStatus{ResponseWriter: w, status: http.StatusOK}
		handler.ServeHTTP(recorder, request)
		peer, _ := sidecar.StoragePeerOf(request.Context())
		served := &MailPairedRouteCall{Call: strings.TrimPrefix(request.URL.Path, sidecar.MailRemoteRoutePrefix), Status: recorder.status}
		if peer != nil {
			served.PeerId = peer.SidecarId
		}
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.calls = append(world.calls, served)
	})); err != nil {
		t.Fatal(err)
	}
	world.List(world.Receiver, true)
	return world
}

// The status a route answered.
type mailPairedStatus struct {
	http.ResponseWriter
	status int
}

func (self *mailPairedStatus) WriteHeader(status int) {
	self.status = status
	self.ResponseWriter.WriteHeader(status)
}

// The context the world's calls take, which ends with the network.
func (self *MailPairedWorld) Context() context.Context {
	return self.ctx
}

// A device of the network named name, holding an island of its own, which holds no mail repos; its mail bound to
// reach the receiver through the world, not paired with anything.
func (self *MailPairedWorld) Device(name string) *MailPairedDevice {
	self.t.Helper()
	return self.islandDevice(name, nil)
}

// Device's device, its mail binding's RemoteSender made by prove over the device where prove is not nil (a paired
// desktop that proves its own internet sends, paired_send.go), none where it is nil.
func (self *MailPairedWorld) islandDevice(name string, prove func(device *MailPairedDevice, filing sidecar.MailRemoteFiling) (sidecar.MailRemoteSender, error)) *MailPairedDevice {
	self.t.Helper()
	island, err := self.Pairing.Island(strings.ToLower(name))
	if err != nil {
		self.t.Fatal(err)
	}
	device := self.newDevice(name, island.SidecarId())
	device.Island = island
	client := device.Mail
	// the device's own island's verified state, as its AclFollower installs it: a state naming no mail repos
	state, err := island.Service().ConfigSequencer().State(self.ctx, self.Pairing.NetworkId())
	if err != nil || state == nil {
		self.t.Fatalf("%s's island state: %v", name, err)
	}
	acl, err := state.Acl()
	if err != nil {
		self.t.Fatal(err)
	}
	engine := sidecar.NewAclEngine(island.SidecarId(), nil, nil, nil)
	if err := engine.Install(acl, nil); err != nil {
		self.t.Fatal(err)
	}
	device.evs = &mailPairedNoEvs{}
	binding := &sidecar.MailBinding{
		Evs:     self.noEvsClient(device),
		Engine:  engine,
		Network: self.M8.Row,
		Gate:    device.Gate,
		Remote:  device.remote,
	}
	if prove != nil {
		binding.RemoteSender = func(filing sidecar.MailRemoteFiling) (sidecar.MailRemoteSender, error) {
			return prove(device, filing)
		}
	}
	client.Bind(binding)
	self.keep(device)
	return device
}

// A device named name with sidecarId: its mail directory, its gate, the world's remote binding and its MailClient on
// the world's remote settings, bound to nothing yet.
func (self *MailPairedWorld) newDevice(name string, sidecarId sidecar.Id) *MailPairedDevice {
	self.t.Helper()
	device := &MailPairedDevice{world: self, Name: name, sidecarId: sidecarId, Store: sidecartest.NewFakeStore(), Gate: newM8Gate()}
	device.remote = &mailPairedRemote{world: self, device: device}
	mailSettings := sidecar.DefaultMailSettings()
	mailSettings.Remote = self.settings.Remote
	client, err := sidecar.NewMailClient(&sidecar.MailClientArgs{
		NetworkId: self.Pairing.NetworkId(),
		SidecarId: sidecarId,
		Store:     device.Store.Root(),
		Settings:  mailSettings,
		Clock:     self.Net.Clock(),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(client.Close)
	device.Mail = client
	return device
}

// Keeps device among the world's.
func (self *MailPairedWorld) keep(device *MailPairedDevice) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.devices = append(self.devices, device)
}

// The row's twin (FS-148: "on Pro the same devices share one hosted store and reach each other under its policy with no
// pairing"): a device named name admitted to the network under the owner's member, its owner's confirm landed, a
// reader of the mailbox, and no island: its MailClient is bound as M8World binds the owner's laptop's, to the network's
// verified state, which holds the mail repos, with the world's remote binding beside it, so its place reads local.
func (self *MailPairedWorld) SharedStoreDevice(name string) *MailPairedDevice {
	self.t.Helper()
	m8 := self.M8
	admitted := m8.Admission.Device(name, m8.Owner.MemberId)
	m8.Admission.AdmitDevice(m8.Owner, admitted, 0)
	m8.Admission.MustLand(m8.Admission.Sign(m8.Owner, bridge.SignedType_SIGNED_OWNER_CONFIRM, m8.Admission.OwnerConfirm(admitted)))
	signer := &sidecartest.FakeGkmSigner{SidecarId: admitted.SidecarId, PrivateKey: admitted.Key}
	m8.Mail.admitReader(signer.SidecarId, signer.PublicKey())
	evs := m8.Mail.Device(signer, false, sidecartest.NewFakeStore().Root(), nil)
	engine := m8.Engine(admitted.SidecarId)
	device := self.newDevice(name, admitted.SidecarId)
	client := device.Mail
	client.Bind(&sidecar.MailBinding{
		Evs:             evs,
		Engine:          engine,
		Network:         m8.Row,
		Gate:            device.Gate,
		Api:             m8.Api,
		Config:          m8.Config,
		IndexerServices: m8.OpenServices,
		MailIndexer: func() (bool, error) {
			coverage, err := client.ReceiverCoverage(self.ctx)
			return coverage == sidecar.MailCoverageIndexer, err
		},
		ConfigKey: func(ctx context.Context) (*sidecar.EvsRepoKey, error) {
			return m8.ConfigKey, nil
		},
		Remote: device.remote,
	})
	self.keep(device)
	return device
}

// The device's evs client: every request answered with an error and counted (see the file header's devices row).
func (self *MailPairedWorld) noEvsClient(device *MailPairedDevice) *sidecar.EvsClient {
	self.t.Helper()
	signer := sidecartest.NewFakeGkmSigner()
	signer.SidecarId = device.SidecarId()
	identity := &sidecar.SidecarIdentity{
		NetworkId: self.Pairing.NetworkId(), SidecarId: signer.SidecarId, ClientId: device.Island.ClientId(), Generation: 1,
		IdentityPublicKey: signer.PublicKey(),
	}
	client, err := sidecar.NewEvsClient(&sidecar.EvsClientArgs{
		NetworkId:         self.Pairing.NetworkId(),
		EvsUrl:            "https://evs.example",
		Transport:         device.evs,
		PeerAuthenticated: true,
		Sign:              sidecar.EvsSignFunction(signer.Sign),
		Identity:          func() *sidecar.SidecarIdentity { return identity },
		Gkm:               self.M8.Mail.Gkm.Client(signer.SidecarId, signer.Sign),
		Store:             sidecartest.NewFakeStore().Root(),
		Clock:             self.Net.Clock(),
		Log:               sidecar.NewNoopLogger(),
		Settings:          sidecar.DefaultEvsSettings(),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(client.Close)
	return client
}

// An evs transport that answers every request with an error and counts them.
type mailPairedNoEvs struct {
	stateLock sync.Mutex
	requests  int
}

// See http.RoundTripper.
func (self *mailPairedNoEvs) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Body != nil {
		request.Body.Close()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.requests += 1
	return nil, errors.New("this island holds no mail repos: no evs serves its mail")
}

func (self *mailPairedNoEvs) count() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.requests
}

// Lists device on smtp/25/mx, serving or not, at the end of the list's order, under its client and identity key: as
// its receiver's registration shows it.
func (self *MailPairedWorld) List(device *MailPairedDevice, serving bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.listed = append(self.listed, &sidecar.SocketListenerInfo{
		ListenerClientId: device.Island.ClientId(), SidecarId: device.SidecarId(), ListenId: sidecar.NewId(),
		Protocol: mailPairedListenProtocol, Serving: serving, IdentityPublicKey: bytes.Clone(device.Island.IdentityPublicKey()),
	})
}

// Ends every listing of device, as its listener's close or its lease's end does.
func (self *MailPairedWorld) Unlist(device *MailPairedDevice) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.listed = slices.DeleteFunc(self.listed, func(entry *sidecar.SocketListenerInfo) bool { return entry.SidecarId == device.SidecarId() })
}

// The receiver selfId's place reads in the list (see the file header's binding row), nil for none.
func (self *MailPairedWorld) listedReceiver(selfId sidecar.Id) *sidecar.SocketListenerInfo {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var chosen *sidecar.SocketListenerInfo
	for _, listener := range self.listed {
		if listener.SidecarId == selfId || listener.Draining {
			continue
		}
		switch {
		case chosen == nil:
			chosen = listener
		case listener.Serving && !chosen.Serving:
			chosen = listener
		case listener.Serving == chosen.Serving && bytes.Compare(listener.SidecarId.Bytes(), chosen.SidecarId.Bytes()) < 0:
			chosen = listener
		}
	}
	if chosen == nil {
		return nil
	}
	copied := *chosen
	return &copied
}

// The device whose island is sidecarId's, nil for none.
func (self *MailPairedWorld) device(sidecarId sidecar.Id) *MailPairedDevice {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, device := range self.devices {
		if device.SidecarId() == sidecarId {
			return device
		}
	}
	return nil
}

// The calls D's route served to peer, in order, with what each answered.
func (self *MailPairedWorld) RouteCalls(peer *MailPairedDevice) []*MailPairedRouteCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := []*MailPairedRouteCall{}
	for _, call := range self.calls {
		if call.PeerId == peer.SidecarId() {
			copied := *call
			calls = append(calls, &copied)
		}
	}
	return calls
}

// How many of peer's calls D's route served as call.
func (self *MailPairedWorld) RouteCallCount(peer *MailPairedDevice, call string) int {
	count := 0
	for _, served := range self.RouteCalls(peer) {
		if served.Call == call {
			count += 1
		}
	}
	return count
}

// a and b pair by `ur pair add`'s acts on both, each person confirming the one number both devices show; fails the
// test unless each island's log then stands a bit-5 admission of the other under its own key.
func (self *MailPairedWorld) Pair(a *MailPairedDevice, b *MailPairedDevice) {
	self.t.Helper()
	ctx := self.ctx
	for _, device := range []*MailPairedDevice{a, b} {
		if err := device.Island.Pairing().Open(); err != nil {
			self.t.Fatalf("%s opens pairing: %v", device.Name, err)
		}
	}
	offered, err := a.Island.Pairing().Start(ctx, b.SidecarId())
	if err != nil || offered.State != sidecar.IslandPairingOffered {
		self.t.Fatalf("%s's ur pair add %s: %+v, %v", a.Name, b.Name, offered, err)
	}
	confirming, err := b.Island.Pairing().Start(ctx, a.SidecarId())
	if err != nil || confirming.State != sidecar.IslandPairingConfirming || confirming.Number != offered.Number {
		self.t.Fatalf("%s's ur pair add %s: %+v, %v", b.Name, a.Name, confirming, err)
	}
	number, err := sidecar.PairingNumber(self.Pairing.NetworkId(), bridge.SigningKeyHash(a.Island.IdentityPublicKey()), bridge.SigningKeyHash(b.Island.IdentityPublicKey()))
	if err != nil || offered.Number != number {
		self.t.Fatalf("the devices show %s, the number over their keys is %s: %v", offered.Number, number, err)
	}
	if pairing, err := a.Island.Pairing().Confirm(ctx, b.SidecarId(), true); err != nil || pairing.State != sidecar.IslandPairingConfirming {
		self.t.Fatalf("%s's match: %+v, %v", a.Name, pairing, err)
	}
	if pairing, err := b.Island.Pairing().Confirm(ctx, a.SidecarId(), true); err != nil || pairing.State != sidecar.IslandPairingPaired {
		self.t.Fatalf("%s's match: %+v, %v", b.Name, pairing, err)
	}
	for _, pair := range [][2]*MailPairedDevice{{a, b}, {b, a}} {
		keySha256, standing, revoked := pair[0].Island.Admission(pair[1].SidecarId())
		if !standing || revoked || keySha256 != bridge.SigningKeyHash(pair[1].Island.IdentityPublicKey()) {
			self.t.Fatalf("%s's log on %s: standing %t, revoked %t", pair[0].Name, pair[1].Name, standing, revoked)
		}
	}
}

// `ur pair rm <to>` on from, with both online: from's log revokes to as unpaired and from refuses it at once, and its
// hand-off lands on to, which refuses from at once too. Returns once it does.
func (self *MailPairedWorld) Unpair(from *MailPairedDevice, to *MailPairedDevice) {
	self.t.Helper()
	if err := from.Island.Pairing().Unpair(self.ctx, to.SidecarId()); err != nil {
		self.t.Fatalf("%s's ur pair rm %s: %v", from.Name, to.Name, err)
	}
	if _, standing, revoked := from.Island.Admission(to.SidecarId()); standing || !revoked || !from.Island.Pairing().PeerRefused(to.SidecarId()) {
		self.t.Fatalf("%s after its unpairing: standing %t, revoked %t", from.Name, standing, revoked)
	}
	ctx, cancel := context.WithTimeout(self.ctx, self.M8.Mail.Settings().StepTimeout)
	defer cancel()
	if err := to.Island.Pairing().Await(ctx, func() bool { return to.Island.Pairing().PeerRefused(from.SidecarId()) }); err != nil {
		self.t.Fatalf("%s's unpairing never reached %s: %v", from.Name, to.Name, err)
	}
}

// Takes device off the network or brings it back: no stream to or from it opens while it is off, and its listing,
// if any, stands, as a stale one does.
func (self *MailPairedWorld) SetOffline(device *MailPairedDevice, offline bool) {
	device.Island.SetOffline(offline)
}

// One POST of body to D's remote route as call, from device's island over a stream as its Hello verifies it, whatever
// its place says: the status and body the store or the route answered.
func (self *MailPairedWorld) Post(from *MailPairedDevice, call string, body string) (int, []byte) {
	self.t.Helper()
	transport := from.Island.StreamTo(self.Receiver.Island)
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(self.ctx, http.MethodPost, sidecar.StorageServiceUrl+sidecar.MailRemoteRoutePrefix+call, strings.NewReader(body))
	if err != nil {
		self.t.Fatal(err)
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		self.t.Fatalf("%s's post of %s: %v", from.Name, call, err)
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(response.Body)
	if err != nil {
		self.t.Fatal(err)
	}
	return response.StatusCode, answer
}

// How many timers due exactly after from now stand on the shared clock: what a step counts before it starts a loop
// whose wait it then awaits (AwaitTimers).
func (self *MailPairedWorld) TimersAfter(after time.Duration) int {
	due := self.Net.Clock().Now().Add(after)
	count := 0
	for _, at := range self.Net.Clock().PendingTimers() {
		if at.Equal(due) {
			count += 1
		}
	}
	return count
}

// Waits until a timer due exactly after from now stands on the shared clock: the barrier a loop parks at.
func (self *MailPairedWorld) AwaitTimer(after time.Duration) {
	self.t.Helper()
	self.AwaitTimers(after, 1)
}

// Waits until count timers due exactly after from now stand on the shared clock.
func (self *MailPairedWorld) AwaitTimers(after time.Duration, count int) {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(self.ctx, self.M8.Mail.Settings().StepTimeout)
	defer cancel()
	if err := self.Pairing.AwaitTimers(ctx, after, count); err != nil {
		self.t.Fatalf("%d waits of %s were never armed: %v", count, after, err)
	}
}

// Waits until a timer due exactly after from now stands on the shared clock, then moves the clock and every island's
// statement clock past it: a step moves time only once the wait it means is armed.
func (self *MailPairedWorld) Advance(after time.Duration) {
	self.t.Helper()
	self.AwaitTimer(after)
	self.Pairing.Advance(after)
}

// The world's remote binding for one device (see the file header's binding row).
type mailPairedRemote struct {
	world  *MailPairedWorld
	device *MailPairedDevice

	stateLock  sync.Mutex
	remembered *sidecar.MailPlaceReceiver
	forgotten  []sidecar.Id
}

var _ sidecar.MailRemoteBinding = (*mailPairedRemote)(nil)

// Whether paired holds sidecarId, under keySha256 where it is not nil.
func mailPairedHolds(paired []sidecar.PairedPeer, sidecarId sidecar.Id, keySha256 *[bridge.SigningKeyHashSize]byte) bool {
	return slices.ContainsFunc(paired, func(peer sidecar.PairedPeer) bool {
		return peer.SidecarId == sidecarId && (keySha256 == nil || peer.IdentityKeySha256 == *keySha256)
	})
}

// See sidecar.MailRemoteBinding.
func (self *mailPairedRemote) Place(ctx context.Context, holdsMail bool) (*sidecar.MailPlace, error) {
	if holdsMail {
		return &sidecar.MailPlace{Kind: sidecar.MailPlaceLocal, Online: true}, nil
	}
	if self.device.Island == nil {
		// a device on one shared store whose state names no mail repos: no receiver of an island to reach
		return &sidecar.MailPlace{Kind: sidecar.MailPlaceOnReceiver}, nil
	}
	paired := self.device.Island.PairedPeers()
	if receiver := self.world.listedReceiver(self.device.SidecarId()); receiver != nil {
		place := &sidecar.MailPlaceReceiver{SidecarId: receiver.SidecarId, ClientId: receiver.ListenerClientId}
		keySha256 := bridge.SigningKeyHash(receiver.IdentityPublicKey)
		if mailPairedHolds(paired, receiver.SidecarId, &keySha256) {
			self.stateLock.Lock()
			self.remembered = place
			self.stateLock.Unlock()
			copied := *place
			return &sidecar.MailPlace{Kind: sidecar.MailPlaceRemote, Receiver: &copied, Online: true}, nil
		}
		return &sidecar.MailPlace{Kind: sidecar.MailPlaceOnReceiver, Receiver: place}, nil
	}
	self.stateLock.Lock()
	remembered := self.remembered
	self.stateLock.Unlock()
	if remembered != nil && mailPairedHolds(paired, remembered.SidecarId, nil) {
		copied := *remembered
		return &sidecar.MailPlace{Kind: sidecar.MailPlaceRemote, Receiver: &copied, Online: false}, nil
	}
	// the network's mail is on, at a receiver no list shows now
	return &sidecar.MailPlace{Kind: sidecar.MailPlaceOnReceiver}, nil
}

// See sidecar.MailRemoteBinding.
func (self *mailPairedRemote) Caller(place *sidecar.MailPlace) (sidecar.MailRemoteCaller, error) {
	if place == nil || place.Kind != sidecar.MailPlaceRemote || place.Receiver == nil {
		return nil, sidecar.ErrMailRemoteRefused
	}
	return &mailPairedCaller{remote: self, receiver: *place.Receiver}, nil
}

// See sidecar.MailRemoteBinding.
func (self *mailPairedRemote) Forget(receiverId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.remembered != nil && self.remembered.SidecarId == receiverId {
		self.remembered = nil
	}
	self.forgotten = append(self.forgotten, receiverId)
}

// One receiver's calls over a stream to its island store.
type mailPairedCaller struct {
	remote   *mailPairedRemote
	receiver sidecar.MailPlaceReceiver
}

// See sidecar.MailRemoteCaller.
func (self *mailPairedCaller) Call(ctx context.Context, call string, request []byte) (*sidecar.MailRemoteReply, error) {
	device := self.remote.device
	if device.Island == nil || !mailPairedHolds(device.Island.PairedPeers(), self.receiver.SidecarId, nil) {
		receiver := self.receiver
		return nil, &sidecar.MailOnReceiverError{Receiver: &receiver}
	}
	offline := &sidecar.EvsHolderOfflineError{HolderId: self.receiver.SidecarId, Holder: self.receiver.Name, Err: sidecar.ErrStorageHolderOffline}
	to := self.remote.world.device(self.receiver.SidecarId)
	if to == nil || to.Island == nil || to.Island.Offline() || device.Island.Offline() {
		// the stream did not open
		return nil, offline
	}
	transport := device.Island.StreamTo(to.Island)
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, sidecar.StorageServiceUrl+sidecar.MailRemoteRoutePrefix+call, bytes.NewReader(request))
	if err != nil {
		transport.CloseIdleConnections()
		return nil, err
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	response, err := transport.RoundTrip(httpRequest)
	if err != nil {
		transport.CloseIdleConnections()
		offline.Err = err
		return nil, offline
	}
	return sidecar.MailRemoteTestReply(response, self.remote.world.settings.Remote, transport.CloseIdleConnections)
}
