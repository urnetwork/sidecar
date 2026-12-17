//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// evs/store on the Net (§9.9, §11.13.1's socket and caller rows; D-SOCK-17, D-EVS-74; owner decision 816): a Community
// network whose store's holder serves the M2 storage service on evs/store, and the devices that dial it, each a real
// Sidecar on the Net's exchange, for storage-socket's T2 tests and FS-129's socket clauses.
//
//	sockets  the sockets engine as a process of the Net over FakeSocketStore and FakeSocketGate, the network Community
//	         at the gate, its origin served on the api's transport (FakeApi.ServeService), so each Sidecar's own socket
//	         component registers and Finds through it with the token api's exchange mints under its Community rule
//	         (FakeApi.SetLocalStore): no admission check, and no evs or gkm audience at all
//	store    the network's log, an AdmissionNet on the Net's tier, whose verified state the holder's storage service
//	         classifies each caller by: the holder and the members admitted under the identity keys their Sidecars
//	         hold, each stranger left out
//	holder   a Sidecar holding the M2 storage service (OpenStorageService) over a FakeFs, with a storage listener on
//	         evs/store marked with the world's mark and the log's Genesis digest. Its engines are stand-ins whose guard
//	         is the service host's authenticator, as evs's and gkm's guards are on a held store (§11.8's guard taking
//	         the stream's verified peer in place of a token): whoami answers the principal the guard gives the
//	         stream's caller, and echo the digest of what it was sent. The pairing route answers the caller's class
//	devices  Sidecars of the network, each with a socket component of its own, dialing evs/store through
//	         DialStoreHolder and StorageHolderLink: a member's sessions with the holder are ordinary, a stranger's
//	         restricted (D-PROTO-25), since the sessions' authority admits the holder and the members alone. The
//	         owner refuses a member in the log three ways, as hosted evs refuses one (§8.6's hard denies): Revoke,
//	         Suspend, and Park, which parks a member its own steward admitted by the steward's compromise revocation
//	         (§7.9's cascade)
//	impostor a member also listening on evs/store under the same mark and Genesis digest, its claim its own, whose
//	         service counts whoever reaches it; LieAboutHolder makes the sockets service answer every Find naming the
//	         holder with the impostor's listener, ticketed by the real engine, as a lying service would
//
// A tap between the listener and the service keeps every byte each stream carried to the holder, so a test reads
// what crossed the socket. Every wait is a channel, bounded in real time only as a failure's bound; nothing sleeps.
// The real evs engine on a held store needs the store's own log seeded, which no track has built yet, so the
// engines here are stand-ins.

package sidecartest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/socketsservice"
)

// The sockets engine's process name on the Net.
const storageSocketEngine = "storage-sockets"

// The network's label, which every stream target names.
const storageSocketLabel = "storenetab"

// The bearer and cookie a request carries into a storage transport, as a hosted client's would: neither may reach the
// holder.
const StorageSocketBearer = "a-hosted-token-no-holder-may-read"

// What a world is built with.
type StorageSocketWorldSettings struct {
	// The holder's mark: sidecar.SocketStoreAppModeNetwork, the default, or sidecar.SocketStoreAppModeIsland.
	Mark string
	// The devices the store admits besides its holder.
	Members []string
	// Devices of the network the store does not admit.
	Strangers []string
	// Devices the store admits through a steward of their own, a device of the owner's that admits nothing else, so
	// Park parks each one alone, by its steward's compromise revocation (§7.9's cascade).
	Parkable []string
	// Devices the store admits that also listen on evs/store under the world's mark and the store's Genesis digest,
	// each with a claim of its own, as an impostor of the holder would: their service serves nothing (an impostor's
	// view of the store is no business of the dialer's) and counts every caller that reaches it.
	Impostors []string
	// How long a wait on the world may take in real time, only a failure's bound: 60 s, scaled.
	Timeout time.Duration
}

// The world: see the file header.
type StorageSocketWorld struct {
	t        AdmissionT
	net      *Net
	settings *StorageSocketWorldSettings

	// The store's log.
	Store     *AdmissionNet
	NetworkId sidecar.Id
	Api       *FakeApi
	// The sockets engine and its fakes.
	Engine      *socketsservice.SocketsService
	SocketStore *FakeSocketStore
	SocketGate  *FakeSocketGate
	authority   *FakeAuthority

	// The store's Genesis digest, which the holder's claim covers.
	StoreGenesis []byte
	Holder       *StorageSocketDevice
	Service      *sidecar.StorageService
	disk         *FakeFs

	devices   []*StorageSocketDevice
	impostors []*StorageSocketImpostor
	states    *storageSocketStates
	tap       *storageSocketTap
	pages     *storageSocketPages

	stateLock sync.Mutex
	listener  *sidecar.StorageListener
	// the sidecar a lying sockets service names in place of the holder in every Find naming the holder, nil for none
	liar *sidecar.Id
	// the tickets the engine gave for Finds the liar rewrote
	liedTicketCount int
}

// An impostor of the holder: see StorageSocketWorldSettings.Impostors.
type StorageSocketImpostor struct {
	Device   *StorageSocketDevice
	Listener *sidecar.StorageListener
	service  *storageSocketHoneypot
}

// How many callers reached the impostor: each open its admission asked about, and each stream its service was handed.
func (self *StorageSocketImpostor) Reached() (classified int, served int) {
	return self.service.counts()
}

// One device of the world: its Sidecar, its identity, and whether the store admits it.
type StorageSocketDevice struct {
	*TestSidecar
	Name     string
	Identity *sidecar.SidecarIdentity
	Admitted bool
	// closed once the device's components have attached to its generation
	attached chan struct{}
	// a parkable device's steward, and the position from which its compromise revocation counts what it signed
	steward      *AdmissionDevice
	stewardSince uint64
}

// Builds the world on net, its holder listening: see the file header. A failure fails t.
func NewStorageSocketWorld(t AdmissionT, net *Net, settings *StorageSocketWorldSettings) *StorageSocketWorld {
	t.Helper()
	if settings == nil {
		settings = &StorageSocketWorldSettings{}
	}
	copied := *settings
	settings = &copied
	if settings.Mark == "" {
		settings.Mark = sidecar.SocketStoreAppModeNetwork
	}
	if settings.Timeout <= 0 {
		settings.Timeout = Scaled(60 * time.Second)
	}
	tier, err := net.AdmissionTier()
	if err != nil {
		t.Fatal(err)
	}
	store := NewAdmissionNet(t, tier)
	genesis := store.GenesisChain()
	api, err := net.Api()
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	self := &StorageSocketWorld{
		t:            t,
		net:          net,
		settings:     settings,
		Store:        store,
		NetworkId:    store.NetworkId(),
		Api:          api,
		StoreGenesis: genesis[:],
		states:       &storageSocketStates{},
		pages:        newStorageSocketPages(),
	}
	// the exchange's Community rule: sockets tokens on membership alone, and no evs or gkm audience (D-ACL-26)
	api.SetLocalStore(self.NetworkId, true)
	// Discovery also needs Community at the devices, even on a Net whose default is hosted.
	net.Fakes().Quota.SetLimits(connect.Id(self.NetworkId), &sidecar.QuotaLimits{Tier: "free", Limits: map[string]int64{}})
	self.startEngine()

	self.authority = NewFakeAuthority()
	self.Holder = self.addDevice("holder", true, false)
	for _, name := range settings.Members {
		self.devices = append(self.devices, self.addDevice(name, true, false))
	}
	for _, name := range settings.Strangers {
		self.devices = append(self.devices, self.addDevice(name, false, false))
	}
	for _, name := range settings.Parkable {
		self.devices = append(self.devices, self.addDevice(name, true, true))
	}
	for _, name := range settings.Impostors {
		device := self.addDevice(name, true, false)
		self.devices = append(self.devices, device)
		self.impostors = append(self.impostors, &StorageSocketImpostor{Device: device, service: &storageSocketHoneypot{}})
	}
	// Installing the authority starts Community discovery. Finish those lists before the network listeners
	// go live so discovery cannot dial an impostor independently of the holder lookup under test.
	for _, device := range append([]*StorageSocketDevice{self.Holder}, self.devices...) {
		self.awaitAttached(device)
		if device.Admitted && (device == self.Holder || settings.Mark != sidecar.SocketStoreAppModeIsland) {
			self.installAuthority(device)
		}
	}
	self.Sync()

	self.openService()
	ctx, cancel := context.WithTimeout(net.Context(), settings.Timeout)
	defer cancel()
	if err := self.Listen(ctx); err != nil {
		t.Fatalf("the holder's listen: %v", err)
	}
	// In the join schedules the first list must see the island. An earlier empty list also reports offline.
	if settings.Mark == sidecar.SocketStoreAppModeIsland {
		for _, device := range self.devices {
			if device.Admitted {
				self.installAuthority(device)
			}
		}
	}
	// pairing's route, the Sidecar's own (storage_listen_routes.go), answering the class the access matrix gave
	if err := self.Listener().Handle(sidecar.StorageStorePairRoute, sidecar.StorageRoutePairing, http.HandlerFunc(storageSocketWhoami("pair", nil))); err != nil {
		t.Fatal(err)
	}
	for _, impostor := range self.impostors {
		listener, err := sidecar.NewStorageListener(ctx, &sidecar.StorageListenerArgs{
			Sidecar:      impostor.Device.Sidecar(),
			Service:      impostor.service,
			Mark:         settings.Mark,
			StoreGenesis: self.StoreGenesis,
		})
		if err != nil {
			t.Fatalf("%s's listen: %v", impostor.Device.Name, err)
		}
		impostor.Listener = listener
	}
	return self
}

// The impostor named name.
func (self *StorageSocketWorld) Impostor(name string) *StorageSocketImpostor {
	for _, impostor := range self.impostors {
		if impostor.Device.Name == name {
			return impostor
		}
	}
	self.t.Fatalf("no impostor %s", name)
	return nil
}

// From now on the sockets service lies: every Find naming the holder is answered as one naming impostor, whose
// listener the engine then picks and tickets (FS-129's forged listing). nil makes it honest again.
func (self *StorageSocketWorld) LieAboutHolder(impostor *StorageSocketImpostor) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if impostor == nil {
		self.liar = nil
		return
	}
	sidecarId := impostor.Device.Identity.SidecarId
	self.liar = &sidecarId
}

// How many tickets the engine gave for Finds the lying service rewrote: each one a ticket for the impostor's listener
// that a dialer of the holder took.
func (self *StorageSocketWorld) LiedTicketCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.liedTicketCount
}

// A Find's body naming the holder, rewritten to name the liar's sidecar: a lying service's answer, made by the honest
// engine over a request it was told differently. Whether it lied.
func (self *StorageSocketWorld) lie(request *http.Request) (bool, error) {
	liar := func() *sidecar.Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.liar
	}()
	if liar == nil || request.URL.Path != "/socket/find" {
		return false, nil
	}
	body, err := io.ReadAll(request.Body)
	request.Body.Close()
	if err != nil {
		return false, err
	}
	lied := false
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(body, &fields); err != nil {
		return false, err
	}
	if holder, ok := fields["holder"]; ok {
		var named connect.Id
		if err := json.Unmarshal(holder, &named); err != nil {
			return false, err
		}
		if named == connect.Id(self.Holder.Identity.SidecarId) {
			if fields["holder"], err = json.Marshal(connect.Id(*liar)); err != nil {
				return false, err
			}
			if body, err = json.Marshal(fields); err != nil {
				return false, err
			}
			lied = true
		}
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	request.ContentLength = int64(len(body))
	return lied, nil
}

// Counts the tickets a lied Find's answer carries.
func (self *StorageSocketWorld) countLiedTickets(answer []byte) {
	result := &sidecar.SocketFindResult{}
	if err := json.Unmarshal(answer, result); err != nil {
		return
	}
	count := 0
	for _, ticket := range []*sidecar.SocketFindTicket{result.Primary, result.Backup} {
		if ticket != nil {
			count += 1
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.liedTicketCount += count
}

// An answer kept as it is written, for countLiedTickets.
type storageSocketAnswer struct {
	http.ResponseWriter
	body bytes.Buffer
}

func (self *storageSocketAnswer) Write(b []byte) (int, error) {
	self.body.Write(b)
	return self.ResponseWriter.Write(b)
}

// The sockets engine on the Net, Community at its gate and served at the api's sockets origin.
func (self *StorageSocketWorld) startEngine() {
	edgeNetworkId := connect.NewId()
	if err := self.net.Fakes().Gates.Set("sidecar:\n  sockets: {enabled: true, percent: 100}\n  urnetwork_edge: " + edgeNetworkId.String() + "\n"); err != nil {
		self.t.Fatal(err)
	}
	self.SocketStore = NewFakeSocketStore(self.net.Clock(), nil, nil)
	self.SocketGate = NewFakeSocketGate(self.net.Clock(), &edgeNetworkId)
	self.SocketGate.SetCommunity(connect.Id(self.NetworkId), true)
	_, ticketKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		self.t.Fatal(err)
	}
	engine, err := self.net.AddEngine(storageSocketEngine, func(engineCtx context.Context, host *sidecar.ServiceHost) (sidecar.Engine, error) {
		service, err := socketsservice.NewSocketsService(engineCtx, host, self.SocketStore, self.SocketGate, socketsservice.DefaultSocketsSettings())
		if err != nil {
			return nil, err
		}
		service.SetTicketKeys(&storageSocketTicketKeys{privateKey: ticketKey})
		return service, nil
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.Engine = engine.(*socketsservice.SocketsService)
	ctx, cancel := context.WithTimeout(self.net.Context(), self.settings.Timeout)
	defer cancel()
	for {
		count, changed := self.Engine.Probes()
		if 0 < count {
			break
		}
		select {
		case <-changed:
		case <-ctx.Done():
			self.t.Fatal("the sockets engine's first probe never came")
		}
	}
	handler := self.Engine.Handler()
	self.Api.ServeService("sockets", http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		defer self.pages.served(request.URL.Path)
		lied, err := self.lie(request)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		if !lied {
			handler.ServeHTTP(writer, request)
			return
		}
		answer := &storageSocketAnswer{ResponseWriter: writer}
		handler.ServeHTTP(answer, request)
		self.countLiedTickets(answer.body.Bytes())
	}))
}

// A device enrolled in the network, its socket component attached, restricted sessions on (Community), and, where
// admitted, admitted in the store's log, by a steward of its own where stewarded and by the owner otherwise, and in
// the sessions' authority under its Sidecar's own identity.
func (self *StorageSocketWorld) addDevice(name string, admitted bool, stewarded bool) *StorageSocketDevice {
	testSidecar, err := self.net.AddSidecarIn(name, self.NetworkId, nil)
	if err != nil {
		self.t.Fatalf("%s: %v", name, err)
	}
	running := testSidecar.Sidecar()
	identity := running.Identity()
	if identity == nil {
		self.t.Fatalf("%s has no identity", name)
	}
	device := &StorageSocketDevice{TestSidecar: testSidecar, Name: name, Identity: identity, Admitted: admitted, attached: make(chan struct{})}
	running.SetRestrictedSessions(true)
	args, err := running.SocketComponentArgs()
	if err != nil {
		self.t.Fatalf("%s: %v", name, err)
	}
	component, err := sidecar.NewSocketComponent(self.net.Context(), args)
	if err != nil {
		self.t.Fatalf("%s: %v", name, err)
	}
	if err := component.SetNetworkLabels(&sidecar.SocketNetworkLabels{Label: storageSocketLabel}); err != nil {
		self.t.Fatalf("%s: %v", name, err)
	}
	if _, err := running.AddComponent(component); err != nil {
		component.Close()
		self.t.Fatalf("%s: %v", name, err)
	}
	// after the sockets component, so its attach says the sockets component's has run
	if _, err := running.AddComponent(&storageSocketAttached{device: device}); err != nil {
		self.t.Fatalf("%s: %v", name, err)
	}
	if admitted {
		signer := self.Store.Owner()
		if stewarded {
			device.steward = self.Store.Device(name+" steward", self.Store.Owner().MemberId)
			self.Store.AdmitDevice(self.Store.Owner(), device.steward, 0)
			device.stewardSince = self.Store.Tip().GetVersion() + 1
			signer = device.steward
		}
		self.Store.AdmitSidecar(signer, identity, self.Store.Owner().MemberId, 0)
		at := self.authority.AdmitSidecar(&FakeAuthorityAdmission{
			SidecarId:         identity.SidecarId,
			MemberId:          self.Store.Owner().MemberId,
			IdentityPublicKey: identity.IdentityPublicKey,
		})
		chain := sha256.Sum256([]byte(fmt.Sprintf("urnetwork-sidecar-test/storage-socket-pin/%d", at)))
		self.authority.SetPin(&bridge.AuthPin{Version: at, Chain: chain[:]})
	}
	return device
}

// Waits for device's components to attach.
func (self *StorageSocketWorld) awaitAttached(device *StorageSocketDevice) {
	select {
	case <-device.attached:
	case <-time.After(self.settings.Timeout):
		self.t.Fatalf("%s: its socket component never attached", device.Name)
	}
}

// Waits for the list the install starts. If the generation's limits have yet to arrive, refresh them first
// so the install can list immediately, without advancing the Net's clock.
func (self *StorageSocketWorld) installAuthority(device *StorageSocketDevice) {
	ctx, cancel := context.WithTimeout(self.net.Context(), self.settings.Timeout)
	defer cancel()
	running := device.Sidecar()
	awaitList := func(after uint64) {
		status, err := running.WaitStoreJoin(ctx, func(status *sidecar.StorageJoinStatus) bool {
			return after < status.Lists
		})
		if err != nil || status.ListError != "" {
			self.t.Fatalf("%s's initial store list: %v, %s", device.Name, err, status.ListError)
		}
	}
	if _, known := running.StorageLimits(); !known {
		running.RefreshStoreJoin()
		awaitList(0)
	}
	before := running.StoreJoinStatus().Lists
	running.InstallAuthority(self.authority)
	awaitList(before)
}

// The holder's storage service: the M2 service on a FakeFs, its engines the stand-ins, classifying each caller by the
// store's verified state.
func (self *StorageSocketWorld) openService() {
	self.disk = NewFakeFs(self.net.Faults(), nil)
	mark := self.settings.Mark
	service, err := sidecar.OpenStorageService(&sidecar.StorageServiceArgs{
		NetworkId: self.NetworkId,
		Fs:        self.disk,
		Engines: func(host *sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
			return &storageSocketEngineStandIn{host: host, audience: "evs"}, &storageSocketEngineStandIn{host: host, audience: "gkm"}, nil
		},
		Clock:   self.net.Clock(),
		OsClock: &storageSocketOsClock{clock: self.net.Clock(), start: self.net.Clock().Now()},
		States:  self.states,
		NetworkStore: func(state *sidecar.ConfigState) bool {
			return mark == sidecar.SocketStoreAppModeNetwork
		},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.Service = service
	self.tap = &storageSocketTap{service: service}
}

// The holder as a dialer names it: its sidecar, the world's mark and the store's Genesis digest.
func (self *StorageSocketWorld) HolderRef() *sidecar.StorageHolder {
	return &sidecar.StorageHolder{SidecarId: self.Holder.Identity.SidecarId, Mark: self.settings.Mark, StoreGenesis: slices.Clone(self.StoreGenesis)}
}

// The device named name.
func (self *StorageSocketWorld) Device(name string) *StorageSocketDevice {
	for _, device := range self.devices {
		if device.Name == name {
			return device
		}
	}
	self.t.Fatalf("no device %s", name)
	return nil
}

// Registers evs/store again through the holder's socket component, live once the sockets engine's verdict takes it.
func (self *StorageSocketWorld) Listen(ctx context.Context) error {
	listener, err := sidecar.NewStorageListener(ctx, &sidecar.StorageListenerArgs{
		Sidecar:      self.Holder.Sidecar(),
		Service:      self.tap,
		Mark:         self.settings.Mark,
		StoreGenesis: self.StoreGenesis,
	})
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.listener = listener
	return nil
}

// The holder's listener now.
func (self *StorageSocketWorld) Listener() *sidecar.StorageListener {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.listener
}

// Unlistens the holder and waits until the sockets engine lists no evs/store listener of the network: the holder away.
func (self *StorageSocketWorld) Unlisten() {
	listener := func() *sidecar.StorageListener {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		listener := self.listener
		self.listener = nil
		return listener
	}()
	if listener != nil {
		listener.Close()
	}
	guard := time.After(self.settings.Timeout)
	for {
		changed := self.pages.changed()
		listeners, err := self.SocketStore.ListListeners(self.net.Context(), connect.Id(self.NetworkId), []byte(sidecar.SocketStoreName))
		if err == nil && len(listeners) == 0 {
			return
		}
		select {
		case <-changed:
		case <-guard:
			self.t.Fatal("the sockets engine still lists the holder")
		}
	}
}

// Installs the store's newest verified state as the holder's, and has the holder's listener judge its open streams
// by it (StoreChanged).
func (self *StorageSocketWorld) Sync() {
	state := self.Store.State()
	acl, err := state.Acl()
	if err != nil {
		self.t.Fatal(err)
	}
	self.states.install(&sidecar.AclGateSnapshot{Pin: state.Pin(), Config: state, Acl: acl})
	if listener := self.Listener(); listener != nil {
		listener.StoreChanged()
	}
}

// Revokes device's admission in the store's log, removed, and syncs the holder.
func (self *StorageSocketWorld) Revoke(device *StorageSocketDevice) {
	self.Store.MustLand(self.Store.Sign(self.Store.Owner(), bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header:    self.Store.Header(),
		SidecarId: device.Identity.SidecarId.Bytes(),
		Reason:    bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
	}))
	self.Sync()
}

// Suspends device's admission in the store's log, and syncs the holder.
func (self *StorageSocketWorld) Suspend(device *StorageSocketDevice) {
	self.Store.MustLand(self.Store.Sign(self.Store.Owner(), bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header:    self.Store.Header(),
		Subject:   device.Identity.SidecarId.Bytes(),
		SuspendId: self.Store.Id(device.Name + " suspend").Bytes(),
	}))
	if !self.Store.State().Suspended(device.Identity.SidecarId) {
		self.t.Fatalf("%s is not suspended", device.Name)
	}
	self.Sync()
}

// Parks device in the store's log, a member of StorageSocketWorldSettings.Parkable, by its steward's compromise
// revocation from the steward's first signature on (§7.9's cascade), and syncs the holder.
func (self *StorageSocketWorld) Park(device *StorageSocketDevice) {
	if device.steward == nil {
		self.t.Fatalf("%s has no steward to park it by", device.Name)
	}
	self.Store.MustLand(self.Store.Sign(self.Store.Owner(), bridge.SignedType_SIGNED_SIDECAR_REVOKE, self.Store.Revocation(device.steward, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE, device.stewardSince)))
	if !self.Store.State().Parked(device.Identity.SidecarId) {
		self.t.Fatalf("%s is not parked", device.Name)
	}
	self.Sync()
}

// A link from device to the holder on the Net's clock (sidecar.NewStorageHolderLink).
func (self *StorageSocketWorld) Link(device *StorageSocketDevice) (*sidecar.StorageHolderLink, error) {
	return sidecar.NewStorageHolderLink(&sidecar.StorageHolderLinkArgs{
		Sidecar: device.Sidecar(),
		Holder:  self.HolderRef(),
		Clock:   self.net.Clock(),
	})
}

// One request over a storage transport, carrying StorageSocketBearer as its Authorization and Cookie as a hosted
// client's would: its status and body.
func StorageSocketRequest(ctx context.Context, transport http.RoundTripper, method string, path string, body []byte) (int, []byte, error) {
	request, err := http.NewRequestWithContext(ctx, method, sidecar.StorageServiceUrl+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("Authorization", "Bearer "+StorageSocketBearer)
	request.Header.Set("Cookie", "session="+StorageSocketBearer)
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	reply, err := io.ReadAll(response.Body)
	if err != nil {
		return 0, nil, err
	}
	return response.StatusCode, reply, nil
}

// What a stand-in's whoami answers: the guard's principal for the stream's caller, the class the service gave it,
// and the Authorization header the engine saw.
type StorageSocketWhoami struct {
	Route         string `json:"route"`
	Class         string `json:"class"`
	SidecarId     string `json:"sidecar_id,omitempty"`
	ScopeCount    int    `json:"scope_count"`
	Authorization string `json:"authorization"`
	Cookie        string `json:"cookie"`
}

// A whoami answer read from reply.
func ParseStorageSocketWhoami(reply []byte) (*StorageSocketWhoami, error) {
	whoami := &StorageSocketWhoami{}
	if err := json.Unmarshal(reply, whoami); err != nil {
		return nil, fmt.Errorf("%w: %q", err, reply)
	}
	return whoami, nil
}

// Every byte the holder's streams carried to it so far, in the order each stream's reads took them.
func (self *StorageSocketWorld) Tapped() []byte {
	return self.tap.bytes()
}

// How many streams have reached the holder's service.
func (self *StorageSocketWorld) TappedStreamCount() int {
	return self.tap.streamCount()
}

// How many Finds the sockets engine has answered.
func (self *StorageSocketWorld) FindCount() int {
	return self.pages.finds()
}

// How many evs or gkm tokens api's authenticator has issued for the network: §11.13.1's none.
func (self *StorageSocketWorld) StoreTokenCount() int {
	authenticator := self.Api.Authenticator()
	authenticator.stateLock.Lock()
	defer authenticator.stateLock.Unlock()
	count := 0
	for _, token := range authenticator.jwtTokens {
		if token.principal.NetworkId == connect.Id(self.NetworkId) && (token.principal.Audience == "evs" || token.principal.Audience == "gkm") {
			count += 1
		}
	}
	return count
}

// Closes the holder's and the impostors' listeners, the holder's service and the store's log; the Net closes the
// Sidecars and the engine.
func (self *StorageSocketWorld) Close() {
	if listener := self.Listener(); listener != nil {
		listener.Close()
	}
	for _, impostor := range self.impostors {
		if impostor.Listener != nil {
			impostor.Listener.Close()
		}
	}
	if self.Service != nil {
		self.Service.Close()
	}
	self.Api.ServeService("sockets", nil)
	self.Store.Close()
}

// A component that only reports its first attach, added after a device's sockets component.
type storageSocketAttached struct {
	device *StorageSocketDevice
	once   sync.Once
}

func (self *storageSocketAttached) Name() string {
	return "storage-socket-test"
}

func (self *storageSocketAttached) Attach(env *sidecar.SidecarEnv) error {
	self.once.Do(func() { close(self.device.attached) })
	return nil
}

func (self *storageSocketAttached) Close() {
}

// The service's verified state as the world installs it.
type storageSocketStates struct {
	stateLock sync.Mutex
	snapshot  *sidecar.AclGateSnapshot
}

var _ sidecar.AclContractStateSource = (*storageSocketStates)(nil)

func (self *storageSocketStates) install(snapshot *sidecar.AclGateSnapshot) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.snapshot = snapshot
}

// See sidecar.AclContractStateSource.
func (self *storageSocketStates) State(networkId sidecar.Id) (*sidecar.AclGateSnapshot, sidecar.AclGateStatus) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.snapshot == nil || self.snapshot.Config.NetworkId() != networkId {
		return nil, sidecar.AclGateUnknown
	}
	return self.snapshot, sidecar.AclGateLoaded
}

// See sidecar.AclContractStateSource: the world installs each state itself.
func (self *storageSocketStates) Changed(networkId sidecar.Id) {
}

// The OS clocks a held store reads, on the Net's clock and synced.
type storageSocketOsClock struct {
	clock *FakeClock
	start time.Time
}

func (self *storageSocketOsClock) Read() sidecar.StorageOsClockReading {
	now := self.clock.Now()
	return sidecar.StorageOsClockReading{WallKnown: true, Wall: now, Monotonic: now.Sub(self.start)}
}

// Signals each request the sockets engine has served, so a wait on its store reads it again only after one, and
// counts its Finds.
type storageSocketPages struct {
	stateLock sync.Mutex
	change    chan struct{}
	findCount int
}

func newStorageSocketPages() *storageSocketPages {
	return &storageSocketPages{change: make(chan struct{})}
}

func (self *storageSocketPages) changed() <-chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.change
}

func (self *storageSocketPages) served(path string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if path == "/socket/find" {
		self.findCount += 1
	}
	close(self.change)
	self.change = make(chan struct{})
}

func (self *storageSocketPages) finds() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.findCount
}

// The service behind the holder's listener, keeping each stream's bytes as the service reads them.
type storageSocketTap struct {
	service *sidecar.StorageService

	stateLock sync.Mutex
	streams   [][]byte
}

var _ sidecar.StorageListenService = (*storageSocketTap)(nil)

// The most bytes the tap keeps of all streams together.
const storageSocketTapByteCount = 4 * 1024 * 1024

func (self *storageSocketTap) ServeStream(ctx context.Context, conn net.Conn, peer *sidecar.StoragePeer) error {
	index := func() int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.streams = append(self.streams, nil)
		return len(self.streams) - 1
	}()
	return self.service.ServeStream(ctx, &storageSocketTapConn{Conn: conn, tap: self, index: index}, peer)
}

func (self *storageSocketTap) ClassifyCaller(peer *sidecar.StoragePeer) (*sidecar.StoragePeer, error) {
	return self.service.ClassifyCaller(peer)
}

func (self *storageSocketTap) Mount(pattern string, access sidecar.StorageRouteAccess, handler http.Handler) error {
	return self.service.Mount(pattern, access, handler)
}

func (self *storageSocketTap) keep(index int, read []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	total := 0
	for _, stream := range self.streams {
		total += len(stream)
	}
	if storageSocketTapByteCount < total+len(read) {
		return
	}
	self.streams[index] = append(self.streams[index], read...)
}

func (self *storageSocketTap) bytes() []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return bytes.Join(self.streams, nil)
}

func (self *storageSocketTap) streamCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.streams)
}

// One tapped stream.
type storageSocketTapConn struct {
	net.Conn
	tap   *storageSocketTap
	index int
}

func (self *storageSocketTapConn) Read(b []byte) (int, error) {
	n, err := self.Conn.Read(b)
	if 0 < n {
		self.tap.keep(self.index, b[:n])
	}
	return n, err
}

// An impostor's service: it takes every caller and serves none, counting them.
type storageSocketHoneypot struct {
	stateLock  sync.Mutex
	classified int
	served     int
}

var _ sidecar.StorageListenService = (*storageSocketHoneypot)(nil)

func (self *storageSocketHoneypot) ServeStream(ctx context.Context, conn net.Conn, peer *sidecar.StoragePeer) error {
	self.stateLock.Lock()
	self.served += 1
	self.stateLock.Unlock()
	return conn.Close()
}

func (self *storageSocketHoneypot) ClassifyCaller(peer *sidecar.StoragePeer) (*sidecar.StoragePeer, error) {
	self.stateLock.Lock()
	self.classified += 1
	self.stateLock.Unlock()
	classified := *peer
	classified.Class = sidecar.StoragePeerAdmitted
	return &classified, nil
}

func (self *storageSocketHoneypot) Mount(pattern string, access sidecar.StorageRouteAccess, handler http.Handler) error {
	return nil
}

func (self *storageSocketHoneypot) counts() (int, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.classified, self.served
}

// A stand-in engine of a held store: see the file header's holder row.
type storageSocketEngineStandIn struct {
	host     *sidecar.ServiceHost
	audience string
}

func (self *storageSocketEngineStandIn) Ready() bool { return true }
func (self *storageSocketEngineStandIn) Drain()      {}
func (self *storageSocketEngineStandIn) Close()      {}

func (self *storageSocketEngineStandIn) Handler() http.Handler {
	prefix := "/" + self.audience + "/"
	if self.audience == "evs" {
		prefix = "/evs/v1/"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+prefix+"whoami", storageSocketWhoami(self.audience, self.host.Authenticator))
	mux.HandleFunc("POST "+prefix+"echo", func(writer http.ResponseWriter, request *http.Request) {
		if _, err := self.host.Authenticator.Authenticate(request.Context(), self.audience, ""); err != nil {
			storageSocketRefuse(writer, err)
			return
		}
		digest := sha256.New()
		byteCount, err := io.Copy(digest, request.Body)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		json.NewEncoder(writer).Encode(map[string]any{"byte_count": byteCount, "sha256": hex.EncodeToString(digest.Sum(nil))})
	})
	return mux
}

// A route answering its caller: with guard, the principal the guard gives the stream's peer, refused as evs's guard
// refuses; with none, the class the service gave the caller.
func storageSocketWhoami(route string, guard sidecar.Authenticator) func(writer http.ResponseWriter, request *http.Request) {
	return func(writer http.ResponseWriter, request *http.Request) {
		whoami := &StorageSocketWhoami{
			Route:         route,
			Authorization: request.Header.Get("Authorization"),
			Cookie:        request.Header.Get("Cookie"),
		}
		if peer, ok := sidecar.StoragePeerOf(request.Context()); ok {
			whoami.Class = peer.Class.String()
		}
		if guard != nil {
			principal, err := guard.Authenticate(request.Context(), route, "")
			if err != nil {
				storageSocketRefuse(writer, err)
				return
			}
			if principal.SidecarId != nil {
				whoami.SidecarId = sidecar.Id(*principal.SidecarId).String()
			}
			whoami.ScopeCount = len(principal.Scopes)
		}
		writer.Header().Set("Content-Type", "application/json")
		json.NewEncoder(writer).Encode(whoami)
	}
}

// A guard's refusal as evs answers one: 401 for a caller it does not authenticate, 503 when it cannot judge.
func storageSocketRefuse(writer http.ResponseWriter, err error) {
	if errors.Is(err, sidecar.ErrAuthenticationRefused) {
		http.Error(writer, "unauthenticated", http.StatusUnauthorized)
		return
	}
	http.Error(writer, "unavailable", http.StatusServiceUnavailable)
}

// The sockets engine's ticket key, which never expires inside a test.
type storageSocketTicketKeys struct {
	privateKey ed25519.PrivateKey
}

func (self *storageSocketTicketKeys) SigningKey() (string, ed25519.PrivateKey, bool) {
	return "storage-socket", self.privateKey, true
}

func (self *storageSocketTicketKeys) VerifyKeys() []*sidecar.SocketTicketKey {
	return []*sidecar.SocketTicketKey{{KeyId: "storage-socket", PublicKey: self.privateKey.Public().(ed25519.PublicKey), ExpireTimeMillis: 1 << 62}}
}
