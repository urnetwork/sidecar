//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

// FS-137 on T2 (§15.4, §15.5, §15.6 and §11's deposits on Community; D-MAIL-17, D-MAIL-18; owner decision 816's answers 8
// and 23; STORAGE-814 T58): a Community network with no store indexer, its mail through MailWorld's router to its one
// receiver, each device's receiver the shipping MailReceiver held to Community's rule.
//
//	store     the island store of the device that first enabled mail, D, which holds the mail repos: the world's host's
//	          FakeBlobs on the local backend (sidecartest's local_store.go), moved there before evs's engine writes
//	          anything, so the mailbox's deposits stand on a FakeFs whose power a test can cut (PowerLoss), and the host's
//	          FaultQueue reaches every put, as a holder's own disk would fail it
//	devices   each a sidecar.MailReceiver (MAIL-M7-13) with MailReceiverArgs.Community over the world's list, on the
//	          world's clock, with a key of its own (sidecar.MailReceiverTestKeys) whose TLSA the world's publisher takes
//	          at once, and a sealed store that outlives its receiver, so a restart builds the receiver again from what it
//	          kept: its TLSA times and its Community record. Each holds its own island, which holds the mail repos or not
//	          as a test says. A device's receiver serves its streams through the world's MailSessionServer, whose
//	          deposit-only client is D's: only D's identity deposits, so a test that lets another device serve mail is
//	          a test of the rule, not of that device's deposits
//	list      §9.6's listeners list on smtp/25/mx, as sockets lists the network's live registrations: each device's
//	          registration from its listen until its listener closes, serving as its receiver sets it, in the order
//	          they registered; a test may add a registration no device holds (a modified client's) and script a
//	          lister's next answers, as when two devices each read the list empty before either registered
//	find      the router's Find (MailWorldSettings.Front): the first serving registration in the list's order that a
//	          device of the world holds, else ErrSocketNoListener, so the router holds the sender's handshake as it
//	          does for a lapsed receiver, finding again until its wake hold ends (§15.6), and then closes it: a
//	          temporary failure, the edge holding nothing. A step moves the clock through the hold from find to find
//	          (StartTlsHeld). Which of two serving listeners sockets' own Find dials, and its load and weights, are
//	          SOCK's
//	route     the route names D's sidecar_id, as model.ProjectMailRoutes writes it once D's key is published
//	admit     evs's binding check stands for the store's admission of its callers (FS-129's evs/store check): a sidecar
//	          of the network passes and one of another network, which the store's config names nowhere, is refused.
//	          The fake host's per-network evs gate, which stands for Pro's hosted gate, is opened for that other
//	          network by OtherNetworkDepositor, so its request reaches the admission rather than a closed gate
//
// What this world leaves to other tests: the wake that a hold's hint gives an offline receiver (sidecartest's
// mail_m8_test.go, FS-36's forced miss), the receiver's move with the mail repos' migration (the sidecar package's mail_receiver_move_test.go),
// a reader's alarms (mail_receiver_community_test.go) and the same-network deposits the write queue keeps (FS-130's
// builder and TestMailSameNetworkDepositWaitsForTheHolder). Nothing sleeps: a step waits on the list, a timer of the
// world's clock or the router's answer.

package mailworld

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/mxedgeservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The name every receiver lists and listens on: §15.5's smtp/25/mx.
const mailCommunityListenName = "smtp/25/mx"

// What a MailCommunityWorld is built with.
type MailCommunityWorldSettings struct {
	// The base world's; the Community world sets its Receiver and Front. Nil takes DefaultMailWorldSettings.
	Mail *MailWorldSettings
	// D's sidecar_id, the device that first enabled mail and holds the store holding the mail repos, whose bytes a
	// test orders against the other devices' (§15.4's order); zero makes one.
	ReceiverId sidecar.Id
	// Every receiver's Community settings; nil takes the defaults.
	Community *sidecar.MailCommunitySettings
	// Every receiver's settings; nil takes the defaults.
	Receiver *sidecar.MailReceiverSettings
	// The world's clock, a T3 Net's, which its Redis is aged on; nil starts one of the world's own.
	Clock *sidecartest.FakeClock
	// The Redis the router and the world's services run on, server's on T3 (mailIslandStores); nil keeps the fake
	// host's.
	Redis sidecar.Redis
}

// MailWorldSettings.Stores of a world whose mail repos are on a device's own disk, host's, and whose router reads the
// mailbox's route in redis, server's on T3; nil, T2's, for no redis. The blobs stay the device's on every tier: a
// network that keeps its own storage has none with our servers.
func mailIslandStores(host *sidecartest.FakeHost, redis sidecar.Redis) func(service string) *sidecar.ServiceHost {
	if redis == nil {
		return nil
	}
	return func(service string) *sidecar.ServiceHost {
		return &sidecar.ServiceHost{Redis: redis, Blobs: host.ServiceHost().Blobs}
	}
}

// A change any part of the world makes that a step may wait on: the list, a device's alarms, a publication.
type mailCommunityNotifier struct {
	stateLock sync.Mutex
	changed   chan struct{}
}

func newMailCommunityNotifier() *mailCommunityNotifier {
	return &mailCommunityNotifier{changed: make(chan struct{})}
}

// The channel the next change closes.
func (self *mailCommunityNotifier) watch() <-chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.changed
}

func (self *mailCommunityNotifier) notify() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	close(self.changed)
	self.changed = make(chan struct{})
}

// §9.6's listeners list on smtp/25/mx as the world's devices see it (see the file header's list row). Safe for
// concurrent use.
type MailCommunityList struct {
	notifier *mailCommunityNotifier

	stateLock sync.Mutex
	entries   []*sidecar.SocketListenerInfo
	scripted  map[sidecar.Id][]*sidecar.SocketListeners
	// how many times each sidecar listed
	listCounts map[sidecar.Id]int
}

func newMailCommunityList(notifier *mailCommunityNotifier) *MailCommunityList {
	return &MailCommunityList{notifier: notifier, scripted: map[sidecar.Id][]*sidecar.SocketListeners{}, listCounts: map[sidecar.Id]int{}}
}

// What lister reads at address: its scripted answers first, then the live list, whole. Any other name is an error,
// since a receiver lists smtp/25/mx alone.
func (self *MailCommunityList) ListFor(lister sidecar.Id) func(ctx context.Context, address string) (*sidecar.SocketListeners, error) {
	return func(ctx context.Context, address string) (*sidecar.SocketListeners, error) {
		if address != mailCommunityListenName {
			return nil, errors.New("a list of another name than smtp/25/mx")
		}
		defer self.notifier.notify()
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.listCounts[lister] += 1
		if scripted := self.scripted[lister]; 0 < len(scripted) {
			self.scripted[lister] = scripted[1:]
			return scripted[0], nil
		}
		listeners := []*sidecar.SocketListenerInfo{}
		for _, entry := range self.entries {
			copied := *entry
			listeners = append(listeners, &copied)
		}
		return &sidecar.SocketListeners{Listeners: listeners, Complete: true}, nil
	}
}

// lister's next list reads no listener, whatever is registered: two devices that registered at once each read the list
// before the other's registration.
func (self *MailCommunityList) ScriptEmpty(lister sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.scripted[lister] = append(self.scripted[lister], &sidecar.SocketListeners{Listeners: []*sidecar.SocketListenerInfo{}, Complete: true})
}

// How many times sidecarId has listed.
func (self *MailCommunityList) ListCount(sidecarId sidecar.Id) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.listCounts[sidecarId]
}

// A registration of sidecarId, at the end of the list's order: what a listen adds, or a test's modified client.
func (self *MailCommunityList) Register(sidecarId sidecar.Id, serving bool) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.entries = append(self.entries, &sidecar.SocketListenerInfo{
			ListenerClientId: sidecar.NewId(), SidecarId: sidecarId, ListenId: sidecar.NewId(), Protocol: "smtp-starttls", Serving: serving,
		})
	}()
	self.notifier.notify()
}

// Sets every registration of sidecarId serving or not, as §9.9's SetServing does.
func (self *MailCommunityList) SetServing(sidecarId sidecar.Id, serving bool) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, entry := range self.entries {
			if entry.SidecarId == sidecarId {
				entry.Serving = serving
			}
		}
	}()
	self.notifier.notify()
}

// Ends every registration of sidecarId, as its listener's close or its lease's end does.
func (self *MailCommunityList) Unregister(sidecarId sidecar.Id) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.entries = slices.DeleteFunc(self.entries, func(entry *sidecar.SocketListenerInfo) bool { return entry.SidecarId == sidecarId })
	}()
	self.notifier.notify()
}

// Whether sidecarId is registered, and whether it serves.
func (self *MailCommunityList) Listed(sidecarId sidecar.Id) (listed bool, serving bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, entry := range self.entries {
		if entry.SidecarId == sidecarId {
			return true, entry.Serving
		}
	}
	return false, false
}

// The registrations in the list's order.
func (self *MailCommunityList) Entries() []*sidecar.SocketListenerInfo {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entries := []*sidecar.SocketListenerInfo{}
	for _, entry := range self.entries {
		copied := *entry
		entries = append(entries, &copied)
	}
	return entries
}

// One TLSA post a receiver made (POST /dns/key-record).
type MailCommunityPublish struct {
	SidecarId  sidecar.Id
	Host       string
	SpkiSha256 [sha256.Size]byte
	Retire     [][sha256.Size]byte
	At         time.Time
}

// A device's POST /dns/key-record: taken at once, as the route takes the caller's own key.
type mailCommunityPublisher struct {
	world     *MailCommunityWorld
	sidecarId sidecar.Id
}

func (self *mailCommunityPublisher) PublishKeyRecord(ctx context.Context, host string, key *sidecar.TlsDeviceKey, identifierSet []string, retireSpkiSha256s [][sha256.Size]byte) error {
	func() {
		self.world.stateLock.Lock()
		defer self.world.stateLock.Unlock()
		self.world.published = append(self.world.published, &MailCommunityPublish{
			SidecarId: self.sidecarId, Host: host, SpkiSha256: key.SpkiSha256(), Retire: slices.Clone(retireSpkiSha256s), At: self.world.Mail.Clock.Now(),
		})
	}()
	self.world.notifier.notify()
	return nil
}

// A device's registration: the TLS front's test listener the world's Find hands opens to, listed while open.
type mailCommunityListener struct {
	*sidecar.TlsFrontTestListener
	device    *MailCommunityDevice
	closeOnce sync.Once
}

// §9.9's SetServing: the list shows it.
func (self *mailCommunityListener) SetServing(serving bool) {
	self.TlsFrontTestListener.SetServing(serving)
	self.device.world.List.SetServing(self.device.SidecarId, serving)
}

// The registration ends: the list no longer shows it, and the front takes no more opens.
func (self *mailCommunityListener) Close() error {
	self.closeOnce.Do(func() {
		self.device.dropListener(self)
		self.device.world.List.Unregister(self.device.SidecarId)
	})
	return self.TlsFrontTestListener.Close()
}

// One device of the network (see the file header's devices row). Safe for concurrent use.
type MailCommunityDevice struct {
	world     *MailCommunityWorld
	Name      string
	SidecarId sidecar.Id
	Keys      *sidecar.MailReceiverTestKeys
	// The device's sealed store, which outlives each receiver: its TLSA times and its Community record.
	Store sidecar.SidecarStore
	// The Community settings the device's receiver runs on.
	Community *sidecar.MailCommunitySettings

	stateLock sync.Mutex
	storage   *sidecar.SidecarStorageState
	store     *sidecar.MailCommunityStore
	alarms    []sidecar.Id
	receiver  *sidecar.MailReceiver
	cancel    context.CancelFunc
	listener  *mailCommunityListener
	// how many opens the world's Find handed this device, and how many streams its receiver served past the handshake
	openCount   int
	servedCount int
}

// The key a device's island is kept by in a receiver's record: a stand-in for its Signed Genesis's SHA-256.
func mailCommunityIslandKey(name string) string {
	sum := sha256.Sum256([]byte("mail community island " + name))
	return "genesis:" + hex.EncodeToString(sum[:])
}

// The device's storage now, as its Sidecar's StorageStatus reads it.
func (self *MailCommunityDevice) holder() *sidecar.SidecarStorageState {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copied := *self.storage
	return &copied
}

// Whether the device's current store holds the mail repos, and its key.
func (self *MailCommunityDevice) currentStore(ctx context.Context) (*sidecar.MailCommunityStore, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copied := *self.store
	return &copied, nil
}

// Sets whether the device's island holds the mail repos.
func (self *MailCommunityDevice) SetHoldsMail(holdsMail bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.store.HoldsMail = holdsMail
}

// The other devices the receiver alarmed on, mail_receiver_alarm{listed}, in order.
func (self *MailCommunityDevice) Alarms() []sidecar.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.alarms)
}

// How many opens the world's Find handed the device, and how many streams its receiver served past the handshake.
func (self *MailCommunityDevice) Opens() (openCount int, servedCount int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.openCount, self.servedCount
}

// The receiver's status; a device never started reads as not listening.
func (self *MailCommunityDevice) Status() sidecar.MailReceiverStatus {
	self.stateLock.Lock()
	receiver := self.receiver
	self.stateLock.Unlock()
	if receiver == nil {
		return sidecar.MailReceiverStatus{}
	}
	return receiver.Status()
}

// The registration open now, nil while none is.
func (self *MailCommunityDevice) currentListener() *mailCommunityListener {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.listener
}

func (self *MailCommunityDevice) dropListener(listener *mailCommunityListener) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.listener == listener {
		self.listener = nil
	}
}

// A listen as Sidecar.Listen answers one, approved: a new registration on the list, not serving.
func (self *MailCommunityDevice) listen(ctx context.Context, address string, settings *sidecar.SocketListenSettings) (sidecar.MailReceiverListener, error) {
	if address != mailCommunityListenName {
		return nil, errors.New("a listen on another name than smtp/25/mx")
	}
	listener := &mailCommunityListener{TlsFrontTestListener: sidecar.NewTlsFrontTestListener(self.world.Mail.EdgeNetworkId), device: self}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.listener = listener
	}()
	self.world.List.Register(self.SidecarId, false)
	return listener, nil
}

// Starts the device's receiver, a new one on the device's store and key, as a start of its Sidecar does: the first
// listen's error, which is Community's refusal where the rule refuses it, as Start answers it; the receiver asks again
// as its loop says. A device already started is stopped first.
func (self *MailCommunityDevice) Start() error {
	self.world.t.Helper()
	self.Stop()
	world := self.world
	receiver, err := sidecar.NewMailReceiver(&sidecar.MailReceiverArgs{
		Host:      "mx",
		Listen:    self.listen,
		Keys:      self.Keys,
		Publisher: &mailCommunityPublisher{world: world, sidecarId: self.SidecarId},
		Names: func(ctx context.Context) ([]string, error) {
			domain := world.Mail.settings.Label + "." + world.Mail.settings.Root
			return []string{"*." + domain, domain}, nil
		},
		Store: self.Store,
		Serve: func(ctx context.Context, stream *sidecar.MailReceiverStream) {
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.servedCount += 1
			}()
			world.Mail.Session.Serve(ctx, stream)
		},
		Community: &sidecar.MailReceiverCommunity{
			SidecarId:     self.SidecarId,
			ListListeners: world.List.ListFor(self.SidecarId),
			Holder:        self.holder,
			Store:         self.currentStore,
			Alarm: func(reason sidecar.SidecarMailReceiverAlarm, other sidecar.Id) {
				if reason != sidecar.SidecarMailReceiverAlarmListed {
					world.t.Errorf("%s raised mail_receiver_alarm{%s}", self.Name, reason)
				}
				func() {
					self.stateLock.Lock()
					defer self.stateLock.Unlock()
					self.alarms = append(self.alarms, other)
				}()
				world.notifier.notify()
			},
			Settings: self.Community,
		},
		Clock:    world.Mail.Clock,
		Settings: world.settings.Receiver,
	})
	if err != nil {
		world.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(world.Mail.ctx)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.receiver = receiver
		self.cancel = cancel
	}()
	return receiver.Start(ctx)
}

// Stops the device's receiver, as the device going offline does: its registration ends, so the list no longer shows
// it. Returns once it does. A device not started does nothing.
func (self *MailCommunityDevice) Stop() {
	self.world.t.Helper()
	cancel := func() context.CancelFunc {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		cancel := self.cancel
		self.cancel = nil
		return cancel
	}()
	if cancel == nil {
		return
	}
	cancel()
	self.world.Await(self.Name+"'s registration ending", func() bool {
		listed, _ := self.world.List.Listed(self.SidecarId)
		return !listed && self.currentListener() == nil
	})
}

// The world (see the file header). Safe for concurrent use.
type MailCommunityWorld struct {
	t        testing.TB
	settings *MailCommunityWorldSettings
	notifier *mailCommunityNotifier

	Mail   *MailWorld
	Host   *sidecartest.FakeHost
	Faults *sidecartest.FaultQueue
	List   *MailCommunityList
	// D: the device that first enabled mail, whose island holds the mail repos, and whose identity is the world's
	// receiver.
	Receiver *MailCommunityDevice

	stateLock sync.Mutex
	devices   []*MailCommunityDevice
	published []*MailCommunityPublish
	// when each of the router's Finds that found no receiver ran, in order
	missTimes []time.Time
}

// The world: D's island store on the local backend, MailWorld's router, session and evs on it, and D. A nil settings
// takes the defaults.
func NewMailCommunityWorld(t testing.TB, settings *MailCommunityWorldSettings) *MailCommunityWorld {
	t.Helper()
	if settings == nil {
		settings = &MailCommunityWorldSettings{}
	}
	resolved := *settings
	if resolved.Community == nil {
		resolved.Community = sidecar.DefaultMailCommunitySettings()
	}
	if resolved.Receiver == nil {
		resolved.Receiver = sidecar.DefaultMailReceiverSettings()
	}
	mailSettings := DefaultMailWorldSettings()
	if resolved.Mail != nil {
		copied := *resolved.Mail
		mailSettings = &copied
	}
	world := &MailCommunityWorld{t: t, settings: &resolved, notifier: newMailCommunityNotifier()}
	world.List = newMailCommunityList(world.notifier)

	receiverSigner := sidecartest.NewFakeGkmSigner()
	if resolved.ReceiverId != (sidecar.Id{}) {
		receiverSigner.SidecarId = resolved.ReceiverId
	}
	mailSettings.Receiver = receiverSigner
	mailSettings.Front = world.find
	mailSettings.MatchBinding = world.matchBinding

	clock := resolved.Clock
	if clock == nil {
		clock = sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	}
	world.Faults = sidecartest.NewFaultQueue()
	world.Host = sidecartest.NewFakeHost(t.Context(), clock, world.Faults, nil, nil)
	// D's island store, on a disk before anything is written to it
	if err := world.Host.Blobs.UseLocal(nil); err != nil {
		t.Fatal(err)
	}
	if stores := mailIslandStores(world.Host, resolved.Redis); stores != nil {
		mailSettings.Stores = stores
	}
	world.Mail = NewMailWorld(t, world.Host, clock, mailSettings)
	world.Receiver = world.Device("D", receiverSigner.SidecarId, true)
	return world
}

// A device of the network named name with sidecarId, holding its own island, which holds the mail repos where
// holdsMail says, on the world's Community settings; not started.
func (self *MailCommunityWorld) Device(name string, sidecarId sidecar.Id, holdsMail bool) *MailCommunityDevice {
	self.t.Helper()
	return self.DeviceWith(name, sidecarId, holdsMail, self.settings.Community)
}

// A device as Device makes one, its receiver on community's settings, so a test can tell its waits from another
// receiver's by their times.
func (self *MailCommunityWorld) DeviceWith(name string, sidecarId sidecar.Id, holdsMail bool, community *sidecar.MailCommunitySettings) *MailCommunityDevice {
	self.t.Helper()
	keys, err := sidecar.NewMailReceiverTestKeys(self.Mail.Clock)
	if err != nil {
		self.t.Fatal(err)
	}
	holderId := sidecarId
	device := &MailCommunityDevice{
		world:     self,
		Name:      name,
		SidecarId: sidecarId,
		Keys:      keys,
		Store:     sidecartest.NewFakeStore().Root(),
		Community: community,
		storage:   &sidecar.SidecarStorageState{Mode: string(sidecar.StorageModeIsland), Holder: name, HolderId: &holderId, HolderThis: true},
		store:     &sidecar.MailCommunityStore{HoldsMail: holdsMail, Key: mailCommunityIslandKey(name)},
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.devices = append(self.devices, device)
	context.AfterFunc(self.Mail.ctx, func() {
		device.stateLock.Lock()
		defer device.stateLock.Unlock()
		if device.cancel != nil {
			device.cancel()
		}
	})
	return device
}

// The Community settings every receiver of the world runs on.
func (self *MailCommunityWorld) CommunitySettings() *sidecar.MailCommunitySettings {
	return self.settings.Community
}

// The settings every receiver of the world runs on.
func (self *MailCommunityWorld) ReceiverSettings() *sidecar.MailReceiverSettings {
	return self.settings.Receiver
}

// The device of sidecarId, nil for none.
func (self *MailCommunityWorld) device(sidecarId sidecar.Id) *MailCommunityDevice {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, device := range self.devices {
		if device.SidecarId == sidecarId {
			return device
		}
	}
	return nil
}

// Every TLSA post so far.
func (self *MailCommunityWorld) Published() []*MailCommunityPublish {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.published)
}

// The store's admission of a caller (see the file header's admit row): a principal of the network passes, as its
// binding is the world's to judge, and a sidecar of another network, which the store's config names nowhere, is
// refused.
func (self *MailCommunityWorld) matchBinding(principal *sidecar.Principal) evsservice.EvsAuthAnswer {
	if principal == nil || sidecar.Id(principal.NetworkId) != self.Mail.NetworkId {
		return evsservice.EvsAuthDenied
	}
	return evsservice.EvsAuthAllowed
}

// The router's Find (see the file header's find row).
func (self *MailCommunityWorld) find(world *MailWorld, request *mxedgeservice.MxEdgeDialRequest) (*sidecar.TlsFrontTestListener, error) {
	for _, entry := range self.List.Entries() {
		if !entry.Serving {
			continue
		}
		device := self.device(entry.SidecarId)
		if device == nil {
			continue
		}
		listener := device.currentListener()
		if listener == nil {
			continue
		}
		func() {
			device.stateLock.Lock()
			defer device.stateLock.Unlock()
			device.openCount += 1
		}()
		return listener.TlsFrontTestListener, nil
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.missTimes = append(self.missTimes, self.Mail.Clock.Now())
	}()
	self.notifier.notify()
	return nil, &sidecar.SocketCodeError{Err: sidecar.ErrSocketNoListener}
}

// How many of the router's Finds found no receiver so far.
func (self *MailCommunityWorld) missCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.missTimes)
}

// When the router's wake hold (§15.6) that began at the miss of index first finds a receiver again, its end being the
// last such time: a WakeHoldFindInterval past its latest miss, cut at WakeHoldTimeout past its first. held is false
// before that miss, and once the clock has reached the time and the router has not missed again.
func (self *MailCommunityWorld) holdFindTime(first int) (findTime time.Time, endTime time.Time, held bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.missTimes) <= first {
		return time.Time{}, time.Time{}, false
	}
	settings := mxedgeservice.DefaultMxEdgeSettings()
	endTime = self.missTimes[first].Add(settings.WakeHoldTimeout)
	findTime = self.missTimes[len(self.missTimes)-1].Add(settings.WakeHoldFindInterval)
	if endTime.Before(findTime) {
		findTime = endTime
	}
	return findTime, endTime, self.Mail.Clock.Now().Before(findTime)
}

// STARTTLS from a sender while no device serves: the router holds the handshake (see the file header's find row), and
// the clock moves through the hold from one find to the next, each finding no receiver, to its end, where the router
// closes the handshake. Returns the handshake's error, nil where it went through. Fails the test where the router did
// not hold it to the end.
func (self *MailCommunityWorld) StartTlsHeld(mta *sidecartest.ScriptedMta, config *tls.Config) error {
	self.t.Helper()
	first := self.missCount()
	quietAt := self.Mail.Clock.Now().Add(mxedgeservice.DefaultMxEdgeSettings().StartTlsQuietTimeout)
	done := make(chan error, 1)
	go func() {
		_, err := mta.StartTls(config)
		done <- err
	}()
	self.AdvanceTo(quietAt)
	for {
		// the miss first: the router's other waits may stand at the same time before it
		var findTime, endTime time.Time
		self.Await("the router's find with no device serving", func() bool {
			var held bool
			findTime, endTime, held = self.holdFindTime(first)
			return held
		})
		// the hold's own wait, which it sets only after the miss
		self.Mail.AwaitDeadlineAt(findTime)
		self.Mail.Clock.AdvanceTo(findTime)
		if findTime.Equal(endTime) {
			break
		}
	}
	select {
	case err := <-done:
		return err
	case <-time.After(self.Mail.settings.StepTimeout):
		self.t.Fatalf("the handshake outlived the router's wake hold; %s", self.snapshot())
		return nil
	}
}

// Waits until done answers true, rechecking it at each change of the world and each timer set on its clock: every step
// a receiver takes ends in one or the other. Fails the test past the step's real-time bound.
func (self *MailCommunityWorld) Await(what string, done func() bool) {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(self.Mail.ctx, self.Mail.settings.StepTimeout)
	defer cancel()
	for {
		changed := self.notifier.watch()
		_, timerAdded := self.Mail.Clock.WatchTimers()
		if done() {
			return
		}
		select {
		case <-changed:
		case <-timerAdded:
		case <-ctx.Done():
			self.t.Fatalf("%s never came; %s", what, self.snapshot())
		}
	}
}

// What a failed wait says of the world: each device's registration and status, and the clock's waits from now, naming
// no address or key (I-13).
func (self *MailCommunityWorld) snapshot() string {
	self.stateLock.Lock()
	devices := slices.Clone(self.devices)
	self.stateLock.Unlock()
	now := self.Mail.Clock.Now()
	parts := []string{}
	for _, device := range devices {
		listed, serving := self.List.Listed(device.SidecarId)
		status := device.Status()
		parts = append(parts, fmt.Sprintf("%s listed %t serving %t lists %d listening %t problem %q",
			device.Name, listed, serving, self.List.ListCount(device.SidecarId), status.Listening, status.Problem))
	}
	waits := []string{}
	for _, at := range self.Mail.Clock.PendingTimers() {
		waits = append(waits, "+"+at.Sub(now).String())
	}
	return strings.Join(parts, "; ") + "; waits " + strings.Join(waits, " ")
}

// Moves the world's clock to at once a timer is set there, so a step moves it only once the wait it means is armed.
func (self *MailCommunityWorld) AdvanceTo(at time.Time) {
	self.t.Helper()
	self.Mail.AwaitTimerAt(at)
	self.Mail.Clock.AdvanceTo(at)
}

// device's listen, from its start: registered, its key published, and serving once its TLSA is live, D's last list
// before it serves finding no other device there. Returns once the list shows it serving.
func (self *MailCommunityWorld) StartServing(device *MailCommunityDevice) {
	self.t.Helper()
	if err := device.Start(); err != nil {
		self.t.Fatalf("%s's listen: %v", device.Name, err)
	}
	self.AwaitServing(device)
}

// Moves the clock to device's key going live, and waits for the list to show it serving.
func (self *MailCommunityWorld) AwaitServing(device *MailCommunityDevice) {
	self.t.Helper()
	var publishedAt time.Time
	self.Await(device.Name+"'s key published", func() bool {
		for _, publish := range self.Published() {
			if publish.SidecarId == device.SidecarId && bytes.Equal(publish.SpkiSha256[:], device.Keys.SpkiSha256()) {
				publishedAt = publish.At
				return true
			}
		}
		return false
	})
	liveAt := publishedAt.Add(time.Duration(self.settings.Receiver.TlsaLiveTtlCount) * self.settings.Receiver.TlsaTtl)
	if self.Mail.Clock.Now().Before(liveAt) {
		self.AdvanceTo(liveAt)
	}
	self.Await(device.Name+" serving", func() bool {
		_, serving := self.List.Listed(device.SidecarId)
		return serving && device.Status().Serving
	})
}

// Cuts the power to D's island store's disk: everything no sync covered is gone, and every process on it dies; then
// the store opens again from its directory alone, as the holder's restart does.
func (self *MailCommunityWorld) PowerLoss() {
	self.t.Helper()
	self.Host.Blobs.Disk().PowerLoss()
	if err := self.Host.Blobs.ReopenLocal(self.Mail.ctx); err != nil {
		self.t.Fatal(err)
	}
}

// What the mailbox holds as its owner's device reads it: every deposit standing, from a client of its own.
func (self *MailCommunityWorld) Deposits() []*MailWorldDeposit {
	self.t.Helper()
	owner := self.Mail.Device(self.Mail.Owner, false, sidecartest.NewFakeStore().Root(), nil)
	deposits, err := self.Mail.StandingDeposits(owner)
	if err != nil {
		self.t.Fatalf("the mailbox's deposits: %v", err)
	}
	return deposits
}

// An evs client of a sidecar of another network, which holds a deposit token for the mailbox as its own network's
// exchange would mint one and N's config as if it had read it: what asks to deposit into N's store from outside N.
func (self *MailCommunityWorld) OtherNetworkDepositor(signer *sidecartest.FakeGkmSigner) *sidecar.EvsClient {
	self.t.Helper()
	world := self.Mail
	otherNetworkId := sidecar.NewId()
	// past the fake host's per-network gate, Pro's hosted gate's stand-in, to the store's admission
	world.Host.Gates.AddServiceNetworks(sidecar.ServiceGateEvs, connect.Id(otherNetworkId))
	identity := &sidecar.SidecarIdentity{
		NetworkId: otherNetworkId, SidecarId: signer.SidecarId, ClientId: sidecar.NewId(), Generation: 1, IdentityPublicKey: signer.PublicKey(),
	}
	gkmClient := world.Gkm.Client(signer.SidecarId, signer.Sign)
	gkmClient.AuthAdvanced(world.view())
	client, err := sidecar.NewEvsClient(&sidecar.EvsClientArgs{
		NetworkId: otherNetworkId,
		EvsUrl:    "https://evs.example",
		Transport: world,
		ServiceToken: func(ctx context.Context, resource string, scopes []string) (string, error) {
			connectSidecarId := connect.Id(signer.SidecarId)
			return world.Host.Authenticator.Issue(&sidecar.Principal{
				NetworkId: connect.Id(otherNetworkId), ClientId: connect.Id(identity.ClientId), SidecarId: &connectSidecarId,
				Audience: evsservice.EvsAudience, Scopes: []string{"repo:" + world.RepoId.String() + ":deposit"},
				IssuedAt: world.Clock.Now(), ExpiresAt: world.Clock.Now().Add(15 * time.Minute),
			}), nil
		},
		Sign:     sidecar.EvsSignFunction(signer.Sign),
		Identity: func() *sidecar.SidecarIdentity { return identity },
		Gkm:      gkmClient,
		Store:    sidecartest.NewFakeStore().Root(),
		Config:   func() sidecar.GkmAuthView { return world.view() },
		Clock:    world.Clock,
		Log:      sidecar.NewNoopLogger(),
		Settings: sidecar.DefaultEvsSettings(),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(client.Close)
	return client
}
