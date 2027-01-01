//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// FS-129's client half (storage_current_remote.go; D-ARCH-5, D-EVS-74, D-EVS-76, D-SDK-37): a device whose network
// store another device holds reads, pushes and subscribes over evs/store with no token, hears the holder's hints in
// its push feed, and refuses a lying holder exactly as it refuses a lying hosted evs: a forged or stale head, a head
// below a pin, a tampered segment, a forged entry and a forged statement. A holder it cannot dial answers
// EVS_HOLDER_OFFLINE in the evs, gkm and log clients alike, naming the holder and since when, and comes back at the
// link's redial or the person's retry on a fake clock.
//
// The holder here is the evs tests' stand-in behind net.Pipe streams that open with the StoreOpen header, as
// DialStoreHolder leaves a stream: the socket's own dial, its Hello and its listing checks are storage_dial_test.go's
// and the socket world's. Synthetic values only.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The holder of a network store as a device's dial meets it: a kind 1 stream is served handler over HTTP/1.1 and a
// kind 2 stream the router's hints for the one device, each over net.Pipe behind its StoreOpen header. It records
// what each request showed it, and goes away and comes back as a test says.
type storageCurrentRemoteTestHolder struct {
	t        testing.TB
	holderId Id
	genesis  []byte
	handler  http.Handler
	listener *storageStreamListener
	server   *http.Server
	router   *StorageHintRouter
	// the device as the holder's classifier would hand it to the router
	peer *StoragePeer
	// each dial as it ends, each hints stream as it opens and as it ends, and each request's route once it was served
	dials       chan protocol.StoreOpenKind
	hintsOpened chan struct{}
	hintsClosed chan struct{}
	served      chan string

	stateLock sync.Mutex
	away      bool
	// a dial's error other than no listener, nil for none
	failure error
	// the holder takes requests and answers none, telling each here, and its streams end as a silent peer's do; nil while
	// it answers
	silent chan string
	// its streams end as a silent peer's do though it answers (restartUnsaid)
	unsaid bool
	// the holder each remote store's dial is checked against
	checked []*StorageHolder
	headers []http.Header
	routes  []string
	hosts   []string
	// the holder's end of each stream it accepted
	conns []net.Conn
}

// Opens the test holder's HTTP listener and hint router.
func newStorageCurrentRemoteTestHolder(t testing.TB, handler http.Handler) *storageCurrentRemoteTestHolder {
	t.Helper()
	settings := DefaultStorageHintRouterSettings()
	// each hint at once: no batch to wait out
	settings.CoalesceInterval = 0
	holder := &storageCurrentRemoteTestHolder{
		t:           t,
		holderId:    evsTestId("store indexer"),
		genesis:     storageCurrentTestGenesis("network store"),
		handler:     handler,
		listener:    newStorageStreamListener(),
		router:      NewStorageHintRouter(nil, settings),
		peer:        &StoragePeer{NetworkId: testNetworkId, ClientId: NewId(), SidecarId: NewId(), Class: StoragePeerAdmitted},
		dials:       make(chan protocol.StoreOpenKind, 1024),
		hintsOpened: make(chan struct{}, 64),
		hintsClosed: make(chan struct{}, 64),
		served:      make(chan string, 1024),
	}
	holder.server = &http.Server{Handler: holder}
	go holder.server.Serve(holder.listener)
	t.Cleanup(func() {
		holder.goAway()
		holder.listener.Close()
		holder.server.Close()
	})
	return holder
}

// Records what the request showed the holder, then serves it.
func (self *storageCurrentRemoteTestHolder) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	route := request.Method + " " + request.URL.Path
	self.stateLock.Lock()
	self.headers = append(self.headers, request.Header.Clone())
	self.routes = append(self.routes, route)
	self.hosts = append(self.hosts, request.Host)
	silent := self.silent
	self.stateLock.Unlock()
	if silent != nil {
		silent <- route
		<-request.Context().Done()
		return
	}
	self.handler.ServeHTTP(writer, request)
	select {
	case self.served <- route:
	default:
	}
}

// The remote store's dial seam: the holder the device checks its dials against, and this holder's dial.
func (self *storageCurrentRemoteTestHolder) remoteDial(checked *StorageHolder) StorageHolderDial {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.checked = append(self.checked, checked)
	return self.dial
}

// Opens a local pipe and serves HTTP or hints after verifying the opening frame.
func (self *storageCurrentRemoteTestHolder) dial(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
	defer func() {
		select {
		case self.dials <- kind:
		default:
		}
	}()
	dialerEnd, holderEnd := net.Pipe()
	// under one lock, so a holder that goes away ends each stream it took
	if err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		switch {
		case self.away:
			return &net.OpError{Op: "dial", Net: "ur", Err: &SocketCodeError{Err: ErrSocketNoListener}}
		case self.failure != nil:
			return self.failure
		}
		self.conns = append(self.conns, holderEnd)
		return nil
	}(); err != nil {
		return nil, err
	}
	go func() {
		read, err := ReadStoreOpen(holderEnd)
		if err != nil || read != kind {
			holderEnd.Close()
			return
		}
		if kind == protocol.StoreOpenKind_STORE_OPEN_HTTP {
			if err := self.listener.handoff(holderEnd); err != nil {
				holderEnd.Close()
			}
			return
		}
		self.serveHints(holderEnd)
	}()
	if err := WriteStoreOpenHeader(dialerEnd, kind); err != nil {
		dialerEnd.Close()
		return nil, err
	}
	return &storageCurrentRemoteTestConn{Conn: dialerEnd, holder: self}, nil
}

// The dialer's end of a stream, which a silent holder leaves to the keepalive to end.
type storageCurrentRemoteTestConn struct {
	net.Conn
	holder *storageCurrentRemoteTestHolder
}

// See net.Conn.
func (self *storageCurrentRemoteTestConn) Read(b []byte) (int, error) {
	count, err := self.Conn.Read(b)
	self.holder.stateLock.Lock()
	defer self.holder.stateLock.Unlock()
	if err != nil && (self.holder.silent != nil || self.holder.unsaid) {
		err = &net.OpError{Op: "read", Net: "ur", Err: &SocketCodeError{Err: ErrSocketReset, ResetCode: protocol.StreamResetCode_RST_PEER_TIMEOUT}}
	}
	return count, err
}

// Sets whether the holder falls silent, and answers where it tells of each request it takes meanwhile.
func (self *storageCurrentRemoteTestHolder) fallSilent(silent bool) <-chan string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.silent = nil
	if silent {
		self.silent = make(chan string, 64)
	}
	return self.silent
}

// One kind 2 stream, as StorageService.serveHints frames it, until either end closes.
func (self *storageCurrentRemoteTestHolder) serveHints(conn net.Conn) {
	defer conn.Close()
	stream, err := self.router.OpenStream(self.peer)
	if err != nil {
		return
	}
	defer func() {
		stream.Close()
		self.hintsClosed <- struct{}{}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// the dialer writes nothing more: a read returns only once it closed
	go func() {
		var discard [1]byte
		_, _ = conn.Read(discard[:])
		cancel()
	}()
	self.hintsOpened <- struct{}{}
	for {
		frame, err := stream.Next(ctx)
		if err != nil {
			return
		}
		var message proto.Message = frame.Hint
		if frame.Reset != nil {
			message = frame.Reset
		}
		if err := writeStorageHintFrame(conn, message); err != nil {
			return
		}
	}
}

// Goes away: every stream it serves ends, and each dial finds no listener.
func (self *storageCurrentRemoteTestHolder) goAway() {
	self.stateLock.Lock()
	self.away = true
	self.stateLock.Unlock()
	self.restart()
}

// Restarts at once: every stream it serves ends, and the next dial finds it again.
func (self *storageCurrentRemoteTestHolder) restart() {
	self.stateLock.Lock()
	conns := self.conns
	self.conns = nil
	self.stateLock.Unlock()
	for _, conn := range conns {
		conn.Close()
	}
}

// Restarts and answers again, while nothing but the keepalive tells the dialer that its streams ended.
func (self *storageCurrentRemoteTestHolder) restartUnsaid() {
	self.stateLock.Lock()
	self.silent, self.unsaid = nil, true
	self.stateLock.Unlock()
	self.restart()
}

// Drops the routes served so far.
func (self *storageCurrentRemoteTestHolder) drainServed() {
	for {
		select {
		case <-self.served:
		default:
			return
		}
	}
}

// Fires the subscriber's round timers on clock until the holder served route: a lease the rounds owe waits on its
// timer, which nothing else fires here.
func (self *storageCurrentRemoteTestHolder) awaitServed(t *testing.T, clock *evsSubscribeLoopClock, route string) {
	t.Helper()
	deadline := time.After(testSocketAwaitTimeout)
	for {
		select {
		case served := <-self.served:
			if served == route {
				return
			}
		case clock.fire <- clock.Now():
		case <-deadline:
			t.Fatalf("the holder never served %s", route)
		}
	}
}

// Allows new streams after the holder went away.
func (self *storageCurrentRemoteTestHolder) comeBack() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.away = false
}

// Fails each dial with failure, nil for none.
func (self *storageCurrentRemoteTestHolder) fail(failure error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.failure = failure
}

// What the holder was shown: each request's route, and every Authorization, Cookie, DPoP or proxy credential.
func (self *storageCurrentRemoteTestHolder) seen() (routes []string, credentials []string, hosts []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, header := range self.headers {
		for _, name := range []string{"Authorization", "Cookie", "Proxy-Authorization", "DPoP"} {
			credentials = append(credentials, header.Values(name)...)
		}
	}
	return slices.Clone(self.routes), credentials, slices.Clone(self.hosts)
}

// Whether the holder was shown a request of method whose path holds part.
func (self *storageCurrentRemoteTestHolder) sawRoute(method string, part string) bool {
	routes, _, _ := self.seen()
	return slices.ContainsFunc(routes, func(route string) bool {
		return strings.HasPrefix(route, method+" ") && strings.Contains(route, part)
	})
}

// Drains the dials counted so far.
func (self *storageCurrentRemoteTestHolder) dialCount() int {
	count := 0
	for {
		select {
		case <-self.dials:
			count += 1
		default:
			return count
		}
	}
}

// A Community device that joined the network store holder serves, on clock where one is given: its clients' store is
// the holder's over evs/store.
func newStorageCurrentRemoteTestDevice(t *testing.T, holder *storageCurrentRemoteTestHolder, clock Clock) *Sidecar {
	t.Helper()
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, holder.peer.SidecarId)
	if clock != nil {
		sidecar.clock = clock
	}
	sidecar.setStorageRemoteDial(holder.remoteDial)
	storageCurrentTestCloseRemotes(t, sidecar)
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	// its island first, as before the designation
	if ref := sidecar.RefreshCurrentStore(); ref.Mode != StorageModeIsland {
		t.Fatalf("before the designation: %+v", ref)
	}
	storageCurrentTestDesignate(sidecar, holder.holderId, "desk")
	ref, err := sidecar.CompleteStoreJoin(holder.genesis)
	if err != nil || !storageCurrentTestIs(ref, StorageModeNetwork, &holder.holderId) {
		t.Fatalf("the join: %+v, %v", ref, err)
	}
	return sidecar
}

// Points test's client at the store device's clients use, which must be the network store.
func storageCurrentRemoteTestUse(t *testing.T, test *evsTestClient, device *Sidecar) *StorageStoreHandle {
	t.Helper()
	handle := device.CurrentStore()
	if handle.Err() != nil || handle.Ref().Mode != StorageModeNetwork {
		t.Fatalf("the store in use: %+v, %v", handle.Ref(), handle.Err())
	}
	if err := test.client.SetStoreEndpoint(handle.Evs()); err != nil {
		t.Fatal(err)
	}
	return handle
}

// An authority that names its config's devices and answers nothing else.
type storageHolderNameTestAuthority struct {
	SidecarAuthority
	names map[Id]string
}

// See SidecarClientNameAuthority.
func (self *storageHolderNameTestAuthority) ClientNames() map[Id]string {
	return self.names
}

// The list of pairings names a paired device as this device's own config does, and none it does not name.
func TestIslandPairingNamesThePeerFromTheConfig(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId, nasId, otherId := NewId(), NewId(), NewId()
	device := newTestStorageSidecar(t, instance, thisId)
	device.setIdentity(nil, &SidecarIdentity{SidecarId: thisId, NetworkId: testNetworkId})
	defer device.closeIslandPairings()
	device.authorities.authority = &storageHolderNameTestAuthority{names: map[Id]string{nasId: "nas"}}
	for peerId, want := range map[Id]string{nasId: "nas", otherId: ""} {
		listed := &IslandPairing{PairingId: peerId, PeerId: peerId, State: IslandPairingPaired}
		device.islandPairings().describe(t.Context(), listed)
		if listed.DeviceName != want {
			t.Errorf("the paired device is named %q, want %q", listed.DeviceName, want)
		}
	}
}

// The mode names a store's holder by its id alone. What a person reads has the name the config gives that device: the
// storage status and the answer of a holder that is away, which the changes that wait are told by.
func TestStorageStatusNamesTheHolderFromTheConfig(t *testing.T) {
	holder := newStorageCurrentRemoteTestHolder(t, http.NotFoundHandler())
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	thisId := device.currentIdentity().SidecarId
	device.setStorageHolderSource(func() (*Id, string, bool) { return &holder.holderId, "", true })
	if state := device.StorageStatus(); state.Holder != "" || state.HolderId == nil || *state.HolderId != holder.holderId {
		t.Fatalf("before the config's head is held: %+v", state)
	}
	device.authorities.authority = &storageHolderNameTestAuthority{names: map[Id]string{holder.holderId: "nas", thisId: "phone"}}
	if state := device.StorageStatus(); state.Holder != "nas" || state.HolderThis {
		t.Fatalf("the network store's holder: %+v", state)
	}
	if handle := device.CurrentStore(); handle.Err() != nil {
		t.Fatal(handle.Err())
	}
	store := device.storageRemoteInUse()
	if store == nil {
		t.Fatal("the store in use is not dialed")
	}
	if offline := store.noteFailed(ErrStorageHolderOffline); offline.Holder != "nas" || offline.HolderId != holder.holderId {
		t.Fatalf("a holder that is away: %+v", offline)
	}
	device.setStorageHolderSource(func() (*Id, string, bool) { return nil, "", false })
	if state := device.StorageStatus(); state.Mode != string(StorageModeIsland) || state.Holder != "phone" || !state.HolderThis {
		t.Fatalf("this device's island: %+v", state)
	}
}

// A device that starts while its store's holder is away holds no config head, which it reads through the holder. It
// still names the holder as the config last did, in the status and in the answer of the holder that is away, the store
// it uses being the same one as before the name was learned. A new name takes the old one's place, and another holder
// has none until the config names it.
func TestStorageHolderKeepsItsNameAcrossAStartWithoutIt(t *testing.T) {
	holder := newStorageCurrentRemoteTestHolder(t, http.NotFoundHandler())
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	thisId := device.currentIdentity().SidecarId
	holderId := holder.holderId
	device.setStorageHolderSource(func() (*Id, string, bool) { return &holderId, "", true })
	before := device.RefreshCurrentStore()
	for _, name := range []string{"desk", "nas"} {
		device.authorities.authority = &storageHolderNameTestAuthority{names: map[Id]string{holderId: name, thisId: "phone"}}
		if state := device.StorageStatus(); state.Holder != name {
			t.Fatalf("the config names the holder %q, and the status %+v", name, state)
		}
	}
	// the limits' next answer names the holder by its id alone
	device.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	device.authorities.authority = nil

	again := newTestStorageSidecar(t, device.instance, thisId)
	storageCurrentTestCloseRemotes(t, again)
	if state := again.StorageStatus(); state.Holder != "nas" || state.HolderId == nil || *state.HolderId != holderId {
		t.Fatalf("started again with the holder away: %+v", state)
	}
	if record, err := again.storageStateRecord(); err != nil || record.LastHolder != "" {
		t.Fatalf("the name went into the store's ref: %+v, %v", record, err)
	}
	if ref := device.RefreshCurrentStore(); !ref.Equal(before) {
		t.Fatalf("a name learned changed the store in use from %+v to %+v", before, ref)
	}
	store := device.storageRemoteInUse()
	if store == nil {
		t.Fatal("the store in use is not dialed")
	}
	if offline := store.noteFailed(ErrStorageHolderOffline); offline.Holder != "nas" {
		t.Fatalf("a holder that is away, with no config head held: %+v", offline)
	}
	if name := device.storageHolderName(NewId()); name != "" {
		t.Fatalf("another holder has the last one's name %q", name)
	}
}

// A config follow that failed while the store's holder was away waits out a retry that doubles up to an hour, and what the
// device writes waits for the state it verifies. The holder's first answer after a failure asks for the follow at once.
// An answer after another, or the first one ever, asks for none.
func TestStorageHolderAnsweringAgainFollowsTheConfig(t *testing.T) {
	holder := newStorageCurrentRemoteTestHolder(t, http.NotFoundHandler())
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	if handle := device.RefreshCurrentStore(); handle.Mode != StorageModeNetwork {
		t.Fatalf("the store in use: %+v", handle)
	}
	store := device.storageRemoteInUse()
	if store == nil {
		t.Fatal("the store in use is not dialed")
	}
	client := &ConfigClient{wake: make(chan struct{}, 1)}
	device.configFollower.Store(&SidecarConfigFollower{
		sidecar: device, client: client, state: NewMonitorValue(SidecarConfigFollowerCatchingUp),
	})
	for _, step := range []struct {
		name  string
		fails bool
		asks  int
	}{
		{name: "the first answer"},
		{name: "one after a failure", fails: true, asks: 1},
		{name: "the next one"},
		{name: "one after another failure", fails: true, asks: 1},
	} {
		if step.fails {
			store.noteFailed(ErrStorageHolderOffline)
		}
		store.noteAnswered()
		if asks := len(client.wake); asks != step.asks {
			t.Errorf("%s asked for %d follows, want %d", step.name, asks, step.asks)
		}
		for len(client.wake) > 0 {
			<-client.wake
		}
	}
}

// A move that waits for the device that holds the store looks again as that device answers, and one that waits for nothing of
// the kind is left alone.
func TestStorageHolderAnsweringAgainWakesTheMoveThatWaitsForIt(t *testing.T) {
	holder := newStorageCurrentRemoteTestHolder(t, http.NotFoundHandler())
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	if handle := device.RefreshCurrentStore(); handle.Mode != StorageModeNetwork {
		t.Fatalf("the store in use: %+v", handle)
	}
	store := device.storageRemoteInUse()
	if store == nil {
		t.Fatal("the store in use is not dialed")
	}
	moves := device.StorageMoves()
	job := &storageMoveJob{migrationId: NewId(), ctx: t.Context(), cancel: func() {}, done: make(chan struct{}), wake: make(chan struct{}, 1)}
	moves.stateLock.Lock()
	moves.job = job
	moves.stateLock.Unlock()
	for _, wait := range []StorageMoveWait{StorageMoveWaitDevice, StorageMoveWaitConnection, StorageMoveWaitServer} {
		moves.stateLock.Lock()
		job.view.WaitsFor = wait
		moves.stateLock.Unlock()
		store.noteFailed(ErrStorageHolderOffline)
		store.noteAnswered()
		select {
		case <-job.wake:
		case <-time.After(testSocketAwaitTimeout):
			t.Fatalf("a move that waits for %q hears nothing of the holder's answer", wait)
		}
	}
	for _, wait := range []StorageMoveWait{StorageMoveWaitNone, StorageMoveWaitPayment, StorageMoveWaitRoom} {
		moves.stateLock.Lock()
		job.view.WaitsFor = wait
		moves.stateLock.Unlock()
		moves.holderAnswers()
		if len(job.wake) != 0 {
			t.Fatalf("a move that waits for %q was woken", wait)
		}
	}
}

// A typed refusal through either facade can move the selection only where the tier permits it.
func TestStorageCurrentRemoteFacadesFollowMovedFromTheActiveStore(t *testing.T) {
	evsMoved, err := proto.Marshal(&protocol.EvsRefusalReply{
		Code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVED, MovedTo: protocol.EvsStoreMode_EVS_STORE_HOSTED,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		log     bool
		paid    bool
		move    bool
		restart bool
		want    StorageMode
	}{
		{name: "evs", paid: true, want: StorageModeHosted},
		{name: "log", log: true, paid: true, want: StorageModeHosted},
		{name: "tier still community", want: StorageModeNetwork},
		{name: "open move", log: true, paid: true, move: true, want: StorageModeNetwork},
		{name: "open move after restart", log: true, paid: true, move: true, restart: true, want: StorageModeNetwork},
	} {
		func(t *testing.T) {
			body := evsMoved
			if test.log {
				body = []byte("{\"code\":\"local_store_moved\"}")
			}
			answer := &storageCurrentTestAnswer{status: http.StatusConflict, body: body}
			holder := newStorageCurrentRemoteTestHolder(t, answer)
			device := newStorageCurrentRemoteTestDevice(t, holder, nil)
			device.sidecarApi = newTestSidecarApi(t, answerWith(http.StatusOK, "{}"))
			if test.paid {
				device.setStorageLimits(&QuotaLimits{Tier: "pro"})
			}
			if test.move {
				if err := device.BeginStoreMoveDurably(); err != nil {
					t.Fatal(err)
				}
			}
			if test.restart {
				restarted := newTestStorageSidecar(t, device.instance, holder.peer.SidecarId)
				restarted.sidecarApi = device.sidecarApi
				restarted.setStorageRemoteDial(holder.remoteDial)
				storageCurrentTestCloseRemotes(t, restarted)
				device = restarted
			}
			var callErr error
			if test.log {
				log, err := device.storeLogClient()
				if err != nil {
					t.Fatal(err)
				}
				_, callErr = log.ReadConfigProjection(t.Context(), 0)
			} else {
				fixture := newEvsTestClient(t, answer, newEvsTestStore(t))
				args, err := device.EvsClientArgs(fixture.client.args.Gkm, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				client, err := NewEvsClient(args)
				if err != nil {
					t.Fatal(err)
				}
				callErr = client.http.callMessage(t.Context(), storeHandleTestReadCall(), nil)
			}
			if _, moved := StorageMoveClaimOf(callErr); !moved {
				t.Fatalf("the caller lost the typed refusal: %v", callErr)
			}
			if _, inUse := device.StorageStoreRefs(); inUse.Mode != test.want {
				t.Fatalf("InUse after MOVED: %+v, want %s", inUse, test.want)
			}
		}(t)
	}
}

// A person's act while the network's log has just gone up to our servers and this device hasn't heard of it: the store at
// home refuses the statement as moved, and the same bytes land at our servers at once, so nobody is told that what they
// did waits. Where the device knows of no other store, or our servers don't have the log yet, the statement stays pending,
// also where the device heard of the move before and asks our servers first.
func TestStorageCurrentRemoteAStatementGoesWhereItsLogWent(t *testing.T) {
	const route = "/network/config/delta"
	landed, err := json.Marshal(&sidecarConfigPinReply{N: 101, Chain: bytes.Repeat([]byte{1}, sha256.Size)})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		// the device follows its network's log, by which it takes the store's word for the log alone
		follows bool
		// the device heard before that the log went up
		up bool
		// what our servers' log answers, nil for the statement's entry
		hosted *storageCurrentTestAnswer
		// what the store at home answers, nil for its log having moved
		home *storageCurrentTestAnswer
		// the statements our servers are sent, and whether the act lands
		posts int
		lands bool
	}{
		{name: "the log is at our servers", follows: true, posts: 1, lands: true},
		{name: "our servers don't have it yet", follows: true, posts: 1,
			hosted: &storageCurrentTestAnswer{status: http.StatusConflict, body: []byte(`{"code":"local_store"}`)}},
		{name: "no other store is known"},
		{name: "our servers, asked first, don't have the whole of it yet", follows: true, up: true, posts: 1,
			hosted: &storageCurrentTestAnswer{status: http.StatusConflict, body: []byte(`{"code":"local_store"}`)}},
		{name: "the log is at home again", follows: true, up: true, posts: 1, lands: true,
			hosted: &storageCurrentTestAnswer{status: http.StatusConflict, body: []byte(`{"code":"local_store"}`)},
			home:   &storageCurrentTestAnswer{status: http.StatusOK, body: landed}},
	} {
		t.Log(test.name)
		home := test.home
		if home == nil {
			home = &storageCurrentTestAnswer{status: http.StatusConflict, body: []byte(`{"code":"local_store_moved"}`)}
		}
		holder := newStorageCurrentRemoteTestHolder(t, home)
		device, instance, _ := newIdentityTestSidecar(t)
		device.instance, device.clock = instance, newIdentityTestClock()
		api := &testDeltaApi{}
		hosted, err := newSidecarApi(device.settings, api, device.clock.Now)
		if err != nil {
			t.Fatal(err)
		}
		hosted.SetByJwt("a-synthetic-client-token-for-a-log-that-moves")
		device.sidecarApi = hosted
		t.Cleanup(device.InstallAuthority(newTestActAuthority()))
		device.setStorageRemoteDial(holder.remoteDial)
		storageCurrentTestCloseRemotes(t, device)
		device.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
		device.RefreshCurrentStore()
		storageCurrentTestDesignate(device, holder.holderId, "nas")
		if ref, err := device.CompleteStoreJoin(holder.genesis); err != nil || !storageCurrentTestIs(ref, StorageModeNetwork, &holder.holderId) {
			t.Fatalf("the join: %+v, %v", ref, err)
		}
		if test.follows {
			device.configFollower.Store(&SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerStanding)})
		}
		device.hostedRepos().setLog(test.up)
		refusedPosts := atomic.Int64{}
		if test.hosted != nil {
			device.sidecarApi = newTestSidecarApi(t, &evsTestTransport{handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.URL.Path == route {
					refusedPosts.Add(1)
				}
				test.hosted.ServeHTTP(writer, request)
			})})
		}
		act, err := device.newAct(SidecarActConfirmed)
		if err != nil {
			t.Fatal(err)
		}
		subjectId := testConfigId("the subject of an act while the log moves")
		if err := act.Add(bridge.SignedType_SIGNED_OWNER_CONFIRM, &protocol.OwnerConfirm{SidecarId: subjectId.Bytes()}); err != nil {
			t.Fatal(err)
		}
		pins, err := act.Run(t.Context(), nil)
		posts := api.postsSoFar()
		if !holder.sawRoute(http.MethodPost, route) {
			t.Error("the store at home was never asked")
		}
		if sent := len(posts) + int(refusedPosts.Load()); sent != test.posts {
			t.Errorf("our servers were sent %d statements, not %d: %v", sent, test.posts, err)
		}
		pendings, pendingErr := device.pendingStatements()
		if pendingErr != nil {
			t.Fatal(pendingErr)
		}
		if test.lands {
			if err != nil || len(pins) != 1 || len(pendings) != 0 {
				t.Fatalf("the act didn't land: %d entries, %d pending, %v", len(pins), len(pendings), err)
			}
			if test.hosted == nil && !bytes.Equal(posts[0], act.Signed()[0]) {
				t.Fatal("our servers were sent other bytes than the device signed")
			}
		} else if _, moved := StorageMoveClaimOf(err); moved == test.up || !errors.Is(err, ErrSidecarActPending) || len(pendings) != 1 {
			t.Fatalf("a statement that no log took: %d pending, %v", len(pendings), err)
		}
		if _, inUse := device.StorageStoreRefs(); !storageCurrentTestIs(inUse, StorageModeNetwork, &holder.holderId) {
			t.Fatalf("one statement's answer moved the store in use: %+v", inUse)
		}
	}
}

// A configuration saved while the network's log has just gone up to our servers and this device hasn't heard of it: the
// store at home refuses the base as moved, and the same base lands at our servers at once, so nobody reads that it wasn't
// saved. A base that no log took comes back with the first store's answer.
func TestStorageCurrentRemoteABaseGoesWhereItsLogWent(t *testing.T) {
	const route = "/network/config/projection"
	landed, err := json.Marshal(&sidecarConfigPinReply{N: 101, Chain: bytes.Repeat([]byte{1}, sha256.Size)})
	if err != nil {
		t.Fatal(err)
	}
	here := &storageCurrentTestAnswer{status: http.StatusOK, body: landed}
	wentUp := &storageCurrentTestAnswer{status: http.StatusConflict, body: []byte(`{"code":"local_store_moved"}`)}
	notHere := &storageCurrentTestAnswer{status: http.StatusConflict, body: []byte(`{"code":"local_store"}`)}
	for _, test := range []struct {
		name string
		// the device heard before that the log went up
		up     bool
		home   *storageCurrentTestAnswer
		hosted *storageCurrentTestAnswer
		lands  bool
	}{
		{name: "the log is at our servers", home: wentUp, hosted: here, lands: true},
		{name: "our servers don't have it yet", home: wentUp, hosted: notHere},
		{name: "our servers, asked first, don't have the whole of it yet", up: true, home: wentUp, hosted: notHere},
		{name: "the log is at home again", up: true, home: here, hosted: notHere, lands: true},
	} {
		t.Log(test.name)
		holder := newStorageCurrentRemoteTestHolder(t, test.home)
		device := newStorageCurrentRemoteTestDevice(t, holder, nil)
		device.configFollower.Store(&SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerStanding)})
		device.hostedRepos().setLog(test.up)
		bases := make(chan []byte, 4)
		device.sidecarApi = newTestSidecarApi(t, &evsTestTransport{handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if request.Method == http.MethodPost && request.URL.Path == route {
				body, err := io.ReadAll(request.Body)
				if err != nil {
					t.Error(err)
				}
				bases <- body
			}
			test.hosted.ServeHTTP(writer, request)
		})})
		source := device.CurrentStore().Ref()
		projection := &sidecarConfigFollowerProjection{
			follower: &SidecarConfigFollower{sidecar: device}, source: source, genesisChain: [sha256.Size]byte(source.GenesisSha256),
		}
		pin, err := projection.PublishConfigBase(t.Context(), &ConfigBasePublish{SignedHeader: []byte("signed"), Rows: []byte("rows")})
		if !holder.sawRoute(http.MethodPost, route) || len(bases) != 1 {
			t.Errorf("the base was sent home %t and to our servers %d times", holder.sawRoute(http.MethodPost, route), len(bases))
		}
		if test.lands {
			if err != nil || pin.GetVersion() != 101 {
				t.Fatalf("the base didn't land: %v, %v", pin, err)
			}
		} else if _, moved := StorageMoveClaimOf(err); err == nil || moved == test.up {
			t.Fatalf("a base that no log took answers %v, %v", pin, err)
		}
		if _, inUse := device.StorageStoreRefs(); !storageCurrentTestIs(inUse, StorageModeNetwork, &holder.holderId) {
			t.Fatalf("one base's answer moved the store in use: %+v", inUse)
		}
	}
}

// A delayed response from the previous handle leaves the current selection in place.
func TestStorageCurrentRemoteIgnoresAMovedResponseFromAnEarlierSelection(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	answer := http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path == sessionStoreStatusRoute {
			// the device asks a holder that answers for its status beside the log
			http.NotFound(w, request)
			return
		}
		close(entered)
		select {
		case <-release:
		case <-request.Context().Done():
			return
		}
		w.WriteHeader(http.StatusConflict)
		w.Write([]byte("{\"code\":\"local_store_moved\"}"))
	})
	holder := newStorageCurrentRemoteTestHolder(t, answer)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	source := device.CurrentStore()
	log, err := source.LogClient()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), testSocketAwaitTimeout)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := log.ReadConfigProjection(ctx, 0)
		result <- err
	}()
	select {
	case <-entered:
	case err := <-result:
		t.Fatalf("the source did not receive its request: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	storageCurrentTestDesignate(device, holder.holderId, "new name")
	active := device.RefreshCurrentStore()
	if active.Name != "new name" {
		t.Fatalf("the new selection was not made: %+v", active)
	}
	if ref, err := device.setCurrentStoreGenesis(storageCurrentTestGenesis("an earlier read"), source, false); !errors.Is(err, ErrStorageMoveUnnamed) || !ref.Equal(active) {
		t.Fatalf("an earlier read changed the new selection: %+v, %v", ref, err)
	}
	device.setStorageLimits(&QuotaLimits{Tier: "pro"})
	unblock()
	select {
	case err := <-result:
		if _, moved := StorageMoveClaimOf(err); !moved {
			t.Fatalf("the caller lost the typed refusal: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, inUse := device.StorageStoreRefs(); !inUse.Equal(active) {
		t.Fatalf("an earlier selection's response changed InUse: %+v", inUse)
	}
}

// The standing follower follows a replacement holder only under its existing signed Genesis.
func TestStorageCurrentRemoteFollowerRebindsOnlyToItsAnchoredLog(t *testing.T) {
	signedGenesis := []byte("synthetic signed Genesis")
	genesis := bridge.GenesisChain(signedGenesis)
	body, err := json.Marshal(&sidecarConfigProjectionReply{Genesis: signedGenesis})
	if err != nil {
		t.Fatal(err)
	}
	answer := &storageCurrentTestAnswer{status: http.StatusOK, body: body}
	first := newStorageCurrentRemoteTestHolder(t, answer)
	first.genesis = genesis[:]
	continuation := newStorageCurrentRemoteTestHolder(t, answer)
	continuation.holderId = evsTestId("continuing indexer")
	continuation.genesis = genesis[:]
	other := newStorageCurrentRemoteTestHolder(t, answer)
	other.holderId = evsTestId("different indexer")
	device := newStorageCurrentRemoteTestDevice(t, first, nil)
	device.setStorageRemoteDial(func(holder *StorageHolder) StorageHolderDial {
		switch holder.SidecarId {
		case first.holderId:
			return first.remoteDial(holder)
		case continuation.holderId:
			return continuation.remoteDial(holder)
		case other.holderId:
			return other.remoteDial(holder)
		default:
			return nil
		}
	})
	kept := make(chan struct{})
	close(kept)
	client := &ConfigClient{wake: make(chan struct{}, 1)}
	projection := &sidecarConfigFollowerProjection{
		follower: &SidecarConfigFollower{sidecar: device, client: client}, source: device.RefreshCurrentStore(),
		genesisChain: genesis, kept: kept, scratch: storageTestAuthlogStore(t, device),
		directory: sidecarAuthlogDirectoryFor(StorageModeHosted, genesis),
	}
	if _, err := projection.ReadConfigProjection(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
	if client.nextStore != nil {
		t.Fatal("the log's kept copy moved with no change of store")
	}
	storageCurrentTestDesignate(device, continuation.holderId, "next desk")
	if _, err := device.completeStoreJoin(continuation.genesis, &continuation.holderId); err != nil {
		t.Fatal(err)
	}
	if _, err := projection.ReadConfigProjection(t.Context(), 1); err != nil ||
		!continuation.sawRoute(http.MethodGet, "/network/config/projection") {
		t.Fatalf("the continuing holder did not serve the follower: %v", err)
	}
	if client.nextStore == nil || projection.directory != sidecarAuthlogDirectoryFor(StorageModeNetwork, genesis) {
		t.Fatalf("the log's kept copy stayed in %q", projection.directory)
	}
	if again, err := projection.authlogStore(projection.directory); err != nil || again != client.nextStore {
		t.Fatalf("a log that comes back there would be given another store, whose files go as one it left: %v", err)
	}
	client.nextStore = nil
	storageCurrentTestDesignate(device, other.holderId, "other desk")
	if _, err := device.completeStoreJoin(other.genesis, &other.holderId); err != nil {
		t.Fatal(err)
	}
	if _, err := projection.ReadConfigProjection(t.Context(), 1); !errors.Is(err, ErrSidecarAnchorMismatch) ||
		other.sawRoute(http.MethodGet, "/network/config/projection") {
		t.Fatalf("the old anchor was used for another log: %v", err)
	}
}

func TestStorageCurrentRemoteGenesisProofNeedsACompleteResponse(t *testing.T) {
	signedGenesis := []byte("synthetic signed Genesis")
	body, err := json.Marshal(&sidecarConfigProjectionReply{Genesis: signedGenesis})
	if err != nil {
		t.Fatal(err)
	}
	numeric := string(body[:len(body)-1]) + `,"genesis":[` + strings.Repeat("null,", len(signedGenesis)-1) + `null]}`
	destination := NewId()
	for _, test := range []struct {
		name   string
		answer *storageCurrentTestAnswer
		moved  bool
	}{
		{name: "complete", answer: &storageCurrentTestAnswer{status: http.StatusOK, body: body}},
		{name: "numeric", answer: &storageCurrentTestAnswer{status: http.StatusOK, body: []byte(numeric)}},
		{name: "truncated", answer: &storageCurrentTestAnswer{status: http.StatusOK, body: body[:len(body)-1]}},
		{name: "moved", answer: &storageCurrentTestAnswer{status: http.StatusConflict,
			body: []byte(`{"code":"local_store_moved","holder":"` + destination.String() + `"}`)}, moved: true},
	} {
		func(t *testing.T) {
			holder := newStorageCurrentRemoteTestHolder(t, test.answer)
			device := newStorageCurrentRemoteTestDevice(t, holder, nil)
			client, err := device.CurrentStore().LogClient()
			if err != nil {
				t.Fatal(err)
			}
			digest, found, err := readStorageConfigGenesisDigest(t.Context(), client, storageTestAuthlogStore(t, device))
			if test.moved {
				var moved *StorageLogMovedError
				if found || !errors.As(err, &moved) || moved.Holder != destination {
					t.Fatalf("the proof lost its typed moved refusal: %v", err)
				}
			} else if test.name == "truncated" {
				if found || !errors.Is(err, ErrSidecarApiReply) {
					t.Fatalf("the proof accepted the Genesis in a truncated response: %v", err)
				}
			} else if err != nil || !found || digest != bridge.GenesisChain(signedGenesis) {
				t.Fatalf("the proof did not verify the complete response: %v", err)
			}
		}(t)
	}
}

func storageTestAuthlogStore(t *testing.T, device *Sidecar) SidecarStore {
	t.Helper()
	store, err := device.LocalStore().Directory("store-proof-authlog", sidecarAuthlogClass)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// A verified join invalidates the first-use Genesis still in flight from the old store.
func TestStorageCurrentRemoteFirstUseRejectsGenesisFromBeforeJoin(t *testing.T) {
	owner := testConfigDevice{sidecarId: NewId(), memberId: NewId(), key: testConfigDeviceKey("first-use storage test")}
	network := &testConfigNet{t: t}
	signedGenesis := network.sign(owner, bridge.SignedType_SIGNED_GENESIS, &bridge.Genesis{
		NetworkId: testNetworkId.Bytes(), ConfigRepoId: NewEvsRepoId().Bytes(), OwnerMemberId: owner.memberId.Bytes(),
		OwnerSidecarId: owner.sidecarId.Bytes(), OwnerIdentityPublicKey: owner.publicKey(), TimeMs: testConfigStartMs,
	})
	body, err := json.Marshal(&sidecarConfigProjectionReply{Genesis: signedGenesis})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name      string
		bootstrap bool
	}{
		{name: "first-use follower"},
		{name: "first owner reads existing Genesis", bootstrap: true},
	} {
		func(t *testing.T) {
			instance, _, _ := enrolledInstance(t)
			deviceId := NewId()
			device := newTestStorageSidecar(t, instance, deviceId)
			device.setIdentity(nil, &SidecarIdentity{NetworkId: testNetworkId, SidecarId: deviceId})
			device.setStorageLimits(&QuotaLimits{Tier: "pro"})
			storageCurrentTestCloseRemotes(t, device)

			entered, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			device.sidecarApi = newTestSidecarApi(t, &scriptedApiTransport{
				answer: func(request *http.Request, _ []byte) (*http.Response, error) {
					close(entered)
					select {
					case <-release:
						return syntheticResponse(request, http.StatusOK, string(body), nil), nil
					case <-request.Context().Done():
						return nil, request.Context().Err()
					}
				},
			})
			ctx, cancel := context.WithTimeout(t.Context(), testSocketAwaitTimeout)
			defer cancel()
			settings := DefaultSidecarConfigFollowerSettings()
			settings.AnchorReadTimeout = testSocketAwaitTimeout
			follower := &SidecarConfigFollower{ctx: ctx, sidecar: device, settings: settings, log: NewNoopLogger(),
				args: &SidecarConfigFollowerArgs{BootstrapFirstOwner: test.bootstrap},
			}
			result := make(chan error, 1)
			go func() { result <- follower.trustFirstUse(testNetworkId) }()
			select {
			case <-entered:
			case err := <-result:
				t.Fatalf("the hosted GET did not start: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}

			holderId := NewId()
			device.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
			storageCurrentTestDesignate(device, holderId, "joined holder")
			joinedGenesis := storageCurrentTestGenesis("a separately verified joined log")
			if ref, err := device.completeStoreJoin(joinedGenesis, &holderId); err != nil || !bytes.Equal(ref.GenesisSha256, joinedGenesis) {
				t.Fatalf("the verified join did not select its store: %+v, %v", ref, err)
			}
			unblock()
			select {
			case err := <-result:
				if !errors.Is(err, ErrStorageMoveUnnamed) {
					t.Fatalf("the delayed read was not rejected: %v", err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if anchor, err := device.Anchor(); !errors.Is(err, ErrSidecarStoreAbsent) {
				t.Fatalf("a delayed hosted Genesis was recorded: %+v, %v", anchor, err)
			}
		}(t)
	}
}

// An enrollment change cannot redirect a verified first-use write into another network's keychain.
func TestStorageCurrentRemoteFirstUseAnchorKeepsItsEnrollment(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	enrollTestNetwork(t, instance, otherTestNetworkId)
	deviceId := NewId()
	device := newTestStorageSidecar(t, instance, deviceId)
	device.setIdentity(nil, &SidecarIdentity{NetworkId: testNetworkId, SidecarId: deviceId})
	device.setStorageLimits(&QuotaLimits{Tier: "pro"})
	source, err := device.firstUseStore(testNetworkId)
	if err != nil {
		t.Fatal(err)
	}
	newSecrets := instance.secrets(otherTestNetworkId, sidecarCoreSecretsNamespace)
	otherId := NewId()
	replaceEnrollment := func() {
		device.stateLock.Lock()
		defer device.stateLock.Unlock()
		networkId := otherTestNetworkId
		device.networkId = &networkId
		device.identity = &SidecarIdentity{NetworkId: networkId, SidecarId: otherId}
		device.coreSecrets = newSecrets
	}
	genesis := storageCurrentTestGenesis("the original enrollment")
	if err := device.trustFirstUseAtStore(source, genesis, func() error {
		// Enrollment takes this lock before changing the identity and its keychain.
		if device.enrollLock.TryLock() {
			replaceEnrollment()
			device.enrollLock.Unlock()
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if networkId := device.enrolledNetworkId(); networkId == nil || *networkId != testNetworkId {
		t.Fatal("enrollment changed during the guarded anchor write")
	}
	if anchor, err := readSidecarAnchor(source.secrets); err != nil || !bytes.Equal(anchor.GenesisSha256, genesis) {
		t.Fatalf("the original enrollment's anchor: %+v, %v", anchor, err)
	}
	device.enrollLock.Lock()
	replaceEnrollment()
	device.enrollLock.Unlock()
	if err := device.trustFirstUseAtStore(source, genesis, nil); !errors.Is(err, ErrSidecarNoIdentity) {
		t.Fatalf("an earlier enrollment's proof was not refused: %v", err)
	}
	if anchor, err := readSidecarAnchor(newSecrets); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatalf("another enrollment received the old Genesis: %+v, %v", anchor, err)
	}
}

// Checks the paid hosted destination's Genesis before following its log or writing a base.
func TestStorageCurrentRemoteFollowerProbesHostedGenesisBeforeRebinding(t *testing.T) {
	for _, matched := range []bool{true, false} {
		func(t *testing.T) {
			signedGenesis := []byte("synthetic Signed Genesis")
			genesis := bridge.GenesisChain(signedGenesis)
			if !matched {
				signedGenesis = []byte("a different log's Genesis")
			}
			body, err := json.Marshal(&sidecarConfigProjectionReply{Genesis: signedGenesis})
			if err != nil {
				t.Fatal(err)
			}
			published, err := json.Marshal(&sidecarConfigPinReply{N: 2, Chain: genesis[:]})
			if err != nil {
				t.Fatal(err)
			}
			holder := newStorageCurrentRemoteTestHolder(t, &storageCurrentTestAnswer{
				status: http.StatusConflict, body: []byte("{\"code\":\"local_store_moved\"}"),
			})
			holder.genesis = genesis[:]
			device := newStorageCurrentRemoteTestDevice(t, holder, nil)
			reads, writes := 0, 0
			device.sidecarApi = newTestSidecarApi(t, &scriptedApiTransport{
				answer: func(request *http.Request, _ []byte) (*http.Response, error) {
					if request.Method == http.MethodPost {
						writes += 1
						return syntheticResponse(request, http.StatusOK, string(published), nil), nil
					}
					reads += 1
					return syntheticResponse(request, http.StatusOK, string(body), nil), nil
				},
			})
			kept := make(chan struct{})
			close(kept)
			projection := &sidecarConfigFollowerProjection{
				follower: &SidecarConfigFollower{sidecar: device}, source: device.RefreshCurrentStore(),
				genesisChain: genesis, kept: kept,
			}
			device.setStorageLimits(&QuotaLimits{Tier: "pro"})
			if _, err := projection.ReadConfigProjection(t.Context(), 2); !errors.As(err, new(*StorageLogMovedError)) {
				t.Fatalf("source refused with %v", err)
			}
			if ref := device.RefreshCurrentStore(); ref.Mode != StorageModeHosted || len(ref.GenesisSha256) != 0 {
				t.Fatalf("hosted switch should start without a verified Genesis: %+v", ref)
			}
			_, err = projection.ReadConfigProjection(t.Context(), 2)
			if !matched {
				if !errors.Is(err, ErrSidecarAnchorMismatch) || reads != 1 || writes != 0 ||
					len(device.RefreshCurrentStore().GenesisSha256) != 0 {
					t.Fatalf("different log was taken: reads %d, writes %d, %v", reads, writes, err)
				}
				return
			}
			if err != nil || reads != 2 || !bytes.Equal(device.RefreshCurrentStore().GenesisSha256, genesis[:]) {
				t.Fatalf("matching hosted log did not bind: reads %d, %v", reads, err)
			}
			base := &ConfigBasePublish{SignedHeader: []byte("signed"), Rows: []byte("rows")}
			if pin, err := projection.PublishConfigBase(t.Context(), base); err != nil || pin.GetVersion() != 2 || writes != 1 {
				t.Fatalf("base did not reach the rebound hosted log: writes %d, %v", writes, err)
			}
		}(t)
	}
}

// The states device's storage events carry, from now on.
func storageCurrentRemoteTestStates(device *Sidecar) chan *SidecarStorageState {
	states := make(chan *SidecarStorageState, 1024)
	device.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventStorage && event.Storage != nil {
			select {
			case states <- event.Storage.clone():
			default:
			}
		}
	})
	return states
}

// The next storage event whose HolderReachable is want.
func storageCurrentRemoteTestAwaitReachable(t *testing.T, states chan *SidecarStorageState, want bool) *SidecarStorageState {
	t.Helper()
	for {
		if state := testSocketAwait(t, states, "a storage event"); state.HolderReachable == want {
			return state
		}
	}
}

// The tokens a test client minted.
func storageCurrentRemoteTestMinted(test *evsTestClient) int {
	test.tokens.stateLock.Lock()
	defer test.tokens.stateLock.Unlock()
	return len(test.tokens.scopes)
}

// Closes the idle streams of a handle's transport, so its next request dials.
func storageCurrentRemoteTestCloseIdle(handle *StorageStoreHandle) {
	handle.Evs().Transport.(interface{ CloseIdleConnections() }).CloseIdleConnections()
}

// Waits until no reading of the holder's status runs or is owed: an answer after a silence has one made beside the test.
func storageCurrentRemoteTestAwaitReport(t *testing.T, store *storageRemoteStore) {
	t.Helper()
	storageCurrentRemoteTestAwait(t, "the reading of the holder's status to end", func() bool {
		store.stateLock.Lock()
		defer store.stateLock.Unlock()
		return !store.report.reading && !store.report.owed
	})
}

// Waits until no dial of the holder in use runs and nothing reads its status. The dial comes first: it asks for the reading
// at its end, when the storage event may have told the test already.
func storageCurrentRemoteTestAwaitQuiet(t *testing.T, device *Sidecar) {
	t.Helper()
	store := device.storageRemoteInUse()
	storageCurrentRemoteTestAwait(t, "the holder's dials to end", func() bool {
		store.link.stateLock.Lock()
		defer store.link.stateLock.Unlock()
		return store.link.dialingCount == 0
	})
	storageCurrentRemoteTestAwaitReport(t, store)
}

// Waits until the holder reads reachable and the reading of its status that this brings is over, before the test's own next
// request. That reading dials, takes idle streams and has its time limit on the test's clock. Beside a request of the test's
// one of the two dials can be left over, whose stream is idle only once the test has ended the idle streams already.
func storageCurrentRemoteTestAwaitBack(t *testing.T, device *Sidecar, states chan *SidecarStorageState) {
	t.Helper()
	storageCurrentRemoteTestAwaitReachable(t, states, true)
	storageCurrentRemoteTestAwaitQuiet(t, device)
}

// Reaches the holder before the test's first request, which would else have the status read beside it.
func storageCurrentRemoteTestReach(t *testing.T, device *Sidecar, states chan *SidecarStorageState) {
	t.Helper()
	if err := device.RetryStoreHolder(t.Context()); err != nil {
		t.Fatal(err)
	}
	storageCurrentRemoteTestAwaitBack(t, device, states)
}

// Waits until done, a state that no event tells of.
func storageCurrentRemoteTestAwait(t *testing.T, what string, done func() bool) {
	t.Helper()
	for guard := time.After(testSocketAwaitTimeout); !done(); {
		select {
		case <-guard:
			t.Fatalf("waited in vain for %s", what)
		default:
			runtime.Gosched()
		}
	}
}

// Member EVS reads over the peer-authenticated store use no bearer token.
func TestStorageCurrentRemoteReadsOverEvsStoreWithNoToken(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "docs/a.txt", content: []byte("first")})
	version := world.push(&evsTestChange{path: "docs/a.txt", content: []byte("second")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	states := storageCurrentRemoteTestStates(device)
	if device.StorageStatus().HolderReachable {
		t.Fatal("the holder reads reachable before any dial")
	}
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	content, info, err := evsTestRead(t, reader, world, "docs/a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "second" || info.Version != 2 || info.CommitVersion != version || info.SignerSidecarId != world.signer.sidecarId {
		t.Fatalf("read %q %+v", content, info)
	}
	// the read verified and pinned as a hosted one does
	pin, ok, _ := reader.client.pins.Pin(world.repoId, world.refId)
	if _, headChain := world.head(); !ok || pin.Version != version || pin.Chain != headChain {
		t.Fatalf("pin %+v", pin)
	}
	// no token was minted, and the holder was shown none
	if minted := storageCurrentRemoteTestMinted(reader); minted != 0 {
		t.Fatalf("the device minted %d tokens for a store a device holds", minted)
	}
	routes, credentials, hosts := holder.seen()
	if len(routes) == 0 || len(credentials) != 0 {
		t.Fatalf("the holder saw %d requests and credentials %q", len(routes), credentials)
	}
	for _, host := range hosts {
		if host != storageServiceHost {
			t.Fatalf("a request for %q", host)
		}
	}
	// one store was dialed, under the holder the designation names and the Genesis the join verified
	holder.stateLock.Lock()
	checked := slices.Clone(holder.checked)
	holder.stateLock.Unlock()
	if len(checked) != 1 || checked[0].SidecarId != holder.holderId || checked[0].Mark != SocketStoreAppModeNetwork ||
		!bytes.Equal(checked[0].StoreGenesis, holder.genesis) {
		t.Fatalf("the dial is checked against %+v", checked)
	}
	// the holder answered: §5.4's status says so, in an event
	state := storageCurrentRemoteTestAwaitReachable(t, states, true)
	if state.Mode != string(StorageModeNetwork) || state.Holder != "desk" || state.HolderId == nil || *state.HolderId != holder.holderId || state.HolderThis {
		t.Fatalf("the status %+v", state)
	}
	if !device.StorageStatus().HolderReachable {
		t.Fatal("the holder reads unreachable after it answered")
	}
	// the gkm and log endpoints ride the same transport
	if handle.Gkm().Transport != handle.Evs().Transport || handle.Log().Transport != handle.Evs().Transport {
		t.Fatal("the store's three endpoints ride apart")
	}
	// a second handle is the same store's: no second link, no second check
	if again := device.CurrentStore(); again.Evs().Transport != handle.Evs().Transport {
		t.Fatal("a second handle dials the holder apart")
	}
	if err := device.RetryStoreHolder(t.Context()); err != nil {
		t.Fatalf("a retry of a holder that answers: %v", err)
	}
}

// What a lying store's reads came to: each refused read's class, and the alarms raised.
type storageCurrentRemoteTestOutcome struct {
	classes []string
	alarms  []string
}

// The refusals a reader gives, by name.
var storageCurrentRemoteTestRefusals = map[string]error{
	"entry refused":     ErrEvsEntryRefused,
	"head forked":       ErrEvsHeadForked,
	"statement refused": ErrEvsStatementRefused,
	"chain broken":      ErrEvsChainBroken,
	"segment invalid":   ErrEvsSegmentInvalid,
	"seal invalid":      ErrEvsSealInvalid,
	"reply invalid":     ErrEvsReplyInvalid,
}

// The refusals err is, sorted and joined; "none" for nil, and "other" for an error that is none of them.
func storageCurrentRemoteTestClass(err error) string {
	if err == nil {
		return "none"
	}
	names := []string{}
	for name, refusal := range storageCurrentRemoteTestRefusals {
		if errors.Is(err, refusal) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return "other"
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}

// The alarms a reader raised, each by its kind.
func storageCurrentRemoteTestAlarms(reader *evsTestClient) []string {
	alarms := []string{}
	for _, event := range reader.eventsOf(SidecarEventEvsAlarm) {
		alarms = append(alarms, "evs "+string(event.EvsAlarm))
	}
	for _, event := range reader.eventsOf(SidecarEventHeadAlarm) {
		alarms = append(alarms, "head "+string(event.HeadAlarm))
	}
	return alarms
}

// The same EVS checks reject forged entries, heads and content over the remote transport.
func TestStorageCurrentRemoteRefusesWhatHostedEvsRefuses(t *testing.T) {
	lie := func(world *evsTestWorld, tell func()) {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		tell()
	}
	read := func(t *testing.T, reader *evsTestClient, world *evsTestWorld, path string) string {
		_, _, err := evsTestRead(t, reader, world, path)
		if offline, ok := EvsHolderOfflineOf(err); ok {
			t.Fatalf("the holder read offline: %v", offline.Err)
		}
		return storageCurrentRemoteTestClass(err)
	}
	honest := func(t *testing.T, reader *evsTestClient, world *evsTestWorld, path string) {
		t.Helper()
		if _, _, err := evsTestRead(t, reader, world, path); err != nil {
			t.Fatalf("the honest read of %s: %v", path, err)
		}
	}
	cases := []struct {
		name string
		// the refused reads' classes, in order; "" for one this test holds only to hosted's
		want []string
		run  func(t *testing.T, world *evsTestWorld, reader *evsTestClient) []string
	}{
		{name: "a forged entry", want: []string{"entry refused"}, run: func(t *testing.T, world *evsTestWorld, reader *evsTestClient) []string {
			world.push(&evsTestChange{path: "a.txt", content: []byte("honest")})
			forged := world.fileEntry([]byte("forged"), false, 1, evsTestId("a forged push"), 0, nil)
			lie(world, func() {
				world.mutatePath = func(reply *protocol.EvsReadPathReply) { reply.Version.EntryVersion = forged }
			})
			return []string{read(t, reader, world, "a.txt")}
		}},
		{name: "a stale head, below the pin", want: []string{"head forked"}, run: func(t *testing.T, world *evsTestWorld, reader *evsTestClient) []string {
			world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
			world.push(&evsTestChange{path: "a.txt", content: []byte("2")})
			honest(t, reader, world, "a.txt")
			lie(world, func() {
				firstChain := world.commits[0].chain
				world.headOverride = &protocol.EvsHeadSummary{RefId: world.refId.Bytes(), Version: 1, Chain: firstChain[:], PathEpoch: &protocol.EvsPathEpoch{Current: 1}}
			})
			return []string{read(t, reader, world, "a.txt")}
		}},
		{name: "a forged head, at the pin", want: []string{"head forked"}, run: func(t *testing.T, world *evsTestWorld, reader *evsTestClient) []string {
			world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
			world.push(&evsTestChange{path: "a.txt", content: []byte("2")})
			honest(t, reader, world, "a.txt")
			lie(world, func() {
				world.headOverride = &protocol.EvsHeadSummary{RefId: world.refId.Bytes(), Version: 2, Chain: evsTestBytes("another chain", 32), PathEpoch: &protocol.EvsPathEpoch{Current: 1}}
			})
			return []string{read(t, reader, world, "a.txt")}
		}},
		{name: "a forged statement", want: []string{"statement refused", "statement refused"}, run: func(t *testing.T, world *evsTestWorld, reader *evsTestClient) []string {
			world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
			// signed by a sidecar the config lists as no writer, then under a key that is not its signer's
			world.config.stateLock.Lock()
			world.config.writers = nil
			world.config.stateLock.Unlock()
			nonWriter := read(t, reader, world, "a.txt")
			world.config.stateLock.Lock()
			world.config.writers = []Id{world.signer.sidecarId}
			world.config.identityKeys[world.signer.sidecarId] = newEvsTestSigner("someone else").publicKey()
			world.config.stateLock.Unlock()
			return []string{nonWriter, read(t, reader, world, "a.txt")}
		}},
		{name: "a statement left out", want: []string{"chain broken"}, run: func(t *testing.T, world *evsTestWorld, reader *evsTestClient) []string {
			world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
			honest(t, reader, world, "a.txt")
			world.push(&evsTestChange{path: "a.txt", content: []byte("2")})
			world.push(&evsTestChange{path: "a.txt", content: []byte("3")})
			lie(world, func() { world.omitVersion = 2 })
			return []string{read(t, reader, world, "a.txt")}
		}},
		{name: "a stale version of a path read before", want: []string{"entry refused"}, run: func(t *testing.T, world *evsTestWorld, reader *evsTestClient) []string {
			world.push(&evsTestChange{path: "a.txt", content: []byte("v1")})
			honest(t, reader, world, "a.txt")
			world.push(&evsTestChange{path: "a.txt", content: []byte("v2")})
			world.push(&evsTestChange{path: "b.txt", content: []byte("other")})
			honest(t, reader, world, "b.txt")
			world.push(&evsTestChange{path: "a.txt", content: []byte("v3")})
			lie(world, func() { world.serveVersion["a.txt"] = 2 })
			return []string{read(t, reader, world, "a.txt")}
		}},
		{name: "a tampered segment", want: []string{""}, run: func(t *testing.T, world *evsTestWorld, reader *evsTestClient) []string {
			world.push(&evsTestChange{path: "big.bin", content: evsTestContent("segment", 64*1024), segment: true})
			lie(world, func() {
				if len(world.segments) == 0 {
					t.Fatal("the push wrote no segment")
				}
				for id, segment := range world.segments {
					tampered := bytes.Clone(segment)
					tampered[len(tampered)/2] ^= 1
					world.segments[id] = tampered
				}
			})
			return []string{read(t, reader, world, "big.bin")}
		}},
	}
	for _, test := range cases {
		// hosted evs's twin: the same lie, told over the hosted transport with its token
		hostedWorld := newEvsTestWorld(t)
		hostedReader := hostedWorld.reader(t, evsTestId("reader"))
		hosted := &storageCurrentRemoteTestOutcome{classes: test.run(t, hostedWorld, hostedReader), alarms: storageCurrentRemoteTestAlarms(hostedReader)}
		if storageCurrentRemoteTestMinted(hostedReader) == 0 {
			t.Fatalf("%s: the hosted twin minted no token", test.name)
		}

		world := newEvsTestWorld(t)
		holder := newStorageCurrentRemoteTestHolder(t, world)
		device := newStorageCurrentRemoteTestDevice(t, holder, nil)
		reader := world.reader(t, evsTestId("reader"))
		storageCurrentRemoteTestUse(t, reader, device)
		remote := &storageCurrentRemoteTestOutcome{classes: test.run(t, world, reader), alarms: storageCurrentRemoteTestAlarms(reader)}
		if routes, credentials, _ := holder.seen(); len(routes) == 0 || len(credentials) != 0 || storageCurrentRemoteTestMinted(reader) != 0 {
			t.Fatalf("%s: the holder saw %d requests, credentials %q", test.name, len(routes), credentials)
		}

		if !slices.Equal(remote.classes, hosted.classes) || !slices.Equal(remote.alarms, hosted.alarms) {
			t.Errorf("%s: over evs/store %q with alarms %q, hosted %q with alarms %q", test.name, remote.classes, remote.alarms, hosted.classes, hosted.alarms)
		}
		for i, class := range remote.classes {
			switch {
			case class == "none":
				t.Errorf("%s: read %d was taken from a lying holder", test.name, i)
			case test.want[i] != "" && class != test.want[i]:
				t.Errorf("%s: read %d refused as %q, want %q", test.name, i, class, test.want[i])
			}
		}
		if len(remote.classes) != len(test.want) {
			t.Errorf("%s: %d refused reads, want %d", test.name, len(remote.classes), len(test.want))
		}
	}
}

// A member sends its signed EVS push through the holder transport.
func TestStorageCurrentRemotePushesOverEvsStore(t *testing.T) {
	writer := newEvsTestWriter(t)
	holder := newStorageCurrentRemoteTestHolder(t, writer.server)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	handle := storageCurrentRemoteTestUse(t, writer.test, device)
	small := evsTestEdited("small", 2000)
	if _, err := writer.write(t, "docs/small.txt", small); err != nil {
		t.Fatal(err)
	}
	// past the inline bound: its segment is uploaded to the holder before the push names it
	large := evsTestEdited("large", 256*1024)
	if _, err := writer.write(t, "docs/large.bin", large); err != nil {
		t.Fatal(err)
	}
	if version, _ := writer.world.head(); version != 2 {
		t.Fatalf("the holder's head is at %d", version)
	}
	if statements, uploads := writer.server.sentCounts(); statements < 2 || uploads == 0 {
		t.Fatalf("the holder took %d pushes and %d segments", statements, uploads)
	}
	if !holder.sawRoute(http.MethodPost, "/push") || !holder.sawRoute(http.MethodPut, "/segments/") {
		routes, _, _ := holder.seen()
		t.Fatalf("the holder's routes %q", routes)
	}
	// a second device of the store reads both back, verified
	reader := writer.world.reader(t, evsTestId("another device"))
	reader.client.args.Gkm = writer.gkm
	storageCurrentRemoteTestUse(t, reader, device)
	for path, want := range map[string][]byte{"docs/small.txt": small, "docs/large.bin": large} {
		content, info, err := evsTestRead(t, reader, writer.world, path)
		if err != nil || !bytes.Equal(content, want) || info.SignerSidecarId != writer.world.signer.sidecarId {
			t.Fatalf("%s read back: %d bytes, %v", path, len(content), err)
		}
	}
	if _, credentials, _ := holder.seen(); len(credentials) != 0 || storageCurrentRemoteTestMinted(writer.test) != 0 || storageCurrentRemoteTestMinted(reader) != 0 {
		t.Fatalf("a push or a read showed the holder %q", credentials)
	}

	// the holder goes away: a push answers EVS_HOLDER_OFFLINE at once, sending nothing and waiting out no retry, and
	// Write queues it against the holder the answer names (storage-queue's evs_queue.go; §11.11's queue row)
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	waited := len(writer.test.clock.waited())
	statements, _ := writer.server.sentCounts()
	result, err := writer.write(t, "docs/small.txt", evsTestEdited("small", 2000, 10))
	if err != nil || result.Queued == nil {
		t.Fatalf("a push to a holder that is away: %+v, %v", result, err)
	}
	status, err := writer.test.client.QueueStatus()
	if err != nil || status.Count != 1 || status.HolderId == nil || *status.HolderId != holder.holderId || status.Holder != "desk" {
		t.Fatalf("the queued push waits for %+v, %v", status, err)
	}
	if after := len(writer.test.clock.waited()); after != waited {
		t.Fatalf("the push waited out %d retries", after-waited)
	}
	if after, _ := writer.server.sentCounts(); after != statements {
		t.Fatal("a push reached a holder that is away")
	}
	// back, and the queued write lands
	holder.comeBack()
	if err := device.RetryStoreHolder(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatalf("the queued push after the holder came back: %v", err)
	}
	if version, _ := writer.world.head(); version != 3 {
		t.Fatalf("the holder's head is at %d", version)
	}
}

// EVS, GKM and log requests report the holder offline and recover after it returns.
func TestStorageCurrentRemoteHolderOfflineInEveryClient(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	clock := newTestArmedClock()
	device := newStorageCurrentRemoteTestDevice(t, holder, clock)
	states := storageCurrentRemoteTestStates(device)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	ctx := t.Context()
	storageCurrentRemoteTestReach(t, device, states)
	if _, _, err := evsTestRead(t, reader, world, "a.txt"); err != nil {
		t.Fatal(err)
	}
	gkm := storeHandleTestGkm(t, handle.Gkm())
	log, err := handle.LogClient()
	if err != nil {
		t.Fatal(err)
	}
	// the three clients' calls, each needing the holder: the evs read asks the holder's head, which no cache answers,
	// and will not wait for the holder (storage-cache's evs_read_offline.go)
	calls := map[string]func() error{
		"evs": func() error {
			_, err := reader.client.Repo(world.repoId).ReadHead(ctx, &EvsReadArgs{Path: "a.txt", Fresh: true, NoWait: true}, &bytes.Buffer{})
			return err
		},
		"gkm": func() error {
			_, err := gkm.ReaderKey(ctx, evsTestId("sidecar"))
			return err
		},
		"log": func() error {
			_, err := log.ReadConfigProjection(ctx, 0)
			return err
		},
		"log post": func() error {
			_, err := log.PostConfigDelta(ctx, []byte("signed"))
			return err
		},
	}
	requireOffline := func(what string, since time.Time, cause error) {
		t.Helper()
		for name, call := range calls {
			err := call()
			offline, ok := EvsHolderOfflineOf(err)
			if !ok || !errors.Is(err, ErrEvsHolderOffline) {
				t.Fatalf("%s, %s: %v", what, name, err)
			}
			if offline.HolderId != holder.holderId || offline.Holder != "desk" || !offline.Since.Equal(since) || offline.Code() != EvsHolderOfflineCode {
				t.Fatalf("%s, %s: holder %q since %s, want since %s", what, name, offline.Holder, offline.Since, since)
			}
			if !errors.Is(err, cause) {
				t.Fatalf("%s, %s: the dial's own error is lost: %v", what, name, err)
			}
			// the code alone: nothing of the holder's in the text (I-13)
			if text := err.Error(); !strings.Contains(text, EvsHolderOfflineCode) || strings.Contains(text, "desk") || strings.Contains(text, holder.holderId.String()) {
				t.Fatalf("%s, %s: the error reads %q", what, name, text)
			}
			// no client reads the holder's absence as the store's own answer
			if _, isEvs := EvsErrorOf(err); isEvs || errors.Is(err, ErrGkmTokenRefused) || errors.Is(err, ErrEvsUnauthorized) {
				t.Fatalf("%s, %s: read as an answer: %v", what, name, err)
			}
		}
	}

	// the holder goes away: every client answers EVS_HOLDER_OFFLINE, since the first failure
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	holder.dialCount()
	since := clock.Now()
	requireOffline("away", since, ErrStorageHolderOffline)
	if state := storageCurrentRemoteTestAwaitReachable(t, states, false); state.Holder != "desk" {
		t.Fatalf("the offline status %+v", state)
	}
	if device.StorageStatus().HolderReachable {
		t.Fatal("a holder that is away reads reachable")
	}
	// one dial found no listener; the link answers the rest at once, dialing nothing
	if dials := holder.dialCount(); dials != 1 {
		t.Fatalf("%d dials of a holder that is away", dials)
	}
	// later, still since the first failure
	clock.awaitArmed(t, 30*time.Second)
	clock.advance(10 * time.Second)
	requireOffline("still away", since, ErrStorageHolderOffline)
	if err := device.RetryStoreHolder(ctx); !errors.Is(err, ErrEvsHolderOffline) {
		t.Fatalf("a retry while away: %v", err)
	}

	// the holder comes back: the link's own redial finds it, 30 s after it went, with no call asking
	holder.comeBack()
	holder.dialCount()
	clock.flushArmed()
	clock.advance(30 * time.Second)
	storageCurrentRemoteTestAwaitBack(t, device, states)
	if err := calls["evs"](); err != nil {
		t.Fatalf("a read after the redial: %v", err)
	}
	if _, err := log.ReadConfigProjection(ctx, 0); errors.Is(err, ErrEvsHolderOffline) {
		t.Fatalf("the log after the redial: %v", err)
	}

	// a dial that fails for another reason answers the same error, from that failure on, and each call dials again
	dispatcher := errors.New("a dispatcher error")
	holder.fail(dispatcher)
	storageCurrentRemoteTestCloseIdle(handle)
	holder.dialCount()
	clock.advance(time.Minute)
	since = clock.Now()
	requireOffline("failing", since, dispatcher)
	storageCurrentRemoteTestAwaitReachable(t, states, false)
	if dials := holder.dialCount(); dials < len(calls) {
		t.Fatalf("%d dials for %d calls of a holder whose dial fails", dials, len(calls))
	}
	// the link never went offline, so nothing redials on its own: the person's retry dials once, failing as the
	// calls did and then finding the holder
	if err := device.RetryStoreHolder(ctx); !errors.Is(err, ErrEvsHolderOffline) || !errors.Is(err, dispatcher) {
		t.Fatalf("a retry while the dial fails: %v", err)
	}
	holder.fail(nil)
	if err := device.RetryStoreHolder(ctx); err != nil {
		t.Fatalf("a retry once the dial passes: %v", err)
	}
	storageCurrentRemoteTestAwaitBack(t, device, states)
	if err := calls["evs"](); err != nil {
		t.Fatalf("after the failure passed: %v", err)
	}

	// a read, a list and a wait of somebody at this device have the holder redialed in 1 s, where the calls before them,
	// which nobody waited for, left the next redial at 30 s
	repo := reader.client.Repo(world.repoId)
	for name, call := range map[string]func(ctx context.Context) error{
		"read": func(ctx context.Context) error {
			_, err := repo.ReadHead(ctx, &EvsReadArgs{Path: "a.txt", Fresh: true, NoWait: true}, &bytes.Buffer{})
			return err
		},
		"list": func(ctx context.Context) error {
			_, err := repo.List(ctx, &EvsReadArgs{Fresh: true, NoWait: true})
			return err
		},
	} {
		holder.goAway()
		storageCurrentRemoteTestCloseIdle(handle)
		clock.advance(time.Hour)
		clock.flushArmed()
		requireOffline("away with nobody waiting", clock.Now(), ErrStorageHolderOffline)
		storageCurrentRemoteTestAwaitReachable(t, states, false)
		clock.awaitArmed(t, 30*time.Second)
		if err := call(WithHolderWait(ctx)); !errors.Is(err, ErrEvsHolderOffline) {
			t.Fatalf("a waited %s while away: %v", name, err)
		}
		clock.awaitArmed(t, time.Second)
		holder.comeBack()
		clock.advance(time.Second)
		storageCurrentRemoteTestAwaitBack(t, device, states)
		if err := call(ctx); err != nil {
			t.Fatalf("the %s once the holder is back: %v", name, err)
		}
	}

	// a read with somebody at it that no copy here answers waits for the holder, and is itself what has it redialed in 1 s
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	clock.advance(time.Hour)
	clock.flushArmed()
	requireOffline("away before a waiting read", clock.Now(), ErrStorageHolderOffline)
	storageCurrentRemoteTestAwaitReachable(t, states, false)
	clock.awaitArmed(t, 30*time.Second)
	readErr := make(chan error, 1)
	go func() {
		_, err := repo.ReadHead(ctx, &EvsReadArgs{Path: "a.txt", Fresh: true}, &bytes.Buffer{})
		readErr <- err
	}()
	clock.awaitArmed(t, time.Second)
	holder.comeBack()
	clock.advance(time.Second)
	storageCurrentRemoteTestAwaitReachable(t, states, true)
	if err := testAwait(t, readErr, "the waiting read"); err != nil {
		t.Fatalf("the waiting read once the holder is back: %v", err)
	}

	// the person's retry redials at once
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	clock.advance(time.Hour)
	since = clock.Now()
	requireOffline("away again", since, ErrStorageHolderOffline)
	storageCurrentRemoteTestAwaitReachable(t, states, false)
	holder.comeBack()
	if err := device.RetryStoreHolder(ctx); err != nil {
		t.Fatalf("the retry once the holder is back: %v", err)
	}
	storageCurrentRemoteTestAwaitBack(t, device, states)
	if err := calls["evs"](); err != nil {
		t.Fatalf("after the retry: %v", err)
	}
}

// A device back on the network reaches its holder again at once, however far off the next redial had grown while the device
// was away, and within a second of a holder that comes back just after it.
func TestStorageCurrentRemoteDeviceReconnected(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	clock := newTestArmedClock()
	device := newStorageCurrentRemoteTestDevice(t, holder, clock)
	states := storageCurrentRemoteTestStates(device)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	generation := &sidecarGeneration{sidecar: device, ctx: t.Context(), core: sidecarCoreSync{requests: NewMonitorValue(sidecarCoreRequest{})}}
	read := func() error {
		_, err := reader.client.Repo(world.repoId).ReadHead(t.Context(), &EvsReadArgs{Path: "a.txt", Fresh: true, NoWait: true}, &bytes.Buffer{})
		return err
	}
	storageCurrentRemoteTestReach(t, device, states)
	if err := read(); err != nil {
		t.Fatal(err)
	}
	holder.dialCount()
	generation.connectionChanged(true)
	if dials := holder.dialCount(); dials != 0 {
		t.Fatalf("%d dials of a holder that answers", dials)
	}

	for _, holderFirst := range []bool{true, false} {
		holder.goAway()
		storageCurrentRemoteTestCloseIdle(handle)
		// past the wait of the round before
		clock.advance(time.Hour)
		clock.flushArmed()
		if err := read(); !errors.Is(err, ErrEvsHolderOffline) {
			t.Fatalf("a read while the device is offline: %v", err)
		}
		storageCurrentRemoteTestAwaitReachable(t, states, false)
		generation.connectionChanged(false)
		clock.awaitArmed(t, 30*time.Second)
		clock.advance(30 * time.Second)
		clock.awaitArmed(t, time.Minute)
		if holderFirst {
			holder.comeBack()
			generation.connectionChanged(true)
		} else {
			generation.connectionChanged(true)
			clock.awaitArmed(t, time.Second)
			holder.comeBack()
			clock.advance(time.Second)
		}
		storageCurrentRemoteTestAwaitBack(t, device, states)
		if err := read(); err != nil {
			t.Fatalf("a read once the device is back: %v", err)
		}
	}
}

// A holder that is back reads reachable at the end of the redial that found it, whoever asks it meanwhile. Its answer has the
// holder's status read beside the redial, and here that reading ends before the redial does. One that met the link while it
// was offline still would leave the store offline over a link that is online, which redials no more: a person would read
// that the holder is away until something else asked it.
func TestStorageCurrentRemoteHolderBackIsReachableAsItsRedialEnds(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, newTestArmedClock())
	states := storageCurrentRemoteTestStates(device)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	store := device.storageRemoteInUse()
	// the moment the holder's answer came and the link has not said so yet, before the first dial of any
	answered := func() {}
	dial := store.link.dial
	store.link.dial = func(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
		conn, err := dial(ctx, kind)
		if err == nil && ctx == store.link.ctx {
			answered()
		}
		return conn, err
	}
	read := func() error {
		_, err := reader.client.Repo(world.repoId).ReadHead(t.Context(), &EvsReadArgs{Path: "a.txt", Fresh: true, NoWait: true}, &bytes.Buffer{})
		return err
	}
	storageCurrentRemoteTestReach(t, device, states)
	if err := read(); err != nil {
		t.Fatal(err)
	}
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	if err := read(); !errors.Is(err, ErrEvsHolderOffline) {
		t.Fatalf("a read while the holder is away: %v", err)
	}
	if device.StorageStatus().HolderReachable {
		t.Fatal("a holder that is away reads reachable")
	}
	holder.comeBack()
	redials := 0
	answered = func() {
		redials += 1
		storageCurrentRemoteTestAwaitReport(t, store)
	}
	store.link.redial()
	if redials != 1 || store.link.Offline() {
		t.Fatalf("%d redials found the holder, and the link is offline: %t", redials, store.link.Offline())
	}
	if !device.StorageStatus().HolderReachable {
		t.Fatal("a holder that is back reads away once its redial ended")
	}
}

// The holder of a store that moves to our servers closes it as the last of it went there. A device that reads there by now
// whatever it uses calls nothing at home any more, so the holder's silence itself has the hosted store asked what it has. An
// answer that no device moves the storage, from before the silence, is old then too.
func TestStorageCurrentRemoteSilenceHasTheHostedStoreAsked(t *testing.T) {
	holder := newStorageCurrentRemoteTestHolder(t, http.NotFoundHandler())
	device := newStorageCurrentRemoteTestDevice(t, holder, newTestArmedClock())
	states := storageCurrentRemoteTestStates(device)
	configId, asked := NewId(), make(chan Id, 1)
	repos := device.hostedRepos()
	repos.args.View = func() *storageHostedView {
		return &storageHostedView{configRepoId: configId, repoIds: []Id{configId}, sources: []Id{holder.holderId}}
	}
	repos.args.Ask = func(ctx context.Context, configRepoId Id, repoIds []Id) (map[Id]bool, error) {
		asked <- configRepoId
		return nil, nil
	}
	if handle := device.CurrentStore(); handle.Err() != nil {
		t.Fatal(handle.Err())
	}
	storageCurrentRemoteTestReach(t, device, states)
	if len(asked) != 0 {
		t.Fatal("the hosted store was asked while the holder answers")
	}
	moves := device.StorageMoves()
	old := func() bool {
		moves.stateLock.Lock()
		defer moves.stateLock.Unlock()
		return moves.elsewhereOld
	}
	func() {
		moves.stateLock.Lock()
		defer moves.stateLock.Unlock()
		moves.elsewhere, moves.elsewhereAt = &StorageServedMoves{}, device.clock.Now()
	}()
	if old() {
		t.Fatal("CONTROL FAILED: the answer about moves is old while the holder answers")
	}
	holder.goAway()
	device.storageRemoteInUse().noteFailed(ErrStorageHolderOffline)
	select {
	case configRepoId := <-asked:
		if configRepoId != configId {
			t.Fatalf("asked by %s, not by the settings", configRepoId)
		}
	case <-time.After(testSocketAwaitTimeout):
		t.Fatal("a holder that fell silent has the hosted store asked nothing")
	}
	if !old() {
		t.Error("a holder that fell silent leaves the answer that nobody moves the storage for its minute")
	}
}

// A device that was away saved a file while the network's storage moved to our servers. Back on the network it finds the move
// over: the file goes to our servers first, where its repo is by now, and only then does the device use them for everything,
// since what waits for the store at home is delivered nowhere from there.
func TestStorageCurrentRemoteQueueGoesBeforeTheStoreAtHomeIsLeft(t *testing.T) {
	writer := newEvsTestWriter(t)
	client := writer.test.client
	holder := newStorageCurrentRemoteTestHolder(t, writer.server)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	device.setIdentity(nil, &SidecarIdentity{SidecarId: holder.peer.SidecarId, NetworkId: testNetworkId})
	device.sidecarApi = newTestSidecarApi(t, answerWith(http.StatusOK, `{}`))
	device.leg = &sidecarConnectLeg{sidecar: device, components: []SidecarComponent{&EvsComponent{client: client}}}
	repos := device.hostedRepos()
	repos.args.View = func() *storageHostedView { return nil }
	repos.args.Evs = func() (StorageEndpoint, error) {
		return StorageEndpoint{
			Url: client.args.EvsUrl, Transport: client.args.Transport,
			Token: client.args.ServiceToken, ForgetToken: client.args.ForgetServiceToken,
		}, nil
	}
	handle := storageCurrentRemoteTestUse(t, writer.test, device)
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	if result, err := writer.write(t, "docs/plan.md", []byte("written on the way")); err != nil || result.Queued == nil {
		t.Fatalf("a file saved away from the store: %+v, %v", result, err)
	}

	hosted := true
	device.setStorageLimits(&QuotaLimits{Tier: storageTierPro, StorageHosted: &hosted})
	repos.add(writer.world.repoId)
	if err := device.leaveHomeStore(repos); !errors.Is(err, errStorageQueueFirst) {
		t.Errorf("the store at home is left with %d changes waiting for it: %v", client.QueueCount(), err)
	}
	if err := client.SetStoreEndpoint(device.CurrentStore().Evs()); err != nil {
		t.Fatal(err)
	}
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Errorf("what waited, now that our servers have the storage: %v", err)
	}
	if version, _ := writer.world.head(); version != 1 || client.QueueCount() != 0 {
		t.Errorf("our servers are at version %d, and %d changes wait", version, client.QueueCount())
	}
	if err := device.leaveHomeStore(repos); err != nil {
		t.Fatalf("with nothing waiting: %v", err)
	}
	if _, inUse := device.StorageStoreRefs(); !storageCurrentTestIs(inUse, StorageModeHosted, nil) {
		t.Fatalf("in use with nothing waiting: %+v", inUse)
	}
}

// The word of a holder that was away for hours reaches its store at once, and where the store opens a moment after it, within
// a second. No other device's word does, nor that of the device that held the store before.
func TestStorageCurrentRemoteHolderSpeaks(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	clock := newTestArmedClock()
	device := newStorageCurrentRemoteTestDevice(t, holder, clock)
	states := storageCurrentRemoteTestStates(device)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	read := func() error {
		_, err := reader.client.Repo(world.repoId).ReadHead(t.Context(), &EvsReadArgs{Path: "a.txt", Fresh: true, NoWait: true}, &bytes.Buffer{})
		return err
	}
	storageCurrentRemoteTestReach(t, device, states)
	if err := read(); err != nil {
		t.Fatal(err)
	}
	// speaks as sidecarId, which must bring no dial
	ignored := func(what string, sidecarId Id) {
		t.Helper()
		link := device.storageRemoteInUse().link
		heardAt := func() time.Time {
			link.stateLock.Lock()
			defer link.stateLock.Unlock()
			return link.heardAt
		}
		before := heardAt()
		storagePeerHeard(device, sidecarId, false)
		if after := heardAt(); !after.Equal(before) {
			t.Fatalf("%s's word brought a dial", what)
		}
	}
	for _, storeFirst := range []bool{true, false} {
		holder.goAway()
		storageCurrentRemoteTestCloseIdle(handle)
		// past the window in which the word of the round before keeps the short schedule
		clock.advance(time.Hour)
		clock.flushArmed()
		if err := read(); !errors.Is(err, ErrEvsHolderOffline) {
			t.Fatalf("a read while the holder is away: %v", err)
		}
		storageCurrentRemoteTestAwaitReachable(t, states, false)
		for _, wait := range []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute} {
			clock.awaitArmed(t, wait)
			clock.advance(wait)
		}
		clock.awaitArmed(t, 10*time.Minute)
		if storeFirst {
			holder.comeBack()
		}
		ignored("another device", evsTestId("another device"))
		storagePeerHeard(device, holder.holderId, false)
		if !storeFirst {
			clock.awaitArmed(t, time.Second)
			holder.comeBack()
			clock.advance(time.Second)
		}
		storageCurrentRemoteTestAwaitBack(t, device, states)
		if err := read(); err != nil {
			t.Fatalf("a read once the holder is back: %v", err)
		}
		// the holder's word had the redials go on the short schedule for this long, also those of the next time it is away
		clock.advance(device.storageRemoteInUse().link.settings.HolderWaitWindow)
	}

	// the store moves to another device, which is away: the one that held it speaks for nothing now
	next := newStorageCurrentRemoteTestHolder(t, world)
	next.holderId = evsTestId("next store indexer")
	next.genesis = holder.genesis
	device.setStorageRemoteDial(func(checked *StorageHolder) StorageHolderDial {
		if checked.SidecarId == next.holderId {
			return next.remoteDial(checked)
		}
		return holder.remoteDial(checked)
	})
	storageCurrentTestDesignate(device, next.holderId, "next desk")
	if _, err := device.completeStoreJoin(next.genesis, &next.holderId); err != nil {
		t.Fatal(err)
	}
	next.goAway()
	handle = storageCurrentRemoteTestUse(t, reader, device)
	if err := read(); !errors.Is(err, ErrEvsHolderOffline) {
		t.Fatalf("a read while the next holder is away: %v", err)
	}
	storageCurrentRemoteTestAwaitReachable(t, states, false)
	ignored("the device that held the store before", holder.holderId)
	next.comeBack()
	storagePeerHeard(device, next.holderId, false)
	storageCurrentRemoteTestAwaitReachable(t, states, true)
}

// A holder that is switched off ends none of its streams: a request on one that was open ends by the keepalive, and says
// the holder is offline, as a dial of it does. Where the holder is back, one that only reads goes again on a new stream
// and is answered (HOME-7), and one that changes something keeps its own error, since the holder may have taken it.
func TestStorageCurrentRemoteHolderSwitchedOffInRequest(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	clock := newTestArmedClock()
	device := newStorageCurrentRemoteTestDevice(t, holder, clock)
	reader := world.reader(t, evsTestId("reader"))
	storageCurrentRemoteTestUse(t, reader, device)
	read := func(ctx context.Context) error {
		_, err := reader.client.Repo(world.repoId).ReadHead(ctx, &EvsReadArgs{Path: "a.txt", Fresh: true, NoWait: true}, &bytes.Buffer{})
		return err
	}
	if err := read(t.Context()); err != nil {
		t.Fatal(err)
	}
	unansweredCall := func(ctx context.Context, call func(ctx context.Context) error, end func()) error {
		t.Helper()
		silent, answers := holder.fallSilent(true), make(chan error, 1)
		go func() { answers <- call(ctx) }()
		select {
		case <-silent:
		case <-time.After(testSocketAwaitTimeout):
			t.Fatal("the request never reached the holder")
		}
		end()
		select {
		case err := <-answers:
			return err
		case <-time.After(testSocketAwaitTimeout):
			t.Fatal("the request never ended")
			return nil
		}
	}
	unanswered := func(ctx context.Context, end func()) error {
		t.Helper()
		return unansweredCall(ctx, read, end)
	}

	if err := unanswered(t.Context(), holder.restartUnsaid); err != nil || !device.StorageStatus().HolderReachable {
		t.Errorf("the holder restarted under a read: %v", err)
	}
	write := func(ctx context.Context) error {
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, StorageServiceUrl+"/evs/v1/repos/"+evsUrlId(world.repoId)+"/push", strings.NewReader("a push"))
		if err != nil {
			return err
		}
		response, err := device.storageRemoteInUse().transport.RoundTrip(request)
		if err == nil {
			response.Body.Close()
		}
		return err
	}
	var ended *SocketCodeError
	err := unansweredCall(t.Context(), write, holder.restart)
	if errors.Is(err, ErrEvsHolderOffline) || !errors.As(err, &ended) || !device.StorageStatus().HolderReachable {
		t.Errorf("a present holder left the write unanswered: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := unanswered(ctx, cancel); !errors.Is(err, context.Canceled) || !device.StorageStatus().HolderReachable {
		t.Errorf("the caller gave the request up: %v", err)
	}
	err = unanswered(t.Context(), holder.goAway)
	if offline, ok := EvsHolderOfflineOf(err); !ok || offline.Holder != "desk" || !offline.Since.Equal(clock.Now()) || !errors.Is(err, ErrStorageHolderOffline) {
		t.Errorf("the holder was switched off under the request: %v", err)
	}
	if device.StorageStatus().HolderReachable {
		t.Error("a holder that was switched off reads reachable")
	}
	holder.fallSilent(false)
	holder.comeBack()
	if err := device.RetryStoreHolder(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := read(t.Context()); err != nil {
		t.Errorf("once the holder is back: %v", err)
	}

	// a push that the holder had is no push that never reached it, though the dial that asks after it fails
	err = unansweredCall(t.Context(), write, holder.goAway)
	if offline, ok := EvsHolderOfflineOf(err); !ok || !offline.Unanswered || !evsPushMayHaveCommitted(err) {
		t.Errorf("the holder was switched off under a push: %v", err)
	}
	err = write(t.Context())
	if offline, ok := EvsHolderOfflineOf(err); !ok || offline.Unanswered || evsPushMayHaveCommitted(err) {
		t.Errorf("a push once the holder is known to be away: %v", err)
	}
	holder.fallSilent(false)
}

// The holder's hints reach the member generation and refresh its subscription leases.
func TestStorageCurrentRemoteHearsTheHoldersHints(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	holder := newStorageCurrentRemoteTestHolder(t, leases)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	test := newEvsSubscribeTest(t, world, leases, newEvsTestStore(t))
	// the hourly resync half an hour on, out of this test's way, and the rounds' timers fired by no one
	test.client.subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
	test.client.clock = &evsSubscribeLoopClock{evsTestClock: test.clock, armed: make(chan time.Duration, 64), fire: make(chan time.Time)}
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})

	// a generation whose dispatcher has a push feed, which the resident's side never answers here
	fixture := newTestSubprotocol(t, nil)
	pushClient, err := newPushClient(t.Context(), &PushClientEnv{
		Subprotocol: fixture.subprotocol,
		Store:       newTestPushStore(),
		Clock:       newTestEnvelopeClock(),
		Log:         NewNoopLogger(),
	}, func(ctx context.Context, cursor []byte) (*protocol.PollResponse, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pushClient.Close()
	ctx, cancel := context.WithCancel(context.Background())
	queue := newSidecarComponentQueue(ctx, 4, 1024*1024, &sidecarQueueCounters{}, NewNoopLogger())
	component := NewEvsComponent(test.client)
	defer func() {
		cancel()
		queue.closeAndWait()
		component.Close()
	}()
	if err := component.Attach(&SidecarEnv{Ctx: ctx, Subprotocol: fixture.subprotocol, queue: queue}); err != nil {
		t.Fatal(err)
	}
	// hosted carries no hints stream: none opens until the client's store is the holder's
	if stats := holder.router.Stats(); stats.StreamCount != 0 {
		t.Fatalf("%d hints streams to a store the client does not use", stats.StreamCount)
	}
	handle := storageCurrentRemoteTestUse(t, test, device)
	testSocketAwait(t, holder.hintsOpened, "the hints stream")

	// the subscription's lease rides evs/store
	listened := &evsTestChanges{}
	test.client.AddRepoChangeListener(&world.repoId, listened.add)
	if _, err := test.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs"}}); err != nil {
		t.Fatal(err)
	}
	if !holder.sawRoute(http.MethodPost, "/subscriptions") || len(leases.fields()) != 1 {
		routes, _, _ := holder.seen()
		t.Fatalf("the lease did not reach the holder: %q", routes)
	}

	// another device pushes: the holder's hint reaches the feed's lane, the evs: subscribers and the subscription's
	// read, which goes back over evs/store and is verified
	version := world.push(&evsTestChange{path: "docs/b", content: []byte("b")})
	_, chain := world.head()
	delta, err := proto.Marshal(&protocol.EvsHeadChanged{RefId: world.refId.Bytes(), Version: version, Chain: chain[:]})
	if err != nil {
		t.Fatal(err)
	}
	topic := PushTopicEvs(world.repoId)
	hint := func(sequence uint64, delta []byte) {
		t.Helper()
		if err := holder.router.Hint(ctx, []connect.Id{connect.Id(holder.peer.ClientId)}, &ClientHint{
			Topic: topic, Version: sequence, Kind: uint32(protocol.MessageType_EVS_HEAD_CHANGED), Body: delta,
		}); err != nil {
			t.Fatal(err)
		}
	}
	hint(1, delta)
	awaitCtx, cancelAwait := context.WithTimeout(ctx, testSocketAwaitTimeout)
	defer cancelAwait()
	if err := listened.await(awaitCtx, version); err != nil {
		t.Fatal(err)
	}
	if change := listened.last(); change.Version != version || !slices.Equal(change.Paths, []string{"docs"}) || change.SignerSidecarId != world.signer.sidecarId {
		t.Fatalf("the hinted change %+v", change)
	}
	if _, credentials, _ := holder.seen(); len(credentials) != 0 || storageCurrentRemoteTestMinted(test) != 0 {
		t.Fatalf("the subscription showed the holder %q", credentials)
	}

	// gkm's hints hear the holder's too: the same lane feeds the gkm: family they subscribe to, and the notice reads as
	// the commit wake a resident's hint would
	groupId := evsTestId("a group of the store")
	gkmNotices := make(chan PushNotice, 16)
	removeGkm, err := fixture.subprotocol.Subscribe(PushTopicGkmGroupPrefix, func(notice PushNotice) { gkmNotices <- notice })
	if err != nil {
		t.Fatal(err)
	}
	defer removeGkm()
	if err := holder.router.Hint(ctx, []connect.Id{connect.Id(holder.peer.ClientId)}, &ClientHint{
		Topic: PushTopicGkmGroup(groupId), Version: 3, Kind: uint32(protocol.MessageType_GKM_HINT),
	}); err != nil {
		t.Fatal(err)
	}
	gkmNotice := testSocketAwait(t, gkmNotices, "the holder's gkm hint")
	if wake, err := gkmHintWakeOf(gkmNotice); err != nil || wake == nil || wake.Kind != protocol.GkmHintKind_GKM_HINT_COMMIT ||
		wake.GroupId == nil || *wake.GroupId != groupId || wake.Generation != 3 {
		t.Fatalf("the gkm wake %+v of %+v: %v", wake, gkmNotice, err)
	}
	// The sequential holder stream dispatched the EVS notice before this GKM wake.
	// Wait for the EVS queue to consume it even if the initial resync delivered the change first.
	evsQueueDrained := make(chan struct{})
	if !queue.offer(0, func(context.Context) { close(evsQueueDrained) }) {
		t.Fatal("the generation refused the EVS hint barrier")
	}
	testSocketAwait(t, evsQueueDrained, "the EVS hint queue barrier")
	if got := test.client.hintedVersion(world.repoId, world.refId); got != version {
		t.Fatalf("the client was hinted %d", got)
	}
	if got := pushClient.Version(topic); got != 1 {
		t.Fatalf("the feed holds the repo's topic at %d", got)
	}

	// the client's store swaps away: the holder's stream closes, and none stands to a store the client left
	if err := test.client.SetStoreEndpoint(StorageEndpoint{Url: "https://evs.example", Transport: &evsTestTransport{handler: leases}, Token: test.tokens.token}); err != nil {
		t.Fatal(err)
	}
	testSocketAwait(t, holder.hintsClosed, "the hints stream's end")
	if stats := holder.router.Stats(); stats.StreamCount != 0 {
		t.Fatalf("%d hints streams after the swap", stats.StreamCount)
	}
	// the lease is asked of that store at once, and the swap back waits for it: one still owed would reach the holder at
	// any later time, also as the first after the restart
	subscriber := test.client.subscriber
	owed := func() bool {
		subscriber.stateLock.Lock()
		defer subscriber.stateLock.Unlock()
		for _, state := range subscriber.subscriptions {
			if state.leasedAt.IsZero() {
				return true
			}
		}
		return false
	}
	for {
		_, rounded := subscriber.roundCount.Get()
		if !owed() {
			break
		}
		select {
		case <-rounded:
		case <-awaitCtx.Done():
			t.Fatal("the lease was never asked of the other store")
		}
	}
	// and back: one stream again, whose hints still reach the subscription
	if err := test.client.SetStoreEndpoint(handle.Evs()); err != nil {
		t.Fatal(err)
	}
	testSocketAwait(t, holder.hintsOpened, "the hints stream again")
	if stats := holder.router.Stats(); stats.StreamCount != 1 {
		t.Fatalf("%d hints streams after the swap back", stats.StreamCount)
	}
	version = world.push(&evsTestChange{path: "docs/c", content: []byte("c")})
	_, chain = world.head()
	delta, err = proto.Marshal(&protocol.EvsHeadChanged{RefId: world.refId.Bytes(), Version: version, Chain: chain[:]})
	if err != nil {
		t.Fatal(err)
	}
	hint(2, delta)
	if err := listened.await(awaitCtx, version); err != nil {
		t.Fatal(err)
	}

	// the holder restarts, losing the leases it kept in memory with every stream: the hints stream reopens at once, and
	// its reset's completion has the subscription re-create its lease (§11.10's Local stores), a listing of the repo's
	// leases first, then the lease on the round after it
	loopClock := test.client.clock.(*evsSubscribeLoopClock)
	posts := leases.postCount()
	leases.stateLock.Lock()
	lists := leases.lists
	leases.stateLock.Unlock()
	holder.drainServed()
	leases.lose()
	holder.restart()
	testSocketAwait(t, holder.hintsClosed, "the hints stream's end at the restart")
	testSocketAwait(t, holder.hintsOpened, "the hints stream after the restart")
	holder.awaitServed(t, loopClock, http.MethodPost+" /evs/v1/subscriptions")
	leases.stateLock.Lock()
	listed := leases.lists - lists
	leases.stateLock.Unlock()
	if leases.postCount() != posts+1 || len(leases.fields()) != 1 || listed < 1 {
		t.Fatalf("after the restart: %d lease posts after %d listings, leases %q", leases.postCount()-posts, listed, leases.fields())
	}
	// and its hints reach the subscription again
	version = world.push(&evsTestChange{path: "docs/d", content: []byte("d")})
	_, chain = world.head()
	delta, err = proto.Marshal(&protocol.EvsHeadChanged{RefId: world.refId.Bytes(), Version: version, Chain: chain[:]})
	if err != nil {
		t.Fatal(err)
	}
	hint(3, delta)
	if err := listened.await(awaitCtx, version); err != nil {
		t.Fatal(err)
	}

	// InUse moves to another store: the store this device dialed closes, its hints stream with it
	device.setStorageLimits(&QuotaLimits{Tier: "pro"})
	if ref, err := device.FollowStoreMoved(StorageMoveClaim{Mode: StorageModeHosted}); err != nil || ref.Mode != StorageModeHosted {
		t.Fatalf("the move to hosted: %+v, %v", ref, err)
	}
	testSocketAwait(t, holder.hintsClosed, "the hints stream's end at the move")
	if device.storageRemoteInUse() != nil {
		t.Fatal("a remote store is in use after the move")
	}
	if err := device.RetryStoreHolder(ctx); err != nil {
		t.Fatalf("a retry with no holder to dial: %v", err)
	}
}

// The dial carries a verified Genesis from the selected store or the existing enrollment anchor.
func TestStorageCurrentRemoteDialsOnlyUnderAGenesisItTrusts(t *testing.T) {
	holder := newStorageCurrentRemoteTestHolder(t, http.NotFoundHandler())
	instance, _, _ := enrolledInstance(t)
	deviceId := NewId()
	device := newTestStorageSidecar(t, instance, deviceId)
	device.setStorageRemoteDial(holder.remoteDial)
	storageCurrentTestCloseRemotes(t, device)
	device.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	checked := func() []*StorageHolder {
		holder.stateLock.Lock()
		defer holder.stateLock.Unlock()
		return slices.Clone(holder.checked)
	}
	// a network store whose Genesis this device can name by neither a join nor its anchor is dialed nowhere: no
	// hosted values stand in for it
	named := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holder.holderId, Name: "desk"}
	handle := device.StoreHandle(named)
	if !errors.Is(handle.Err(), ErrStorageStoreUnreachable) || handle.Evs().Transport != nil || len(checked()) != 0 {
		t.Fatalf("a store with no Genesis: %v, %d dials checked", handle.Err(), len(checked()))
	}
	if _, err := handle.LogClient(); !errors.Is(err, ErrStorageStoreUnreachable) {
		t.Fatalf("its log client: %v", err)
	}
	// a ref with no holder, and another device's island, reach nothing either
	if handle := device.StoreHandle(StorageStoreRef{Mode: StorageModeNetwork}); !errors.Is(handle.Err(), ErrStorageStoreUnreachable) {
		t.Fatalf("a network store with no holder: %v", handle.Err())
	}
	if handle := device.StoreHandle(StorageStoreRef{Mode: StorageModeIsland, HolderId: &holder.holderId, GenesisSha256: holder.genesis}); !errors.Is(handle.Err(), ErrStorageStoreUnreachable) || len(checked()) != 0 {
		t.Fatalf("another device's island: %v", handle.Err())
	}
	// the anchor is the Genesis this device trusts for its network: a store named with none is dialed under it
	anchored := storageCurrentTestGenesis("the anchor")
	if err := device.TrustFirstUse(anchored); err != nil {
		t.Fatal(err)
	}
	handle = device.StoreHandle(named)
	if handle.Err() != nil {
		t.Fatal(handle.Err())
	}
	if holders := checked(); len(holders) != 1 || holders[0].SidecarId != holder.holderId || holders[0].Mark != SocketStoreAppModeNetwork ||
		!bytes.Equal(holders[0].StoreGenesis, anchored) {
		t.Fatalf("the dial under the anchor is checked against %+v", holders)
	}
	// the store's own Genesis, once the device read it, is another store than the anchor's
	joined := named.clone()
	joined.GenesisSha256 = holder.genesis
	other := device.StoreHandle(joined)
	if other.Err() != nil || other.Evs().Transport == handle.Evs().Transport {
		t.Fatalf("a store under another Genesis: %v", other.Err())
	}
	if holders := checked(); len(holders) != 2 || !bytes.Equal(holders[1].StoreGenesis, holder.genesis) {
		t.Fatalf("the dials are checked against %+v", holders)
	}
	// one store per holder and Genesis, whatever name the ref carries now
	renamed := joined.clone()
	renamed.Name = "rack"
	if again := device.StoreHandle(renamed); again.Evs().Transport != other.Evs().Transport || len(checked()) != 2 {
		t.Fatal("a renamed holder is dialed apart")
	}
	// the holder itself reaches its store in process, never over its own socket
	self := device.StoreHandle(StorageStoreRef{Mode: StorageModeNetwork, HolderId: &deviceId, GenesisSha256: holder.genesis})
	if _, remote := self.Evs().Transport.(*storageRemoteTransport); remote || len(checked()) != 2 {
		t.Fatal("the holder dials its own store")
	}
}

// The store a device holds itself names the Genesis of its log, by which what the device queued for the network's store while
// another device held it finds it there (EvsClient.queueSource), and none before it has a log.
func TestStorageCurrentRemoteOwnStoreNamesItsLogsGenesis(t *testing.T) {
	net := newStorageJoinTestNet(t, "the own store's network", "laptop")
	device := newStorageJoinTestDevice(t, net.networkId, net.owner)
	device.sidecar.clock = &identityTestClock{current: time.UnixMilli(net.timeMs)}
	setTestStorageMode(t, device.sidecar, StorageModeIsland, net.owner.sidecarId)
	component := newTestStorageComponent(t, device.sidecar, false)
	component.Opened(&SidecarStoreEnv{NetworkId: net.networkId, Log: device.sidecar.log})
	service := component.Service()
	if service == nil {
		t.Fatal("the island did not open")
	}
	ownId := net.owner.sidecarId
	handle := NewStorageInProcessStoreHandle(StorageStoreRef{Mode: StorageModeIsland, HolderId: &ownId}, service, &StoragePeer{
		NetworkId: net.networkId, ClientId: NewId(), SidecarId: ownId, InProcess: true,
	})
	own, ok := handle.Evs().Transport.(interface{ StorageGenesisSha256() [sha256.Size]byte })
	if !ok {
		t.Fatalf("the own store's transport names no Genesis: %T", handle.Evs().Transport)
	}
	if genesis := own.StorageGenesisSha256(); genesis != ([sha256.Size]byte{}) {
		t.Fatalf("a store with no log names the Genesis %x", genesis)
	}
	rows := map[[sha256.Size]byte][]byte{}
	for digest, content := range net.source.rows {
		rows[digest] = content
	}
	run, err := verifyConfigAdoptRun(service.ConfigSequencer().settings.Verifier, net.signedGenesis, net.entries, rows)
	if err != nil {
		t.Fatal(err)
	}
	run.descended = true
	if err := service.ConfigSequencer().WriteRun(t.Context(), net.networkId, run); err != nil {
		t.Fatal(err)
	}
	if genesis, want := own.StorageGenesisSha256(), bridge.GenesisChain(net.signedGenesis); genesis != want {
		t.Fatalf("the store names the Genesis %x, not its log's %x", genesis, want)
	}
}

// The store a device holds itself carries its hints beside its routes too, in process (storage_current.go): what
// another device pushed to it reaches the holder's own push feed as it reaches every other device's.
func TestStorageCurrentRemoteOwnStoreCarriesItsHintsInProcess(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeIsland), &thisId
	}); err != nil {
		t.Fatal(err)
	}
	component := newTestStorageComponent(t, sidecar, false)
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	service := component.Service()
	if service == nil {
		t.Fatal("the island did not open")
	}
	peer := &StoragePeer{NetworkId: testNetworkId, ClientId: NewId(), SidecarId: thisId, InProcess: true}
	handle := NewStorageInProcessStoreHandle(StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId}, service, peer)
	source, ok := handle.Evs().Transport.(StorageHintSource)
	if !ok || source.HintHolderId() != thisId {
		t.Fatalf("the own store's transport carries no hints: %T", handle.Evs().Transport)
	}
	if handle.Gkm().Transport != handle.Evs().Transport || handle.Log().Transport != handle.Evs().Transport {
		t.Fatal("the own store's endpoints ride apart")
	}
	// the routes still answer through it, with no token
	response, err := (&http.Client{Transport: handle.Evs().Transport}).Get(StorageServiceUrl + "/evs/v1/no-such-route")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()

	feed, _, _ := newTestPushHolderLane(t)
	topic := PushTopicEvs(evsTestId("a repo of the island"))
	notices := make(chan PushNotice, 16)
	if _, err := feed.subscribe(PushTopicEvsPrefix, func(notice PushNotice) { notices <- notice }); err != nil {
		t.Fatal(err)
	}
	opened := make(chan struct{}, 16)
	stop, err := source.FeedHints(t.Context(), newPushHolderLane(feed, source.HintHolderId()), func() {
		select {
		case opened <- struct{}{}:
		default:
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	// the stream's reset completed: where the holder's own clients re-create their leases
	testSocketAwait(t, opened, "the own store's stream opened")
	// a push another device made: the engine hints the holder's own client, in the stream's reset or after it
	if err := service.Push().Hint(t.Context(), []connect.Id{connect.Id(peer.ClientId)}, &ClientHint{
		Topic: topic, Version: 7, Kind: uint32(protocol.MessageType_EVS_HEAD_CHANGED), Body: []byte("head"),
	}); err != nil {
		t.Fatal(err)
	}
	if notice := testSocketAwait(t, notices, "the own store's hint"); notice.Topic != topic || notice.Version != 7 {
		t.Fatalf("the notice %+v", notice)
	}
	if version := feed.version(topic); version != 7 {
		t.Fatalf("the feed holds the topic at %d", version)
	}
	// stop ends the stream: the store's close, which waits for every stream it served, finds none left open
	stop()
	component.Close()
	if stats := service.Push().Stats(); stats.StreamCount != 0 {
		t.Fatalf("%d hints streams after the stop", stats.StreamCount)
	}
}

// own as the device of net that follows its log and uses the store holder keeps.
func newStorageExportTestDevice(t *testing.T, net *testConfigNet, own testConfigDevice, holder *storageCurrentRemoteTestHolder) *Sidecar {
	t.Helper()
	instance := newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, net.networkId)
	device := newTestStorageSidecar(t, instance, own.sidecarId)
	device.networkId = &net.networkId
	device.setIdentity(nil, &SidecarIdentity{NetworkId: net.networkId, SidecarId: own.sidecarId, IdentityPublicKey: own.publicKey()})
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}}
	client.configLog.Store(net.log)
	device.configFollower.Store(&SidecarConfigFollower{client: client, state: NewMonitorValue(SidecarConfigFollowerStanding)})
	device.setStorageRemoteDial(holder.remoteDial)
	storageCurrentTestCloseRemotes(t, device)
	device.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	storageCurrentTestDesignate(device, holder.holderId, "nas")
	if ref, err := device.CompleteStoreJoin(holder.genesis); err != nil || !storageCurrentTestIs(ref, StorageModeNetwork, &holder.holderId) {
		t.Fatalf("the join: %+v, %v", ref, err)
	}
	return device
}

// A holder's evs that hands out its store's log alone: every page and object is of the one snapshot it took.
type storageExportTestHolder struct {
	objects *protocol.EvsStoreObjectsReply
	bodies  map[string][]byte
}

// The store of net's network whose log has the first entryCount of its entries.
func newStorageExportTestHolder(t *testing.T, net *testConfigNet, entryCount int) *storageExportTestHolder {
	t.Helper()
	cluster := newMemoryBlobCluster()
	sequencer := NewConfigSequencer(cluster, &ConfigSequencerSettings{Clock: &identityTestClock{current: time.UnixMilli(net.timeMs)}}, nil)
	run, err := verifyConfigAdoptRun(sequencer.settings.Verifier, net.signedGenesis, net.entries[:entryCount], maps.Clone(net.source.rows))
	if err != nil {
		t.Fatal(err)
	}
	run.descended = true
	if err := sequencer.WriteRun(t.Context(), net.networkId, run); err != nil {
		t.Fatal(err)
	}
	infos, more, err := cluster.List(t.Context(), "", "", 1000)
	if err != nil || more {
		t.Fatalf("the store's objects: more %t, %v", more, err)
	}
	holder := &storageExportTestHolder{objects: &protocol.EvsStoreObjectsReply{}, bodies: map[string][]byte{}}
	for _, info := range infos {
		object, err := cluster.Get(t.Context(), info.Key)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(object.Body)
		object.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(body)
		holder.bodies[info.Key] = body
		holder.objects.Objects = append(holder.objects.Objects, &protocol.EvsListedObject{Key: info.Key, ByteCount: uint64(len(body)), Sha256: digest[:]})
	}
	return holder
}

func (self *storageExportTestHolder) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if key, ok := strings.CutPrefix(request.URL.Path, "/evs/v1/store/object/"); ok {
		writer.Write(self.bodies[key])
		return
	}
	body, err := proto.Marshal(self.objects)
	if err != nil {
		http.Error(writer, err.Error(), http.StatusInternalServerError)
		return
	}
	id := evsTestId("the snapshot")
	writer.Header().Set("Content-Type", "application/x-protobuf")
	writer.Header().Set(EvsStoreSnapshotHeader, hex.EncodeToString(id[:]))
	writer.Header().Set(EvsStoreSnapshotTimeHeader, "1")
	writer.Write(body)
}

// The store another device holds is exported only where its log holds all this device has verified of it: a holder set
// back behind this device hands out a store that is no export of the network's.
func TestStorageExportRefusesAHolderBehindThisDevice(t *testing.T) {
	net := newStorageJoinTestNet(t, "network of an exported store", "owner")
	net.consentedMember("member")
	for entryCount, want := range map[int]error{len(net.entries): nil, len(net.entries) - 1: ErrStorageExportInvalid} {
		holder := newStorageCurrentRemoteTestHolder(t, newStorageExportTestHolder(t, net, entryCount))
		snapshot, err := newStorageExportTestDevice(t, net, net.owner, holder).remoteExportSnapshot(t.Context())
		if !errors.Is(err, want) || (snapshot == nil) != (want != nil) {
			t.Fatalf("a holder with %d entries of %d: %+v, %v", entryCount, len(net.entries), snapshot, err)
		}
		if snapshot != nil {
			if !proto.Equal(snapshot.Tip(), net.log.State().Pin()) {
				t.Errorf("the export ends at %v, not at %v", snapshot.Tip(), net.log.State().Pin())
			}
			snapshot.Release()
		}
	}
}

// A store that stays open on a device though it isn't the one in use, whose export would be one of files that are gone.
type storageExportTestStoreLeft struct {
	StorageHeld
	exports int
}

func (self *storageExportTestStoreLeft) Standing() bool {
	return true
}

func (self *storageExportTestStoreLeft) Export(context.Context, *StorageHeldExportArgs) (*StorageExportResult, error) {
	self.exports += 1
	return nil, errors.New("the store that isn't in use was exported")
}

// An export is of the store in use, wherever another one is open: a device whose storage moved on reads the storage of the
// device that has it now, and one that the files still arrive in reads the device they come from. While that device is away
// the export ends and writes nothing.
func TestStorageExportLeavesAStoreThatIsNotInUseAlone(t *testing.T) {
	for _, c := range []struct {
		name string
		// what the device is in the middle of
		during func(t *testing.T, device *Sidecar, ownId Id)
	}{
		{name: "after its storage moved on", during: func(*testing.T, *Sidecar, Id) {}},
		{name: "while the files arrive", during: func(t *testing.T, device *Sidecar, ownId Id) {
			if err := device.BeginStoreMoveDurably(); err != nil {
				t.Fatal(err)
			}
			storageCurrentTestDesignate(device, ownId, "desk")
		}},
	} {
		t.Log(c.name)
		net := newStorageJoinTestNet(t, "network of a store left open", "owner")
		net.consentedMember("member")
		holder := newStorageCurrentRemoteTestHolder(t, newStorageExportTestHolder(t, net, len(net.entries)))
		device := newStorageExportTestDevice(t, net, net.owner, holder)
		(&storageJoinTestDevice{t: t, device: net.owner, networkId: net.networkId, instance: device.instance, sidecar: device}).keepsItsKeys()
		left := &storageExportTestStoreLeft{}
		leg := &sidecarConnectLeg{}
		if err := leg.addComponent(&storageComponent{sidecar: device, service: left}); err != nil {
			t.Fatal(err)
		}
		device.leg = leg
		c.during(t, device, net.owner.sidecarId)
		export := func() (*StorageExportResult, int, error) {
			root := t.TempDir()
			folder, err := NewStorageDirFolder(root)
			if err != nil {
				t.Fatal(err)
			}
			result, exportErr := device.StorageExport(t.Context(), folder, nil)
			entries, err := os.ReadDir(root)
			if err != nil {
				t.Fatal(err)
			}
			return result, len(entries), exportErr
		}
		result, _, err := export()
		if err != nil || result.Manifest == nil || !holder.sawRoute(http.MethodGet, "/evs/v1/store/objects") {
			t.Fatalf("the export of the store in use: %+v, %v", result, err)
		}
		holder.goAway()
		if result, count, err := export(); !errors.Is(err, ErrStorageHolderOffline) || result != nil || count != 0 {
			t.Errorf("an export while the store in use is away: %+v, %d written, %v", result, count, err)
		}
		if left.exports != 0 {
			t.Errorf("the store that isn't in use was exported %d times", left.exports)
		}
	}
}

// A store of this device's own whose export does what the test says.
type storageExportTestStoreOwn struct {
	StorageHeld
	export func() (*StorageExportResult, error)
}

func (self *storageExportTestStoreOwn) Standing() bool {
	return true
}

func (self *storageExportTestStoreOwn) Export(context.Context, *StorageHeldExportArgs) (*StorageExportResult, error) {
	return self.export()
}

// A device that is named the network's holder closes its store and opens it again. An export asked for in between waits for
// it, one that the closing cut is made of the store that is open then, once, and one whose store stands says what it failed
// on. None says that this device doesn't hold the storage.
func TestStorageExportWaitsForItsOwnStoreToOpenAgain(t *testing.T) {
	errCut, errDisk := errors.New("the store closed"), errors.New("the disk doesn't answer")
	for _, c := range []struct {
		name string
		// the store is closed as the export is asked for, and not by its first read
		closed bool
		// what the store that is open again answers
		again   error
		want    error
		exports int
	}{
		{name: "asked while it is closed", closed: true, exports: 1},
		{name: "cut by the closing", exports: 2},
		{name: "cut by the closing, and failed after it", again: errDisk, want: errDisk, exports: 2},
		{name: "failed on a store that stands", closed: true, again: errDisk, want: errDisk, exports: 1},
	} {
		t.Log(c.name)
		device, deviceId := newStorageCurrentTestSidecar(t)
		device.RefreshCurrentStore()
		storageCurrentTestDesignate(device, deviceId, "desk")
		if ref := device.RefreshCurrentStore(); !storageCurrentTestIs(ref, StorageModeNetwork, &deviceId) {
			t.Fatalf("the device named the network's holder uses %+v", ref)
		}
		component, exports, made := &storageComponent{sidecar: device}, 0, &StorageExportResult{}
		opened := &storageExportTestStoreOwn{export: func() (*StorageExportResult, error) {
			exports += 1
			if c.again != nil {
				return nil, c.again
			}
			return made, nil
		}}
		closes := func() {
			component.stateLock.Lock()
			defer component.stateLock.Unlock()
			component.service, component.reconciled = nil, make(chan struct{})
		}
		opensAgain := func() {
			component.stateLock.Lock()
			defer component.stateLock.Unlock()
			close(component.reconciled)
			component.service, component.reconciled = opened, nil
		}
		if c.closed {
			closes()
		} else {
			component.service = &storageExportTestStoreOwn{export: func() (*StorageExportResult, error) {
				exports += 1
				closes()
				return nil, errCut
			}}
		}
		leg := &sidecarConnectLeg{}
		if err := leg.addComponent(component); err != nil {
			t.Fatal(err)
		}
		device.leg = leg
		folder, err := NewStorageDirFolder(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		var result *StorageExportResult
		ended := make(chan error, 1)
		go func() {
			var err error
			result, err = device.StorageExport(t.Context(), folder, nil)
			ended <- err
		}()
		awaitTestParked(t, "the export to wait for the store", "select", "sidecar.(*storageComponent).heldSettled", ended)
		opensAgain()
		if err := <-ended; !errors.Is(err, c.want) || c.want == nil && result != made || exports != c.exports {
			t.Errorf("the export: %+v, %v, asked %d times", result, err, exports)
		}
	}
}

// §11.12's store row: the store another device holds is asked for whole by an Owner's consented device alone, for one
// snapshot of it, and a member's device refuses itself before it asks; neither writes to the folder.
func TestStorageExportAsksTheHolderForAnOwnerAlone(t *testing.T) {
	net := newTestConfigNet(t)
	_, member := net.consentedMember("member")
	body, err := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		device testConfigDevice
		want   error
		asks   bool
	}{
		// this holder keeps no snapshot
		{name: "the owner's", device: net.owner, want: ErrStorageExportIncomplete, asks: true},
		{name: "a member's", device: member, want: ErrStorageExportOwner},
	} {
		holder := newStorageCurrentRemoteTestHolder(t, &storageCurrentTestAnswer{status: http.StatusNotFound, body: body})
		device := newStorageExportTestDevice(t, net, c.device, holder)
		root := t.TempDir()
		folder, err := NewStorageDirFolder(root)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := device.StorageExport(t.Context(), folder, nil); !errors.Is(err, c.want) {
			t.Errorf("%s export: %v", c.name, err)
		}
		if asked := holder.sawRoute(http.MethodGet, "/evs/v1/store/objects"); asked != c.asks {
			t.Errorf("%s export asked the holder: %t", c.name, asked)
		}
		if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
			t.Errorf("%s export wrote %v, %v", c.name, entries, err)
		}
	}
}
