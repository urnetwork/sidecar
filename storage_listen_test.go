//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The holder's evs/store listener (storage_listen.go) on its socket component, with the scripted registrations service,
// the pipe seam and a scripted store: the registration carries the mark, store_genesis, evs-store and max_streams
// Storage.ListenStreamCount, with no Authorize and no grant; a restricted Hello is admitted at the store's word alone,
// any classifier error denied; each admitted stream reaches the service with the caller its Hello verified, its
// StoreOpen header first; a header of another version or kind resets the stream RST_PROTOCOL and none within the
// header timeout RST_PEER_TIMEOUT, neither reaching the service; StoreChanged resets with RST_REVOKED the streams whose
// caller the store now refuses every route; Handle takes only the Sidecar's own routes; Listen refuses evs/store; and an
// island's registration follows its log at each pass of the join and is made anew once the service ended it.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A store whose word on each caller a test sets, recording every stream it serves.
type testStorageListenService struct {
	stateLock sync.Mutex
	refuse    error
	asked     int
	served    chan *testStorageServed
	mounted   map[string]StorageRouteAccess
}

// One stream the store served: its kind and the caller.
type testStorageServed struct {
	kind protocol.StoreOpenKind
	peer *StoragePeer
	conn net.Conn
}

func newTestStorageListenService() *testStorageListenService {
	return &testStorageListenService{served: make(chan *testStorageServed, 16), mounted: map[string]StorageRouteAccess{}}
}

func (self *testStorageListenService) ServeStream(ctx context.Context, conn net.Conn, peer *StoragePeer) error {
	kind, err := ReadStoreOpen(conn)
	if err != nil {
		conn.Close()
		return err
	}
	self.served <- &testStorageServed{kind: kind, peer: peer, conn: conn}
	return nil
}

func (self *testStorageListenService) ClassifyCaller(peer *StoragePeer) (*StoragePeer, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked += 1
	if self.refuse != nil {
		return nil, self.refuse
	}
	classified := peer.clone()
	classified.Class = StoragePeerAdmitted
	return classified, nil
}

func (self *testStorageListenService) Mount(pattern string, access StorageRouteAccess, handler http.Handler) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.mounted[pattern] = access
	return nil
}

func (self *testStorageListenService) setRefuse(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refuse = err
}

var testStoreGenesis = bytes.Repeat([]byte{0x5a}, 32)

// The listeners' header timeout here, one no other timer of the fixture's arms.
const testStorageHeaderTimeout = 47 * time.Second

// A store ticket for listener: no position and no grant (owner decision 816).
func testStorageTicket(t testing.TB, fixture *testListenFixture, listener *SocketListener) []byte {
	return fixture.ticket(t, listener, func(ticket *protocol.SocketTicket) {
		ticket.PolicyVersion = 0
	})
}

func TestStorageListenRegistersAndJudgesEachCaller(t *testing.T) {
	fixture := newTestListenFixture(t)
	service := newTestStorageListenService()
	listener, err := newStorageListener(t.Context(), fixture.component, service, SocketStoreAppModeIsland, testStoreGenesis, 1024, testStorageHeaderTimeout)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	socketListener := listener.SocketListener()
	if socketListener.namespace != SocketNamespaceStore || socketListener.target != "abcdefghij:"+SocketStoreName ||
		socketListener.admission.maxStreams != 1024 {
		t.Fatalf("listener %v %q %d", socketListener.namespace, socketListener.target, socketListener.admission.maxStreams)
	}
	// the registration: evs/store in the clear, its mark and store_genesis, evs-store, max_streams 1024, no grant asked
	var registration *SocketRegistration
	for registration == nil {
		page := testSocketAwait(t, fixture.service.pages, "a registrations page")
		for _, candidate := range page.Registrations {
			if candidate.Name == SocketStoreName {
				registration = candidate
			}
		}
	}
	if registration.AppMode != SocketStoreAppModeIsland || !bytes.Equal(registration.StoreGenesis, testStoreGenesis) ||
		registration.Protocol != SocketStoreProtocol || registration.Version != SocketStoreProtocolVersion ||
		registration.MaxStreams != 1024 || registration.NameToken != nil || len(registration.Claim) == 0 {
		t.Fatalf("registration %+v", registration)
	}
	if len(fixture.authorized) != 0 {
		t.Errorf("a store listen called Authorize: %d", len(fixture.authorized))
	}

	// a restricted Hello, admitted at the store's word, with no grant in this device's policy
	fixture.policy.inbound = map[Id]bool{}
	fixture.dialer.Restricted = true
	fixture.dialer.IdentityPublicKey = bytes.Repeat([]byte{0x22}, 32)
	dialerEnd, err := fixture.open(socketListener, fixture.request(testStorageTicket(t, fixture, socketListener)))
	if err != nil {
		t.Fatalf("a restricted caller: %v", err)
	}
	header := StoreOpenHeader(protocol.StoreOpenKind_STORE_OPEN_HTTP)
	if _, err := dialerEnd.Write(header[:]); err != nil {
		t.Fatal(err)
	}
	served := testSocketAwait(t, service.served, "a served stream")
	if served.kind != protocol.StoreOpenKind_STORE_OPEN_HTTP || served.peer.SidecarId != fixture.dialer.SidecarId ||
		served.peer.ClientId != fixture.dialerId || served.peer.NetworkId != testRegistrarNetworkId ||
		!bytes.Equal(served.peer.IdentityPublicKey, fixture.dialer.IdentityPublicKey) || served.peer.InProcess {
		t.Fatalf("served %+v", served.peer)
	}
	if listener.StreamCount() != 1 {
		t.Fatalf("%d streams", listener.StreamCount())
	}

	// a state that still admits it keeps it; one that refuses it every route resets it revoked
	listener.StoreChanged()
	if listener.StreamCount() != 1 {
		t.Fatalf("a standing caller lost its stream")
	}
	service.setRefuse(ErrStoragePeerUnknown)
	listener.StoreChanged()
	if listener.StreamCount() != 1 {
		t.Fatalf("an unloaded state reset a stream")
	}
	service.setRefuse(ErrStoragePeerRefused)
	listener.StoreChanged()
	var readBuffer [1]byte
	_, readErr := dialerEnd.Read(readBuffer[:])
	var resetErr *socketStreamResetError
	if !errors.As(readErr, &resetErr) || resetErr.Code != protocol.StreamResetCode_RST_REVOKED {
		t.Fatalf("a revoked caller's stream: %v", readErr)
	}
	if listener.StreamCount() != 0 {
		t.Fatalf("%d streams after a revocation", listener.StreamCount())
	}

	// The listener distinguishes a refusal from an unloaded state.
	if _, err := fixture.open(socketListener, fixture.request(testStorageTicket(t, fixture, socketListener))); testRejectCode(err) != protocol.StreamRejectCode_SR_DENIED {
		t.Errorf("a refused caller: %v", err)
	}
	service.setRefuse(ErrStoragePeerUnknown)
	if _, err := fixture.open(socketListener, fixture.request(testStorageTicket(t, fixture, socketListener))); testRejectCode(err) != protocol.StreamRejectCode_SR_RETRY {
		t.Errorf("an unloaded store: %v", err)
	}
	service.setRefuse(nil)

	// a header of another version or kind resets its stream PROTOCOL, and a stream with none resets PEER_TIMEOUT at
	// the header timeout on the listener's clock; the service sees neither
	for _, header := range [][]byte{{2, 1}, {1, 3}, {1, 0}} {
		dialerEnd, err := fixture.open(socketListener, fixture.request(testStorageTicket(t, fixture, socketListener)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := dialerEnd.Write(header); err != nil {
			t.Fatal(err)
		}
		_, readErr := dialerEnd.Read(readBuffer[:])
		if !errors.As(readErr, &resetErr) || resetErr.Code != protocol.StreamResetCode_RST_PROTOCOL {
			t.Fatalf("header %x: %v", header, readErr)
		}
	}
	fixture.clock.flushArmed()
	silent, err := fixture.open(socketListener, fixture.request(testStorageTicket(t, fixture, socketListener)))
	if err != nil {
		t.Fatal(err)
	}
	fixture.clock.awaitArmed(t, testStorageHeaderTimeout)
	fixture.clock.advance(testStorageHeaderTimeout)
	_, readErr = silent.Read(readBuffer[:])
	if !errors.As(readErr, &resetErr) || resetErr.Code != protocol.StreamResetCode_RST_PEER_TIMEOUT {
		t.Fatalf("a stream with no header: %v", readErr)
	}
	select {
	case served := <-service.served:
		t.Fatalf("a stream with no valid header was served: %+v", served)
	default:
	}
	if listener.StreamCount() != 0 {
		t.Fatalf("%d streams after the refused headers", listener.StreamCount())
	}

	// Listen and a second store listen of the name are refused
	if _, err := fixture.component.listen(t.Context(), &SocketAddress{Name: SocketStoreName}, nil, false); err == nil {
		t.Errorf("Listen took evs/store")
	}
	if _, err := fixture.component.listenStore(t.Context(), &socketStoreListen{mark: SocketStoreAppModeIsland, storeGenesis: testStoreGenesis, maxStreams: 1}); err == nil {
		t.Errorf("a store listen with no classifier")
	}
}

// A restricted peer reaches no other namespace's listener (D-PROTO-25).
func TestStorageListenRestrictedPeerReachesNoOtherName(t *testing.T) {
	fixture := newTestListenFixture(t)
	listener := fixture.listen(t, "db/primary", nil)
	defer listener.Close()
	fixture.dialer.Restricted = true
	if _, err := fixture.open(listener, fixture.request(fixture.ticket(t, listener, nil))); testRejectCode(err) != protocol.StreamRejectCode_SR_DENIED {
		t.Fatalf("a restricted caller on an application name: %v", err)
	}
}

// Handle takes the pairing route, remote mail and the Sidecar's other paths, never the keyless service's.
func TestStorageListenHandleTakesOnlyTheSidecarsRoutes(t *testing.T) {
	fixture := newTestListenFixture(t)
	service := newTestStorageListenService()
	listener, err := newStorageListener(t.Context(), fixture.component, service, SocketStoreAppModeNetwork, testStoreGenesis, 4, testStorageHeaderTimeout)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	handler := http.NotFoundHandler()
	for _, c := range []struct {
		pattern string
		access  StorageRouteAccess
		ok      bool
	}{
		{pattern: StorageStorePairRoute, access: StorageRoutePairing, ok: true},
		{pattern: StorageStorePairRoute, access: StorageRouteScoped, ok: false},
		{pattern: StorageRemoteMailPrefix, access: StorageRoutePairedMail, ok: true},
		{pattern: StorageRemoteMailPrefix + "send", access: StorageRoutePairing, ok: false},
		{pattern: "/evs/v1/objects/", access: StorageRouteScoped, ok: false},
		{pattern: "/gkm/wraps", access: StorageRouteScoped, ok: false},
		{pattern: "/network/config/statement", access: StorageRoutePreAdmission, ok: false},
		{pattern: "/evs/v1", access: StorageRouteScoped, ok: false},
	} {
		err := listener.Handle(c.pattern, c.access, handler)
		if (err == nil) != c.ok {
			t.Errorf("%s %v: %v", c.pattern, c.access, err)
		}
	}
	if service.mounted[StorageStorePairRoute] != StorageRoutePairing || service.mounted[StorageRemoteMailPrefix] != StorageRoutePairedMail || len(service.mounted) != 2 {
		t.Errorf("mounted %v", service.mounted)
	}
}

// A paired island on fixture, listed on evs/store by its component as pairing asks, and its registration.
func newTestListedIsland(t *testing.T, fixture *testListenFixture) (*storageComponent, *StorageListener) {
	t.Helper()
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeIsland), &thisId
	}); err != nil {
		t.Fatal(err)
	}
	sidecar.SetCurrentStoreGenesis(testStoreGenesis)
	networkId := testNetworkId
	component := &storageComponent{sidecar: sidecar, networkId: &networkId, service: &StorageService{}}
	leg := &sidecarConnectLeg{sidecar: sidecar}
	for _, listed := range []SidecarComponent{fixture.component, component} {
		if err := leg.addComponent(listed); err != nil {
			t.Fatal(err)
		}
	}
	sidecar.leg = leg
	func() {
		sidecar.storage.pairingLock.Lock()
		defer sidecar.storage.pairingLock.Unlock()
		sidecar.storage.pairing = newIslandPairingEngine(islandPairingDeps{
			clock:       sidecar.clock,
			settings:    func() *SidecarStoragePairingSettings { return sidecar.storageSettings().Pairing },
			networkId:   testNetworkId,
			journalLock: &sidecar.storage.pairingJournal,
			allowed:     func() error { return nil },
			admitted:    func() []PairedPeer { return []PairedPeer{{SidecarId: NewId()}} },
			listen: func(ctx context.Context, wanted bool) error {
				return component.syncPairingListen(ctx, networkId, wanted)
			},
		})
	}()
	if err := sidecar.islandPairings().syncListen(); err != nil {
		t.Fatal(err)
	}
	listener := testListedIslandListener(component)
	if listener == nil {
		t.Fatal("the paired island is not listed")
	}
	t.Cleanup(func() {
		if listener := testListedIslandListener(component); listener != nil {
			listener.Close()
		}
	})
	return component, listener
}

// The registration component holds for its island now.
func testListedIslandListener(component *storageComponent) *StorageListener {
	component.stateLock.Lock()
	defer component.stateLock.Unlock()
	return component.pairingListener
}

// An island whose registration the service ended is listed again by the join's next pass, which that end wakes: until the
// next limits answer nobody could find it, and a person who opened pairing was told that it was listed. One the service
// still refuses is tried again.
func TestStorageIslandIsListedAgainOnceTheServiceEndedItsListing(t *testing.T) {
	fixture := newTestListenFixture(t)
	component, listener := newTestListedIsland(t, fixture)
	setStatus := func(status SocketRegistrationStatus) {
		fixture.service.stateLock.Lock()
		defer fixture.service.stateLock.Unlock()
		fixture.service.status = status
	}
	setStatus(SocketRegistrationStatusRevoked)
	listener.SocketListener().ended(SocketRegistrationStatusRevoked)
	testSocketAwait(t, component.sidecar.storageJoin().wake, "a wake of the join's pass")
	component.sidecar.storageJoinPass(t.Context())
	awaitTestState(t, "the refused listing's next try", func() bool {
		component.stateLock.Lock()
		defer component.stateLock.Unlock()
		return !component.relisting && 0 < component.relistRetry
	})
	if held := testListedIslandListener(component); held != listener {
		t.Fatal("the island's ended registration is forgotten though none took its place")
	}
	setStatus(SocketRegistrationStatusOk)
	component.sidecar.storageJoinPass(t.Context())
	awaitTestState(t, "the island's new listing", func() bool {
		held := testListedIslandListener(component)
		return held != nil && held != listener && !held.ended()
	})
}

// The join's pass, which each entry of the island's log wakes, resets the stream of a device the island's store refuses
// since: its hints stream told an unpaired or a revoked device of the island's changes for as long as it stayed open. So
// does the listing that a pairing asks for while the registration stands.
func TestStorageIslandResetsAStreamItsNewestStateRefuses(t *testing.T) {
	for name, follow := range map[string]func(component *storageComponent){
		"the join's pass": func(component *storageComponent) { component.sidecar.storageJoinPass(t.Context()) },
		"the listing asked for again": func(component *storageComponent) {
			networkId := func() Id {
				component.stateLock.Lock()
				defer component.stateLock.Unlock()
				return *component.networkId
			}()
			if err := component.syncPairingListen(t.Context(), networkId, true); err != nil {
				t.Fatal(err)
			}
		},
	} {
		fixture := newTestListenFixture(t)
		fixture.dialer.IdentityPublicKey = bytes.Repeat([]byte{0x22}, 32)
		component, held := newTestListedIsland(t, fixture)
		// the same registration over a scripted service, whose word on a caller the test changes
		held.Close()
		service := newTestStorageListenService()
		listener, err := newStorageListener(t.Context(), fixture.component, service, SocketStoreAppModeIsland, testStoreGenesis, 1024, testStorageHeaderTimeout)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			component.stateLock.Lock()
			defer component.stateLock.Unlock()
			component.pairingListener = listener
		}()
		dialerEnd, err := fixture.open(listener.SocketListener(), fixture.request(testStorageTicket(t, fixture, listener.SocketListener())))
		if err != nil {
			t.Fatal(err)
		}
		header := StoreOpenHeader(protocol.StoreOpenKind_STORE_OPEN_HINTS)
		if _, err := dialerEnd.Write(header[:]); err != nil {
			t.Fatal(err)
		}
		testSocketAwait(t, service.served, "a served stream")
		follow(component)
		if listener.StreamCount() != 1 {
			t.Fatalf("%s: a standing device lost its stream", name)
		}
		service.setRefuse(ErrStoragePeerRefused)
		follow(component)
		// the reset comes with the pass itself, so the read finds it; a stream left open ends the read here
		dialerEnd.SetReadDeadline(time.Now().Add(testSocketAwaitTimeout))
		var readBuffer [1]byte
		_, readErr := dialerEnd.Read(readBuffer[:])
		var resetErr *socketStreamResetError
		if !errors.As(readErr, &resetErr) || resetErr.Code != protocol.StreamResetCode_RST_REVOKED {
			t.Fatalf("%s: the stream of a device the island refuses since: %v", name, readErr)
		}
	}
}

// A store whose state goes while a caller's open is admitted asks it to come again, as it does one that comes later: a
// caller told that it is denied would dial no more. One the store refuses by then is denied.
func TestStorageListenRetriesAnOpenItsStoreStoppedJudging(t *testing.T) {
	for _, c := range []struct {
		refuse error
		code   protocol.StreamRejectCode
	}{
		{refuse: ErrStoragePeerUnknown, code: protocol.StreamRejectCode_SR_RETRY},
		{refuse: ErrStoragePeerRefused, code: protocol.StreamRejectCode_SR_DENIED},
	} {
		fixture := newTestListenFixture(t)
		service := newTestStorageListenService()
		listener, err := newStorageListener(t.Context(), fixture.component, service, SocketStoreAppModeIsland, testStoreGenesis, 1024, testStorageHeaderTimeout)
		if err != nil {
			t.Fatal(err)
		}
		fixture.dialer.IdentityPublicKey = bytes.Repeat([]byte{0x22}, 32)
		socketListener := listener.SocketListener()
		_, listenerEnd := newSocketStreamPipe(1024)
		err = socketListener.acceptStream(t.Context(), fixture.generation, fixture.request(testStorageTicket(t, fixture, socketListener)), func() socketStream {
			service.setRefuse(c.refuse)
			return listenerEnd
		}, nil)
		if count := listener.StreamCount(); testRejectCode(err) != c.code || count != 0 {
			t.Errorf("a store that answers %v as the stream is counted: %v, %d streams", c.refuse, err, count)
		}
		listener.Close()
	}
}
