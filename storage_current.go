//go:build !sidecar_http && !ios_extension

// The store a Community device holds, as its own clients reach it (STORAGE-814 T13; D-CORE-21; §11.13.1's access row):
// the device's storage service in process, through StorageService.Transport with an InProcess peer, at
// StorageServiceUrl. The peer names this device's network, client and sidecar; no Hello binds it and no identity key
// is sent, which the service and the log routes take as the holder's own sidecar (storage_peer.go). No token is minted
// or sent: each endpoint is PeerAuthenticated, and the service strips Authorization anyway. Current and InUse are
// sidecar_store_handle.go's.
//
// The handle's transport carries the service's hints too (StorageHintSource; STORAGE-814 T43): a kind 2 stream in
// process, as the same peer, which the evs component keeps open into its generation's push feed, so the holder's own
// clients hear what other devices pushed to its store as those devices hear it over evs/store (§11.13.1's hints row).
// A store another device holds is storage_current_remote.go's.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/urnetwork/sidecar/protocol"
)

// Gives the store handle the device's own service on the legs that run one.
func init() {
	storageIslandStoreHandle = storageOwnStoreHandle
}

// The handle to the store this device's own service holds, unreachable where no service is open or it serves another
// network.
func storageOwnStoreHandle(sidecar *Sidecar, ref StorageStoreRef) *StorageStoreHandle {
	component := sidecar.storageComponent()
	if component == nil {
		return unreachableStoreHandle(ref, nil)
	}
	component.stateLock.Lock()
	service, openFor, directoryGenesis := component.service, component.networkId, component.directoryGenesis
	component.stateLock.Unlock()
	if source := component.sourceService(ref); source != nil {
		// the island this device left, which only its own moves name (storage_component_source.go)
		service = source
	} else if record, err := sidecar.storageStateRecord(); err == nil && len(ref.GenesisSha256) != 0 &&
		!bytes.Equal(directoryGenesis, record.storeDirectoryGenesis(ref.GenesisSha256)) {
		// the store open is the island where ref names the restored store, or the other way round, while one takes the
		// other's place (storage_restore.go)
		return unreachableStoreHandle(ref, nil)
	}
	networkId := sidecar.enrolledNetworkId()
	identity := sidecar.currentIdentity()
	if service == nil || networkId == nil || identity == nil || openFor == nil || *openFor != *networkId {
		return unreachableStoreHandle(ref, nil)
	}
	peer := &StoragePeer{NetworkId: *networkId, ClientId: identity.ClientId, SidecarId: identity.SidecarId, InProcess: true}
	return newStorageInProcessStoreHandle(ref, service, peer, func() Id {
		// what this device signs names the client that it has now
		now := sidecar.currentIdentity()
		if now == nil || now.NetworkId != peer.NetworkId || now.SidecarId != peer.SidecarId {
			return Id{}
		}
		return now.ClientId
	})
}

// A handle whose every endpoint is service's, in process as peer: no token, peer-authenticated. The island's own
// Sidecar's handle, and a test's.
func NewStorageInProcessStoreHandle(ref StorageStoreRef, service StorageHeld, peer *StoragePeer) *StorageStoreHandle {
	return newStorageInProcessStoreHandle(ref, service, peer, nil)
}

// NewStorageInProcessStoreHandle, for a peer whose client can be another one later: currentClientId says which it is now,
// the zero id for no answer, which keeps the last one.
func newStorageInProcessStoreHandle(ref StorageStoreRef, service StorageHeld, peer *StoragePeer, currentClientId func() Id) *StorageStoreHandle {
	transport := &storageOwnTransport{service: service, currentClientId: currentClientId, transport: service.Transport(peer), peer: peer.clone()}
	endpoint := StorageEndpoint{Url: StorageServiceUrl, Transport: transport, PeerAuthenticated: true}
	return &StorageStoreHandle{
		ref:       ref.clone(),
		evs:       endpoint,
		gkm:       endpoint,
		log:       endpoint,
		logClient: NewStorageLogClient(StorageServiceUrl, transport, nil),
	}
}

// The transport to a service in process as one sidecar, and that service's hints beside its routes. A sidecar keeps its id
// when its client is replaced, as after api refused the one before, and the service takes no push whose statement names
// another client than its caller's (evsservice's CheckSignature): so the peer follows the client.
type storageOwnTransport struct {
	service StorageHeld
	// see newStorageInProcessStoreHandle; nil for a peer that stays
	currentClientId func() Id
	stateLock       sync.Mutex
	transport       http.RoundTripper
	peer            *StoragePeer
	// the Genesis of the service's log once it was read: a service serves one log for as long as it is open
	genesis atomic.Pointer[[sha256.Size]byte]
}

var _ StorageHintSource = (*storageOwnTransport)(nil)

// See http.RoundTripper: one request over a kind 1 stream in process.
func (self *storageOwnTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	transport, _ := self.current()
	if owner := storageReadOwner(request.Context()); owner != nil {
		return owner.roundTrip(transport, request, false)
	}
	return transport.RoundTrip(request)
}

// The transport and the peer for the client that the caller has now. The one before keeps the requests it carries.
func (self *storageOwnTransport) current() (http.RoundTripper, *StoragePeer) {
	clientId := Id{}
	if self.currentClientId != nil {
		clientId = self.currentClientId()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if clientId != (Id{}) && clientId != self.peer.ClientId {
		storageCloseIdleStreams(self.transport)
		self.peer = self.peer.clone()
		self.peer.ClientId = clientId
		self.transport = self.service.Transport(self.peer)
	}
	return self.transport, self.peer
}

// Closes the idle streams.
func (self *storageOwnTransport) CloseIdleConnections() {
	transport, _ := self.current()
	storageCloseIdleStreams(transport)
}

// Closes the idle streams of a transport that keeps any.
func storageCloseIdleStreams(transport http.RoundTripper) {
	if closer, ok := transport.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// The holder is the peer's own sidecar: the service runs in its process.
func (self *storageOwnTransport) HintHolderId() Id {
	_, peer := self.current()
	return peer.SidecarId
}

// The Genesis of the log the service holds, by which this device's clients tell that what they made for the store while
// another device held it goes here now (EvsClient.queueSource). Zero while the service has no log or cannot read it.
func (self *storageOwnTransport) StorageGenesisSha256() [sha256.Size]byte {
	if genesis := self.genesis.Load(); genesis != nil {
		return *genesis
	}
	state, err := self.service.LogState(self.service.Context())
	if err != nil || state == nil {
		return [sha256.Size]byte{}
	}
	genesis := state.genesisChain
	self.genesis.Store(&genesis)
	return genesis
}

// Keeps one kind 2 stream to the service open into lane, in process, until ctx ends or stop
// (StorageHintSource.FeedHints): storage_hints.go's dialer over DialStream, so a service that closed and opened again
// is found again at its retry, and opened runs at each stream's reset, a service that restarted having lost its
// leases.
func (self *storageOwnTransport) FeedHints(ctx context.Context, lane *PushHolderLane, opened func()) (func(), error) {
	dialer, err := NewStorageHintDialer(ctx, &StorageHintDialerArgs{
		Dial: func(ctx context.Context) (net.Conn, error) {
			_, peer := self.current()
			return self.service.DialStream(ctx, peer, protocol.StoreOpenKind_STORE_OPEN_HINTS)
		},
		Lane:     lane,
		Opened:   opened,
		Settings: self.service.StorageSettings(),
		Clock:    self.service.StorageClock(),
	})
	if err != nil {
		return nil, err
	}
	return dialer.Close, nil
}
