//go:build !sidecar_http && !ios_extension

// The holder's half of evs/store (§9.9, §11.13.1's socket and caller rows; D-SOCK-17, D-EVS-74, D-ARCH-5): the
// listener a Community store's holder serves its storage service on, judging each caller by its stream's verified
// identity alone.
//
//	listen    NewStorageListener registers evs/store through the socket component's store branch (socket_listen.go's
//	          listenStore): the store's mark and Genesis digest under the claim the registrar signs, max_streams
//	          Storage.ListenStreamCount, no Authorize and no K_sock ring. Its target takes restricted Hellos
//	          (D-PROTO-25), and admission's step 6 is the service's classifier at the store's tip. A refusal is
//	          denied, and an unloaded state asks the dialer to retry (socket_admission.go).
//	open      each admitted stream's StoreOpen header, which rode its OPEN as early data, is read here first: version 1
//	          and kind 1 http or 2 hints pass, and any other version or kind resets the stream with RST_PROTOCOL, a
//	          stream with no header within Storage.StreamIdleTimeout with RST_PEER_TIMEOUT, so the service never sees
//	          either (§9.9's header row)
//	serve     a stream that passed goes to the service's ServeStream as it came, header first, with the StoragePeer its
//	          Hello verified: kind 1 to the service's one http.Server (HTTP/1.1 alone, ConnContext putting the peer in
//	          each request, IdleTimeout Storage.StreamIdleTimeout), which strips Authorization and Cookie and
//	          re-classifies the caller at the tip on every request before the access matrix (storage_listen_routes.go)
//	revoke    StoreChanged, called as the store's verified state moves, asks the classifier again for each open
//	          stream's caller and resets with RST_REVOKED each the store now refuses every route
//
// The service is keyless (I-1): nothing here opens a key, and a stream's bytes are evs's ciphertext and the routes'
// requests as their callers sent them. Nothing here logs a name, a digest or a caller (I-13). Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A stream whose StoreOpen header did not come within the listener's header timeout: it was reset.
var errStorageListenNoHeader = errors.New("storage listener: no StoreOpen header in time")

// What a storage listener serves: the storage service (StorageService), or a test's.
type StorageListenService interface {
	// Serves one stream a peer opened, its StoreOpen header unread (storage_stream.go).
	ServeStream(ctx context.Context, conn net.Conn, peer *StoragePeer) error
	// The store's word on peer at its tip: ErrStoragePeerRefused for a peer it refuses every route,
	// ErrStoragePeerUnknown while its state is not loaded.
	ClassifyCaller(peer *StoragePeer) (*StoragePeer, error)
	// Takes one of the Sidecar's own routes (StorageService.Mount).
	Mount(pattern string, access StorageRouteAccess, handler http.Handler) error
}

// The service's classifier, for a storage listener's admission and StoreChanged.
func (self *StorageService) ClassifyCaller(peer *StoragePeer) (*StoragePeer, error) {
	if peer == nil || peer.InProcess {
		// a stream's caller is never in process
		return nil, ErrStoragePeerRefused
	}
	return self.classify(peer)
}

// What NewStorageListener takes.
type StorageListenerArgs struct {
	// The holder's sidecar, whose socket component registers evs/store. Required.
	Sidecar *Sidecar
	// The store's service. Required.
	Service StorageListenService
	// SocketStoreAppModeNetwork or SocketStoreAppModeIsland.
	Mark string
	// The SHA-256 of the store's Signed Genesis.
	StoreGenesis []byte
	// ListenStreamCount and StreamIdleTimeout. nil for the defaults.
	Settings *SidecarStorageSettings
}

// The holder's evs/store listener: see the file header.
type StorageListener struct {
	service  StorageListenService
	listener *SocketListener
	// the socket component's clock, which the header timeout runs on
	clock Clock
	// how long an admitted stream's StoreOpen header may take: Storage.StreamIdleTimeout
	headerTimeout time.Duration

	ctx    context.Context
	cancel context.CancelFunc
	served chan struct{}

	stateLock sync.Mutex
	streams   map[*storageListenConn]bool
}

// One admitted stream with the caller its Hello verified, counted until it closes.
type storageListenConn struct {
	*SocketConn
	listener  *StorageListener
	peer      *StoragePeer
	closeOnce sync.Once
}

// An admitted stream whose StoreOpen header the listener read and checked, handed to the service as it came: its
// reads give the header first, then the stream's own bytes.
type storageOpenedConn struct {
	*storageListenConn

	readLock sync.Mutex
	header   [2]byte
	// how much of the header the service has read
	headerOffset int
}

// See net.Conn: the header, then the stream.
func (self *storageOpenedConn) Read(b []byte) (int, error) {
	n := func() int {
		self.readLock.Lock()
		defer self.readLock.Unlock()
		n := copy(b, self.header[self.headerOffset:])
		self.headerOffset += n
		return n
	}()
	if 0 < n || len(b) == 0 {
		return n, nil
	}
	return self.storageListenConn.Read(b)
}

// See net.Conn. The stream leaves the listener's count.
func (self *storageListenConn) Close() error {
	defer self.untrack()
	return self.SocketConn.Close()
}

// Takes the stream out of the listener's count, once.
func (self *storageListenConn) untrack() {
	self.closeOnce.Do(func() {
		self.listener.stateLock.Lock()
		defer self.listener.stateLock.Unlock()
		delete(self.listener.streams, self)
	})
}

// The caller an admitted conn's stream verified: its network, client, sidecar and identity key, unclassified.
func storagePeerOfSocketConn(networkId Id, conn *SocketConn) (*StoragePeer, bool) {
	stream, ok := conn.stream.(*socketListenerStream)
	if !ok || stream.request == nil || stream.request.peer == nil {
		return nil, false
	}
	return &StoragePeer{
		NetworkId:         networkId,
		ClientId:          stream.request.sourceId,
		SidecarId:         stream.request.peer.SidecarId,
		IdentityPublicKey: append([]byte(nil), stream.request.peer.IdentityPublicKey...),
	}, true
}

// Registers evs/store and serves args' service on it: see the file header. The listener is live once the sockets
// service's first verdict takes it.
func NewStorageListener(ctx context.Context, args *StorageListenerArgs) (*StorageListener, error) {
	if args == nil || args.Sidecar == nil || args.Service == nil {
		return nil, errors.New("storage listener: a sidecar and a service are required")
	}
	if err := checkSocketStoreMark(args.Mark, args.StoreGenesis); err != nil {
		return nil, err
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSidecarStorageSettings()
	}
	component := args.Sidecar.socketComponent()
	if component == nil {
		return nil, &net.OpError{Op: "listen", Net: "ur", Err: &SocketCodeError{Err: ErrSocketUnavailable}}
	}
	return newStorageListener(ctx, component, args.Service, args.Mark, args.StoreGenesis, settings.ListenStreamCount, settings.StreamIdleTimeout)
}

// NewStorageListener's body on component.
func newStorageListener(ctx context.Context, component *SocketComponent, service StorageListenService, mark string, storeGenesis []byte, maxStreams int, headerTimeout time.Duration) (*StorageListener, error) {
	if headerTimeout <= 0 {
		return nil, fmt.Errorf("%w: a store listener's header timeout is positive", errInvalidSettings)
	}
	listener, err := component.listenStore(ctx, &socketStoreListen{
		mark:         mark,
		storeGenesis: storeGenesis,
		maxStreams:   maxStreams,
		classifier:   storageCallerClassifier(service, component.log),
	})
	if err != nil {
		return nil, &net.OpError{Op: "listen", Net: "ur", Err: err}
	}
	return serveStorageListener(listener, service, component.clock, headerTimeout), nil
}

// The admission's classifier over service. What refuses a device is logged once a reason, since the device itself is
// told only that nothing answers, or that it is denied.
func storageCallerClassifier(service StorageListenService, log Logger) StorageCallerClassifier {
	log = loggerOrDefault(log)
	var last atomic.Pointer[string]
	return func(networkId Id, clientId Id, sidecarId Id, identityPublicKey []byte) error {
		_, err := service.ClassifyCaller(&StoragePeer{
			NetworkId:         networkId,
			ClientId:          clientId,
			SidecarId:         sidecarId,
			IdentityPublicKey: identityPublicKey,
		})
		if err != nil {
			reason := err.Error()
			if previous := last.Swap(&reason); previous == nil || *previous != reason {
				log.Infof("[storage]a device's stream to the store held here was refused: %s", reason)
			}
		}
		return err
	}
}

// Serves service on listener's admitted streams until Close, each stream's header within headerTimeout on clock.
func serveStorageListener(listener *SocketListener, service StorageListenService, clock Clock, headerTimeout time.Duration) *StorageListener {
	ctx, cancel := context.WithCancel(context.Background())
	self := &StorageListener{
		service:       service,
		listener:      listener,
		clock:         clockOrReal(clock),
		headerTimeout: headerTimeout,
		ctx:           ctx,
		cancel:        cancel,
		served:        make(chan struct{}),
		streams:       map[*storageListenConn]bool{},
	}
	go self.serve()
	return self
}

// Hands each admitted stream to the service.
func (self *StorageListener) serve() {
	defer close(self.served)
	for {
		conn, err := self.listener.AcceptSocket(self.ctx)
		if err != nil {
			return
		}
		peer, ok := storagePeerOfSocketConn(self.listener.networkId, conn)
		if !ok {
			// admission takes no stream without a Hello on evs/store, so this is no caller to serve
			conn.Abort()
			continue
		}
		tracked := &storageListenConn{SocketConn: conn, listener: self, peer: peer}
		added := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.ctx.Err() != nil {
				return false
			}
			self.streams[tracked] = true
			return true
		}()
		if !added {
			conn.Abort()
			return
		}
		go self.serveStream(tracked)
	}
}

// Checks one admitted stream's StoreOpen header and hands the stream to the service: see the file header's open and
// serve rows.
func (self *StorageListener) serveStream(conn *storageListenConn) {
	header, err := self.readStoreOpen(conn)
	if err != nil {
		code := protocol.StreamResetCode_RST_PROTOCOL
		if errors.Is(err, errStorageListenNoHeader) {
			code = protocol.StreamResetCode_RST_PEER_TIMEOUT
		}
		// out of the count before the dialer can see the reset
		conn.untrack()
		conn.SocketConn.reset(code)
		return
	}
	opened := &storageOpenedConn{storageListenConn: conn, header: header}
	// kind 1 hands the stream to the http.Server and returns; kind 2 serves until it ends
	if err := self.service.ServeStream(self.ctx, opened, conn.peer); err != nil {
		conn.untrack()
	}
}

// The stream's StoreOpen header once it passes ParseStoreOpen: ErrStoreOpenInvalid for another version or kind,
// errStorageListenNoHeader once the header timeout has reset the stream, or the stream's error.
func (self *StorageListener) readStoreOpen(conn *storageListenConn) ([2]byte, error) {
	var header [2]byte
	// the header rode the OPEN, so it is here at once; one that has not come in time ends the stream on this clock
	stop := self.clock.AfterFunc(self.headerTimeout, func() {
		conn.untrack()
		conn.SocketConn.reset(protocol.StreamResetCode_RST_PEER_TIMEOUT)
	})
	_, err := io.ReadFull(conn.SocketConn, header[:])
	if !stop() {
		return header, errStorageListenNoHeader
	}
	if err != nil {
		return header, err
	}
	if _, err := ParseStoreOpen(header); err != nil {
		return header, err
	}
	return header, nil
}

// Whether nothing is served any more: the service ended the registration, or Close was called.
func (self *StorageListener) ended() bool {
	select {
	case <-self.served:
		return true
	default:
		return false
	}
}

// The socket listener under it, for its address and drain.
func (self *StorageListener) SocketListener() *SocketListener {
	return self.listener
}

// How many streams are open now.
func (self *StorageListener) StreamCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.streams)
}

// The store's verified state moved: each open stream whose caller the store now refuses every route resets with
// RST_REVOKED (§6.4's local stores rule). A state not loaded refuses no stream here; each request still fails closed.
func (self *StorageListener) StoreChanged() {
	streams := func() []*storageListenConn {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		streams := make([]*storageListenConn, 0, len(self.streams))
		for stream := range self.streams {
			streams = append(streams, stream)
		}
		return streams
	}()
	for _, stream := range streams {
		if _, err := self.service.ClassifyCaller(stream.peer); errors.Is(err, ErrStoragePeerRefused) {
			stream.SocketConn.reset(protocol.StreamResetCode_RST_REVOKED)
			stream.untrack()
		}
	}
}

// Unlistens and closes every open stream.
func (self *StorageListener) Close() error {
	self.stateLock.Lock()
	self.cancel()
	streams := make([]*storageListenConn, 0, len(self.streams))
	for stream := range self.streams {
		streams = append(streams, stream)
	}
	self.streams = map[*storageListenConn]bool{}
	self.stateLock.Unlock()
	err := self.listener.Close()
	for _, stream := range streams {
		stream.SocketConn.Close()
	}
	<-self.served
	return err
}
