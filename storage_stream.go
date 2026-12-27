//go:build !sidecar_http && !ios_extension

// The StoreOpen stream (§9.9; protocol/storage.proto's StoreOpenKind): every stream to a held store opens with a
// fixed two-byte header, version u8 (1) | kind u8, and any other version or kind resets it.
//
//	kind 1   HTTP/1.1 requests and replies, kept alive, one at a time, served by the service's one http.Server, whose
//	         ConnContext puts the stream's StoragePeer in each request's context (WithStoragePeer); the handler
//	         strips Authorization and Cookie, since a held store reads no token (storage_service.go)
//	kind 2   the holder's hints for an admitted peer: its PushReset parts until one is complete, then each PushHint,
//	         each a protobuf behind a u32be length (storage_push.go's frames); the dialer writes nothing, and the
//	         stream ends when either side closes or the router resets it
//
// DialStream answers one end of a net.Pipe whose other end the service serves, for an in-process caller: the
// island's own Sidecar, whose Transport then reaches every route with no socket and no token. ServeStream serves a
// stream another layer accepted, evs/store's from M5. Barriers storage_stream.open.before and .after sit around a
// stream's header, keyed by its kind.

package sidecar

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The StoreOpen header's version.
const StoreOpenVersion = 1

// The base url a transport over a held store's streams takes: no name resolves, since every request dials the store.
const StorageServiceUrl = "http://evs-store.invalid"

// A header of another version or kind: the stream resets.
var ErrStoreOpenInvalid = errors.New("store open: an unknown version or kind")

// The header opening a stream of kind.
func StoreOpenHeader(kind protocol.StoreOpenKind) [2]byte {
	return [2]byte{StoreOpenVersion, byte(kind)}
}

// Reads a StoreOpen header from reader: its kind, or ErrStoreOpenInvalid for any version but 1 or kind but http and
// hints, or reader's error.
func ReadStoreOpen(reader io.Reader) (protocol.StoreOpenKind, error) {
	var header [2]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return 0, err
	}
	return ParseStoreOpen(header)
}

// header's kind, or ErrStoreOpenInvalid.
func ParseStoreOpen(header [2]byte) (protocol.StoreOpenKind, error) {
	if header[0] != StoreOpenVersion {
		return 0, ErrStoreOpenInvalid
	}
	kind := protocol.StoreOpenKind(header[1])
	switch kind {
	case protocol.StoreOpenKind_STORE_OPEN_HTTP, protocol.StoreOpenKind_STORE_OPEN_HINTS:
		return kind, nil
	}
	return 0, ErrStoreOpenInvalid
}

// A kind 1 stream with the peer that opened it, which ConnContext reads.
type storageStreamConn struct {
	net.Conn
	peer *StoragePeer
}

// The address every stream reports.
type storageStreamAddr struct{}

// The address's network, "store".
func (storageStreamAddr) Network() string { return "store" }

// The address's text, "evs-store".
func (storageStreamAddr) String() string { return "evs-store" }

// The one http.Server's listener: kind 1 streams, handed over as ServeStream reads their headers.
type storageStreamListener struct {
	conns     chan net.Conn
	closed    chan struct{}
	closeOnce sync.Once
}

// An open listener with no stream handed over yet.
func newStorageStreamListener() *storageStreamListener {
	return &storageStreamListener{conns: make(chan net.Conn), closed: make(chan struct{})}
}

// Waits for the next stream handed over, or answers net.ErrClosed once the listener closed.
func (self *storageStreamListener) Accept() (net.Conn, error) {
	select {
	case conn := <-self.conns:
		return conn, nil
	case <-self.closed:
		return nil, net.ErrClosed
	}
}

// Closes the listener, once, which ends Accept and handoff. Streams already handed over are the server's.
func (self *storageStreamListener) Close() error {
	self.closeOnce.Do(func() { close(self.closed) })
	return nil
}

// The address every stream reports.
func (self *storageStreamListener) Addr() net.Addr {
	return storageStreamAddr{}
}

// Hands conn to the server, or answers ErrStorageServiceClosed once the listener closed.
func (self *storageStreamListener) handoff(conn net.Conn) error {
	select {
	case self.conns <- conn:
		return nil
	case <-self.closed:
		return ErrStorageServiceClosed
	}
}

// Starts the one http.Server over the stream listener.
func (self *StorageService) startServer() {
	self.listener = newStorageStreamListener()
	self.server = &http.Server{
		Handler:     self,
		IdleTimeout: self.settings.StreamIdleTimeout,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			if stream, ok := conn.(*storageStreamConn); ok {
				return WithStoragePeer(ctx, stream.peer)
			}
			return ctx
		},
	}
	// HTTP/1.1 alone, as kind 1 says
	self.server.SetKeepAlivesEnabled(true)
	self.served = make(chan struct{})
	go func() {
		defer close(self.served)
		_ = self.server.Serve(self.listener)
	}()
}

// Serves a stream peer opened, reading its header first: kind 1 is handed to the http.Server, which owns it from then
// on, and kind 2 is served here until it ends. Any other header closes conn with ErrStoreOpenInvalid.
func (self *StorageService) ServeStream(ctx context.Context, conn net.Conn, peer *StoragePeer) error {
	if peer == nil {
		conn.Close()
		return fmt.Errorf("%w: no peer", ErrStoragePeerRefused)
	}
	kind, err := ReadStoreOpen(conn)
	if err != nil {
		conn.Close()
		return err
	}
	testHookBarrier("storage_stream.open.before", kind.String())
	defer testHookBarrier("storage_stream.open.after", kind.String())
	switch kind {
	case protocol.StoreOpenKind_STORE_OPEN_HTTP:
		if err := self.listener.handoff(&storageStreamConn{Conn: conn, peer: peer.clone()}); err != nil {
			conn.Close()
			return err
		}
		return nil
	default:
		defer conn.Close()
		if peer.moved {
			return fmt.Errorf("%w: a store that moved gives no hints", ErrStoragePeerRefused)
		}
		return self.serveHints(ctx, conn, peer)
	}
}

// Writes peer's hints to conn until either ends: see the file header's kind 2.
func (self *StorageService) serveHints(ctx context.Context, conn net.Conn, peer *StoragePeer) error {
	classified, err := self.classify(peer)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := self.hints.openStream(classified, cancel)
	if err != nil {
		return err
	}
	var lost atomic.Bool
	defer func() {
		if lost.Load() {
			stream.Lose()
		} else {
			stream.Close()
		}
	}()
	// Closing the connection also wakes a write blocked on a slow subscriber.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	// the dialer writes nothing: a read returns only once it closed, or once its silence or a failure ended the stream
	go func() {
		var discard [1]byte
		if _, err := conn.Read(discard[:]); err != nil && !errors.Is(err, io.EOF) && ctx.Err() == nil {
			lost.Store(true)
		}
		cancel()
	}()
	for {
		frame, err := stream.next(ctx)
		if err != nil {
			return err
		}
		if !self.hostedLogServes(peer) {
			return errStorageHostedLogStale
		}
		var message proto.Message = frame.Hint
		if frame.Reset != nil {
			message = frame.Reset
		}
		if err := writeStorageHintFrame(conn, message); err != nil {
			if ctx.Err() == nil {
				lost.Store(true)
			}
			return err
		}
		if frame.Reset.GetComplete() {
			stream.markResetDelivered()
		}
	}
}

// message behind its u32be length.
func writeStorageHintFrame(writer io.Writer, message proto.Message) error {
	body, err := proto.Marshal(message)
	if err != nil {
		return err
	}
	frame := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(frame, uint32(len(body)))
	copy(frame[4:], body)
	written, err := writer.Write(frame)
	if err == nil && written != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

// The dialer's side of a kind 2 stream: its reset's parts, then its hints.
type StorageHintReader struct {
	reader        io.Reader
	maxByteCount  int
	resetComplete bool
}

// A reader of a kind 2 stream on reader, past its header, refusing a frame over maxByteCount bytes.
func NewStorageHintReader(reader io.Reader, maxByteCount int) *StorageHintReader {
	return &StorageHintReader{reader: reader, maxByteCount: maxByteCount}
}

// The next frame: a PushReset part until one is complete, then a PushHint each.
func (self *StorageHintReader) Next() (*StorageHintFrame, error) {
	var length [4]byte
	if _, err := io.ReadFull(self.reader, length[:]); err != nil {
		return nil, err
	}
	byteCount := binary.BigEndian.Uint32(length[:])
	if self.maxByteCount < int(byteCount) || int(byteCount) < 0 {
		return nil, fmt.Errorf("storage hints: a frame of %d bytes", byteCount)
	}
	body := make([]byte, byteCount)
	if _, err := io.ReadFull(self.reader, body); err != nil {
		return nil, err
	}
	if !self.resetComplete {
		reset := &protocol.PushReset{}
		if err := proto.Unmarshal(body, reset); err != nil {
			return nil, err
		}
		self.resetComplete = reset.GetComplete()
		return &StorageHintFrame{Reset: reset}, nil
	}
	hint := &protocol.PushHint{}
	if err := proto.Unmarshal(body, hint); err != nil {
		return nil, err
	}
	return &StorageHintFrame{Hint: hint}, nil
}

// One end of an in-process stream of kind to the service, as peer, which the service serves on the other end until
// either closes or the service does. peer is the caller's, InProcess for the island's own Sidecar.
func (self *StorageService) DialStream(ctx context.Context, peer *StoragePeer, kind protocol.StoreOpenKind) (net.Conn, error) {
	if _, err := ParseStoreOpen(StoreOpenHeader(kind)); err != nil {
		return nil, err
	}
	if peer == nil {
		return nil, fmt.Errorf("%w: no peer", ErrStoragePeerRefused)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	client, server := net.Pipe()
	peer = peer.clone()
	self.stateLock.Lock()
	if self.closed {
		self.stateLock.Unlock()
		client.Close()
		server.Close()
		return nil, ErrStorageServiceClosed
	}
	self.streams.Add(1)
	self.stateLock.Unlock()
	go func() {
		defer self.streams.Done()
		_ = self.ServeStream(self.ctx, server, peer)
	}()
	stop := context.AfterFunc(ctx, func() { client.Close() })
	defer stop()
	header := StoreOpenHeader(kind)
	if _, err := client.Write(header[:]); err != nil {
		client.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	return client, nil
}

// An http.RoundTripper over kind 1 streams as peer, at most StreamCount at once, each closing after StreamIdleTimeout
// idle. Requests take StorageServiceUrl as their base.
func (self *StorageService) Transport(peer *StoragePeer) http.RoundTripper {
	return storageStreamTransport(self.DialStream, peer, self.settings)
}

// Transport over dial.
func storageStreamTransport(dial func(ctx context.Context, peer *StoragePeer, kind protocol.StoreOpenKind) (net.Conn, error), peer *StoragePeer, settings *SidecarStorageSettings) http.RoundTripper {
	peer = peer.clone()
	return &http.Transport{
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			return dial(ctx, peer, protocol.StoreOpenKind_STORE_OPEN_HTTP)
		},
		MaxConnsPerHost:     settings.StreamCount,
		MaxIdleConnsPerHost: settings.StreamCount,
		IdleConnTimeout:     settings.StreamIdleTimeout,
		DisableCompression:  true,
	}
}
