// What is made of a stream that stays open: a listener and a connection, as net's.

package ur

import (
	"context"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/urnetwork/sidecar/protocol/wire"
)

type streamAddr string

func (self streamAddr) Network() string { return "ur" }
func (self streamAddr) String() string  { return string(self) }

// A connection.
type streamConn struct {
	stream  *wire.Stream
	network string
	local   net.Addr
	remote  net.Addr
}

var _ net.Conn = (*streamConn)(nil)

func newStreamConn(stream *wire.Stream, network string, local string, remote string) *streamConn {
	addr := func(address string) net.Addr {
		// modules that ask for a connection's address expect the type that net gives
		if addrPort, err := netip.ParseAddrPort(address); err == nil {
			return net.TCPAddrFromAddrPort(addrPort)
		}
		return streamAddr(address)
	}
	return &streamConn{stream: stream, network: network, local: addr(local), remote: addr(remote)}
}

// io.EOF stays itself, as net's connections have it.
func (self *streamConn) failed(op string, err error) error {
	if err == nil || err == io.EOF {
		return err
	}
	return &net.OpError{Op: op, Net: self.network, Source: self.local, Addr: self.remote, Err: err}
}

func (self *streamConn) Read(p []byte) (int, error) {
	n, err := self.stream.Read(p)
	return n, self.failed("read", err)
}

func (self *streamConn) Write(p []byte) (int, error) {
	n, err := self.stream.Write(p)
	return n, self.failed("write", err)
}

// Ends what this side writes. The other may go on.
func (self *streamConn) CloseWrite() error {
	return self.stream.CloseWrite()
}

func (self *streamConn) Close() error {
	return self.stream.Close()
}

func (self *streamConn) LocalAddr() net.Addr  { return self.local }
func (self *streamConn) RemoteAddr() net.Addr { return self.remote }

func (self *streamConn) SetDeadline(t time.Time) error      { return self.stream.SetDeadline(t) }
func (self *streamConn) SetReadDeadline(t time.Time) error  { return self.stream.SetReadDeadline(t) }
func (self *streamConn) SetWriteDeadline(t time.Time) error { return self.stream.SetWriteDeadline(t) }

// A name that this process holds, by the stream that asked for it.
type streamListener struct {
	call *call
}

func openListener(ctx context.Context, area string, open areaOpen, request *wire.ListenRequest) (*streamListener, *wire.ListenResult, error) {
	result := &wire.ListenResult{}
	call, err := openHost(ctx, area, open, wire.CallListen, request.Address, request, result)
	if err != nil {
		return nil, nil, err
	}
	return &streamListener{call: call}, result, nil
}

// The next visitor's connection.
func (self *streamListener) Accept() (net.Conn, error) {
	for {
		stream, err := self.call.stream.Accept()
		if err != nil {
			// what http.Server looks for once it was shut down
			if err != net.ErrClosed {
				err = self.call.failed(err)
			}
			return nil, &net.OpError{Op: "accept", Net: "ur", Addr: self.Addr(), Err: err}
		}
		// the app writes it as it opens the stream
		head := &wire.VisitorHead{}
		if err := wire.ReadHead(stream, head); err != nil {
			// this visitor is gone, and the next one may come
			stream.Close()
			continue
		}
		remote := head.RemoteAddress
		if remote == "" {
			remote = "visitor"
		}
		return newStreamConn(stream, "ur", self.call.thing, remote), nil
	}
}

// Takes the name back at once. Connections that are open go on.
func (self *streamListener) Close() error {
	return self.call.stream.Close()
}

// The name as it was asked for.
func (self *streamListener) Addr() net.Addr {
	return streamAddr(self.call.thing)
}
