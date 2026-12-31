//go:build darwin || linux

// The helper and its caller take turns inspecting the fake kernel. Unix socket
// traffic alone does not establish a Go happens-before edge for those accesses.
package main

import (
	"net"
	"sync/atomic"
)

// Publish each handoff before sending and observe the peer's handoff after receiving.
type testSocket struct {
	*net.UnixConn
	sent     *atomic.Uint64
	received *atomic.Uint64
}

// Each connection has its own pair of message counters.
func testSockets(client, server *net.UnixConn) (*testSocket, *testSocket) {
	requests, replies := new(atomic.Uint64), new(atomic.Uint64)
	return &testSocket{UnixConn: client, sent: requests, received: replies}, &testSocket{UnixConn: server, sent: replies, received: requests}
}

// The caller publishes any changes to the simulated network.
func (self *testSocket) Write(data []byte) (int, error) {
	self.sent.Add(1)
	return self.UnixConn.Write(data)
}

// The helper publishes its changes and log entries before replying.
func (self *testSocket) WriteMsgUnix(data, rights []byte, addr *net.UnixAddr) (int, int, error) {
	self.sent.Add(1)
	return self.UnixConn.WriteMsgUnix(data, rights, addr)
}

// Observe the send on both normal reads and end of stream.
func (self *testSocket) Read(data []byte) (int, error) {
	n, err := self.UnixConn.Read(data)
	self.received.Load()
	return n, err
}

// Closing the caller hands the kernel back for cleanup.
func (self *testSocket) Close() error {
	self.sent.Add(1)
	return self.UnixConn.Close()
}
