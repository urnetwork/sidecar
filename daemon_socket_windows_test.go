//go:build windows && !ios_extension && !sidecar_http

package sidecar

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"
)

// A connection that says when its write has returned.
type testWrittenConn struct {
	net.Conn
	written chan struct{}
}

func (self *testWrittenConn) Write(content []byte) (int, error) {
	defer close(self.written)
	return self.Conn.Write(content)
}

// A daemon too busy to read has the event of a hook that has left, on Windows as elsewhere: the pipe keeps the hello and
// a call of the largest payload while nobody reads, so the hook's write ends before its time does and the daemon reads
// both once it comes to them. It is compiled on the windows leg and run by hand on a Windows host.
func TestDaemonPipeKeepsTheCallOfAHookThatLeft(t *testing.T) {
	sid, err := daemonUserSid()
	if err != nil {
		t.Fatal(err)
	}
	path := daemonPipePath(sid, "test-"+NewId().String()[:8])
	listener, err := listenDaemon(path, DefaultSidecarSettings().LocalSettings)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		defer close(accepted)
		if conn, err := listener.Accept(); err == nil {
			accepted <- conn
		}
	}()
	conn, err := dialDaemon(t.Context(), path, false)
	if err != nil {
		t.Fatal(err)
	}
	daemonConn, ok := <-accepted
	if !ok {
		t.Fatal("the daemon accepted no hook")
	}
	defer daemonConn.Close()
	if deadline, ok := t.Deadline(); ok {
		// a pipe with no room fails the write in time to say so
		conn.SetWriteDeadline(time.Now().Add(time.Until(deadline) / 2))
	}
	payload := strings.Repeat("a", int(DefaultSidecarSettings().Ingest.PayloadByteCount))
	hello := &DaemonHello{Mode: DaemonModeHook, Version: Version, Harness: "claude", First: &DaemonFirstCall{Method: "hook.event", Params: payload}}
	written := make(chan struct{})
	go func() {
		// the hook's time is up, and it leaves
		<-written
		conn.Close()
	}()
	if _, sent, err := startDaemonClient(&testWrittenConn{Conn: conn, written: written}, hello, DefaultDaemonClientSettings()); !sent {
		t.Fatalf("the hook left without its event: %v", err)
	}
	reader := bufio.NewReader(daemonConn)
	if _, err := reader.ReadBytes('\n'); err != nil {
		t.Fatalf("no hello stands: %s", err)
	}
	if call, err := reader.ReadString('\n'); err != nil || !strings.Contains(call, payload) {
		t.Fatalf("%d bytes of the call stand: %v", len(call), err)
	}
}
