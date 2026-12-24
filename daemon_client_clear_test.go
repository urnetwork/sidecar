//go:build !windows && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
)

// A daemon's end that keeps the very bytes it was handed beside a copy of them, and answers with one line.
type testHandedConn struct {
	net.Conn
	answer *strings.Reader
	err    error
	handed []byte
	sent   []byte
}

func (self *testHandedConn) Write(data []byte) (int, error) {
	self.handed, self.sent = data, bytes.Clone(data)
	if self.err != nil {
		return 0, self.err
	}
	return len(data), nil
}

func (self *testHandedConn) Read(data []byte) (int, error) { return self.answer.Read(data) }

func (self *testHandedConn) Close() error { return nil }

// A request's bytes are gone once it was sent, or could not be, and the caller's own params are as they were.
func TestDaemonClientClearsWhatItSent(t *testing.T) {
	refused := errors.New("a synthetic refusal")
	for _, writeErr := range []error{nil, refused} {
		conn := &testHandedConn{answer: strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{}}` + "\n"), err: writeErr}
		client := &DaemonClient{settings: DefaultDaemonClientSettings(), conn: conn, reader: bufio.NewReader(conn)}
		params := &DaemonKeychainRecoverParams{Words: []byte("synthetic words that are no code")}
		if err := client.Call(t.Context(), DaemonMethodKeychainRecover, params, true, nil); !errors.Is(err, writeErr) {
			t.Fatalf("answered %v, want %v", err, writeErr)
		}
		if !bytes.Contains(conn.sent, []byte(DaemonMethodKeychainRecover)) || len(conn.handed) != len(conn.sent) {
			t.Fatal("the call was not sent")
		}
		if !bytes.Equal(conn.handed, make([]byte, len(conn.handed))) {
			t.Error("the sent bytes are left behind")
		}
		if string(params.Words) != "synthetic words that are no code" {
			t.Error("the caller's params were changed")
		}
	}
}

// Nor does a line read stay in the reader's buffer, on either side.
func TestReadDaemonLineClearsTheReadersBuffer(t *testing.T) {
	lines := "a synthetic first line\nthe second\n"
	reader := bufio.NewReader(strings.NewReader(lines))
	buffered, err := reader.Peek(len(lines))
	if err != nil {
		t.Fatal(err)
	}
	line, err := readDaemonLine(reader, 64)
	if err != nil || string(line) != "a synthetic first line" {
		t.Fatalf("%q, %v", line, err)
	}
	firstByteCount := strings.IndexByte(lines, '\n') + 1
	if !bytes.Equal(buffered[:firstByteCount], make([]byte, firstByteCount)) || string(buffered[firstByteCount:]) != "the second\n" {
		t.Errorf("the buffer holds %q", buffered)
	}
	if line, err := readDaemonLine(reader, 64); err != nil || string(line) != "the second" {
		t.Fatalf("%q, %v", line, err)
	}
}

// A line longer than the reader's buffer still comes whole.
func TestReadDaemonLineReadsPastItsBuffer(t *testing.T) {
	long := strings.Repeat("a synthetic word ", 40)
	line, err := readDaemonLine(bufio.NewReaderSize(strings.NewReader(long+"\n"), 16), 1024)
	if err != nil || string(line) != long {
		t.Fatalf("%d bytes, %v", len(line), err)
	}
}

// The daemon's own copy of a request's params goes with the handler's end, and with a request that no handler took.
func TestDaemonClearsARequestsParams(t *testing.T) {
	const sent = `{"words":"synthetic words that are no code"}`
	daemon := newDispatchTestDaemon(t)
	if test := daemon.settings.EndedParamsFill; test != 0xff || (&DaemonSettings{}).EndedParamsFill != 0 {
		t.Errorf("a test's daemon fills with %x", test)
	}
	var kept json.RawMessage
	for _, method := range []*DaemonMethod{
		{Name: "synthetic.take", Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			kept = call.Params
			if string(call.Params) != sent {
				t.Errorf("the handler read %q", call.Params)
			}
			return map[string]bool{"ok": true}, nil
		}},
		{Name: "synthetic.refuse", allNetworks: func(params json.RawMessage) bool {
			kept = params
			return true
		}, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			return nil, errors.New("ran where it is refused")
		}},
	} {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	for i, name := range []string{"synthetic.take", "synthetic.refuse", "synthetic.take", "synthetic.refuse"} {
		kept, daemon.settings.EndedParamsFill = nil, []byte{0, 0, 0xff, 0xff}[i]
		response := dispatchTest(daemon, DaemonModeMcp, `{"jsonrpc":"2.0","id":1,"method":"`+name+`","params":`+sent+`}`)
		if refused := name == "synthetic.refuse"; (response.Error != nil) != refused {
			t.Fatalf("%s answered %+v", name, response.Error)
		}
		if want := bytes.Repeat([]byte{daemon.settings.EndedParamsFill}, len(sent)); !bytes.Equal(kept, want) {
			t.Errorf("%s left %q", name, kept)
		}
	}
}
