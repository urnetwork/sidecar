package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/sidecar/mcp"
)

// These names and settings are synthetic. No command defaults to this identifier.
const testRelayEvsName = "meter.example/evs-read"
const testRelayEvsSettings = `{"unit":"accepted-relay-http-request-response-with-framing-retries-and-key-lookups","requiredNullable":true}`

type testRelayEvs struct {
	*testRelay
	dials atomic.Int32
	done  chan struct{}
	err   error
}

// Run the actual stdin, daemon reader, loss and replay lifecycle. Substitute
// only the dial after hello, using a new net.Pipe for each connection.
func newTestRelayEvs(t *testing.T, name string) *testRelayEvs {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	cli, _, _ := newTestUrCli("unused")
	cli.settings.RelayEvsReadExtension = name
	input, writer := io.Pipe()
	relay := &testRelayEvs{
		testRelay: &testRelay{sessions: make(chan *testScriptedSession, 4), stdin: writer, stdout: newSyncBuffer()},
		done:      make(chan struct{}),
	}
	cli.stdin, cli.stdout, cli.stderr = input, relay.stdout, newSyncBuffer()
	dial := func(ctx context.Context) (*urRelayConnection, error) {
		relay.dials.Add(1)
		left, right := net.Pipe()
		session := &testScriptedSession{lines: make(chan []byte, 8), stream: right}
		select {
		case relay.sessions <- session:
		case <-ctx.Done():
			left.Close()
			right.Close()
			return nil, ctx.Err()
		}
		go func() {
			defer right.Close()
			reader := bufio.NewReader(right)
			for {
				line, err := reader.ReadBytes('\n')
				if err != nil {
					return
				}
				select {
				case session.lines <- bytes.TrimSuffix(line, []byte("\n")):
				case <-ctx.Done():
					return
				}
			}
		}()
		return newUrRelayConnection(left, left), nil
	}
	go func() {
		defer close(relay.done)
		relay.err = runUrRelay(ctx, cli, cli.settings.RelayEvsReadExtension, dial)
	}()
	t.Cleanup(func() {
		cancel()
		writer.Close()
		input.Close()
		select {
		case <-relay.done:
		case <-time.After(urTestTimeout):
			t.Error("the pipe relay did not close")
		}
	})
	return relay
}

func (self *testRelayEvs) expectFresh(t *testing.T, session *testScriptedSession, ids ...string) {
	t.Helper()
	session.stream.(io.Closer).Close()
	select {
	case <-self.done:
	case <-self.sessions:
		t.Fatal("an EVS offer was silently replayed")
	case <-time.After(urTestTimeout):
		t.Fatal("the meter relay never stopped")
	}
	if self.err != errUrRelayEvsReadReconnect || self.dials.Load() != 1 {
		t.Fatalf("stopped with %v after %d dials", self.err, self.dials.Load())
	}
	raw := self.stdout.String()
	if strings.Count(raw, `"retryable":true`) != len(ids) || strings.Contains(raw, urRelayReplayIdPrefix) {
		t.Fatalf("unexpected relay output %s", raw)
	}
	for _, id := range ids {
		answer := string(urRelayRestartedAnswer(json.RawMessage(id)))
		if strings.Count(raw, answer+"\n") != 1 || !strings.Contains(answer, fmt.Sprintf(`"code":%d`, mcp.McpCodeRestarted)) {
			t.Fatalf("missing restart for %s in %s", id, raw)
		}
	}
}

func testRelayEvsHandshake(discover bool, name, settings string) string {
	caps := fmt.Sprintf(`{"extensions":{%q:%s}}`, name, settings)
	if discover {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},"io.modelcontextprotocol/clientCapabilities":%s}}}`, caps)
	}
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"test","version":"1"},"capabilities":%s}}`, caps)
}

func (self *testRelayEvs) offer(t *testing.T, discover, accepted bool) *testScriptedSession {
	t.Helper()
	session := self.nextSession(t)
	self.send(t, testRelayEvsHandshake(discover, testRelayEvsName, testRelayEvsSettings))
	caps := "{}"
	if accepted {
		caps = fmt.Sprintf(`{"extensions":{%q:%s}}`, testRelayEvsName, testRelayEvsSettings)
	}
	version := `"protocolVersion":"2025-11-25"`
	if discover {
		version = `"supportedVersions":["2026-07-28"]`
	}
	session.answer(t, session.next(t), fmt.Sprintf(`{%s,"capabilities":%s,"serverInfo":{"name":"ur","version":"test"}}`, version, caps))
	self.stdout.awaitContains(t, `"id":1,"result"`)
	if !discover {
		self.send(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		session.next(t)
	}
	return session
}

// Without an outstanding call, a restarted answer cannot warn the reader.
// A previously declined offer could also become accepted after a restart.
func TestRelayEvsReadIdle(t *testing.T) {
	for _, discover := range []bool{false, true} {
		for _, accepted := range []bool{false, true} {
			relay := newTestRelayEvs(t, testRelayEvsName)
			session := relay.offer(t, discover, accepted)
			relay.expectFresh(t, session)
		}
	}
}

// Even a loss before the initial reply must not result in a hidden replay.
func TestRelayEvsReadPending(t *testing.T) {
	for _, discover := range []bool{false, true} {
		relay := newTestRelayEvs(t, testRelayEvsName)
		session := relay.nextSession(t)
		relay.send(t, testRelayEvsHandshake(discover, testRelayEvsName, testRelayEvsSettings))
		session.next(t)
		relay.expectFresh(t, session, "1")
	}
}

func TestRelayEvsReadInFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		testRelayEvsReadDisposition(t, false)
		testRelayEvsReadDisposition(t, true)
	})
	for _, discover := range []bool{false, true} {
		relay := newTestRelayEvs(t, testRelayEvsName)
		session := relay.offer(t, discover, true)
		for _, line := range []string{
			`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"evs_read","arguments":{}}}`,
			`{"jsonrpc":"2.0","id":"resource","method":"resources/read","params":{"uri":"ur://evs/test/notes"}}`,
		} {
			relay.send(t, line)
			session.next(t)
		}
		relay.expectFresh(t, session, "7", `"resource"`)
	}
}

// Pause the single reader between claiming a reply and writing it. Fail
// another send, either the matching offer itself or a call after the offer.
func testRelayEvsReadDisposition(t *testing.T, offerFirst bool) {
	t.Helper()
	check, err := mcp.NewMcpEvsReadOfferCheck(testRelayEvsName)
	if err != nil {
		t.Fatal(err)
	}
	stdout, writer := io.Pipe()
	defer stdout.Close()
	defer writer.Close()
	relay := &urRelay{
		ctx:             t.Context(),
		cli:             &urCli{stdout: writer},
		evsReadOffer:    check,
		connected:       make(chan struct{}),
		lostConnections: map[*urRelayConnection]bool{},
		keyRequests:     map[string]*urRelayRequest{},
		stopped:         make(chan struct{}),
	}
	left, right := net.Pipe()
	defer left.Close()
	connection := newUrRelayConnection(left, left)
	relay.publish(connection)
	offer := testRelayEvsHandshake(true, testRelayEvsName, testRelayEvsSettings)
	first, second := `{"jsonrpc":"2.0","id":1,"method":"ping"}`, offer
	if offerFirst {
		first, second = second, first
	}
	second = strings.Replace(second, `"id":1`, `"id":7`, 1)
	reply := []byte(`{"jsonrpc":"2.0","id":1,"result":{}}`)
	if !relay.note(connection, []byte(first)) {
		t.Fatal("first request was rejected")
	}
	forward, forwarded := relay.fromDaemon(connection, reply)
	if !forward || forwarded == nil {
		t.Fatal("reader did not claim the first answer")
	}

	// Closing the peer makes the real send fail after it records ID 7.
	right.Close()
	sent := make(chan error, 1)
	go func() { sent <- relay.send([]byte(second)) }()
	read := func(line []byte) {
		t.Helper()
		want := append(bytes.Clone(line), '\n')
		got := make([]byte, len(want))
		if _, err := io.ReadFull(stdout, got); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("expected %s, received %s (%v)", want, got, err)
		}
	}
	read(urRelayRestartedAnswer(json.RawMessage("7")))
	waiting := func() {
		t.Helper()
		synctest.Wait()
		if !relay.stateLock.TryLock() {
			t.Fatal("relay held its state lock across output or completion")
		}
		relay.stateLock.Unlock()
		select {
		case <-relay.stopped:
			t.Fatal("relay stopped before the first reply reached stdout")
		case <-sent:
			t.Fatal("send returned before terminal loss completed")
		default:
		}
	}
	waiting()
	go relay.forwardDaemon(reply, forwarded)
	waiting() // The stdout pipe has not accepted the reply yet.
	read(reply)
	if err := <-sent; err != nil || relay.stoppedError() != errUrRelayEvsReadReconnect {
		t.Fatalf("send returned %v, relay stopped with %v", err, relay.stoppedError())
	}
	late := []byte(`{"jsonrpc":"2.0","id":7,"result":{}}`)
	if forward, _ := relay.fromDaemon(connection, late); forward {
		t.Fatal("late reply would duplicate a restart")
	}
}

// Ordinary older clients retain initialize, initialized and every active
// subscription. The replacement daemon's replay answers stay private.
func TestRelayEvsReadLegacy(t *testing.T) {
	for _, c := range []struct{ configured, name, settings string }{
		{"", testRelayEvsName, testRelayEvsSettings},
		{testRelayEvsName, "another.example/evs-read", testRelayEvsSettings},
		{testRelayEvsName, testRelayEvsName, `{"requiredNullable":true}`},
		{testRelayEvsName, testRelayEvsName, `{"requiredNullable":true,"unit":"content-length"}`},
	} {
		relay := newTestRelayEvs(t, c.configured)
		first := relay.nextSession(t)
		relay.send(t, testRelayEvsHandshake(false, c.name, c.settings))
		first.answer(t, first.next(t), `{"capabilities":{}}`)
		relay.stdout.awaitContains(t, `"id":1,"result"`)
		relay.send(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		first.next(t)
		relay.send(t, `{"jsonrpc":"2.0","id":2,"method":"resources/subscribe","params":{"uri":"ur://approval/kept"}}`)
		first.answer(t, first.next(t), `{}`)
		relay.stdout.awaitContains(t, `"id":2,"result"`)
		first.stream.(io.Closer).Close()
		second := relay.nextSession(t)
		for _, method := range []string{"initialize", "notifications/initialized", "resources/subscribe"} {
			frame := second.next(t)
			if string(frame["method"]) != fmt.Sprintf("%q", method) {
				t.Fatalf("unexpected replay %s", frame["method"])
			}
			if method == "notifications/initialized" {
				continue
			}
			if !strings.Contains(string(frame["id"]), urRelayReplayIdPrefix) ||
				method == "resources/subscribe" && !strings.Contains(string(frame["params"]), "ur://approval/kept") {
				t.Fatalf("wrong replay %v", frame)
			}
			second.answer(t, frame, `{}`)
		}
		relay.send(t, `{"jsonrpc":"2.0","id":3,"method":"ping"}`)
		second.answer(t, second.next(t), `{}`)
		relay.stdout.awaitContains(t, `"id":3,"result"`)
		if relay.dials.Load() != 2 || strings.Contains(relay.stdout.String(), urRelayReplayIdPrefix) {
			t.Fatal("legacy reconnect behavior changed")
		}
	}
}

// An unrelated discovery must keep the SDK's direct request behavior.
func TestRelayEvsReadUnrelatedDiscovery(t *testing.T) {
	relay := newTestRelayEvs(t, testRelayEvsName)
	first := relay.nextSession(t)
	relay.send(t, testRelayEvsHandshake(true, "other.example/evs-read", testRelayEvsSettings))
	first.answer(t, first.next(t), `{"capabilities":{}}`)
	relay.stdout.awaitContains(t, `"id":1,"result"`)
	first.stream.(io.Closer).Close()
	second := relay.nextSession(t)
	relay.send(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	next := second.next(t)
	if string(next["method"]) != `"tools/list"` || string(next["id"]) != "2" {
		t.Fatal("a discovery was replayed")
	}
	second.answer(t, next, `{}`)
	relay.stdout.awaitContains(t, `"id":2,"result"`)
}

func TestRelayEvsReadConfiguration(t *testing.T) {
	if defaultUrSettings().RelayEvsReadExtension != "" {
		t.Fatal("relay opt-in is enabled by default")
	}
	relay := newTestRelayEvs(t, "invalid")
	select {
	case <-relay.done:
		if relay.err == nil || relay.dials.Load() != 0 || relay.stdout.String() != "" {
			t.Fatal("invalid identifier reached the daemon")
		}
	case <-time.After(urTestTimeout):
		t.Fatal("the relay accepted an invalid configuration")
	}
}
