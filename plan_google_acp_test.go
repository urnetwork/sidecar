//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// Antigravity's ACP turns and requests (plan_google_acp.go).

import (
	"bufio"
	"context"
	"net"
	"testing"
	"time"
)

// The agent's end of one ACP stream, which writes the lines a test gives it.
type testGoogleAcpAgent struct {
	t     *testing.T
	conn  net.Conn
	lines *bufio.Scanner
}

// Writes lines to the client.
func (self *testGoogleAcpAgent) send(lines ...string) {
	self.t.Helper()
	for _, line := range lines {
		if _, err := self.conn.Write([]byte(line + "\n")); err != nil {
			self.t.Fatalf("the client ended the process at %s: %v", line, err)
		}
	}
}

// Requires the client's next line to be line.
func (self *testGoogleAcpAgent) want(line string) {
	self.t.Helper()
	if !self.lines.Scan() {
		self.t.Fatalf("the client ended the process before %s: %v", line, self.lines.Err())
	}
	if self.lines.Text() != line {
		self.t.Fatalf("the client sent %s, want %s", self.lines.Text(), line)
	}
}

// One connected client, its phone's run in the session "open".
func newTestGoogleAcp(t *testing.T, world *testGoogleWorld) (*testGoogleAcpAgent, *googleAcp, *googlePlanTurn) {
	t.Helper()
	near, far := net.Pipe()
	agent := &testGoogleAcpAgent{t: t, conn: far, lines: bufio.NewScanner(far)}
	type answer struct {
		client *googleAcp
		err    error
	}
	opened := make(chan answer, 1)
	go func() {
		client, err := newGoogleAcp(t.Context(), near, world.machine.settings.FrameMaxByteCount)
		opened <- answer{client: client, err: err}
	}()
	agent.want(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientCapabilities":{},"protocolVersion":1}}`)
	agent.send(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1}}`)
	started := <-opened
	if started.err != nil {
		t.Fatal(started.err)
	}
	t.Cleanup(started.client.close)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	turn := &googlePlanTurn{machine: world.machine, device: world.phone, task: *world.task("read it"), ctx: ctx, cancel: cancel, seen: map[uint64]bool{}}
	started.client.stateLock.Lock()
	started.client.sessions["open"] = turn
	started.client.stateLock.Unlock()
	return agent, started.client, turn
}

const (
	testGoogleAcpToolCall = `{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"open","update":{"sessionUpdate":"tool_call","toolCallId":"one",` +
		`"title":"Read notes","status":"pending","content":[{"type":"content","content":{"type":"text","text":"notes"}}]}}}`
	testGoogleAcpChoices = `"toolCall":{"title":"edit synthetic-secret"},"options":[{"optionId":"always","kind":"allow_always"},{"optionId":"ok","kind":"allow_once"},{"optionId":"no","kind":"reject_once"}]`
)

// One line of the agent's answer, as the program writes it to its output.
func testGoogleAcpChunk(text string) string {
	return `{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"open","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"` + text + `"}}}}`
}

// A report of a tool call holds a list of blocks. It ends the message before it, and the result is the last message.
func TestGoogleAcpResultIsTheLastMessage(t *testing.T) {
	world := newTestGoogleWorld(t, false)
	world.connect()
	agent, client, turn := newTestGoogleAcp(t, world)
	agent.send(testGoogleAcpChunk("I will look."), testGoogleAcpToolCall, testGoogleAcpChunk("It is "), testGoogleAcpChunk("done."), testGoogleAcpToolCall)
	// an answered request shows that the client took every line before it
	agent.send(`{"jsonrpc":"2.0","id":7,"method":"session/request_permission","params":{"sessionId":"gone",` + testGoogleAcpChoices + `}}`)
	agent.want(`{"jsonrpc":"2.0","id":7,"result":{"outcome":{"outcome":"cancelled"}}}`)
	turn.stateLock.Lock()
	text := turn.text
	turn.stateLock.Unlock()
	if text != "It is done." {
		t.Fatalf("the result reads %q", text)
	}
	select {
	case <-client.ended:
		t.Fatal("the process ended")
	default:
	}
}

// The agent's first request is number 0. Each gets one answer, a stopped run's too, and none ends the process.
func TestGoogleAcpAnswersEveryRequest(t *testing.T) {
	world := newTestGoogleWorld(t, false)
	world.connect()
	agent, client, turn := newTestGoogleAcp(t, world)
	request := func(id, session string) string {
		return `{"jsonrpc":"2.0","id":` + id + `,"method":"session/request_permission","params":{"sessionId":"` + session + `",` + testGoogleAcpChoices + `}}`
	}
	// a client that takes the request for none of its own ends the process, and the person is never asked
	asked := func() {
		t.Helper()
		select {
		case <-world.ask:
		case <-client.ended:
			t.Fatal("the client ended the process at a request")
		case <-time.After(testScaled(30 * time.Second)):
			t.Fatal("the person was never asked")
		}
	}
	world.ask, world.resume = make(chan struct{}), make(chan struct{})
	agent.send(request("0", "open"))
	asked()
	// the client's writer stands in this line until the agent reads it, so the answer behind it can't leave yet
	if err := client.cancel(t.Context(), "stopped"); err != nil {
		t.Fatal(err)
	}
	close(world.resume)
	// the agent may ask for its next step as it reads the answer, so the slot is free before that leaves
	awaitTestState(t, "the slot of an answered request whose answer has not left", func() bool { return turn.beginPermission(100) })
	turn.endPermission()
	agent.want(`{"jsonrpc":"2.0","method":"session/cancel","params":{"sessionId":"stopped"}}`)
	agent.want(`{"jsonrpc":"2.0","id":0,"result":{"outcome":{"optionId":"ok","outcome":"selected"}}}`)
	world.ask, world.resume = nil, nil
	agent.send(request("1", "open"))
	agent.want(`{"jsonrpc":"2.0","id":1,"result":{"outcome":{"optionId":"ok","outcome":"selected"}}}`)
	agent.send(request("2", "stopped"))
	agent.want(`{"jsonrpc":"2.0","id":2,"result":{"outcome":{"outcome":"cancelled"}}}`)

	world.ask, world.resume = make(chan struct{}), make(chan struct{})
	agent.send(request("3", "open"))
	asked()
	turn.cancel()
	agent.want(`{"jsonrpc":"2.0","id":3,"result":{"outcome":{"outcome":"cancelled"}}}`)
	select {
	case <-client.ended:
		t.Fatal("the process ended")
	default:
	}
}
