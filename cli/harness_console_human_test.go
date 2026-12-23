// The live console over a daemon's private inputs: one counts in Needs you and takes no key, its takeover sends the
// value to the daemon alone, Escape leaves it waiting, and over SSH the console names the device to answer at.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A private daemon's queue, as the person's own terminal reads it, and what was sent to it.
type testUrHumans struct {
	stateLock sync.Mutex
	view      *sidecar.DaemonHumanPending
	changed   chan struct{}
	submits   []*sidecar.DaemonHumanSubmitParams
	declines  []sidecar.Id
	outcome   string
}

func newTestUrHumans(requests ...*sidecar.DaemonHumanRequest) *testUrHumans {
	return &testUrHumans{view: &sidecar.DaemonHumanPending{Cursor: "queue:1", Requests: requests}, changed: make(chan struct{}), outcome: sidecar.HumanInputSubmitted}
}

// The next list, under a cursor of its own.
func (self *testUrHumans) set(cursor string, requests ...*sidecar.DaemonHumanRequest) *sidecar.DaemonHumanPending {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.view = &sidecar.DaemonHumanPending{Cursor: cursor, Requests: requests}
	close(self.changed)
	self.changed = make(chan struct{})
	return self.view
}

func (self *testUrHumans) read() (*sidecar.DaemonHumanPending, chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.view, self.changed
}

func (self *testUrHumans) sent() ([]*sidecar.DaemonHumanSubmitParams, []sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*sidecar.DaemonHumanSubmitParams{}, self.submits...), append([]sidecar.Id{}, self.declines...)
}

func (self *testUrHumans) register(t *testing.T) func(daemon *sidecar.Daemon) {
	return func(daemon *sidecar.Daemon) {
		for name, handler := range map[string]func(ctx context.Context, call *sidecar.DaemonCall) (any, error){
			sidecar.HumanInputsMethodPending: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonHumanPendingParams{}
				if err := json.Unmarshal(call.Params, params); err != nil {
					return nil, err
				}
				for {
					view, changed := self.read()
					if view.Cursor != params.After {
						return view, nil
					}
					select {
					case <-changed:
					case <-call.SessionDone:
						return nil, errors.New("the terminal left")
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
			},
			sidecar.HumanInputsMethodSubmit: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonHumanSubmitParams{}
				if err := json.Unmarshal(call.Params, params); err != nil || !call.Confirmed {
					return nil, sidecar.ErrHumanInputField
				}
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.submits = append(self.submits, params)
				return &sidecar.DaemonHumanSubmitted{Outcome: self.outcome}, nil
			},
			sidecar.HumanInputsMethodDecline: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonHumanDeclineParams{}
				if err := json.Unmarshal(call.Params, params); err != nil || !call.Confirmed {
					return nil, sidecar.ErrHumanInputField
				}
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.declines = append(self.declines, params.RequestId)
				close(self.changed)
				self.changed = make(chan struct{})
				return &sidecar.DaemonHumanDeclined{Declined: true}, nil
			},
		} {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Confirm: name != sidecar.HumanInputsMethodPending, Handler: handler}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// A waiting call of one agent for one label.
func testUrHumanRequest(agentName string, label string) *sidecar.DaemonHumanRequest {
	return &sidecar.DaemonHumanRequest{
		Request: sidecar.HumanInputRequest{
			RequestId: sidecar.NewId(), DeviceId: sidecar.NewId(), RunId: sidecar.NewId(), AgentId: sidecar.NewId(), Tool: "service_call",
			Task: "Log in to my registry", Call: `{"password":"⟦ask:password:` + label + `⟧"}`,
			Destination: sidecar.HumanDestination{Origin: "https://registry.example:443", ConnectionId: sidecar.NewId()},
			Fields:      []sidecar.HumanInputField{{Kind: "password", Label: label}}, NotAfterMs: 4_102_444_800_000,
		},
		AgentName: agentName, DeviceName: "dana-laptop",
	}
}

// One live screen over humans, its keys fed straight to it.
type testUrHumanScreen struct {
	t       *testing.T
	screen  *urHarnessLiveScreen
	decoder *urHarnessConsoleDecoder
	size    urHarnessConsoleSize
}

func newTestUrHumanScreen(t *testing.T, humans *testUrHumans) *testUrHumanScreen {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), humans.register(t))
	cli, _, _ := newTestUrCli(daemon.socketPath)
	transcript := &urHarnessConsoleTranscript{data: make([]byte, 0, 4096)}
	renderer := sidecar.NewHarnessTerminalRenderer(&sidecar.HarnessTerminalRendererArgs{Settings: sidecar.DefaultHarnessSettings(), Out: transcript})
	screen := &urHarnessLiveScreen{
		view:     &urHarnessView{cli: cli, person: true, renderer: renderer, agent: &sidecar.HarnessAgentReply{Run: "run"}},
		settings: defaultUrHarnessConsoleSettings(), transcript: transcript, shortGuide: true,
		humanCtx: t.Context(), humanOutcomes: make(chan string),
	}
	decoder := newUrHarnessConsoleDecoder(screen.settings.draftBytes)
	t.Cleanup(decoder.close)
	screen.input.lifetime = decoder.lifetime
	view, _ := humans.read()
	screen.humanSnapshot(t.Context(), view)
	return &testUrHumanScreen{t: t, screen: screen, decoder: decoder, size: urHarnessConsoleSize{columns: 160, rows: 24}}
}

func (self *testUrHumanScreen) send(text string) {
	self.decoder.feed([]byte(text), func(event *urHarnessConsoleInputEvent) { self.screen.receive(self.t.Context(), event) })
}

// A solitary Escape, once its wait passed.
func (self *testUrHumanScreen) escape() {
	self.send("\x1b")
	self.decoder.expireEscape(self.decoder.escape, func(event *urHarnessConsoleInputEvent) { self.screen.receive(self.t.Context(), event) })
}

func (self *testUrHumanScreen) show(text string, want bool) {
	self.t.Helper()
	if body := self.screen.layout(self.size).screen(); strings.Contains(body, text) != want {
		self.t.Fatalf("%q shown %t, want %t, in %q", text, !want, want, body)
	}
}

// Opens Needs you.
func (self *testUrHumanScreen) open() {
	self.t.Helper()
	pills := self.screen.input.pills
	for _, pill := range pills {
		if pill.id.choice == "Needs you" {
			self.screen.open(self.t.Context(), pill.id)
			return
		}
	}
	self.t.Fatalf("no Needs you pill in %+v", pills)
}

// CN11: a private input counts in the pill while the person types and takes no key. Its takeover shows who asks, for
// what and where it goes; Escape returns to the draft with the request still waiting and nothing sent; and Submit hands
// the daemon the value for exactly the request shown, waits on presence off the screen's own loop, and says how it ended.
func TestUrHarnessConsoleAnswersAPrivateInput(t *testing.T) {
	const value = "synthetic-console-answer"
	waiting := testUrHumanRequest("build-helper", "Registry")
	humans := newTestUrHumans(waiting)
	console := newTestUrHumanScreen(t, humans)
	screen := console.screen
	console.show("[Needs you 1]", true)
	console.send("half a prompt")
	if screen.input.focus != urHarnessFocusPrompt || screen.input.frame.draft != "half a prompt" {
		t.Fatalf("the request took the keys: %q", screen.input.frame.draft)
	}

	console.open()
	console.show(`Private input · "Registry" · for your agent "build-helper"`, true)
	console.send("\r")
	console.show(`Your agent "build-helper"`, true)
	console.show("https://registry.example:443", true)
	console.show("half a prompt", false)
	console.send(value)
	console.show(value, false)
	console.show(strings.Repeat("•", len(value)), true)
	held := screen.input.lifetime.private.values[0]
	console.escape()
	submits, declines := humans.sent()
	if len(submits) != 0 || len(declines) != 0 || screen.input.lifetime.private != nil || screen.input.frame.draft != "half a prompt" ||
		!bytes.Equal(held, make([]byte, len(value))) {
		t.Fatalf("Escape answered or kept the field: %d submits, %d declines, draft %q", len(submits), len(declines), screen.input.frame.draft)
	}
	console.show("[Needs you 1]", true)

	console.open()
	console.send("\r" + value)
	console.show("Enter Submit", true)
	console.send("\r")
	console.show(urHarnessHumanChecking, true)
	screen.humanOutcome(<-screen.humanOutcomes)
	console.show(urHarnessHumanSubmitted, true)
	submits, declines = humans.sent()
	if len(submits) != 1 || len(declines) != 0 || len(submits[0].Values) != 1 || string(submits[0].Values[0]) != value || len(submits[0].Uses) != 1 || submits[0].Uses[0] != "" {
		t.Fatalf("the daemon took %d submits and %d declines", len(submits), len(declines))
	}
	want, wantErr := waiting.Request.Approval(submits[0].Uses)
	got, gotErr := submits[0].Shown.Approval(submits[0].Uses)
	if wantErr != nil || gotErr != nil || !bytes.Equal(want, got) {
		t.Fatalf("the submit is bound to %s, want %s", got, want)
	}
	if strings.Contains(string(screen.transcript.data), value) || strings.Contains(screen.input.frame.draft, value) {
		t.Fatal("the console kept the value")
	}
	screen.humanSnapshot(t.Context(), humans.set("queue:2"))
	console.show("Needs you", false)
}

// Cancel declines the one request. A check that did not verify leaves it to try again.
func TestUrHarnessConsoleCancelsAPrivateInput(t *testing.T) {
	first, second := testUrHumanRequest("build-helper", "Registry"), testUrHumanRequest("", "Push token")
	humans := newTestUrHumans(first, second)
	humans.outcome = sidecar.HumanInputUnverified
	console := newTestUrHumanScreen(t, humans)
	const down = "\x1b[B"
	console.show("[Needs you 2]", true)
	console.open()
	console.show(`"Push token" · for your agent `+second.Request.AgentId.String(), true)
	console.send(down + "\r")
	console.show(`"Push token" (password)`, true)
	console.send("synthetic")
	console.show("Enter Submit", true)
	console.send("\r")
	console.screen.humanOutcome(<-console.screen.humanOutcomes)
	console.show(urHarnessHumanUnverified, true)
	console.show("[Needs you 2]", true)

	_, changed := humans.read()
	console.open()
	console.send("\r" + down)
	console.show("Enter Cancel", true)
	console.send("\r")
	console.show("Cancelled.", true)
	<-changed
	if submits, declines := humans.sent(); len(submits) != 1 || submits[0].Shown.RequestId != second.Request.RequestId ||
		len(declines) != 1 || declines[0] != first.Request.RequestId {
		t.Fatalf("the daemon took %d submits and the declines %v", len(submits), declines)
	}
}

// A field whose request closed, is answered on another terminal or lost its daemon goes at once with what was typed,
// and nothing is sent.
func TestUrHarnessConsoleDiscardsAPrivateInput(t *testing.T) {
	waiting := testUrHumanRequest("build-helper", "Registry")
	answering := *waiting
	answering.Answering = true
	for name, test := range map[string]struct {
		view *sidecar.DaemonHumanPending
		hint string
	}{
		"closed":    {view: &sidecar.DaemonHumanPending{Cursor: "queue:2"}, hint: urHarnessHumanClosed},
		"answering": {view: &sidecar.DaemonHumanPending{Cursor: "queue:2", Requests: []*sidecar.DaemonHumanRequest{&answering}}, hint: urHarnessHumanAnswering},
		"offline":   {hint: urHarnessHumanLost},
	} {
		humans := newTestUrHumans(waiting)
		console := newTestUrHumanScreen(t, humans)
		console.open()
		console.send("\rsynthetic")
		held := console.screen.input.lifetime.private.values[0]
		console.screen.humanSnapshot(t.Context(), test.view)
		console.show(test.hint, true)
		if console.screen.input.lifetime.private != nil || !bytes.Equal(held, make([]byte, len("synthetic"))) {
			t.Errorf("%s: the field stayed open or kept its value", name)
		}
		if submits, declines := humans.sent(); len(submits) != 0 || len(declines) != 0 {
			t.Errorf("%s: %d submits and %d declines", name, len(submits), len(declines))
		}
	}
}

// The person reads who asks before what for: an agent by its name or its id, said not to be ur, whose words the label
// is (DESIGN-COMPUTE 37.20); an ur bash of no agent's run; and a caller that named no agent.
func TestUrHarnessConsoleSaysWhoAsks(t *testing.T) {
	agentId := sidecar.NewId()
	for _, test := range []struct {
		name    string
		agentId sidecar.Id
		tool    string
		task    string
		row     string
		lines   []string
	}{
		{name: "build-helper", agentId: agentId, tool: "service_call", task: "Log in", row: `for your agent "build-helper"`,
			lines: []string{fmt.Sprintf(`Your agent "build-helper" (%s), not ur, asks for "Registry" (password)`, agentId), `Task "Log in"`}},
		{agentId: agentId, tool: "enclave_exec", row: "for your agent " + agentId.String(),
			lines: []string{fmt.Sprintf(`Your agent %s, not ur, asks for "Registry"`, agentId), "No task is known for this call"}},
		{tool: sidecar.HumanBashOwnTool, row: "for ur bash",
			lines: []string{`ur bash, run by no agent ur knows, asks for "Registry"`, "No task is known for this call"}},
		{tool: "enclave_exec", row: "for an agent ur can't name", lines: []string{`An agent ur can't name asks for "Registry"`}},
	} {
		waiting := testUrHumanRequest(test.name, "Registry")
		waiting.Request.AgentId, waiting.Request.Tool, waiting.Request.Task = test.agentId, test.tool, test.task
		console := newTestUrHumanScreen(t, newTestUrHumans(waiting))
		console.open()
		console.show(`Private input · "Registry" · `+test.row, true)
		console.send("\r")
		for _, line := range test.lines {
			console.show(line, true)
		}
		console.show(sidecar.Id{}.String(), false)
	}
}

// Over SSH no field opens: the console names the device to answer at, and the request goes on waiting.
func TestUrHarnessConsoleNamesTheDeviceOverSsh(t *testing.T) {
	for _, name := range []string{"SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"} {
		humans := newTestUrHumans(testUrHumanRequest("build-helper", "Registry"))
		console := newTestUrHumanScreen(t, humans)
		console.screen.view.cli.getenv = func(asked string) string {
			if asked == name {
				return "192.0.2.4 50022 192.0.2.9 22"
			}
			return ""
		}
		console.open()
		console.send("\r")
		console.show("Presence required. Open Needs you on dana-laptop.", true)
		console.show("[Needs you 1]", true)
		if console.screen.input.lifetime.private != nil {
			t.Fatalf("%s: a terminal over SSH opened a private field", name)
		}
	}
}

// A private input stands under whatever else waits, so an open question hides none.
func TestUrHarnessConsoleListsAPrivateInputUnderAnother(t *testing.T) {
	humans := newTestUrHumans(testUrHumanRequest("build-helper", "Registry"))
	console := newTestUrHumanScreen(t, humans)
	console.screen.overrunSnapshot(t.Context(), testUrOverrunQuestion(7))
	console.show("[Needs you 2]", true)
	console.open()
	console.show("Keep using", true)
	console.show(`Private input · "Registry"`, true)
	console.send("\x1b[B\x1b[B\r")
	console.show(`Your agent "build-helper"`, true)
}

// The feed answers each change once, says when the daemon lists none, and reads nothing for a view no person has.
func TestUrHarnessConsoleReadsPrivateInputsAsTheyChange(t *testing.T) {
	humans := newTestUrHumans()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), humans.register(t))
	cli, _, _ := newTestUrCli(daemon.socketPath)
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	feed := (&urHarnessView{cli: cli, person: true}).humanFeed(ctx)
	next := func(feed <-chan *sidecar.DaemonHumanPending) *sidecar.DaemonHumanPending {
		t.Helper()
		select {
		case view, ok := <-feed:
			if ok {
				return view
			}
		case <-ctx.Done():
		}
		t.Fatal("no read of the private inputs")
		return nil
	}
	if view := next(feed); view == nil || len(view.Requests) != 0 {
		t.Fatalf("an empty queue reads %+v", view)
	}
	waiting := testUrHumanRequest("build-helper", "Registry")
	humans.set("queue:2", waiting)
	view := next(feed)
	if view == nil || len(view.Requests) != 1 || view.Requests[0].Request.RequestId != waiting.Request.RequestId || view.Requests[0].Shown().DeviceName != "dana-laptop" {
		t.Fatalf("a new request reads %+v", view)
	}
	older := startTestUrDaemon(t, shortTestDirectory(t), nil)
	olderCli, _, _ := newTestUrCli(older.socketPath)
	if view := next((&urHarnessView{cli: olderCli, person: true}).humanFeed(ctx)); view != nil {
		t.Fatalf("a daemon with no such method reads %+v", view)
	}
	cancel()
	for range feed {
	}
	if feed := (&urHarnessView{cli: cli}).humanFeed(t.Context()); feed != nil {
		t.Fatal("a view no person has reads private inputs")
	}
}
