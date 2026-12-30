package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// One call a test's fake harness methods took.
type testUrHarnessCall struct {
	method    string
	params    json.RawMessage
	confirmed bool
}

// The daemon's harness methods as a test fakes them: harness.agent answers one agent, harness.events answers the
// replies the test queues in order, and every call is recorded with its confirmation; harness.close queues closed.
type testUrHarnessDaemon struct {
	agent           *sidecar.HarnessAgentReply
	earlier         *sidecar.HarnessWorkEarlierReply
	closeReply      any
	closeError      error
	holdCloseEvents bool
	// answers harness.compact, whose compaction ends at once where it is nil
	compact func(ctx context.Context, params *sidecar.HarnessCompactParams) (*sidecar.HarnessCompactReply, error)
	// the seq a prompt starts after, as the daemon answers it
	promptAfter uint64
	// the agent runs, so a prompt is refused and only a steer is taken
	running atomic.Bool
	replies chan *sidecar.HarnessEventsReply
	called  chan testUrHarnessCall

	stateLock sync.Mutex
	calls     []testUrHarnessCall
}

func newTestUrHarnessDaemon() *testUrHarnessDaemon {
	return &testUrHarnessDaemon{
		agent: &sidecar.HarnessAgentReply{Agent: sidecar.NewId().String(), Name: "helper", Run: sidecar.NewId().String(),
			Model: "engy-glm-5.2-high", Created: true},
		replies: make(chan *sidecar.HarnessEventsReply, 64),
		called:  make(chan testUrHarnessCall, 64),
	}
}

// Records a call.
func (self *testUrHarnessDaemon) record(name string, call *sidecar.DaemonCall) {
	recorded := testUrHarnessCall{method: name, params: append(json.RawMessage{}, call.Params...), confirmed: call.Confirmed}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.calls = append(self.calls, recorded)
	}()
	self.called <- recorded
}

// The calls of method, in order.
func (self *testUrHarnessDaemon) callsOf(method string) []testUrHarnessCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := []testUrHarnessCall{}
	for _, call := range self.calls {
		if call.method == method {
			calls = append(calls, call)
		}
	}
	return calls
}

// Waits for the next call of method, failing past the test's bound.
func (self *testUrHarnessDaemon) await(t *testing.T, method string) testUrHarnessCall {
	t.Helper()
	deadline := time.After(urTestTimeout)
	for {
		select {
		case call := <-self.called:
			if call.method == method {
				return call
			}
		case <-deadline:
			t.Fatalf("no %s call", method)
		}
	}
}

// Fires once a poll that brings no news has waited waitMs.
func testUrHarnessQuiet(waitMs int64) <-chan time.Time {
	return time.After(time.Duration(waitMs) * time.Millisecond)
}

// Registers the fakes on daemon.
func (self *testUrHarnessDaemon) register(daemon *sidecar.Daemon) {
	answered := func(name string, answer func(ctx context.Context, call *sidecar.DaemonCall) (any, error)) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{Name: name, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.record(name, call)
			return answer(ctx, call)
		}}
	}
	methods := []*sidecar.DaemonMethod{
		answered(sidecar.HarnessDaemonMethodAgent, func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return self.agent, nil
		}),
		answered(sidecar.HarnessDaemonMethodPrompt, func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.HarnessPromptParams{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			if self.running.Load() && params.Mode == sidecar.HarnessPromptModePrompt {
				return nil, sidecar.ErrHarnessAgentRunning
			}
			return &sidecar.HarnessPromptReply{Disposition: sidecar.HarnessPromptStarted, Untrusted: !call.Confirmed, After: self.promptAfter}, nil
		}),
		{Name: sidecar.HarnessDaemonMethodEvents, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.record(sidecar.HarnessDaemonMethodEvents, call)
			params := &sidecar.HarnessEventsParams{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			var quiet <-chan time.Time
			if 0 < params.WaitMs {
				quiet = testUrHarnessQuiet(params.WaitMs)
			}
			select {
			case reply := <-self.replies:
				return reply, nil
			case <-quiet:
				return &sidecar.HarnessEventsReply{Events: []json.RawMessage{}, Next: params.After}, nil
			case <-call.SessionDone:
				return &sidecar.HarnessEventsReply{Events: []json.RawMessage{}}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}},
		answered(sidecar.HarnessDaemonMethodWorkEarlier, func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return self.earlier, nil
		}),
		answered(sidecar.HarnessDaemonMethodRespondUi, func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return nil, nil
		}),
		answered(sidecar.HarnessDaemonMethodModelSwitch, func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.HarnessModelSwitchParams{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			cost := &sidecar.HarnessModelSwitchCost{From: self.agent.Model, To: params.Model, ContextTokens: 80_000, CachedPercent: 78,
				WriteNanoUsd: 720_000, ReadNanoUsd: 1_200_000}
			return &sidecar.HarnessModelSwitchReply{Cost: cost, Switched: params.Confirm}, nil
		}),
		answered(sidecar.HarnessDaemonMethodCompact, func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if self.compact == nil {
				return &sidecar.HarnessCompactReply{Compaction: sidecar.NewId(), Done: true}, nil
			}
			params := &sidecar.HarnessCompactParams{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			return self.compact(ctx, params)
		}),
		answered(sidecar.HarnessDaemonMethodClose, func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if !self.holdCloseEvents {
				self.replies <- &sidecar.HarnessEventsReply{Events: []json.RawMessage{}, Closed: true}
			}
			return self.closeReply, self.closeError
		}),
	}
	for _, method := range methods {
		if err := daemon.RegisterMethod(method); err != nil {
			panic(err)
		}
	}
}

// Queues one events reply of raw events.
func (self *testUrHarnessDaemon) queue(next uint64, closed bool, raws ...string) {
	events := []json.RawMessage{}
	for _, raw := range raws {
		events = append(events, json.RawMessage(raw))
	}
	self.replies <- &sidecar.HarnessEventsReply{Events: events, Next: next, Closed: closed}
}

// A terminal whose lines a test feeds one at a time, closing lines for the end of input.
type testUrHarnessTty struct {
	lines chan string
}

// Takes what ur writes to the terminal, which no test reads.
func (self *testUrHarnessTty) Write(p []byte) (int, error) {
	return len(p), nil
}

// The next line, as a secret one.
func (self *testUrHarnessTty) readSecretLine(prompt string) ([]byte, error) {
	line, err := self.readLine()
	return []byte(line), err
}

// The next line the test feeds, waiting for it; io.EOF once the test closes the lines.
func (self *testUrHarnessTty) readLine() (string, error) {
	line, ok := <-self.lines
	if !ok {
		return "", io.EOF
	}
	return line, nil
}

// Nothing to close.
func (self *testUrHarnessTty) Close() error {
	return nil
}

// Whether text holds a C0 control but a newline, DEL or a C1 control.
func testUrHarnessHoldsControl(text string) bool {
	for _, r := range text {
		if (r < 0x20 && r != '\n') || r == 0x7f || (0x80 <= r && r <= 0x9f) || r == utf8.RuneError {
			return true
		}
	}
	return false
}

// --json prints each event raw, one a line: the same JSON value the daemon sent, a member this build does not know
// kept, with nothing a terminal reads as a control; and a line from stdin, no terminal, goes unconfirmed, an unknown
// run's.
func TestUrHarnessJsonPassesEventsRaw(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	stdout := newSyncBuffer()
	cli.stdout = stdout
	cli.stdin = strings.NewReader("hello there\n")
	agent := fake.agent.Agent
	raws := []string{
		`{"type":"agent_start","agent":"` + agent + `","seq":1}`,
		`{"type":"message_update","agent":"` + agent + `","seq":2,"usage":{"input":1},"assistantMessageEvent":{"type":"text_delta","contentIndex":0,"delta":"hi \u001b[2J"},"futureMember":{"kept":[1,2]}}`,
		"{\"type\":\"message_end\",\"agent\":\"" + agent + "\",\"seq\":3,\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"a\u009b2J‮b\"}]}}",
		`{"type":"agent_settled","agent":"` + agent + `","seq":4,"aborted":false,"stopReason":"ended"}`,
	}
	go func() {
		// the run answers the prompt: a view whose run is closed before its line was read sends none
		for {
			select {
			case call := <-fake.called:
				if call.method == sidecar.HarnessDaemonMethodPrompt {
					fake.queue(4, false, raws...)
					fake.queue(4, true)
					return
				}
			case <-t.Context().Done():
				return
			}
		}
	}()
	if code := cli.main(t.Context(), []string{"ur", "harness", "--json"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	lines := strings.Split(strings.TrimRight(stdout.String(), "\n"), "\n")
	if len(lines) != len(raws) {
		t.Fatalf("%d lines for %d events:\n%s", len(lines), len(raws), stdout.String())
	}
	for i, line := range lines {
		sent, printed := any(nil), any(nil)
		if err := json.Unmarshal([]byte(raws[i]), &sent); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(line), &printed); err != nil {
			t.Fatalf("line %d is no JSON: %q", i, line)
		}
		if !reflect.DeepEqual(sent, printed) {
			t.Errorf("line %d: %v, sent %v", i, printed, sent)
		}
		if testUrHarnessHoldsControl(line) {
			t.Errorf("line %d holds a control: %q", i, line)
		}
	}
	if !strings.Contains(lines[1], `"futureMember"`) {
		t.Errorf("a member this build does not know was dropped: %s", lines[1])
	}
	prompts := fake.callsOf(sidecar.HarnessDaemonMethodPrompt)
	if len(prompts) != 1 || prompts[0].confirmed || !strings.Contains(string(prompts[0].params), "hello there") {
		t.Fatalf("prompts %+v", prompts)
	}
	if strings.Contains(stdout.String(), "unknown run") {
		t.Fatal("the view's own lines reached stdout under --json")
	}
}

// A view that ends says on stderr which notes of the run aren't in the person's memory, by the last prompt's end alone,
// and its exit code stays as it is. A person at a terminal reads it once, in the renderer's note (decision 1189).
func TestUrHarnessSaysWhichNotesArentStored(t *testing.T) {
	for _, c := range []struct {
		ends []string
		want string
	}{
		{ends: []string{`"notesNotStored":{"id":"memory_not_read","count":2}`}, want: "ur: 2 notes from this run aren't saved to your memory: your memory couldn't be read to its end in time"},
		{ends: []string{`"notesNotStored":{"id":"a_later_id","count":1}`}, want: "ur: 1 note from this run isn't saved to your memory: your memory couldn't be reached"},
		{ends: []string{`"notesNotStored":{"id":"memory_not_read","count":2}`, `"check":"none"`}},
	} {
		for _, view := range []struct {
			args       []string
			isTerminal bool
			isShown    bool
		}{
			{args: []string{"ur", "harness", "--json"}},
			{args: []string{"ur", "harness", "--json"}, isTerminal: true},
			{args: []string{"ur", "harness", "--plain"}},
			{args: []string{"ur", "harness", "--plain"}, isTerminal: true, isShown: true},
		} {
			fake := newTestUrHarnessDaemon()
			daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
			cli, _, stderr := newTestUrCli(daemon.socketPath)
			stdout := newSyncBuffer()
			cli.stdout = stdout
			cli.stdoutIsTerminal = func() bool { return view.isTerminal }
			cli.stdin = strings.NewReader("hello there\n")
			raws := []string{}
			for i, end := range c.ends {
				raws = append(raws, fmt.Sprintf(`{"type":"agent_end","agent":%q,"seq":%d,%s}`, fake.agent.Agent, i+1, end))
			}
			raws = append(raws, fmt.Sprintf(`{"type":"agent_settled","agent":%q,"seq":%d,"aborted":false,"stopReason":"ended"}`, fake.agent.Agent, len(raws)+1))
			fake.queue(uint64(len(raws)), false, raws...)
			fake.queue(uint64(len(raws)), true)
			if code := cli.main(context.Background(), view.args); code != urExitOk {
				t.Fatalf("%v: exit %d: %s", view.args, code, stderr.String())
			}
			want := c.want
			if view.isShown {
				want = ""
				if count := strings.Count(stdout.String(), "saved to your memory"); count != 1 {
					t.Errorf("a terminal showed it %d times: %s", count, stdout.String())
				}
			}
			lines := slices.DeleteFunc(strings.Split(stderr.String(), "\n"), func(line string) bool { return !strings.Contains(line, "your memory") })
			if got := strings.Join(lines, "|"); got != want {
				t.Errorf("%v, terminal %t, after %v: %q", view.args, view.isTerminal, c.ends, got)
			}
		}
	}
}

// Without a terminal, a run that holds a question for a person ends the view at once with a code of its own, whether or
// not lines are left to read. The view answers nothing, and says how the person can.
func TestUrHarnessEndsWhereTheRunWaitsForAPerson(t *testing.T) {
	asked := func(fake *testUrHarnessDaemon, seq int, unattended bool) string {
		raw, err := json.Marshal(&sidecar.HarnessUiRequest{Id: "ask", Method: sidecar.HarnessUiSelect, Title: "a-model failed: capacity",
			Message: "The first try may have been charged.", Options: []string{sidecar.HarnessFailureRetry}, Unattended: unattended})
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf(`{"type":"ui_request","agent":%q,"seq":%d,%s`, fake.agent.Agent, seq, raw[1:])
	}
	for _, c := range []struct {
		name string
		args []string
		// lines never end
		open bool
		// the question reaches the view as one that was already waiting
		pending bool
		// somebody watches the run elsewhere, or answered meanwhile
		attended bool
		answered bool
		want     int
	}{
		{name: "plain", args: []string{"--plain"}, want: urExitWaitsForPerson},
		{name: "json", args: []string{"--json"}, want: urExitWaitsForPerson},
		{name: "lines left", args: []string{"--plain"}, open: true, want: urExitWaitsForPerson},
		{name: "already waiting", args: []string{"--json"}, pending: true, want: urExitWaitsForPerson},
		{name: "watched elsewhere", args: []string{"--plain"}, attended: true, want: urExitOk},
		{name: "answered meanwhile", args: []string{"--plain"}, answered: true, want: urExitOk},
	} {
		fake := newTestUrHarnessDaemon()
		daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		cli.stdout = newSyncBuffer()
		cli.stdin = strings.NewReader("hello there\n")
		if c.open {
			lines, writer := io.Pipe()
			defer writer.Close()
			go io.WriteString(writer, "hello there\n")
			cli.stdin = lines
		}
		raws := []string{asked(fake, 1, !c.attended)}
		if c.answered {
			raws = append(raws, fmt.Sprintf(`{"type":"ui_response","agent":%q,"seq":2,"id":"ask","value":"retry"}`, fake.agent.Agent))
		}
		switch {
		case c.pending:
			fake.replies <- &sidecar.HarnessEventsReply{Next: 1, Pending: []*sidecar.HarnessUiRequest{{Id: "ask", Method: sidecar.HarnessUiSelect,
				Title: "a-model failed: capacity", Options: []string{sidecar.HarnessFailureRetry}, Unattended: true}}}
		default:
			fake.queue(uint64(len(raws)), false, raws...)
		}
		if c.want == urExitOk {
			fake.queue(uint64(len(raws)), true)
		}
		if code := cli.main(context.Background(), append([]string{"ur", "harness"}, c.args...)); code != c.want {
			t.Fatalf("%s: exit %d: %s", c.name, code, stderr.String())
		}
		if told := strings.Contains(stderr.String(), "waiting for a person") && strings.Contains(stderr.String(), "ur harness --agent="+fake.agent.Name); told != (c.want == urExitWaitsForPerson) {
			t.Errorf("%s: it said %q", c.name, stderr.String())
		}
		if answers := fake.callsOf(sidecar.HarnessDaemonMethodRespondUi); len(answers) != 0 {
			t.Errorf("%s: it answered %+v", c.name, answers)
		}
	}
}

// A question that was answered before the view came to it ends nothing.
func TestUrHarnessQuestionAnsweredBeforeTheViewEnds(t *testing.T) {
	view := &urHarnessView{agent: &sidecar.HarnessAgentReply{Agent: "one", Name: "helper"}, held: make(chan struct{}, 1)}
	question := sidecar.NewHarnessUiRequestEvent(&sidecar.HarnessUiRequest{Id: "ask", Method: sidecar.HarnessUiSelect, Title: "a-model failed", Unattended: true})
	answered := "retry"
	answer := sidecar.NewHarnessUiResponseEvent(&sidecar.HarnessUiResponse{Id: "ask", Value: &answered})
	question.Agent, answer.Agent = "one", "one"
	view.followUnattended(question)
	if err := view.waitsForPerson(); err == nil {
		t.Fatal("a question that waits ended nothing")
	}
	view.followUnattended(answer)
	if err := view.waitsForPerson(); err != nil {
		t.Fatalf("an answered question ended the view: %v", err)
	}
}

// The view waits for the prompt it sent, not for an earlier one its first poll replays, whichever of the prompt's answer
// and its agent_settled comes first; and a line goes as a prompt while such a replay is halfway through an earlier turn.
func TestUrHarnessWaitsForItsOwnPromptToSettle(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	fake.promptAfter = 4
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	ctx := t.Context()
	event := func(eventType string, seq int) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`{"type":"%s","agent":"%s","seq":%d}`, eventType, fake.agent.Agent, seq))
	}
	open := func() *urHarnessView {
		return &urHarnessView{cli: cli, agent: fake.agent, settled: make(chan struct{}, 1)}
	}
	send := func(view *urHarnessView) {
		t.Helper()
		if _, err := view.line(ctx, urHarnessInputLine{text: "And then?"}, &sidecar.HarnessCloseReply{}); err != nil {
			t.Fatal(err)
		}
	}

	view := open()
	view.show(ctx, event("agent_start", 1))
	send(view)
	view.show(ctx, event("agent_settled", 4))
	if !view.awaitingSettle() {
		t.Fatal("an earlier turn's end ended the wait for the prompt the view sent")
	}
	view.show(ctx, event("agent_start", 5))
	view.show(ctx, event("agent_settled", 8))
	if view.awaitingSettle() {
		t.Fatal("the view still waits after its prompt settled")
	}

	early := open()
	early.show(ctx, event("agent_settled", 8))
	send(early)
	if early.awaitingSettle() {
		t.Fatal("a prompt that settled before its answer still holds the view")
	}

	fake.running.Store(true)
	send(open())
	modes := []string{}
	for _, call := range fake.callsOf(sidecar.HarnessDaemonMethodPrompt) {
		params := &sidecar.HarnessPromptParams{}
		if err := json.Unmarshal(call.params, params); err != nil {
			t.Fatal(err)
		}
		modes = append(modes, params.Mode)
	}
	if !slices.Equal(modes, []string{"prompt", "prompt", "prompt", "steer"}) {
		t.Fatalf("the lines went as %v", modes)
	}
}

// A line read from /dev/tty goes confirmed, the person's where no harness process is among ur's ancestors, as does the
// call that finds the agent; one read from stdin goes unconfirmed.
func TestUrHarnessInputFromTtyIsConfirmed(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	tty := &testUrHarnessTty{lines: make(chan string, 4)}
	tty.lines <- "hello from the person"
	tty.lines <- "/quit"
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "harness", "--agent=helper"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	agents := fake.callsOf(sidecar.HarnessDaemonMethodAgent)
	prompts := fake.callsOf(sidecar.HarnessDaemonMethodPrompt)
	if len(agents) != 1 || !agents[0].confirmed || !strings.Contains(string(agents[0].params), `"name":"helper"`) {
		t.Fatalf("agent calls %+v", agents)
	}
	if len(prompts) != 1 || !prompts[0].confirmed {
		t.Fatalf("prompt calls %+v", prompts)
	}
	events := fake.callsOf(sidecar.HarnessDaemonMethodEvents)
	for _, call := range events {
		if !call.confirmed {
			t.Errorf("the person's view polled unconfirmed: %+v", call)
		}
	}
}

// A dialog takes the next line: a select's option by number goes back as a ui_response; a disclosure whose text this
// build cannot read is not acknowledged by "I understand", and an empty line declines it, Not now; /close ends the run.
func TestUrHarnessViewAnswersDialogsAndCloses(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	stdout := newSyncBuffer()
	cli.stdout = stdout
	tty := &testUrHarnessTty{lines: make(chan string)}
	cli.openTty = func() (urTty, error) { return tty, nil }
	agent := fake.agent.Agent
	finished := make(chan int, 1)
	go func() {
		finished <- cli.main(context.Background(), []string{"ur", "harness"})
	}()

	fake.queue(1, false, `{"type":"ui_request","agent":"`+agent+`","seq":1,"id":"ask_1","method":"select","title":"The model failed","options":["retry","another model","local"]}`)
	stdout.awaitContains(t, "2. another model")
	tty.lines <- "2"
	answer := fake.await(t, sidecar.HarnessDaemonMethodRespondUi)
	response := &sidecar.HarnessRespondUiParams{}
	if err := json.Unmarshal(answer.params, response); err != nil || !answer.confirmed || response.Response == nil ||
		response.Response.Value == nil || *response.Response.Value != "another model" {
		t.Fatalf("the answer %+v %+v", answer, response.Response)
	}

	fake.queue(2, false, `{"type":"ui_request","agent":"`+agent+`","seq":2,"id":"ask_2","method":"disclosure","disclosureId":"inference:engy","disclosureVersion":1}`)
	stdout.awaitContains(t, "not available here")
	tty.lines <- "I understand"
	stdout.awaitContains(t, "cannot be acknowledged here: acknowledge it in the app")
	tty.lines <- ""
	decline := fake.await(t, sidecar.HarnessDaemonMethodRespondUi)
	if err := json.Unmarshal(decline.params, response); err != nil || response.Response.Value == nil ||
		*response.Response.Value != sidecar.HarnessUiDisclosureDecline || response.Response.Acknowledged {
		t.Fatalf("the decline %+v", response.Response)
	}

	tty.lines <- "/close"
	fake.await(t, sidecar.HarnessDaemonMethodClose)
	select {
	case code := <-finished:
		if code != urExitOk {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
	case <-time.After(urTestTimeout):
		t.Fatal("the view did not end at /close")
	}
	if n := len(fake.callsOf(sidecar.HarnessDaemonMethodRespondUi)); n != 2 {
		t.Fatalf("%d answers went back", n)
	}
}

// --enclave requires a controlling terminal, reaching no daemon.
func TestUrHarnessEnclaveRefusesWithoutTerminal(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "harness", "--enclave=build1"}); code != urExitFailed {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(stderr.String(), errUrNoTty.Error()) {
		t.Fatalf("stderr %q", stderr.String())
	}
	fake.stateLock.Lock()
	defer fake.stateLock.Unlock()
	if len(fake.calls) != 0 {
		t.Fatalf("calls %+v", fake.calls)
	}
}

// What the test subcommand ran with, each run.
var testUrHarnessProbeRan = make(chan docopt.Opts, 16)

// A subcommand registered from its own file joins ur harness's usage and runs on its own words; a second registration
// of its name, or a usage line not its own, panics.
func TestUrHarnessSubcommandsRegisterThroughTheTable(t *testing.T) {
	const name = "probe-test"
	// registered once for every run of the test, so it records into the channel each run reads
	if urHarnessSubcommands[name] == nil {
		registerUrHarnessSubcommand(&urHarnessSubcommand{
			name:  name,
			usage: "  ur harness " + name + " [--flag]",
			run: func(ctx context.Context, cli *urCli, options docopt.Opts) error {
				testUrHarnessProbeRan <- options
				return nil
			},
		})
	}
	if !strings.Contains(urCommands["harness"].usage, "ur harness "+name+" [--flag]") {
		t.Fatalf("the usage lacks the subcommand:\n%s", urCommands["harness"].usage)
	}
	cli, stdout, stderr := newTestUrCli(shortTestDirectory(t) + "/none")
	if code := cli.main(context.Background(), []string{"ur", "harness", name, "--flag"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	select {
	case ran := <-testUrHarnessProbeRan:
		if flag, _ := ran.Bool("--flag"); !flag {
			t.Fatalf("the subcommand ran with %v", ran)
		}
	default:
		t.Fatal("the subcommand did not run")
	}
	if code := cli.main(context.Background(), []string{"ur", "harness", "--help"}); code != urExitOk || !strings.Contains(stdout.String(), name) {
		t.Fatalf("help: %d %s", code, stdout.String())
	}
	for _, subcommand := range []*urHarnessSubcommand{
		{name: name, usage: "  ur harness " + name, run: func(ctx context.Context, cli *urCli, options docopt.Opts) error { return nil }},
		{name: "probe-other", usage: "  ur harness elsewhere", run: func(ctx context.Context, cli *urCli, options docopt.Opts) error { return nil }},
	} {
		panicked := func() (panicked bool) {
			defer func() {
				panicked = recover() != nil
			}()
			registerUrHarnessSubcommand(subcommand)
			return false
		}()
		if !panicked {
			t.Errorf("registering %q did not panic", subcommand.name)
		}
	}
}
