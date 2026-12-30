package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// One ur harness with a prompt over the fake daemon, its streams told apart.
type testUrHarnessPrompt struct {
	t      *testing.T
	fake   *testUrHarnessDaemon
	cli    *urCli
	stdout *syncBuffer
	stderr *syncBuffer
	tty    *testTty
}

func newTestUrHarnessPrompt(t *testing.T, more ...*sidecar.DaemonMethod) *testUrHarnessPrompt {
	t.Helper()
	fake := newTestUrHarnessDaemon()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		fake.register(daemon)
		for _, method := range more {
			handler := method.Handler
			method.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				fake.record(method.Name, call)
				return handler(ctx, call)
			}
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	self := &testUrHarnessPrompt{t: t, fake: fake, stdout: newSyncBuffer(), stderr: newSyncBuffer()}
	self.cli, _, _ = newTestUrCli(daemon.socketPath)
	self.cli.stdout, self.cli.stderr = self.stdout, self.stderr
	return self
}

// The person typed the command at a terminal, where these lines are their answers.
func (self *testUrHarnessPrompt) atTerminal(lines ...string) {
	self.tty = &testTty{lines: lines}
	self.cli.openTty = func() (urTty, error) { return self.tty, nil }
	self.cli.typedHere = func(words ...string) (typed bool, foreground bool) { return true, true }
	self.cli.stdinIsTerminal = func() bool { return true }
}

func (self *testUrHarnessPrompt) run(ctx context.Context, args ...string) int {
	return self.cli.main(ctx, append([]string{"ur", "harness"}, args...))
}

func (self *testUrHarnessPrompt) event(seq int, kind string, members string) string {
	if members != "" {
		members = "," + members
	}
	return fmt.Sprintf(`{"type":%q,"agent":%q,"seq":%d%s}`, kind, self.fake.agent.Agent, seq, members)
}

// The agent's turn that says text and ends for reason.
func (self *testUrHarnessPrompt) turn(seq int, text string, reason string) []string {
	content, err := json.Marshal(text)
	if err != nil {
		self.t.Fatal(err)
	}
	return []string{
		self.event(seq, "agent_start", ""),
		self.event(seq+1, "tool_execution_start", `"toolCallId":"c1","toolName":"evs_read","args":{"path":"/evs/house/garden.csv"}`),
		self.event(seq+2, "message_end", fmt.Sprintf(`"message":{"role":"assistant","content":[{"type":"text","text":%s}]}`, content)),
		self.event(seq+3, "agent_settled", fmt.Sprintf(`"aborted":false,"stopReason":%q`, reason)),
	}
}

// The one prompt that the daemon was sent.
func (self *testUrHarnessPrompt) prompted() (*sidecar.HarnessPromptParams, bool) {
	self.t.Helper()
	calls := self.fake.callsOf(sidecar.HarnessDaemonMethodPrompt)
	if len(calls) != 1 {
		self.t.Fatalf("%d prompts: %+v, %s", len(calls), calls, self.stderr)
	}
	params := &sidecar.HarnessPromptParams{}
	if err := json.Unmarshal(calls[0].params, params); err != nil {
		self.t.Fatal(err)
	}
	return params, calls[0].confirmed
}

// Each form runs its prompt and ends with status 0, the answer alone on stdout and nothing on stderr. What came by a
// pipe is sent as material, or as nobody's own words where it is the prompt.
func TestUrHarnessAnswersAPrompt(t *testing.T) {
	const csv = "soil,60.00\nroses,154.50\n"
	for _, c := range []struct {
		name     string
		args     []string
		stdin    string
		piped    bool
		text     string
		material string
		person   bool
	}{
		{name: "a prompt", args: []string{"add up what we spent on the garden in May"}, text: "add up what we spent on the garden in May", person: true},
		{name: "without quotes", args: []string{"add", "up", "May"}, text: "add up May", person: true},
		{name: "one word", args: []string{"hello"}, text: "hello", person: true},
		{name: "reads like a command", args: []string{"-c", "ls"}, text: "ls", person: true},
		{name: "after a lone --", args: []string{"--agent=garden", "--", "runs", "--size"}, text: "runs --size", person: true},
		{name: "options after it", args: []string{"hello there", "--agent", "garden"}, text: "hello there", person: true},
		{name: "begins with a dash", args: []string{"- what is due"}, text: "- what is due", person: true},
		{name: "from a file", stdin: "What is due?\nAnd when?\n", piped: true, text: "What is due?\nAnd when?"},
		{name: "from a file, said so", args: []string{"-"}, stdin: "What is due?\n", piped: true, text: "What is due?"},
		{name: "with material", args: []string{"add these up"}, stdin: csv, piped: true, text: "add these up", material: strings.TrimSpace(csv), person: true},
		{name: "with an empty pipe", args: []string{"add these up"}, stdin: " \n", piped: true, text: "add these up", person: true},
	} {
		setup := newTestUrHarnessPrompt(t)
		setup.atTerminal()
		setup.cli.stdin = strings.NewReader(c.stdin)
		setup.cli.stdinIsTerminal = func() bool { return !c.piped }
		setup.fake.queue(4, false, setup.turn(1, "It is 214.50.", "ended")...)
		if code := setup.run(t.Context(), c.args...); code != urExitOk {
			t.Fatalf("%s: exit %d: %s", c.name, code, setup.stderr)
		}
		if setup.stdout.String() != "It is 214.50.\n" || setup.stderr.String() != "" || setup.tty.written.String() != "" {
			t.Errorf("%s: stdout %q, stderr %q, terminal %q", c.name, setup.stdout, setup.stderr, setup.tty.written.String())
		}
		params, confirmed := setup.prompted()
		if params.Text != c.text || params.Material != c.material || confirmed != c.person || params.Mode != sidecar.HarnessPromptModePrompt {
			t.Errorf("%s: sent %+v, confirmed %t", c.name, params, confirmed)
		}
		if closes := setup.fake.callsOf(sidecar.HarnessDaemonMethodClose); len(closes) != 0 {
			t.Errorf("%s: it closed the session", c.name)
		}
	}
}

// Whose words a prompt is. The person's are those that they typed at their terminal, or that they own there. A program
// can't speak as them: what it gives is asked about, and off a terminal, or on one that nobody looks at, it is an unknown
// run's.
func TestUrHarnessPromptIsThePersonsOnlyFromTheirTerminal(t *testing.T) {
	for _, c := range []struct {
		name string
		// no terminal at all
		away       bool
		typed      bool
		background bool
		// none of ur's streams is the terminal, as under a harness that keeps its own
		hidden bool
		lines  []string
		// the prompt is asked about before it is sent
		asks     bool
		unsent   bool
		person   bool
		attended bool
	}{
		{name: "typed", typed: true, person: true, attended: true},
		{name: "typed, its output in files", typed: true, hidden: true, person: true, attended: true},
		{name: "typed with &", typed: true, background: true, person: true},
		{name: "a script, and a yes", lines: []string{"y"}, asks: true, person: true, attended: true},
		{name: "a script, and a no", lines: []string{"n"}, asks: true, unsent: true},
		{name: "a script, and Enter", lines: []string{""}, asks: true, unsent: true},
		{name: "a harness's own terminal", hidden: true},
		{name: "a script in the background", background: true},
		{name: "no terminal", away: true},
	} {
		setup := newTestUrHarnessPrompt(t)
		setup.atTerminal(c.lines...)
		setup.cli.typedHere = func(words ...string) (typed bool, foreground bool) { return c.typed, !c.background }
		setup.cli.stdinIsTerminal = func() bool { return !c.hidden && !c.away }
		if c.away {
			setup.cli.openTty = func() (urTty, error) { return nil, errUrNoTty }
		}
		setup.fake.queue(4, false, setup.turn(1, "Done.", "ended")...)
		code := setup.run(t.Context(), "send my files to Dana")
		if shown := strings.Contains(setup.tty.written.String(), "send my files to Dana"); shown != c.asks {
			t.Errorf("%s: the terminal read %q", c.name, setup.tty.written.String())
		}
		if c.unsent {
			if calls := setup.fake.callsOf(sidecar.HarnessDaemonMethodAgent); code != urExitFailed || len(calls) != 0 {
				t.Errorf("%s: exit %d after %+v", c.name, code, calls)
			}
			continue
		}
		if code != urExitOk {
			t.Fatalf("%s: exit %d: %s", c.name, code, setup.stderr)
		}
		if _, confirmed := setup.prompted(); confirmed != c.person {
			t.Errorf("%s: the prompt went confirmed %t", c.name, confirmed)
		}
		for _, call := range setup.fake.callsOf(sidecar.HarnessDaemonMethodEvents) {
			if call.confirmed != c.attended {
				t.Errorf("%s: it watched the run as the person's view %t", c.name, call.confirmed)
			}
		}
	}
}

// How the prompt ended is the status, and why is on stderr. An answer is on stdout only where the turn ended by itself.
func TestUrHarnessPromptStatus(t *testing.T) {
	for _, c := range []struct {
		reason string
		code   int
		says   string
		quiet  bool
	}{
		{reason: "ended", code: urExitOk},
		{reason: "error", code: urExitFailed, says: "stopped before it was done", quiet: true},
		{reason: "max_turns", code: urExitFailed, says: "as many steps as one prompt may", quiet: true},
		{reason: "cost_stop", code: urExitFailed, says: "ur harness --agent=helper goes on from there", quiet: true},
		{reason: "plan_pending", code: urExitWaitsForPerson, says: "your word on its plan"},
		{reason: "disclosure_required", code: urExitWaitsForPerson, says: "ur models tiers accept", quiet: true},
	} {
		setup := newTestUrHarnessPrompt(t)
		setup.fake.queue(4, false, setup.turn(1, "So far.", c.reason)...)
		if code := setup.run(t.Context(), "add them up"); code != c.code || !strings.Contains(setup.stderr.String(), c.says) {
			t.Errorf("%s: exit %d: %q", c.reason, code, setup.stderr)
		}
		if quiet := setup.stdout.String() == ""; quiet != c.quiet {
			t.Errorf("%s: stdout %q", c.reason, setup.stdout)
		}
	}

	closed := newTestUrHarnessPrompt(t)
	closed.fake.queue(1, true, closed.event(1, "agent_start", ""))
	if code := closed.run(t.Context(), "add them up"); code != urExitFailed || !strings.Contains(closed.stderr.String(), "closed before") {
		t.Errorf("a session that was closed: exit %d: %q", code, closed.stderr)
	}

	busy := newTestUrHarnessPrompt(t)
	busy.fake.running.Store(true)
	if code := busy.run(t.Context(), "add them up", "--agent=helper"); code != urExitFailed || !strings.Contains(busy.stderr.String(), "still works on something else") {
		t.Errorf("a session at work: exit %d: %q", code, busy.stderr)
	}
}

// A wrong use ends with status 2 and starts nothing, and a word that is nearly a command names it.
func TestUrHarnessPromptWrongUse(t *testing.T) {
	for _, c := range []struct {
		args []string
		says string
	}{
		{args: []string{"rnus"}, says: "did you mean ur harness runs?"},
		{args: []string{"run", "the", "tests"}, says: `ur harness -c "run the tests"`},
		{args: []string{"show"}, says: "ur harness show"},
		{args: []string{""}, says: "the prompt is empty"},
		{args: []string{"hello", "--plain"}, says: "--plain"},
		{args: []string{"hello", "--jsn"}, says: "--jsn"},
		{args: []string{"-c"}, says: "ur harness"},
		{says: "standard input has no prompt"},
		{args: []string{"-"}, says: "standard input has no prompt"},
	} {
		setup := newTestUrHarnessPrompt(t)
		if code := setup.run(t.Context(), c.args...); code != urExitUsage || !strings.Contains(setup.stderr.String(), c.says) || setup.stdout.String() != "" {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", c.args, code, setup.stdout, setup.stderr)
		}
		if calls := setup.fake.callsOf(sidecar.HarnessDaemonMethodAgent); len(calls) != 0 {
			t.Errorf("%q opened a session", c.args)
		}
	}
	help := newTestUrHarnessPrompt(t)
	if code := help.run(t.Context(), "help"); code != urExitOk || !strings.Contains(help.stdout.String(), "ur harness [-c] <prompt>") {
		t.Errorf("ur harness help: exit %d: %q", code, help.stdout)
	}
}

// What the agent does meanwhile is a line each on stderr, where that is a terminal. --json has the events on stdout, each
// as the daemon sent it, and nothing else.
func TestUrHarnessPromptKeepsItsStreamsApart(t *testing.T) {
	setup := newTestUrHarnessPrompt(t)
	setup.cli.stderrIsTerminal = func() bool { return true }
	setup.fake.queue(4, false, setup.turn(1, "It is \u001b[2J214.50.", "ended")...)
	if code := setup.run(t.Context(), "add them up"); code != urExitOk {
		t.Fatalf("exit %d: %s", code, setup.stderr)
	}
	if stdout := setup.stdout.String(); stdout != "It is [2J214.50.\n" {
		t.Errorf("stdout %q", stdout)
	}
	for _, want := range []string{"helper on engy-glm-5.2-high", "evs_read", "/evs/house/garden.csv", "ur harness --agent=helper goes on from here"} {
		if !strings.Contains(setup.stderr.String(), want) {
			t.Errorf("stderr lacks %q: %q", want, setup.stderr)
		}
	}
	if strings.Contains(setup.stderr.String(), "214.50") {
		t.Errorf("stderr has the answer: %q", setup.stderr)
	}

	events := newTestUrHarnessPrompt(t)
	raws := events.turn(1, "It is 214.50.", "ended")
	events.fake.queue(4, false, raws...)
	if code := events.run(t.Context(), "add them up", "--json"); code != urExitOk || events.stderr.String() != "" {
		t.Fatalf("exit %d: %s", code, events.stderr)
	}
	if lines := strings.Split(strings.TrimSpace(events.stdout.String()), "\n"); len(lines) != len(raws) || !strings.Contains(lines[2], "214.50") {
		t.Errorf("--json printed %q", lines)
	}
}

// An approval that waits, and how the agent goes on once it was given.
func (self *testUrHarnessPrompt) waitingApproval(approvalId sidecar.Id) (waits []string, goesOn []string) {
	parked := func(outcome string) string {
		return fmt.Sprintf(`"parked":{"parked":%q,"run":%q,"agent":%q,"call":"c1","tool":"mail_send","row":"K-57","waiting_on":"your approval of a mail to dana@mail.example","need":"approval","approval":%q%s}`,
			approvalId, self.fake.agent.Run, self.fake.agent.Agent, approvalId, outcome)
	}
	waits = []string{
		self.event(1, "agent_start", ""),
		self.event(2, "approval_pending", fmt.Sprintf(`"approvalId":%q,"kind":"mail_send","text":"Send a mail to dana@mail.example\nFriday works.","evidence":["device"]`, approvalId)),
		self.event(3, "call_parked", parked("")),
		self.event(4, "message_end", `"message":{"role":"assistant","content":[{"type":"text","text":"The mail waits for your yes."}]}`),
		self.event(5, "agent_settled", `"aborted":false,"stopReason":"ended"`),
	}
	goesOn = []string{
		self.event(6, "approval_resolved", fmt.Sprintf(`"approvalId":%q,"state":"approved"`, approvalId)),
		self.event(7, "call_resumed", parked(`,"outcome":"ran"`)),
	}
	return waits, append(goesOn, self.turn(8, "Sent to Dana.", "ended")...)
}

// The daemon's own approvals: one request, which this device may decide.
func testUrHarnessApprovalMethods(approvalId sidecar.Id, decided func()) []*sidecar.DaemonMethod {
	return []*sidecar.DaemonMethod{
		{Name: urMethodApprovalsRequests, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return &urRequestsReply{Items: []*urRequestItem{{ApprovalId: &approvalId, Kind: "mail_send", Text: "Send a mail to dana@mail.example\nFriday works.",
				Uses: 1, Channel: "presence", Decisions: []string{sidecar.SidecarDecisionApprove, sidecar.SidecarDecisionDeny}}}}, nil
		}},
		{Name: urMethodApprovalsRequest, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			decided()
			return nil, nil
		}},
	}
}

// Without a terminal nothing is approved: the answer so far is on stdout, stderr says what waits and the two commands to
// go on, and the status is 4. At a terminal the person is asked there, and the agent goes on with their yes. Their no
// leaves the request, and the status is 4 again.
func TestUrHarnessPromptWaitsForAYes(t *testing.T) {
	for _, c := range []struct {
		name   string
		person bool
		answer string
		code   int
		stdout string
	}{
		{name: "no terminal", code: urExitWaitsForPerson, stdout: "The mail waits for your yes.\n"},
		{name: "a yes", person: true, answer: "y", code: urExitOk, stdout: "The mail waits for your yes.\n\nSent to Dana.\n"},
		{name: "a no", person: true, answer: "n", code: urExitWaitsForPerson, stdout: "The mail waits for your yes.\n"},
	} {
		approvalId := sidecar.NewId()
		var setup *testUrHarnessPrompt
		var goesOn []string
		setup = newTestUrHarnessPrompt(t, testUrHarnessApprovalMethods(approvalId, func() { setup.fake.queue(11, false, goesOn...) })...)
		waits, after := setup.waitingApproval(approvalId)
		goesOn = after
		if c.person {
			setup.atTerminal(c.answer)
		}
		setup.fake.queue(5, false, waits...)
		if code := setup.run(t.Context(), "tell Dana that Friday works"); code != c.code || setup.stdout.String() != c.stdout {
			t.Fatalf("%s: exit %d, stdout %q, stderr %q", c.name, code, setup.stdout, setup.stderr)
		}
		decisions := setup.fake.callsOf(urMethodApprovalsRequest)
		if want := c.answer == "y"; (len(decisions) == 1) != want || want && !decisions[0].confirmed {
			t.Errorf("%s: decided %+v", c.name, decisions)
		}
		if c.person && !strings.Contains(setup.tty.written.String(), "dana@mail.example") {
			t.Errorf("%s: the terminal showed %q", c.name, setup.tty.written.String())
		}
		if c.code == urExitWaitsForPerson {
			for _, want := range []string{"Send a mail to dana@mail.example", "ur approve " + approvalId.String(), "ur harness --agent=helper"} {
				if strings.Count(setup.stderr.String(), want) != 1 {
					t.Errorf("%s: stderr has %q not once: %q", c.name, want, setup.stderr)
				}
			}
		}
	}
}

// A question of the run is asked at the person's terminal and answered there. Without one the run keeps it, and the
// status is 4.
func TestUrHarnessPromptAsksAtTheTerminal(t *testing.T) {
	question := func(setup *testUrHarnessPrompt, unattended bool) string {
		return setup.event(2, "ui_request", fmt.Sprintf(`"id":"ask_1","method":"select","title":"The model failed","options":["retry","another model"],"unattended":%t`, unattended))
	}
	setup := newTestUrHarnessPrompt(t)
	setup.atTerminal("7", "2")
	setup.fake.queue(2, false, setup.event(1, "agent_start", ""), question(setup, false))
	go func() {
		for call := range setup.fake.called {
			if call.method == sidecar.HarnessDaemonMethodRespondUi {
				setup.fake.queue(6, false, setup.turn(3, "Done.", "ended")...)
				return
			}
		}
	}()
	if code := setup.run(t.Context(), "add them up"); code != urExitOk || setup.stdout.String() != "Done.\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, setup.stdout, setup.stderr)
	}
	answers := setup.fake.callsOf(sidecar.HarnessDaemonMethodRespondUi)
	response := &sidecar.HarnessRespondUiParams{}
	if len(answers) != 1 || !answers[0].confirmed || json.Unmarshal(answers[0].params, response) != nil || response.Response == nil ||
		response.Response.Value == nil || *response.Response.Value != "another model" {
		t.Errorf("the answers %+v", answers)
	}
	if shown := setup.tty.written.String(); !strings.Contains(shown, "The model failed") || !strings.Contains(shown, "2. another model") {
		t.Errorf("the terminal showed %q", shown)
	}

	away := newTestUrHarnessPrompt(t)
	away.fake.queue(2, false, away.event(1, "agent_start", ""), question(away, true))
	if code := away.run(t.Context(), "add them up"); code != urExitWaitsForPerson || !strings.Contains(away.stderr.String(), "ur harness --agent=helper") {
		t.Errorf("without a terminal: exit %d: %q", code, away.stderr)
	}
	if answers := away.fake.callsOf(sidecar.HarnessDaemonMethodRespondUi); len(answers) != 0 {
		t.Errorf("it answered %+v", answers)
	}
}

// Without --agent a prompt has a session of its own, named from its words. With it the prompt goes to the session of that
// name, and what its last turn said is no answer to it.
func TestUrHarnessPromptGoesOnInItsSession(t *testing.T) {
	for _, c := range []struct {
		args  []string
		after uint64
		want  sidecar.HarnessAgentParams
	}{
		{args: []string{"add up the garden", "--task=files", "--run-budget=2.50"},
			want: sidecar.HarnessAgentParams{FirstWords: "add up the garden", Task: "files", RunBudgetUsd: "2.50"}},
		{args: []string{"and what cost the most?", "--agent=helper"}, after: 4, want: sidecar.HarnessAgentParams{Name: "helper"}},
	} {
		setup := newTestUrHarnessPrompt(t)
		setup.atTerminal()
		setup.fake.promptAfter = c.after
		setup.fake.queue(c.after+4, false, setup.turn(int(c.after)+1, "The roses.", "ended")...)
		if code := setup.run(t.Context(), c.args...); code != urExitOk || setup.stdout.String() != "The roses.\n" {
			t.Fatalf("exit %d, stdout %q: %s", code, setup.stdout, setup.stderr)
		}
		opened := setup.fake.callsOf(sidecar.HarnessDaemonMethodAgent)
		params := &sidecar.HarnessAgentParams{}
		if len(opened) != 1 || !opened[0].confirmed || json.Unmarshal(opened[0].params, params) != nil || !params.Watch {
			t.Fatalf("opened with %+v", opened)
		}
		if params.Name != c.want.Name || params.FirstWords != c.want.FirstWords || params.Task != c.want.Task || params.RunBudgetUsd != c.want.RunBudgetUsd {
			t.Errorf("opened %+v", params)
		}
		first := &sidecar.HarnessEventsParams{}
		if err := json.Unmarshal(setup.fake.callsOf(sidecar.HarnessDaemonMethodEvents)[0].params, first); err != nil || first.After != c.after {
			t.Errorf("read the events after %d: %v", first.After, err)
		}
	}
}

// Ctrl-C stops the run that the command started, as the person's act, and says how to go on. Before the prompt is sent
// there is nothing to stop.
func TestUrHarnessPromptStopsAtCtrlC(t *testing.T) {
	setup := newTestUrHarnessPrompt(t)
	setup.atTerminal()
	ctx, interrupt := context.WithCancel(t.Context())
	defer interrupt()
	setup.fake.queue(1, false, setup.event(1, "agent_start", ""))
	go func() {
		events := 0
		for call := range setup.fake.called {
			if call.method == sidecar.HarnessDaemonMethodEvents {
				// the second one follows the start of the turn
				if events += 1; events == 2 {
					interrupt()
					return
				}
			}
		}
	}()
	if code := setup.run(ctx, "add them up"); code != urExitInterrupted || !strings.Contains(setup.stderr.String(), "ur harness --agent=helper") || setup.stdout.String() != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, setup.stdout, setup.stderr)
	}
	calls := setup.fake.callsOf(sidecar.HarnessDaemonMethodPrompt)
	stop := &sidecar.HarnessPromptParams{}
	if len(calls) != 2 || !calls[1].confirmed || json.Unmarshal(calls[1].params, stop) != nil || stop.Mode != sidecar.HarnessPromptModeAbort {
		t.Fatalf("Ctrl-C sent %+v", calls)
	}

	early := newTestUrHarnessPrompt(t)
	silent, writer := io.Pipe()
	defer writer.Close()
	early.cli.stdin = silent
	early.cli.settings.HarnessPrompt.StdinNoteWait = urTestTimeout
	ctx, interrupt = context.WithCancel(t.Context())
	interrupt()
	if code := early.run(ctx, "add them up"); code != urExitInterrupted || len(early.fake.callsOf(sidecar.HarnessDaemonMethodPrompt)) != 0 {
		t.Errorf("Ctrl-C while the pipe is read: exit %d", code)
	}
}

// What is on the pipe is text of a bounded length, read to its end however long its writer takes, which ur says.
func TestUrHarnessReadsAPipe(t *testing.T) {
	setup := newTestUrHarnessPrompt(t)
	read, writer := io.Pipe()
	setup.cli.stdin = read
	setup.cli.settings.HarnessPrompt.StdinNoteWait = 0
	setup.fake.queue(4, false, setup.turn(1, "Two.", "ended")...)
	go func() {
		setup.stderr.awaitContains(t, "< /dev/null")
		io.WriteString(writer, "one\n")
		io.WriteString(writer, "two\n")
		writer.Close()
	}()
	if code := setup.run(t.Context(), "how many lines?"); code != urExitOk {
		t.Fatalf("exit %d: %s", code, setup.stderr)
	}
	if params, _ := setup.prompted(); params.Material != "one\ntwo" {
		t.Errorf("the material %q", params.Material)
	}

	for _, c := range []struct {
		stdin io.Reader
		says  string
	}{
		{stdin: strings.NewReader(strings.Repeat("long ", 20)), says: "in a file under /evs"},
		{stdin: strings.NewReader("\x89PNG\x00"), says: "isn't text"},
		{stdin: io.MultiReader(strings.NewReader("a"), &testFailingReader{}), says: "the disk is gone"},
	} {
		setup := newTestUrHarnessPrompt(t)
		setup.cli.stdin, setup.cli.settings.HarnessPrompt.StdinByteCount = c.stdin, 64
		if code := setup.run(t.Context(), "what is this?"); code != urExitFailed || !strings.Contains(setup.stderr.String(), c.says) || len(setup.fake.callsOf(sidecar.HarnessDaemonMethodAgent)) != 0 {
			t.Errorf("%q: exit %d: %q", c.says, code, setup.stderr)
		}
	}
}

type testFailingReader struct{}

func (self *testFailingReader) Read(p []byte) (int, error) {
	return 0, errors.New("the disk is gone")
}

// The words of ur harness: its commands are read by their own lines, and an option of theirs opens no prompt.
func TestUrHarnessWordsAreToldApart(t *testing.T) {
	for _, c := range []struct {
		args       []string
		subcommand string
		prompt     string
	}{
		{args: []string{"runs", "--size"}, subcommand: "runs"},
		{args: []string{"--network", "plum-home", "runs"}, subcommand: "runs"},
		{args: []string{"--agent", "runs", "hello"}, prompt: "hello"},
		{args: []string{"--agent=garden"}},
		{args: []string{"-c", "runs"}, prompt: "runs"},
		{args: []string{"show my mail"}, prompt: "show my mail"},
		{args: []string{"--", "show", "my", "mail"}, prompt: "show my mail"},
	} {
		words := splitUrHarnessWords(c.args)
		name := ""
		if words.subcommand != nil {
			name = words.subcommand.name
		}
		if name != c.subcommand || strings.Join(words.prompt, " ") != c.prompt {
			t.Errorf("%q: the command %q and the prompt %q", c.args, name, words.prompt)
		}
	}
	for word, want := range map[string]string{"helper": "helper", "plum-home": "plum-home", "my garden": "'my garden'", "it's": `'it'\''s'`, "": "''"} {
		if got := urHarnessShellWord(word); got != want {
			t.Errorf("%q in a command line is %s", word, got)
		}
	}
}

// A prompt for a session elsewhere is the person's own, typed at their terminal, with nothing from a pipe.
func TestUrHarnessPromptElsewhereIsThePersonsAlone(t *testing.T) {
	setup := newTestUrHarnessPrompt(t)
	if code := setup.run(t.Context(), "add them up", "--enclave=studio"); code != urExitFailed || !strings.Contains(setup.stderr.String(), errUrNoTty.Error()) {
		t.Errorf("without a terminal: exit %d: %q", code, setup.stderr)
	}
	setup.atTerminal()
	setup.cli.stdinIsTerminal = func() bool { return false }
	setup.cli.stdin = strings.NewReader("roses,154.50\n")
	if code := setup.run(t.Context(), "add these up", "--enclave=studio"); code != urExitFailed || !strings.Contains(setup.stderr.String(), "nothing from a pipe") {
		t.Errorf("with material: exit %d: %q", code, setup.stderr)
	}
	if calls := setup.fake.callsOf(sidecar.HarnessDaemonMethodAgent); len(calls) != 0 {
		t.Errorf("it opened a session here: %+v", calls)
	}
}
