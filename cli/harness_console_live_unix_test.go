//go:build darwin || linux

// Exercise attended console sessions against a private daemon and a real terminal.
package cli

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/urnetwork/sidecar"
	"golang.org/x/sys/unix"
)

// Run the actual terminal with only the fixture's private daemon and update state.
func testUrConsoleChild(t *testing.T, path string) {
	t.Helper()
	ctx, _, _ := testUrHarnessConsoleUnixChildContext(t, path)
	scenario := os.Getenv(testUrHarnessConsoleUnixCase)
	cli, _, stderr := newTestUrCli(scenario)
	state := t.TempDir()
	cli.updateHost = &urUpdateHost{version: testUpdateOld, now: func() time.Time { return testUpdateStart }, stateDirectory: func(*urCli) (string, error) { return state, nil }}
	if err := cli.updater().writeState(&urUpdateState{Floor: testUpdateNew}); err != nil {
		t.Fatal(err)
	}
	cli.stdin = os.Stdin
	cli.stdout = testUrHarnessConsoleLocalOpen(t, path, os.O_WRONLY)
	cli.stdinIsTerminal = func() bool { return isTerminal(os.Stdin) }
	cli.stdoutIsTerminal = func() bool { return isTerminal(cli.stdout.(*os.File)) }
	args := []string{"ur", "harness"}
	if scenario == testUrBareScenario {
		args = args[:1]
	}
	if code := cli.main(ctx, args); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

// ur by itself, which prints its help on a terminal too.
const testUrBareScenario = "bare"

// Exercise the production owner and runner with the actual controlling terminal and a private daemon socket.
func TestUrHarnessConsoleOnPty(t *testing.T) {
	if path := os.Getenv(testUrHarnessConsoleUnixPty); path != "" {
		testUrConsoleChild(t, path)
		return
	}
	fake := newTestUrHarnessDaemon()
	fake.agent.TunedEnd = &sidecar.HarnessTunedEnd{Model: "engy-glm-5.2", Stale: sidecar.HarnessTunedStaleRelease}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	for _, scenario := range []string{daemon.socketPath, testUrBareScenario} {
		master, slave := testUrHarnessConsoleUnixOpenPty(t)
		if err := pty.Setsize(slave, &pty.Winsize{Cols: 132, Rows: 24}); err != nil {
			t.Fatal(err)
		}
		child := testUrHarnessConsoleUnixStart(t, master, slave, scenario)
		if scenario != testUrBareScenario {
			if !fake.await(t, sidecar.HarnessDaemonMethodAgent).confirmed || !fake.await(t, sidecar.HarnessDaemonMethodEvents).confirmed {
				t.Fatal("terminal did not open an attended control session")
			}
			if _, err := master.WriteString("hello\r\x04"); err != nil {
				t.Fatal(err)
			}
		}
		// Prompt redraws and help can both fill the terminal queue. Drain it before checking calls.
		var screen strings.Builder
		fd := int(master.Fd())
		if err := unix.SetNonblock(fd, true); err != nil {
			t.Fatal(err)
		}
		for {
			fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}, {Fd: int32(child.report.Fd()), Events: unix.POLLIN}}
			n, err := unix.Poll(fds, int(urTestTimeout.Milliseconds()))
			if err == unix.EINTR {
				continue
			}
			if err != nil || n == 0 {
				t.Fatalf("no terminal output or exit: %v", err)
			}
			if fds[0].Revents&unix.POLLIN != 0 {
				screen.Write(testUrHarnessConsoleUnixRead(t, fd))
			}
			if fds[1].Revents != 0 {
				break
			}
		}
		child.wait(t)
		screen.Write(child.output)
		text := screen.String()
		if scenario == testUrBareScenario {
			if !strings.Contains(text, "Start here:") || strings.Contains(text, urConsoleEnterScreen) {
				t.Fatalf("help: %q", text)
			}
			continue
		}
		// TUNE-14: the console asks whether the person's own settings ended, and shows it
		var opened sidecar.HarnessAgentParams
		if agents := fake.callsOf(sidecar.HarnessDaemonMethodAgent); len(agents) != 1 || json.Unmarshal(agents[0].params, &opened) != nil || !opened.TellTunedEnd ||
			!strings.Contains(text, "Your settings for engy-glm-5.2 no longer fit this version.") {
			t.Fatalf("the end of the person's settings: %+v, %q", opened, text)
		}
		prompts := fake.callsOf(sidecar.HarnessDaemonMethodPrompt)
		if len(prompts) != 1 {
			t.Fatalf("got %d prompts, want one", len(prompts))
		}
		prompt := prompts[0]
		var params sidecar.HarnessPromptParams
		if !prompt.confirmed || json.Unmarshal(prompt.params, &params) != nil || params.Text != "hello" || params.Mode != sidecar.HarnessPromptModePrompt || params.Agent != fake.agent.Agent {
			t.Fatalf("wrong prompt %+v", prompt)
		}
		if !strings.Contains(text, urConsoleEnterScreen) || !strings.Contains(text, "Get more from your AI") || !strings.Contains(text, "[Session]") || !strings.Contains(text, "ur "+testUpdateNew+" is out · ur update") || !strings.Contains(text, urConsoleLeaveScreen) || len(fake.callsOf(sidecar.HarnessDaemonMethodClose)) != 0 {
			t.Fatalf("console: %q", text)
		}
	}
}

// The registered production method reads only the member selected by the authenticated control call.
func TestUrHarnessConsolePrivateHistory(t *testing.T) {
	cli, network, _ := testUrHarnessConsoleMemberDaemon(t)
	params := &urHarnessConsoleSessionParams{Network: network, History: true}
	var result urHarnessConsoleSession
	if err := cli.callDaemon(t.Context(), urHarnessConsoleSessionMethod, params, true, &result); err != nil || len(result.Prompts) != 1 || result.Prompts[0] != testUrConsoleMemberQuery {
		t.Fatalf("history returned %d prompts: %v", len(result.Prompts), err)
	}
	var denied urHarnessConsoleSession
	if err := cli.callDaemon(t.Context(), urHarnessConsoleSessionMethod, params, false, &denied); err == nil || len(denied.Prompts) != 0 {
		t.Fatal("unattended caller received history")
	}
	params.Network = sidecar.NewId().String()
	if err := cli.callDaemon(t.Context(), urHarnessConsoleSessionMethod, params, true, &denied); err == nil || len(denied.Prompts) != 0 {
		t.Fatal("other network received history")
	}
}

// Exercise the real runner and transport calls, including detach, reattachment, steer and the only abort gesture.
func TestUrHarnessConsoleDetachesFromRunningAgent(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	fake.agent.Running = true
	var stateLock sync.Mutex
	var saved urHarnessConsoleSession
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		fake.register(daemon)
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: urHarnessConsoleSessionMethod, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			var params urHarnessConsoleSessionParams
			if err := json.Unmarshal(call.Params, &params); err != nil {
				return nil, err
			}
			stateLock.Lock()
			defer stateLock.Unlock()
			if params.Save != nil {
				saved = *params.Save
				return nil, nil
			}
			saved.ShortGuide, saved.Working = true, 1
			return saved, nil
		}}); err != nil {
			t.Fatal(err)
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	cli.updateHost = &urUpdateHost{version: "unversioned"}
	run := func(keys string) string {
		t.Helper()
		var display strings.Builder
		terminal := &urHarnessConsoleTerminal{output: &display}
		input := make(chan []byte, 1)
		input <- []byte(keys)
		close(input)
		err := cli.runHarnessConsole(t.Context(), terminal, urHarnessConsoleSize{columns: 132, rows: 24}, urHarnessConsoleArgs{}, input)
		if err != nil {
			t.Fatal(err)
		}
		return display.String()
	}
	run("will clear\x03unfinished\x04")
	if len(fake.callsOf(sidecar.HarnessDaemonMethodPrompt)) != 0 || len(fake.callsOf(sidecar.HarnessDaemonMethodClose)) != 0 {
		t.Fatal("leaving interfered with the running agent")
	}
	screen := run("\r\x04")
	if !strings.Contains(screen, "Get more from your AI · /guide") || strings.Contains(screen, "Mix and match models") {
		t.Fatal("short welcome preference was ignored")
	}
	if !strings.Contains(screen, "1 agent still working") {
		t.Fatal("the next console did not say its agent is still working")
	}
	opened := fake.callsOf(sidecar.HarnessDaemonMethodAgent)
	var resumed sidecar.HarnessAgentParams
	if len(opened) != 2 || json.Unmarshal(opened[1].params, &resumed) != nil || resumed.Agent != fake.agent.Agent || !resumed.Watch || !strings.Contains(screen, "> unfinished") {
		t.Fatal("the next console did not resume the same agent and draft")
	}
	run("\x1b[B" + strings.Repeat("\x1b[C", 5) + "\r\r\x04")
	calls := fake.callsOf(sidecar.HarnessDaemonMethodPrompt)
	var steer, stop sidecar.HarnessPromptParams
	if len(calls) != 2 || json.Unmarshal(calls[0].params, &steer) != nil || steer.Mode != sidecar.HarnessPromptModeSteer || steer.Text != "unfinished" ||
		json.Unmarshal(calls[1].params, &stop) != nil || stop.Mode != sidecar.HarnessPromptModeAbort || stop.Agent != fake.agent.Agent {
		t.Fatalf("expected a steer followed by a single abort: %v", calls)
	}
}

// A request arriving while the user composes a prompt cannot use that draft as a reply.
func TestUrHarnessConsoleKeepsPromptOutOfAnswers(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	view := &urHarnessView{cli: cli, person: true, agent: fake.agent}
	view.renderer = sidecar.NewHarnessTerminalRenderer(&sidecar.HarnessTerminalRendererArgs{Out: &strings.Builder{}})
	screen := &urHarnessLiveScreen{view: view, settings: defaultUrHarnessConsoleSettings()}
	decoder := newUrHarnessConsoleDecoder(screen.settings.draftBytes)
	defer decoder.close()
	screen.input.lifetime = decoder.lifetime
	receive := func(event *urHarnessConsoleInputEvent) { screen.receive(t.Context(), event) }
	decoder.feed([]byte("keep my draft"), receive)
	dialog := &sidecar.HarnessUiRequest{Id: "input", Method: sidecar.HarnessUiInput, Title: "Question"}
	view.renderer.Render(t.Context(), sidecar.NewHarnessUiRequestEvent(dialog))
	screen.refreshPills(t.Context())
	decoder.feed([]byte("unsent\x1b"), receive)
	decoder.expireEscape(decoder.escape, receive)
	if screen.input.focus != urHarnessFocusPrompt || screen.input.frame.draft != "keep my draft" || len(fake.callsOf(sidecar.HarnessDaemonMethodRespondUi)) != 0 {
		t.Fatal("Escape did not leave the request pending and the draft intact")
	}
	decoder.feed([]byte("\x1b[B"+strings.Repeat("\x1b[C", 5)+"\ranswer\r"), receive)
	calls := fake.callsOf(sidecar.HarnessDaemonMethodRespondUi)
	var answer sidecar.HarnessRespondUiParams
	if len(calls) != 1 || json.Unmarshal(calls[0].params, &answer) != nil || answer.Response == nil || answer.Response.Value == nil || *answer.Response.Value != "answer" || screen.input.frame.draft != "keep my draft" {
		t.Fatalf("answer and draft not isolated: %v", calls)
	}
}

// A console's output as the person sees it so far, to wait for what it shows.
type testUrHarnessShownScreen struct {
	stateLock sync.Mutex
	text      strings.Builder
	written   chan struct{}
}

// Keeps what the console writes and wakes await.
func (self *testUrHarnessShownScreen) Write(b []byte) (int, error) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.text.Write(b)
	}()
	select {
	case self.written <- struct{}{}:
	default:
	}
	return len(b), nil
}

// Waits until the console has shown text.
func (self *testUrHarnessShownScreen) await(t *testing.T, text string) {
	t.Helper()
	deadline := time.After(urTestTimeout)
	for {
		shown := func() string {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.text.String()
		}()
		if strings.Contains(shown, text) {
			return
		}
		select {
		case <-self.written:
		case <-deadline:
			t.Fatalf("the console never showed %q:\n%s", text, shown)
		}
	}
}

// A person who opens an approval before its request stands in the log is given the answers once it does, without opening
// it again: the run's event comes first (DESIGN-UI CN6).
func TestUrHarnessConsoleApprovalReadAgain(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	approvalId := sidecar.NewId()
	var lists atomic.Int32
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		fake.register(daemon)
		for name, answer := range map[string]func() any{
			urMethodApprovalsRequests: func() any {
				if lists.Add(1) == 1 {
					return &urRequestsReply{Items: []*urRequestItem{}}
				}
				return &urRequestsReply{Items: []*urRequestItem{{ApprovalId: &approvalId, Kind: "evs_write", Uses: 1, Channel: "presence",
					Decisions: []string{sidecar.SidecarDecisionApprove, sidecar.SidecarDecisionDeny}}}}
			},
			urMethodApprovalsRequest: func() any { return nil },
		} {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				fake.record(name, call)
				return answer(), nil
			}}); err != nil {
				t.Fatal(err)
			}
		}
	})
	pending, err := sidecar.NewHarnessApprovalPendingEvent(&sidecar.HarnessApprovalPending{ApprovalId: approvalId, Kind: "evs_write",
		Text: "Write notes/plan.md", Evidence: []string{"device"}}).Json()
	if err != nil {
		t.Fatal(err)
	}
	fake.queue(1, false, string(pending))
	cli, _, _ := newTestUrCli(daemon.socketPath)
	cli.updateHost = &urUpdateHost{version: "unversioned"}
	screen := &testUrHarnessShownScreen{written: make(chan struct{}, 1)}
	input := make(chan []byte)
	ended := make(chan error, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		ended <- cli.runHarnessConsole(ctx, &urHarnessConsoleTerminal{output: screen}, urHarnessConsoleSize{columns: 132, rows: 24}, urHarnessConsoleArgs{}, input)
	}()
	press := func(keys string) {
		t.Helper()
		select {
		case input <- []byte(keys):
		case err := <-ended:
			t.Fatalf("the console ended: %v", err)
		}
	}
	screen.await(t, "[Needs you 1]")
	press("\x1b[B" + strings.Repeat("\x1b[C", 5) + "\r")
	screen.await(t, "or with ur approve "+approvalId.String())
	screen.await(t, "› Deny")
	press("\x1b[B\r")
	call := fake.await(t, urMethodApprovalsRequest)
	var answer urRequestDecideParams
	if !call.confirmed || json.Unmarshal(call.params, &answer) != nil || answer.ApprovalId != approvalId || answer.Decision != sidecar.SidecarDecisionApprove {
		t.Fatalf("Enter on Approve sent %+v", call)
	}
	close(input)
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	if lists.Load() != 2 {
		t.Fatalf("the request was asked for %d times, want again only until it was read", lists.Load())
	}
}
