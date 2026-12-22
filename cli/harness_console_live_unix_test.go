//go:build darwin || linux

// Exercise attended console sessions against a private daemon and a real terminal.
package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/urnetwork/sidecar"
	"golang.org/x/sys/unix"
)

// Run the actual terminal with only the fixture's private daemon and update state.
func testUrHarnessBareConsoleChild(t *testing.T, path string) {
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
	args := []string{"ur"}
	if scenario == "help" {
		args = append(args, "--help")
	}
	if code := cli.main(ctx, args); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

// Exercise the production owner and runner with the actual controlling terminal and a private daemon socket.
func TestBareUrConsoleOnPty(t *testing.T) {
	if path := os.Getenv(testUrHarnessConsoleUnixPty); path != "" {
		testUrHarnessBareConsoleChild(t, path)
		return
	}
	fake := newTestUrHarnessDaemon()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	for _, scenario := range []string{daemon.socketPath, "help"} {
		master, slave := testUrHarnessConsoleUnixOpenPty(t)
		if err := pty.Setsize(slave, &pty.Winsize{Cols: 132, Rows: 24}); err != nil {
			t.Fatal(err)
		}
		child := testUrHarnessConsoleUnixStart(t, master, slave, scenario)
		if scenario != "help" {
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
		if scenario == "help" {
			if !strings.Contains(text, "Usage: ur") || strings.Contains(text, urConsoleEnterScreen) {
				t.Fatalf("help: %q", text)
			}
			continue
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
