package cli

import (
	"context"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A successful plain route has the same transcript as the ordinary line view.
func TestUrHarnessConsolePlainRoutesMatchLineRenderer(t *testing.T) {
	agent := sidecar.HarnessAgentReply{
		Agent: sidecar.NewId().String(), Run: sidecar.NewId().String(),
		Name: "helper", Model: "engy-glm-5.2-high", Running: true,
	}
	for _, fixture := range []struct {
		name      string
		args      []string
		stdoutTty bool
	}{
		{name: "explicit_plain", args: []string{"ur", "harness", "--plain"}, stdoutTty: true},
		{name: "plain_alias", args: []string{"ur", "--plain"}, stdoutTty: true},
		{name: "redirected_output", args: []string{"ur", "harness", "--plain"}},
	} {
		want := testUrHarnessPlainRouteOutput(t, fixture.name+" line view", agent, []string{"ur", "harness"}, fixture.stdoutTty, false)
		got := testUrHarnessPlainRouteOutput(t, fixture.name, agent, fixture.args, fixture.stdoutTty, true)
		if got != want {
			t.Errorf("%s: the line output changed:\ngot  %q\nwant %q", fixture.name, got, want)
		}
	}
}

// Runs the real command on a synthetic running agent and leaves after its result renders. Failures name the route.
func testUrHarnessPlainRouteOutput(t *testing.T, route string, agent sidecar.HarnessAgentReply, args []string, stdoutTty, probeConsole bool) string {
	t.Helper()
	fake := newTestUrHarnessDaemon()
	fake.agent = &agent
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	stdout := newSyncBuffer()
	cli.stdout = stdout
	cli.stdinIsTerminal = func() bool { return true }
	cli.stdoutIsTerminal = func() bool { return stdoutTty }
	tty := &testUrHarnessTty{lines: make(chan string, 1)}
	cli.openTty = func() (urTty, error) { return tty, nil }

	consoleAttempted := false
	if probeConsole {
		cli.harnessConsole = &urHarnessConsole{
			acquire: func(io.Reader, io.Writer) *urHarnessConsoleTerminal {
				consoleAttempted = true
				return nil
			},
			run: func(context.Context, *urHarnessConsoleTerminal, urHarnessConsoleSize, urHarnessConsoleArgs) error {
				consoleAttempted = true
				return nil
			},
		}
	}

	const body = "Result from the daemon fixture."
	event := sidecar.NewHarnessToolExecutionEndEvent("call", "read",
		&sidecar.HarnessToolResultPayload{Content: []*sidecar.HarnessPiBlock{sidecar.NewHarnessPiTextBlock(body)}}, false, nil)
	event.Agent, event.Seq = agent.Agent, 1
	raw, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	fake.queue(1, false, string(raw))

	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	done := make(chan struct{})
	var code int
	go func() {
		defer close(done)
		code = cli.main(ctx, args)
	}()
	defer func() {
		cancel()
		close(tty.lines)
		select {
		case <-done:
		case <-time.After(urTestTimeout):
			t.Errorf("%s: the command did not leave the test terminal", route)
		}
	}()

	// The second poll starts after the first reply has finished rendering.
	fake.await(t, sidecar.HarnessDaemonMethodEvents)
	fake.await(t, sidecar.HarnessDaemonMethodEvents)
	if output := stdout.String(); !strings.Contains(output, body) {
		t.Fatalf("%s: the line renderer lost the event: %q", route, output)
	}
	tty.lines <- "/quit"
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatalf("%s: the command did not leave on /quit", route)
	}
	if code != urExitOk || stderr.Len() != 0 {
		t.Fatalf("%s: exit %d, stderr %q", route, code, stderr.String())
	}
	output := stdout.String()
	// This daemon has no thread store. Never print a zero on an unavailable review.
	const missing = "Left open unavailable"
	if strings.Count(output, missing) != 1 || strings.Index(output, missing) > strings.Index(output, body) {
		t.Fatalf("%s: expected a single initial thread status before events, got %q", route, output)
	}
	if consoleAttempted || strings.Contains(output, urConsoleEnterScreen) || strings.Contains(output, urConsoleEnablePaste) {
		t.Fatalf("%s: the line command tried to acquire the full-screen terminal", route)
	}
	if !stdoutTty && strings.ContainsRune(output, '\x1b') {
		t.Fatalf("%s: redirected output contains terminal escapes: %q", route, output)
	}
	agents := fake.callsOf(sidecar.HarnessDaemonMethodAgent)
	events := fake.callsOf(sidecar.HarnessDaemonMethodEvents)
	if len(agents) != 1 || !agents[0].confirmed || len(events) < 2 ||
		slices.ContainsFunc(events, func(call testUrHarnessCall) bool { return !call.confirmed }) {
		t.Fatalf("%s: the line view did not open and poll with terminal confirmation: agents %+v, events %+v", route, agents, events)
	}
	if len(fake.callsOf(sidecar.HarnessDaemonMethodPrompt)) != 0 || len(fake.callsOf(sidecar.HarnessDaemonMethodClose)) != 0 {
		t.Fatalf("%s: /quit sent a prompt or closed the running agent", route)
	}
	return output
}
