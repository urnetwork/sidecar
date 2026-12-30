//go:build darwin || linux

// A console draws its run again after a redaction made anywhere on this device (DESIGN-COMPUTE §37.11; SCRUB-12).
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The console reads the masked run from its start, once for each redaction, drops all it drew before, and never clears
// the terminal's own scrollback.
func TestUrHarnessConsoleRedrawsAfterARedaction(t *testing.T) {
	const value, marker = "synthetic-lilac-sample", "[REDACTED:redact:0a1b2c3d]"
	fake := newTestUrHarnessDaemon()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	transcript := &urHarnessConsoleTranscript{data: make([]byte, 0, 4096)}
	newRenderer := func() *sidecar.HarnessTerminalRenderer {
		return sidecar.NewHarnessTerminalRenderer(&sidecar.HarnessTerminalRendererArgs{Out: transcript})
	}
	view := &urHarnessView{cli: cli, person: true, settled: make(chan struct{}, 1), agent: &sidecar.HarnessAgentReply{}, renderer: newRenderer()}
	client, err := view.openEventSession(ctx, &sidecar.HarnessAgentParams{}, view.agent)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	screen := &urHarnessLiveScreen{view: view, transcript: transcript, newRenderer: newRenderer, shortGuide: true, settings: defaultUrHarnessConsoleSettings()}
	prompt := func(seq int, text string) string {
		return fmt.Sprintf(`{"type":"message_end","agent":%q,"seq":%d,"message":{"role":"user","content":[{"type":"text","text":%q}]}}`, view.agent.Agent, seq, text)
	}
	redaction := func(seq int) string {
		return fmt.Sprintf(`{"type":"redaction","agent":%q,"seq":%d,"state":"redacted"}`, view.agent.Agent, seq)
	}
	fake.queue(1, false, prompt(1, "use "+value))
	fake.queue(2, false, redaction(2))
	fake.queue(2, false, prompt(1, "use "+marker), redaction(2))
	fake.queue(3, false, prompt(3, "and now"))

	polls := make(chan urHarnessConsolePoll)
	go view.pollConsole(ctx, client, polls)
	size := urHarnessConsoleSize{columns: 100, rows: 20}
	take := func() string {
		poll := <-polls
		if poll.err != nil {
			t.Fatal(poll.err)
		}
		if poll.redraw {
			screen.redrawRun(ctx)
		}
		view.presentEvents(ctx, poll.reply, poll.after)
		return screen.layout(size).screen()
	}
	if first := take(); !strings.Contains(first, value) {
		t.Fatalf("the console never showed the value: %q", first)
	}
	screen.input.history = []urHarnessConsoleChoice{{text: "use " + value}}
	redrawn := take()
	if strings.Contains(redrawn, value) || !strings.Contains(redrawn, marker) || strings.Contains(redrawn, "\x1b[3J") {
		t.Fatalf("the console drew %q", redrawn)
	}
	if bytes.Contains(transcript.data[:cap(transcript.data)], []byte(value)) || screen.input.history != nil {
		t.Fatal("the console still holds the value")
	}
	if next := take(); !strings.Contains(next, marker) || !strings.Contains(next, "and now") {
		t.Fatalf("the run went on as %q", next)
	}
	cancel()
	for range polls {
	}

	afters := []uint64{}
	for _, call := range fake.callsOf(sidecar.HarnessDaemonMethodEvents)[:4] {
		params := &sidecar.HarnessEventsParams{}
		if err := json.Unmarshal(call.params, params); err != nil {
			t.Fatal(err)
		}
		afters = append(afters, params.After)
	}
	if !slices.Equal(afters, []uint64{0, 1, 0, 2}) {
		t.Fatalf("the console read the run after %v", afters)
	}
}

// The list of earlier prompts, and a search of them, stay open while the run is drawn again, and hold the masked prompts
// alone: the Enter that a person was about to press picks one, and sends nothing of what they had written.
func TestUrHarnessConsoleKeepsItsPromptListAsItRedraws(t *testing.T) {
	const value, marker = "synthetic-lilac-sample", "[REDACTED:redact:0a1b2c3d]"
	// what the daemon answers each read of the list, in order
	lists := make(chan []string, 4)
	plain, masked := []string{"use " + value, "and now"}, []string{"use " + marker, "and now"}
	fake := newTestUrHarnessDaemon()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		fake.register(daemon)
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: urHarnessConsoleSessionMethod, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return &urHarnessConsoleSession{Prompts: <-lists}, nil
		}}); err != nil {
			t.Fatal(err)
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	size := urHarnessConsoleSize{columns: 100, rows: 20}
	for _, test := range []struct{ name, open, title string }{
		{name: "the list", open: "\x1b[A", title: "Prompt history"},
		{name: "a search of it", open: "\x12", title: "Search prompts"},
	} {
		for _, list := range [][]string{plain, masked, masked, nil} {
			lists <- list
		}
		view := &urHarnessView{cli: cli, person: true, agent: &sidecar.HarnessAgentReply{}}
		screen := &urHarnessLiveScreen{view: view, transcript: &urHarnessConsoleTranscript{}, shortGuide: true, settings: defaultUrHarnessConsoleSettings()}
		decoder := newUrHarnessConsoleDecoder(screen.settings.draftBytes)
		screen.input.lifetime = decoder.lifetime
		press := func(keys string) string {
			decoder.feed([]byte(keys), func(event *urHarnessConsoleInputEvent) { screen.receive(t.Context(), event) })
			return screen.layout(size).screen()
		}
		press("half a thought")
		if opened := press(test.open); !strings.Contains(opened, test.title) || !strings.Contains(opened, value) {
			t.Fatalf("%s: the console drew %q", test.name, opened)
		}
		screen.redrawRun(t.Context())
		if redrawn := screen.layout(size).screen(); !strings.Contains(redrawn, test.title) || !strings.Contains(redrawn, marker) || strings.Contains(redrawn, value) {
			t.Errorf("%s: the console drew %q", test.name, redrawn)
		}
		press("\r")
		if draft := screen.input.frame.draft; draft != "use "+marker || screen.input.focus != urHarnessFocusPrompt {
			t.Errorf("%s: Enter left the draft %q", test.name, draft)
		}
		press(test.open)
		screen.redrawRun(t.Context())
		if screen.input.focus != urHarnessFocusPrompt || screen.input.history != nil || screen.input.frame.draft != "use "+marker {
			t.Errorf("%s: with nothing to list, the focus is %v and the draft %q", test.name, screen.input.focus, screen.input.frame.draft)
		}
		decoder.close()
	}
}

// The attached console itself draws the run again: its last frame before the run closes shows the masked prompt, and it
// holds nothing of the value.
func TestUrHarnessConsoleAttachedRedrawsAfterARedaction(t *testing.T) {
	const value, marker = "synthetic-lilac-sample", "[REDACTED:redact:0a1b2c3d]"
	fake := newTestUrHarnessDaemon()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	transcript := &urHarnessConsoleTranscript{data: make([]byte, 0, 4096)}
	newRenderer := func() *sidecar.HarnessTerminalRenderer {
		return sidecar.NewHarnessTerminalRenderer(&sidecar.HarnessTerminalRendererArgs{Out: transcript})
	}
	view := &urHarnessView{cli: cli, person: true, settled: make(chan struct{}, 1), agent: &sidecar.HarnessAgentReply{}, renderer: newRenderer()}
	client, err := view.openEventSession(t.Context(), &sidecar.HarnessAgentParams{}, view.agent)
	if err != nil {
		t.Fatal(err)
	}
	screen := &urHarnessLiveScreen{view: view, transcript: transcript, newRenderer: newRenderer, shortGuide: true, settings: defaultUrHarnessConsoleSettings()}
	prompt := func(text string) string {
		return fmt.Sprintf(`{"type":"message_end","agent":%q,"seq":1,"message":{"role":"user","content":[{"type":"text","text":%q}]}}`, view.agent.Agent, text)
	}
	redaction := fmt.Sprintf(`{"type":"redaction","agent":%q,"seq":2,"state":"redacted"}`, view.agent.Agent)
	fake.queue(1, false, prompt("use "+value))
	fake.queue(2, false, redaction)
	fake.queue(2, false, prompt("use "+marker), redaction)
	fake.queue(2, true)

	frames := &bytes.Buffer{}
	size := urHarnessConsoleSize{columns: 100, rows: 20}
	terminal := &urHarnessConsoleTerminal{output: frames, size: func() (urHarnessConsoleSize, error) { return size, nil }}
	if err := screen.attach(t.Context(), client, terminal, &size, nil); !errors.Is(err, errUrHarnessRunClosed) {
		t.Fatalf("the console ended with %v", err)
	}
	if !strings.Contains(frames.String(), value) {
		t.Fatal("the console never showed the value, so its redraw shows nothing")
	}
	if last := screen.layout(size).screen(); strings.Contains(last, value) || !strings.Contains(last, marker) {
		t.Errorf("the console last drew %q", last)
	}
	if bytes.Contains(transcript.data[:cap(transcript.data)], []byte(value)) {
		t.Error("the console still holds the value")
	}
}
