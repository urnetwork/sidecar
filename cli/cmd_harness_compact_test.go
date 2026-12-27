package main

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// ur harness at a terminal, whose daemon holds /compact's answer until release.
type testUrHarnessHeldCompact struct {
	fake     *testUrHarnessDaemon
	tty      *testUrHarnessTty
	stdout   *syncBuffer
	finished chan int
	release  chan error
}

func newTestUrHarnessHeldCompact(t *testing.T, callTimeout time.Duration) *testUrHarnessHeldCompact {
	t.Helper()
	held := &testUrHarnessHeldCompact{fake: newTestUrHarnessDaemon(), tty: &testUrHarnessTty{lines: make(chan string)}, stdout: newSyncBuffer(),
		finished: make(chan int, 1), release: make(chan error, 1)}
	held.fake.compact = func(ctx context.Context) error {
		select {
		case err := <-held.release:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), held.fake.register)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	cli.stdout = held.stdout
	if 0 < callTimeout {
		cli.settings.CallTimeout = callTimeout
		cli.settings.HarnessEventsWait = callTimeout / 4
	}
	cli.openTty = func() (urTty, error) { return held.tty, nil }
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { held.finished <- cli.main(ctx, []string{"ur", "harness", "--agent=helper"}) }()
	return held
}

// Awaits the view's end.
func (self *testUrHarnessHeldCompact) end(t *testing.T) {
	t.Helper()
	select {
	case code := <-self.finished:
		if code != urExitOk {
			t.Fatalf("exit %d: %s", code, self.stdout.String())
		}
	case <-time.After(urTestTimeout):
		t.Fatal("the view did not end")
	}
}

// While the summary works, the terminal says so and still reads: /abort reaches the daemon, a second /compact asks for no
// other summary, and a prompt waits for the end, where it is sent.
func TestUrHarnessCompactLetsThePersonStopIt(t *testing.T) {
	held := newTestUrHarnessHeldCompact(t, 0)
	held.tty.lines <- "/compact"
	held.fake.await(t, sidecar.HarnessDaemonMethodCompact)
	held.stdout.awaitContains(t, "Working on the summary. /abort stops it.")
	held.tty.lines <- "/compact"
	held.stdout.awaitContains(t, "Still working on the summary.")
	held.tty.lines <- "Reserve the room."
	held.stdout.awaitContains(t, "Sent once the summary is done.")
	held.tty.lines <- "/abort"
	stop := held.fake.await(t, sidecar.HarnessDaemonMethodPrompt)
	params := &sidecar.HarnessPromptParams{}
	if err := json.Unmarshal(stop.params, params); err != nil || params.Mode != sidecar.HarnessPromptModeAbort || !stop.confirmed {
		t.Fatalf("while the summary works the daemon was asked %+v, confirmed %t: %v", params, stop.confirmed, err)
	}
	held.release <- errors.New("the summary was stopped")
	held.stdout.awaitContains(t, "the summary was stopped")
	prompt := held.fake.await(t, sidecar.HarnessDaemonMethodPrompt)
	if err := json.Unmarshal(prompt.params, params); err != nil || params.Mode != sidecar.HarnessPromptModePrompt || params.Text != "Reserve the room." {
		t.Fatalf("after the summary the daemon was asked %+v: %v", params, err)
	}
	if compacts := held.fake.callsOf(sidecar.HarnessDaemonMethodCompact); len(compacts) != 1 {
		t.Fatalf("%d summaries asked for", len(compacts))
	}
	held.tty.lines <- "/quit"
	held.end(t)
}

// The terminal waits for the summary past the bound of its other calls, also where its input has ended, and then sends
// what waited behind it.
func TestUrHarnessCompactOutlastsTheCallTimeout(t *testing.T) {
	timeout := 2 * time.Second
	held := newTestUrHarnessHeldCompact(t, timeout)
	held.tty.lines <- "/compact"
	held.fake.await(t, sidecar.HarnessDaemonMethodCompact)
	held.tty.lines <- "/follow Reserve the room."
	// the bound is the terminal's own, on the machine's clock
	released := atomic.Bool{}
	timer := time.AfterFunc(timeout+timeout/2, func() {
		released.Store(true)
		held.release <- nil
	})
	defer timer.Stop()
	close(held.tty.lines)
	prompt := held.fake.await(t, sidecar.HarnessDaemonMethodPrompt)
	params := &sidecar.HarnessPromptParams{}
	if err := json.Unmarshal(prompt.params, params); err != nil || params.Mode != sidecar.HarnessPromptModeFollowUp {
		t.Fatalf("after the summary the daemon was asked %+v: %v", params, err)
	}
	if !released.Load() {
		t.Fatalf("the terminal gave the summary up:\n%s", held.stdout.String())
	}
	held.end(t)
}

// /compact and /compact <focus> each ask the daemon for one compaction, the person's own act, and send the agent no
// prompt (DESIGN-UI Q-UI-37).
func TestUrHarnessCompactAsksForASummary(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	cli.stdout = newSyncBuffer()
	tty := &testUrHarnessTty{lines: make(chan string)}
	cli.openTty = func() (urTty, error) { return tty, nil }
	finished := make(chan int, 1)
	go func() {
		finished <- cli.main(context.Background(), []string{"ur", "harness", "--agent=helper"})
	}()

	for _, line := range []struct {
		text         string
		instructions string
	}{
		{text: "/compact"},
		{text: "/compact  Keep the totals.", instructions: "Keep the totals."},
	} {
		if line.instructions != "" {
			// the first one's end is in the terminal once a line held behind it is sent
			tty.lines <- "/follow Then the totals."
			fake.await(t, sidecar.HarnessDaemonMethodPrompt)
		}
		tty.lines <- line.text
		call := fake.await(t, sidecar.HarnessDaemonMethodCompact)
		params := &sidecar.HarnessCompactParams{}
		if err := json.Unmarshal(call.params, params); err != nil || !call.confirmed || params.Agent == "" || params.Instructions != line.instructions {
			t.Fatalf("%q asked %+v confirmed %t, %v", line.text, params, call.confirmed, err)
		}
	}
	tty.lines <- "/quit"
	select {
	case code := <-finished:
		if code != urExitOk {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
	case <-time.After(urTestTimeout):
		t.Fatal("the view did not end at /quit")
	}
	if prompts := fake.callsOf(sidecar.HarnessDaemonMethodPrompt); len(prompts) != 1 {
		t.Fatalf("/compact prompted the agent %d times", len(prompts))
	}
}
