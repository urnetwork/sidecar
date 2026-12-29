package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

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
	if prompts := fake.callsOf(sidecar.HarnessDaemonMethodPrompt); len(prompts) != 0 {
		t.Fatalf("/compact prompted the agent %d times", len(prompts))
	}
}

// A compaction that outlasts its first call is asked after until it ends, from the session that began it. The person's
// next prompt goes out meanwhile, and why the compaction failed is told once it has.
func TestUrHarnessCompactWaitsForItsEndWhileThePersonTypesOn(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	compactionId, release := sidecar.NewId(), make(chan struct{})
	fake.compact = func(ctx context.Context, params *sidecar.HarnessCompactParams) (*sidecar.HarnessCompactReply, error) {
		switch {
		case params.Compaction == nil:
			return &sidecar.HarnessCompactReply{Compaction: compactionId}, nil
		case *params.Compaction != compactionId || params.Instructions != "" || params.WaitMs <= 0:
			return nil, errors.New("asked after another compaction")
		}
		select {
		case <-release:
			return nil, errors.New("the model refused the summary")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	shown := newSyncBuffer()
	cli.stdout = shown
	tty := &testUrHarnessTty{lines: make(chan string)}
	cli.openTty = func() (urTty, error) { return tty, nil }
	finished := make(chan int, 1)
	go func() {
		finished <- cli.main(context.Background(), []string{"ur", "harness", "--agent=helper"})
	}()

	tty.lines <- "/compact Keep the totals."
	fake.await(t, sidecar.HarnessDaemonMethodCompact)
	fake.await(t, sidecar.HarnessDaemonMethodCompact)
	tty.lines <- "What is left to do?"
	fake.await(t, sidecar.HarnessDaemonMethodPrompt)
	close(release)
	deadline := time.After(urTestTimeout)
	for !strings.Contains(shown.String(), "the model refused the summary") {
		select {
		case <-deadline:
			t.Fatalf("the view shows %q", shown.String())
		default:
			runtime.Gosched()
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
	if calls := fake.callsOf(sidecar.HarnessDaemonMethodCompact); len(calls) != 2 || !calls[1].confirmed {
		t.Fatalf("the compaction was asked after %d times", len(calls))
	}
}

// ur harness at a terminal, whose daemon works on /compact's summary until release.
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
	compactionId := sidecar.NewId()
	held.fake.compact = func(ctx context.Context, params *sidecar.HarnessCompactParams) (*sidecar.HarnessCompactReply, error) {
		select {
		case err := <-held.release:
			return &sidecar.HarnessCompactReply{Compaction: compactionId, Done: true}, err
		case <-time.After(time.Duration(params.WaitMs) * time.Millisecond):
			return &sidecar.HarnessCompactReply{Compaction: compactionId}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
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

// Awaits the next prompt call, of mode.
func (self *testUrHarnessHeldCompact) awaitPrompt(t *testing.T, mode string) *sidecar.HarnessPromptParams {
	t.Helper()
	call := self.fake.await(t, sidecar.HarnessDaemonMethodPrompt)
	params := &sidecar.HarnessPromptParams{}
	if err := json.Unmarshal(call.params, params); err != nil || params.Mode != mode || !call.confirmed {
		t.Fatalf("the daemon was asked %+v, confirmed %t: %v", params, call.confirmed, err)
	}
	return params
}

// How many summaries were asked for, without the calls that ask after one.
func (self *testUrHarnessHeldCompact) started(t *testing.T) int {
	t.Helper()
	count := 0
	for _, call := range self.fake.callsOf(sidecar.HarnessDaemonMethodCompact) {
		params := &sidecar.HarnessCompactParams{}
		if err := json.Unmarshal(call.params, params); err != nil {
			t.Fatal(err)
		}
		if params.Compaction == nil {
			count += 1
		}
	}
	return count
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

// While the summary works, the terminal says so and still reads: a prompt and /abort reach the daemon at once, and a
// second /compact asks for no other summary.
func TestUrHarnessCompactLetsThePersonStopIt(t *testing.T) {
	held := newTestUrHarnessHeldCompact(t, 0)
	held.tty.lines <- "/compact"
	held.fake.await(t, sidecar.HarnessDaemonMethodCompact)
	held.stdout.awaitContains(t, "Working on the summary. /abort stops it.")
	held.tty.lines <- "/compact"
	held.stdout.awaitContains(t, "Still working on the summary.")
	held.tty.lines <- "Reserve the room."
	if params := held.awaitPrompt(t, sidecar.HarnessPromptModePrompt); params.Text != "Reserve the room." {
		t.Fatalf("while the summary works the daemon was asked %+v", params)
	}
	held.tty.lines <- "/abort"
	held.awaitPrompt(t, sidecar.HarnessPromptModeAbort)
	held.release <- errors.New("the summary was stopped")
	held.stdout.awaitContains(t, "the summary was stopped")
	if count := held.started(t); count != 1 {
		t.Fatalf("%d summaries asked for", count)
	}
	held.tty.lines <- "/quit"
	held.end(t)
}

// The terminal waits for the summary past the bound of its other calls, also where its input has ended.
func TestUrHarnessCompactOutlastsTheCallTimeout(t *testing.T) {
	timeout := 2 * time.Second
	held := newTestUrHarnessHeldCompact(t, timeout)
	held.tty.lines <- "/compact"
	held.fake.await(t, sidecar.HarnessDaemonMethodCompact)
	held.tty.lines <- "/follow Reserve the room."
	held.awaitPrompt(t, sidecar.HarnessPromptModeFollowUp)
	// the bound is the terminal's own, on the machine's clock
	released := atomic.Bool{}
	timer := time.AfterFunc(timeout+timeout/2, func() {
		released.Store(true)
		held.release <- nil
	})
	defer timer.Stop()
	close(held.tty.lines)
	held.end(t)
	if !released.Load() {
		t.Fatalf("the terminal gave the summary up:\n%s", held.stdout.String())
	}
	if count := held.started(t); count != 1 {
		t.Fatalf("%d summaries asked for", count)
	}
}

// A stopped summary starts no run for the prompt typed while it worked, so the end of input doesn't wait for one.
func TestUrHarnessCompactStoppedLeavesNoAnswerToWaitFor(t *testing.T) {
	held := newTestUrHarnessHeldCompact(t, 0)
	held.fake.promptAfter = 1
	held.tty.lines <- "/compact"
	held.fake.await(t, sidecar.HarnessDaemonMethodCompact)
	held.tty.lines <- "Reserve the room."
	held.awaitPrompt(t, sidecar.HarnessPromptModePrompt)
	held.tty.lines <- "/abort"
	held.awaitPrompt(t, sidecar.HarnessPromptModeAbort)
	held.fake.queue(2, false, fmt.Sprintf(`{"type":"compaction_end","agent":%q,"seq":2,"reason":"manual","aborted":true}`, held.fake.agent.Agent))
	held.release <- errors.New("the summary was stopped")
	close(held.tty.lines)
	held.end(t)
}
