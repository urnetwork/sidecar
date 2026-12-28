package cli

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"strings"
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
