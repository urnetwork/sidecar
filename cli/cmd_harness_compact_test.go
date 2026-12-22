package main

import (
	"context"
	"encoding/json"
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
