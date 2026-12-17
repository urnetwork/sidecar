package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// /model shows what the switch costs the run's cache and changes nothing; /model of the same name again takes it
// (DESIGN-SECOND-PASS.md entry 25 §50.6, D-CACHE-29; CACHE-24's CLI half). Both calls are the person's, confirmed.
func TestUrHarnessModelShowsItsCacheCostFirst(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	stdout := newSyncBuffer()
	cli.stdout = stdout
	tty := &testUrHarnessTty{lines: make(chan string)}
	cli.openTty = func() (urTty, error) { return tty, nil }
	finished := make(chan int, 1)
	go func() {
		finished <- cli.main(context.Background(), []string{"ur", "harness", "--agent=helper"})
	}()

	tty.lines <- "/model chutes-kimi-3-high"
	shown := fake.await(t, sidecar.HarnessDaemonMethodModelSwitch)
	stdout.awaitContains(t, "Type /model chutes-kimi-3-high again to switch.")
	stdout.awaitContains(t, "about 80K tokens, cold on chutes-kimi-3-high")
	tty.lines <- "/model chutes-kimi-3-high"
	taken := fake.await(t, sidecar.HarnessDaemonMethodModelSwitch)
	stdout.awaitContains(t, "The model changes to chutes-kimi-3-high at the next call.")
	tty.lines <- "/quit"
	select {
	case code := <-finished:
		if code != urExitOk {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
	case <-time.After(urTestTimeout):
		t.Fatal("the view did not end at /quit")
	}
	for i, call := range []testUrHarnessCall{shown, taken} {
		params := &sidecar.HarnessModelSwitchParams{}
		if err := json.Unmarshal(call.params, params); err != nil || !call.confirmed || params.Model != "chutes-kimi-3-high" ||
			params.Confirm != (i == 1) {
			t.Fatalf("model switch call %d: %+v %+v", i+1, call, params)
		}
	}
	if agents := fake.callsOf(sidecar.HarnessDaemonMethodAgent); len(agents) != 1 {
		t.Fatalf("/model went through harness.agent: %d calls", len(agents))
	}
}
