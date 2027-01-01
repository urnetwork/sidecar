//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A tool that is about to begin waits for a file event's scan under way: what it then changes is the run's own edit, never
// somebody else's that the scan came upon.
func TestToolWaitsForFileEventScan(t *testing.T) {
	env, watch := newFileEventEnv(t, true)
	// as in the daemon: a tool begins before its PreToolUse's capture, which waits for the scan anyway
	env.server.settings.Ingest.HookAnswersFirst = true
	team := &teamMcpNetwork{fakeMcpNetwork: env.network, settings: &sidecar.ConfigTeamSettings{Known: true}}
	captured := func() {
		t.Helper()
		if err := env.server.hooks.followers.waitAll(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	claude := sidecartest.FakeHarnessClaudeCode
	a := sidecartest.NewFakeHarness(env.table, env.terminal.Identity.Pid, claude, env.cwd, func(hello *sidecar.DaemonHello, payload []byte) error {
		return env.server.HandleHook(t.Context(), hello, env.networkId, team, &HookEventParams{Payload: payload, ByteCount: int64(len(payload))})
	})
	if err := a.SessionStart("sA", "startup"); err != nil {
		t.Fatal(err)
	}
	env.edit(a, claude, "sA", "dir/nested.txt", "nested", "nested by A")
	captured()

	runKey := env.runOf(claude, "sA").String()
	begun, waiting, wrote, release := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	var first, wait sync.Once
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		switch {
		case key != runKey:
		case name == "restore.scan.before":
			// the file event's scan, which the test holds before it looks at any file; the later ones pass
			first.Do(func() {
				close(begun)
				<-release
			})
		case name == "restore.scan.wait":
			wait.Do(func() { close(waiting) })
		}
	}})
	defer sidecar.SetTestHooks(nil)
	var scanning sync.WaitGroup
	scanning.Go(func() { watch.change(t, env.repo.dir, "dir/nested.txt", IngestFileWrite) })
	<-begun
	scanning.Go(func() {
		// a tool that does not wait writes while the scan is held, and the scan then finds it
		select {
		case <-waiting:
		case <-wrote:
		}
		close(release)
	})
	env.toolCall(a, "sA", "Edit", map[string]any{
		"file_path": env.repo.dir + "/committed.txt", "old_string": "two", "new_string": "2",
	}, func() {
		select {
		case <-release:
		default:
			t.Error("the tool began while the scan was under way")
		}
		env.repo.write("committed.txt", "one\n2\nthree\n")
		close(wrote)
	})
	scanning.Wait()
	captured()
	if _, plan := env.plan(claude, "sA", nil); len(plan.Paths()) != 2 {
		t.Errorf("the run's own edits: %v %+v", plan.Paths(), plan.Refusals)
	}
}
