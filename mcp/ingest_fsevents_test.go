//go:build !js && !ios && !android && !sdk_mobile_bind

// §16.18's filesystem capture (MCP-M6-03) on the composed daemon over a real git worktree, the watch a test's that
// reports what the test says: a file event narrows a run's interval, so a hand's write between a run's hooks reads
// foreign where it would read shell, and a file event never makes a change the run's edit, the scan waiting while the
// run's tool is in flight.

package mcp

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A watch whose changes a test reports, by root.
type testFileWatch struct {
	stateLock sync.Mutex
	rootSinks map[string]*IngestWorktreeWatchArgs
	stopped   int
	// refuses each worktree, when set
	err error
}

func (self *testFileWatch) watch(args *IngestWorktreeWatchArgs) (func(), error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.err != nil {
		return nil, self.err
	}
	self.rootSinks[args.Root] = args
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.stopped += 1
	}, nil
}

// Reports a change of path under root, as the watch would.
func (self *testFileWatch) change(t *testing.T, root string, path string, op IngestFileOp) {
	t.Helper()
	sink := func() *IngestWorktreeWatchArgs {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.rootSinks[root]
	}()
	if sink == nil {
		t.Fatalf("%s is not watched", root)
	}
	sink.Changed([]*IngestFileChange{{Path: path, Op: op}})
}

// The composed env, file events on or off, the watch the test's.
func newFileEventEnv(t *testing.T, on bool) (*restoreSuiteEnv, *testFileWatch) {
	t.Helper()
	env := newRestoreSuiteEnv(t, nil)
	env.server.settings.Ingest.FileEvents = on
	watch := &testFileWatch{rootSinks: map[string]*IngestWorktreeWatchArgs{}}
	env.ingest.detach()
	env.ingest = NewIngest(&IngestArgs{
		Server:        env.server,
		Writers:       func(network McpNetwork) (sidecar.RecordWriter, error) { return env.writer, nil },
		Redactors:     func(network McpNetwork) (*sidecar.Redactor, error) { return env.redactor, nil },
		Restore:       env.restore,
		Record:        sidecar.DefaultSidecarSettings().Record,
		WorktreeWatch: watch.watch,
	})
	return env, watch
}

// A run's shell call, then a hand's write the watch reports, then the run's next unrelated hook: with file events the
// write reads foreign, in an interval of its own with no activity of the run's, and a file_event entry records it;
// without them it shares the next hook's interval, where the run's own tool makes it shell.
func TestFileEventNarrowsInterval(t *testing.T) {
	for _, on := range []bool{true, false} {
		env, watch := newFileEventEnv(t, on)
		claude := sidecartest.FakeHarnessClaudeCode
		a := env.start(claude, "sA")
		env.toolCall(a, "sA", "Bash", map[string]any{"command": "make"}, func() {})
		env.repo.write("committed.txt", "one\ntwo\nthree\nby hand\n")
		if on {
			watch.change(t, env.repo.dir, "committed.txt", IngestFileWrite)
		}
		env.unrelated(a, claude, "sA")
		_, plan := env.plan(claude, "sA", nil)
		want := RestoreReasonShell
		if on {
			want = RestoreReasonForeign
		}
		if reason := restoreSuiteReason(plan, "committed.txt"); reason != want {
			t.Errorf("file events %t: the hand's write reads %q, want %q", on, reason, want)
		}
		events := env.writer.of(sidecar.RecordKindFileEvent)
		if on {
			if len(events) != 1 {
				t.Fatalf("%d file_event entries", len(events))
			}
			body := events[0].Body.(*protocol.FileEventBody)
			if body.Path != "committed.txt" || body.Op != uint32(IngestFileWrite) || !bytes.Equal(body.AfterSha256, sha256Of([]byte("one\ntwo\nthree\nby hand\n"))) ||
				events[0].Source != sidecar.RecordSourceObserved {
				t.Errorf("the file event %+v", body)
			}
		} else if len(events) != 0 {
			t.Errorf("file events off wrote %d entries", len(events))
		}
	}
}

// A file event while the run's tool is in flight scans nothing, so the tool's own PostToolUse attributes its edit; a
// file event after it finds nothing new, and a later hand's write it reports reads foreign, never the run's edit.
func TestFileEventNeverAttributesEdit(t *testing.T) {
	env, watch := newFileEventEnv(t, true)
	claude := sidecartest.FakeHarnessClaudeCode
	a := env.start(claude, "sA")
	env.edit(a, claude, "sA", "dir/nested.txt", "nested", "nested by A")
	env.toolCall(a, "sA", "Edit", map[string]any{
		"file_path": env.repo.dir + "/committed.txt", "old_string": "two", "new_string": "2",
	}, func() {
		env.repo.write("committed.txt", "one\n2\nthree\n")
		// the OS reports the tool's own write while the tool is in flight
		watch.change(t, env.repo.dir, "committed.txt", IngestFileWrite)
	})
	_, plan := env.plan(claude, "sA", nil)
	if len(plan.Paths()) != 2 {
		t.Fatalf("the run's own edits: %v %+v", plan.Paths(), plan.Refusals)
	}
	if events := env.writer.of(sidecar.RecordKindFileEvent); len(events) != 0 {
		t.Errorf("a file event during the run's tool wrote %d entries", len(events))
	}
	// after the tool: nothing new to scan
	watch.change(t, env.repo.dir, "committed.txt", IngestFileWrite)
	if _, again := env.plan(claude, "sA", nil); len(again.Paths()) != 2 {
		t.Errorf("a file event after the tool moved the preview: %v", again.Paths())
	}
	// a hand's write, reported: foreign, though it chains from the run's last after
	env.repo.write("committed.txt", "one\n2\nthree\nby hand\n")
	watch.change(t, env.repo.dir, "committed.txt", IngestFileWrite)
	point, after := env.plan(claude, "sA", nil)
	if reason := restoreSuiteReason(after, "committed.txt"); reason != RestoreReasonForeign {
		t.Errorf("the hand's write reads %q", reason)
	}
	for _, observation := range point.Observations("committed.txt") {
		if observation.Kind == RestoreObservationScan && observation.Attribution == RestoreAttributionEdit && bytes.Equal(observation.After.Sha256, sha256Of([]byte("one\n2\nthree\nby hand\n"))) {
			t.Error("a file event's scan attributed an edit")
		}
	}
	if !slices.Contains(env.writer.kinds(), sidecar.RecordKindFileEvent) {
		t.Error("no file_event entry")
	}
	env.ingest.Close(context.Background())
	if watch.stopped != 1 {
		t.Errorf("the watch stopped %d times at the ingest's close", watch.stopped)
	}
}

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
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	// a git whose status says that it began, and then waits for the test
	folder := t.TempDir()
	begun, release, slow := filepath.Join(folder, "begun"), filepath.Join(folder, "release"), filepath.Join(folder, "git")
	script := "#!/bin/sh\ncase \" $* \" in *\" status \"*)\n: > '" + begun + "'\nwhile [ ! -e '" + release + "' ]; do sleep 0.01; done\nesac\nexec '" + git + "' \"$@\"\n"
	if err := os.WriteFile(slow, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	env.restore.git = slow
	var scanning sync.WaitGroup
	scanning.Go(func() { watch.change(t, env.repo.dir, "dir/nested.txt", IngestFileWrite) })
	for start := time.Now(); ; time.Sleep(time.Millisecond) {
		if _, err := os.Stat(begun); err == nil {
			break
		}
		if 30*time.Second < time.Since(start) {
			t.Fatal("the file event's scan never began")
		}
	}
	wrote := make(chan struct{})
	scanning.Go(func() {
		// a tool that does not wait has written by now, and the scan finds it
		select {
		case <-wrote:
		case <-time.After(200 * time.Millisecond):
		}
		if err := os.WriteFile(release, nil, 0o644); err != nil {
			t.Error(err)
		}
	})
	env.toolCall(a, "sA", "Edit", map[string]any{
		"file_path": env.repo.dir + "/committed.txt", "old_string": "two", "new_string": "2",
	}, func() {
		if _, err := os.Stat(release); err != nil {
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

// A call is in flight from its holds, before its hook is answered: its capture, which notes it too, may come after the
// tool has begun to write (hook_follow.go).
func TestCallIsInFlightBeforeItsAnswer(t *testing.T) {
	env, _ := newFileEventEnv(t, true)
	a := env.start(sidecartest.FakeHarnessClaudeCode, "sA")
	runId := env.runOf(sidecartest.FakeHarnessClaudeCode, "sA")
	isInFlight := []bool{}
	env.server.SetHookCapture(func(ctx context.Context, captured *HookCaptured) error {
		isInFlight = append(isInFlight, env.restore.ToolInFlight(env.networkId, runId))
		return nil
	})
	for i, tool := range []struct {
		name  string
		input map[string]any
	}{
		{name: "Bash", input: map[string]any{"command": "make"}},
		{name: "Edit", input: map[string]any{"file_path": env.repo.dir + "/committed.txt", "old_string": "two", "new_string": "2"}},
	} {
		point, _ := env.restore.Point(env.networkId, runId)
		if i != 0 {
			point.clearInFlight("toolu_Bash")
		}
		if err := a.Hook(a.Payload("sA", "PreToolUse", map[string]any{"tool_name": tool.name, "tool_input": tool.input, "tool_use_id": "toolu_" + tool.name})); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(isInFlight, []bool{true, true}) {
		t.Errorf("in flight when the capture began: %v", isInFlight)
	}
}

// A tool call whose PostToolUse never comes, as one a person denied, stops counting as in flight past
// RestoreHoldTimeout, and the next call's PreToolUse drops it.
func TestDeniedCallLeavesFlightAtTheTimeout(t *testing.T) {
	env, _ := newFileEventEnv(t, true)
	claude := sidecartest.FakeHarnessClaudeCode
	a := env.start(claude, "sA")
	runId := env.runOf(claude, "sA")
	pre := func(toolUseId string) {
		t.Helper()
		if err := a.Hook(a.Payload("sA", "PreToolUse", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "make"}, "tool_use_id": toolUseId})); err != nil {
			t.Fatal(err)
		}
	}
	pre("toolu_denied")
	if !env.restore.ToolInFlight(env.networkId, runId) {
		t.Fatal("a call under way is not in flight")
	}
	env.clock.Advance(env.server.settings.Ingest.RestoreHoldTimeout)
	// the next call's PreToolUse drops the denied one
	pre("toolu_next")
	point, _ := env.restore.Point(env.networkId, runId)
	point.stateLock.Lock()
	_, stale := point.inFlight["toolu_denied"]
	count := len(point.inFlight)
	point.stateLock.Unlock()
	if stale || count != 1 {
		t.Errorf("%d calls in flight, the denied one among them %t", count, stale)
	}
	env.clock.Advance(env.server.settings.Ingest.RestoreHoldTimeout)
	if env.restore.ToolInFlight(env.networkId, runId) {
		t.Error("a call stays in flight past the timeout")
	}
}
