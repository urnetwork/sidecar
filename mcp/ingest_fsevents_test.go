//go:build !js && !ios && !android && !sdk_mobile_bind

// §16.18's filesystem capture (MCP-M6-03) on the composed daemon over a real git worktree, the watch a test's that
// reports what the test says: a file event narrows a run's interval, so a hand's write between a run's hooks reads
// foreign where it would read shell, and a file event never makes a change the run's edit, the scan waiting while the
// run's tool is in flight.

package mcp

import (
	"bytes"
	"context"
	"slices"
	"sync"
	"testing"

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

// A tool that is about to begin waits for the scan under way, which would find what the tool changes and read it as
// somebody else's.
func TestToolWaitsForScanUnderWay(t *testing.T) {
	env, _ := newFileEventEnv(t, true)
	claude := sidecartest.FakeHarnessClaudeCode
	a := env.start(claude, "sA")
	point, _ := env.restore.Point(env.networkId, env.runOf(claude, "sA"))
	// nothing takes what is sent here but a wait for the scan's end
	end := make(chan struct{})
	point.stateLock.Lock()
	point.scanDone = end
	point.stateLock.Unlock()
	began := make(chan error, 1)
	go func() {
		began <- a.Hook(a.Payload("sA", "PreToolUse", map[string]any{"tool_name": "Edit", "tool_use_id": "toolu_edit",
			"tool_input": map[string]any{"file_path": env.repo.dir + "/committed.txt", "old_string": "two", "new_string": "2"}}))
	}()
	select {
	case end <- struct{}{}:
	case err := <-began:
		t.Fatalf("the tool began while the scan was under way: %v", err)
	}
	if err := <-began; err != nil {
		t.Fatal(err)
	}
}

// Each scan is under way from its begin to its end, and a file event begins none while a tool call of the run is under
// way.
func TestFileEventBeginsNoScanDuringTool(t *testing.T) {
	env, _ := newFileEventEnv(t, true)
	claude := sidecartest.FakeHarnessClaudeCode
	a := env.start(claude, "sA")
	runId := env.runOf(claude, "sA")
	point, _ := env.restore.Point(env.networkId, runId)
	if scan, err := env.restore.ScanIdle(t.Context(), env.networkId, runId); err != nil || scan == nil {
		t.Fatalf("with no tool under way a file event scanned nothing: %v", err)
	}
	if err := point.waitScan(t.Context()); err != nil {
		t.Fatal(err)
	}
	end, ok := point.beginScan(env.clock.Now(), true)
	if !ok {
		t.Fatal("no scan began")
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if err := point.waitScan(ended); err == nil {
		t.Error("nobody waits for a scan under way")
	}
	end()
	if err := a.Hook(a.Payload("sA", "PreToolUse", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "make"}, "tool_use_id": "toolu_make"})); err != nil {
		t.Fatal(err)
	}
	if scan, err := env.restore.ScanIdle(t.Context(), env.networkId, runId); err != nil || scan != nil {
		t.Errorf("a file event scanned while a tool was under way: %+v %v", scan, err)
	}
	if scan, err := env.restore.Scan(t.Context(), env.networkId, runId); err != nil || scan == nil {
		t.Errorf("a scan that no file event asked for did not run: %v", err)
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
