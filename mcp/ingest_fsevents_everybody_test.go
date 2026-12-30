//go:build !js && !ios && !android && !sdk_mobile_bind

// What the file events must not cost now that they are on for everybody: a worktree is watched while a run works in
// it and no longer, one the daemon can't watch changes nothing for its runs, what git ignores is never recorded, a
// path is redacted as the change row's is, and a great change writes few entries.

package mcp

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestFileEventsAreOnByDefault(t *testing.T) {
	settings := sidecar.DefaultSidecarSettings()
	if !settings.Ingest.FileEvents || !settings.Ingest.ModelCalls {
		t.Fatalf("file events %t, model calls %t", settings.Ingest.FileEvents, settings.Ingest.ModelCalls)
	}
}

// Two runs share their worktree's one watch, which stops with the second's end.
func TestWorktreeWatchStopsWithItsLastRun(t *testing.T) {
	env, watch := newFileEventEnv(t, true)
	claude := sidecartest.FakeHarnessClaudeCode
	stopped := make(chan struct{})
	starts := 0
	env.ingest.worktreeWatch = func(args *IngestWorktreeWatchArgs) (func(), error) {
		starts += 1
		stop, err := watch.watch(args)
		return func() {
			stop()
			close(stopped)
		}, err
	}
	a, b := env.start(claude, "sA"), env.start(claude, "sB")
	if starts != 1 {
		t.Fatalf("%d watches of one worktree", starts)
	}
	end := func(harness *sidecartest.FakeHarness, sessionId string) {
		t.Helper()
		if err := harness.Hook(harness.Payload(sessionId, "SessionEnd", map[string]any{"reason": "exit"})); err != nil {
			t.Fatal(err)
		}
	}
	end(a, "sA")
	select {
	case <-stopped:
		t.Fatal("the watch stopped with a run still in the worktree")
	default:
	}
	end(b, "sB")
	select {
	case <-stopped:
	case <-t.Context().Done():
		t.Fatal("the watch goes on with no run in the worktree")
	}
	if len(env.ingest.fileEvents.rootWatches) != 0 {
		t.Errorf("%d worktrees are still kept", len(env.ingest.fileEvents.rootWatches))
	}
}

// A worktree past what may be watched is captured as it is without file events: no gap, and the run's next shell
// change reads shell.
func TestUnwatchedWorktreeIsCapturedByItsHooks(t *testing.T) {
	env, watch := newFileEventEnv(t, true)
	watch.err = errors.New("the worktree holds more directories than a watch may")
	claude := sidecartest.FakeHarnessClaudeCode
	a := env.start(claude, "sA")
	env.toolCall(a, "sA", "Bash", map[string]any{"command": "make"}, func() {
		env.repo.write("committed.txt", "one\ntwo\nthree\nbuilt\n")
	})
	_, plan := env.plan(claude, "sA", nil)
	if reason := restoreSuiteReason(plan, "committed.txt"); reason != RestoreReasonShell {
		t.Errorf("the run's shell change reads %q", reason)
	}
	if count := testMissedEventGaps(env.ingestTestEnv, env.runOf(claude, "sA")); count != 0 {
		t.Errorf("%d gaps for a worktree that isn't watched", count)
	}
}

// Lost events count as a truncation, which hides no change: the run's next shell change still reads shell.
func TestLostFileEventsHideNoChange(t *testing.T) {
	env, watch := newFileEventEnv(t, true)
	claude := sidecartest.FakeHarnessClaudeCode
	a := env.start(claude, "sA")
	watch.rootSinks[env.repo.dir].Lost()
	env.toolCall(a, "sA", "Bash", map[string]any{"command": "make"}, func() {
		env.repo.write("committed.txt", "one\ntwo\nthree\nbuilt\n")
	})
	_, plan := env.plan(claude, "sA", nil)
	if reason := restoreSuiteReason(plan, "committed.txt"); reason != RestoreReasonShell {
		t.Errorf("the run's shell change reads %q", reason)
	}
	gaps := env.runFile(env.runOf(claude, "sA")).Gaps
	if !slices.ContainsFunc(gaps, func(gap string) bool { return strings.HasPrefix(gap, sidecar.RecordCoverageGapTruncation) }) {
		t.Errorf("the lost events left no gap: %v", gaps)
	}
}

// What git ignores and a write of the same bytes make no entry; a path's secret is redacted; and of many paths the
// first few are entries while the change row lists them all.
func TestFileEventEntriesAreFewAndClean(t *testing.T) {
	env, watch := newFileEventEnv(t, true)
	claude := sidecartest.FakeHarnessClaudeCode
	env.start(claude, "sA")
	env.repo.write(".gitignore", "built/\n")
	watch.change(t, env.repo.dir, ".gitignore", IngestFileCreate)
	before := len(env.writer.of(sidecar.RecordKindFileEvent))
	env.repo.write("built/out.txt", "out\n")
	watch.change(t, env.repo.dir, "built/out.txt", IngestFileCreate)
	watch.change(t, env.repo.dir, "committed.txt", IngestFileWrite)
	if events := env.writer.of(sidecar.RecordKindFileEvent); len(events) != before {
		t.Fatalf("an ignored file and an unchanged one made %d entries", len(events)-before)
	}

	// as varied as a real token: the redactor takes one below three bits a character for a placeholder
	secret := "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
	env.repo.write("notes/"+secret+".txt", "x\n")
	watch.change(t, env.repo.dir, "notes/"+secret+".txt", IngestFileCreate)
	events := env.writer.of(sidecar.RecordKindFileEvent)
	if len(events) != before+1 {
		t.Fatalf("%d entries for one new file", len(events)-before)
	}
	if path := events[len(events)-1].Body.(*protocol.FileEventBody).Path; strings.Contains(path, secret) {
		t.Errorf("an entry holds a secret in its path: %q", path)
	}

	changes := []*IngestFileChange{}
	for i := range 40 {
		path := fmt.Sprintf("many/%02d.txt", i)
		env.repo.write(path, "many\n")
		changes = append(changes, &IngestFileChange{Path: path, Op: IngestFileCreate})
	}
	watch.rootSinks[env.repo.dir].Changed(changes)
	if more := len(env.writer.of(sidecar.RecordKindFileEvent)) - len(events); more != env.server.settings.Ingest.FileEventEntryCount {
		t.Errorf("40 new files made %d entries", more)
	}
	rows := env.writer.of(sidecar.RecordKindChange)
	if paths := rows[len(rows)-1].Body.(*protocol.ChangeBody).Paths; len(paths) != len(changes) {
		t.Errorf("the change row lists %d of the 40", len(paths))
	}
}

// The directories git ignores, whole or under one directory, as the watch leaves them out.
func TestIgnoredDirectories(t *testing.T) {
	env := newRestoreTestEnv(t)
	env.write(".gitignore", "node_modules/\nbuilt\n*.log\n")
	env.write("node_modules/a/b/index.js", "x\n")
	env.write("built/out", "x\n")
	env.write("new/node_modules/c/index.js", "x\n")
	env.write("new/kept/file", "x\n")
	env.write("dir/run.log", "x\n")
	points := NewRestorePoints(&RestorePointsArgs{Clock: env.clock, Ingest: sidecar.DefaultSidecarSettings().Ingest})
	for _, test := range []struct {
		directory string
		want      []string
	}{
		{directory: "", want: []string{"built", "new/node_modules", "node_modules"}},
		{directory: "new", want: []string{"new/node_modules"}},
		{directory: "node_modules", want: []string{"node_modules"}},
		{directory: "dir", want: nil},
	} {
		ignored, err := points.ignoredDirectories(context.Background(), env.dir, test.directory)
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.Sorted(maps.Keys(ignored)); !slices.Equal(got, test.want) {
			t.Errorf("under %q: %v, want %v", test.directory, got, test.want)
		}
	}
}
