//go:build !js && !ios && !android && !sdk_mobile_bind

// A daemon that ends between a hook's answer and its entry (hook_follow.go; DESIGN-COMPUTE §53.10's Q-MANY-5): the
// taint stays, and the lost entry is the run's downtime, never a run that reads complete.

package mcp

import (
	"context"
	"path/filepath"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The composed env on a Team's network, its hooks answered first.
type hookKillTestEnv struct {
	*restoreSuiteEnv
	team   *teamMcpNetwork
	claude *sidecartest.FakeHarness
	// the context the next hooks are handed on
	hookContext context.Context
}

// The env with a started session, each capture passing take first, which answers false for one the process did not live
// to make. Nil makes them all.
func newHookKillTestEnv(t *testing.T, take func(captured *HookCaptured) bool) *hookKillTestEnv {
	t.Helper()
	suite := newRestoreSuiteEnv(t, nil)
	env := &hookKillTestEnv{restoreSuiteEnv: suite, team: &teamMcpNetwork{fakeMcpNetwork: suite.network, settings: &sidecar.ConfigTeamSettings{Known: true}},
		hookContext: context.Background()}
	env.answerFirst(take)
	env.claude = sidecartest.NewFakeHarness(env.table, env.terminal.Identity.Pid, sidecartest.FakeHarnessClaudeCode, env.cwd,
		func(hello *sidecar.DaemonHello, payload []byte) error {
			return env.server.HandleHook(env.hookContext, hello, env.networkId, env.team,
				&HookEventParams{Payload: payload, ByteCount: int64(len(payload))})
		})
	if err := env.claude.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	return env
}

// Has the current server answer its hooks first.
func (self *hookKillTestEnv) answerFirst(take func(captured *HookCaptured) bool) {
	self.server.settings.Ingest.HookAnswersFirst = true
	ingest := self.ingest
	self.server.SetHookCapture(func(ctx context.Context, captured *HookCaptured) error {
		if take != nil && !take(captured) {
			return nil
		}
		return ingest.captureHook(ctx, captured)
	})
}

// The daemon's next life over the same stores, the last one's timers gone.
func (self *hookKillTestEnv) startAgain() {
	self.t.Helper()
	self.ingest.detach()
	self.restart()
	self.restore = NewRestorePoints(&RestorePointsArgs{Clock: self.clock, Ingest: self.server.settings.Ingest})
	self.install()
	self.answerFirst(nil)
}

func (self *hookKillTestEnv) hook(event string, fields map[string]any) {
	self.t.Helper()
	if err := self.claude.Hook(self.claude.Payload("s1", event, fields)); err != nil {
		self.t.Fatalf("%s: %v", event, err)
	}
}

func (self *hookKillTestEnv) waitFollowers() {
	self.t.Helper()
	if err := self.server.hooks.followers.waitAll(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
}

// Whether the run's state on the disk is covered: what the next start reads.
func (self *hookKillTestEnv) isCoveredOnDisk(runId sidecar.Id) bool {
	self.t.Helper()
	store, err := self.ingest.store(self.team)
	if err != nil {
		self.t.Fatal(err)
	}
	state := &ingestRunState{}
	if found, err := readRestoreJson(store, runId.String(), state, self.server.settings.Ingest.IngestStateByteCount); err != nil || !found {
		self.t.Fatalf("the run's state: %t %v", found, err)
	}
	return state.Covered
}

// The gaps of the run's newest Coverage.
func (self *hookKillTestEnv) coveredGaps() []string {
	self.t.Helper()
	coverages := self.writer.of(sidecar.RecordKindCoverage)
	if len(coverages) == 0 {
		self.t.Fatal("no coverage")
	}
	return coverages[len(coverages)-1].Body.(*protocol.Coverage).Gaps
}

// Every kind of event a hook answers first: killed before its entry, the run keeps the taint, and its next Coverage
// names the downtime. A path's hold is on the disk at the answer. It goes with its process, and the edit's before is
// then unknown (TestRestartDropsHolds).
func TestHookKilledBeforeItsEntryIsDowntime(t *testing.T) {
	for _, test := range []struct {
		name      string
		event     string
		fields    map[string]any
		isTainted bool
		path      string
	}{
		{name: "a web tool's end", event: "PostToolUse", isTainted: true,
			fields: map[string]any{"tool_name": "WebFetch", "tool_input": map[string]any{"url": "https://docs.example/x"}, "tool_use_id": "toolu_1"}},
		{name: "a file's read", event: "PostToolUse",
			fields: map[string]any{"tool_name": "Read", "tool_input": map[string]any{"file_path": "/tmp/sidecartest/elsewhere.txt"}, "tool_use_id": "toolu_1"}},
		{name: "a command's start", event: "PreToolUse",
			fields: map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "make"}, "tool_use_id": "toolu_1"}},
		{name: "an edit's start", event: "PreToolUse", path: "committed.txt",
			fields: map[string]any{"tool_name": "Edit", "tool_input": map[string]any{"old_string": "two", "new_string": "2"}, "tool_use_id": "toolu_1"}},
		{name: "a stop", event: "Stop"},
	} {
		killed := make(chan struct{})
		env := newHookKillTestEnv(t, func(captured *HookCaptured) bool {
			if !captured.IsFollowing {
				return true
			}
			<-killed
			return false
		})
		runId := env.runOf(sidecartest.FakeHarnessClaudeCode, "s1")
		if test.path != "" {
			test.fields["tool_input"].(map[string]any)["file_path"] = filepath.Join(env.cwd, test.path)
		}
		before := env.writer.kinds()
		// answered with its capture held
		env.hook(test.event, test.fields)
		if env.taintedOnDisk(runId) != test.isTainted {
			t.Errorf("%s: tainted on the disk at the answer %t, want %t", test.name, !test.isTainted, test.isTainted)
		}
		if test.path != "" {
			point, _ := env.restore.Point(env.networkId, runId)
			if held, err := point.store.List(restoreHoldCopyPrefix); err != nil || len(held) != 1 {
				t.Errorf("%s: its path's bytes on the disk at the answer: %v %v", test.name, held, err)
			}
		}
		if kinds := env.writer.kinds(); !slices.Equal(kinds, before) {
			t.Errorf("%s: entries before its capture: %v", test.name, kinds)
		}
		if env.hasGap(runId, sidecar.RecordCoverageGapDowntime) {
			t.Errorf("%s: downtime counted while it was up", test.name)
		}
		close(killed)
		env.waitFollowers()
		env.startAgain()
		env.hook("Stop", nil)
		if !env.hasGap(runId, sidecar.RecordCoverageGapDowntime) {
			t.Errorf("%s: a lost entry is no downtime: %v", test.name, env.runFile(runId).Gaps)
		}
		if env.taintedOnDisk(runId) != test.isTainted {
			t.Errorf("%s: tainted after the restart %t, want %t", test.name, !test.isTainted, test.isTainted)
		}
		env.hook("SessionEnd", map[string]any{"reason": "exit"})
		env.waitFollowers()
		if gaps := env.coveredGaps(); !slices.Contains(gaps, sidecar.RecordCoverageGapDowntime) {
			t.Errorf("%s: the coverage reads complete: %v", test.name, gaps)
		}
	}
}

// A record writer that tells note each draft before its append.
type notingRecordWriter struct {
	sidecar.RecordWriter
	note func(draft *sidecar.RecordDraft)
}

func (self *notingRecordWriter) Append(draft *sidecar.RecordDraft) ([]*sidecar.RecordEntryRef, error) {
	self.note(draft)
	return self.RecordWriter.Append(draft)
}

// An answer comes first only in a run whose state on the disk is open: a start counts no downtime for a covered run, so
// an event waits from before the Coverage is written to the first after it, as the first after a restart does.
func TestHookAnswersFirstOnlyInAnOpenRun(t *testing.T) {
	followings := []bool{}
	note := func(captured *HookCaptured) bool {
		followings = append(followings, captured.IsFollowing)
		return true
	}
	env := newHookKillTestEnv(t, note)
	runId := env.runOf(sidecartest.FakeHarnessClaudeCode, "s1")
	expect := func(step string, want bool) {
		t.Helper()
		followings = nil
		env.hook("Stop", nil)
		env.waitFollowers()
		if !slices.Equal(followings, []bool{want}) {
			t.Errorf("%s: answered first %v, want %t", step, followings, want)
		}
	}
	expect("in a started run", true)
	coveredCount := 0
	env.ingest.writers = func(network McpNetwork) (sidecar.RecordWriter, error) {
		return &notingRecordWriter{RecordWriter: env.writer, note: func(draft *sidecar.RecordDraft) {
			if draft.Kind != sidecar.RecordKindCoverage {
				return
			}
			coveredCount += 1
			if env.server.hooks.followers.follow(restorePointKey{networkId: env.networkId, runId: runId}, 1, env.server.hookFollowLimit(), func() {}) {
				t.Error("an answer may come first while the coverage is written")
			}
		}}, nil
	}
	env.clock.Advance(env.ingest.record.CoverageIdleTimeout)
	if coveredCount != 1 || !env.isCoveredOnDisk(runId) {
		t.Fatalf("an idle run's %d coverages", coveredCount)
	}
	expect("after its coverage", false)
	expect("open again", true)
	env.startAgain()
	env.answerFirst(note)
	expect("after a restart", false)
	expect("open after a restart", true)
}

// No Coverage passes an answered event: an idle run's waits for its capture, and a session's end writes none while a
// later event's is still to come, which leaves the run to idling.
func TestCoverageIsNotWrittenOverAnAnsweredHook(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	env := newHookKillTestEnv(t, func(captured *HookCaptured) bool {
		if captured.Event.Kind == HookEventStop {
			entered <- struct{}{}
			<-release
		}
		return true
	})
	runId := env.runOf(sidecartest.FakeHarnessClaudeCode, "s1")
	env.hook("Stop", nil)
	<-entered
	env.clock.Advance(env.ingest.record.CoverageIdleTimeout)
	if coverages := env.writer.of(sidecar.RecordKindCoverage); len(coverages) != 0 {
		t.Errorf("%d coverages over an answered event", len(coverages))
	}
	release <- struct{}{}
	env.waitFollowers()
	env.clock.Advance(env.ingest.record.CoverageIdleTimeout)
	if coverages := env.writer.of(sidecar.RecordKindCoverage); len(coverages) != 1 || !env.isCoveredOnDisk(runId) {
		t.Fatalf("%d coverages once it was captured", len(coverages))
	}

	ending, ended := make(chan struct{}), make(chan struct{})
	killed := make(chan struct{})
	env = newHookKillTestEnv(t, func(captured *HookCaptured) bool {
		switch captured.Event.Kind {
		case HookEventSessionEnd:
			<-ending
		case HookEventStop:
			close(ended)
			<-killed
			return false
		}
		return true
	})
	runId = env.runOf(sidecartest.FakeHarnessClaudeCode, "s1")
	env.hook("SessionEnd", map[string]any{"reason": "exit"})
	env.hook("Stop", nil)
	close(ending)
	<-ended
	if coverages := env.writer.of(sidecar.RecordKindCoverage); len(coverages) != 0 || env.isCoveredOnDisk(runId) {
		t.Errorf("%d coverages at a session's end with an answered event still to come", len(coverages))
	}
	close(killed)
	env.waitFollowers()
	env.startAgain()
	env.hook("Stop", nil)
	if !env.hasGap(runId, sidecar.RecordCoverageGapDowntime) {
		t.Error("an event lost after the session's end is no downtime")
	}
}

// An orderly close that runs out of time leaves the run of a capture still to come open, with no Coverage that would
// read complete, and the next start counts the downtime.
func TestIngestCloseLeavesAnAnsweredHooksRunOpen(t *testing.T) {
	killed := make(chan struct{})
	env := newHookKillTestEnv(t, func(captured *HookCaptured) bool {
		if captured.IsFollowing {
			<-killed
			return false
		}
		return true
	})
	runId := env.runOf(sidecartest.FakeHarnessClaudeCode, "s1")
	env.hook("Stop", nil)
	outOfTime, cancel := context.WithCancel(t.Context())
	cancel()
	env.ingest.Close(outOfTime)
	if coverages := env.writer.of(sidecar.RecordKindCoverage); len(coverages) != 0 || env.isCoveredOnDisk(runId) {
		t.Errorf("%d coverages over an answered event", len(coverages))
	}
	close(killed)
	env.waitFollowers()
	env.startAgain()
	env.hook("Stop", nil)
	if !env.hasGap(runId, sidecar.RecordCoverageGapDowntime) {
		t.Error("an event lost at a close is no downtime")
	}
}

// A Team that requires the record in the middle of a run is obeyed from the run's next hook: it is answered after its
// own entry and those of the hooks before it, and answers come first again once the Team no longer requires it.
func TestHookWaitsOnceItsTeamRequiresTheRecord(t *testing.T) {
	release := make(chan struct{})
	type taken struct {
		kind        HookEventKind
		isFollowing bool
	}
	captures := []taken{}
	env := newHookKillTestEnv(t, func(captured *HookCaptured) bool {
		if captured.Event.Kind == HookEventPostToolUse {
			<-release
		}
		captures = append(captures, taken{kind: captured.Event.Kind, isFollowing: captured.IsFollowing})
		return true
	})
	captures = nil
	env.hook("PostToolUse", map[string]any{"tool_name": "Read", "tool_input": map[string]any{"file_path": "/tmp/sidecartest/elsewhere.txt"}, "tool_use_id": "toolu_1"})
	env.team.settings = &sidecar.ConfigTeamSettings{Known: true, RecordRequired: true}
	entriesAtAnswer := make(chan int, 1)
	var hookErr error
	go func() {
		hookErr = env.claude.Hook(env.claude.Payload("s1", "Stop", nil))
		entriesAtAnswer <- len(env.writer.of(sidecar.RecordKindHookEvent))
	}()
	close(release)
	// the start's and the stop's own
	if count := <-entriesAtAnswer; count != 2 {
		t.Errorf("%d hook entries when a required one was answered: %v", count, hookErr)
	}
	if len(env.writer.of(sidecar.RecordKindToolCall)) != 1 {
		t.Error("answered before the entry of the hook before it")
	}
	env.team.settings = &sidecar.ConfigTeamSettings{Known: true}
	env.hook("Stop", nil)
	env.waitFollowers()
	want := []taken{{HookEventPostToolUse, true}, {HookEventStop, false}, {HookEventStop, true}}
	if !slices.Equal(captures, want) {
		t.Errorf("captured %v, want %v", captures, want)
	}
}

// Whether gaps count code, however many times.
func namesGap(gaps []string, code string) bool {
	return slices.ContainsFunc(gaps, func(gap string) bool {
		gapCode, _, ok := sidecar.RecordCoverageGapParse(gap)
		return ok && gapCode == code
	})
}

// A record writer whose disk is full.
type fullRecordWriter struct {
	sidecar.RecordWriter
}

func (self *fullRecordWriter) Append(draft *sidecar.RecordDraft) ([]*sidecar.RecordEntryRef, error) {
	return nil, sidecar.ErrSidecarStoreFailed
}

// A capture that fails on a full disk after its hook's answer costs its run a gap, though the run's file cannot be
// written then either: the next event counts it, a Coverage before that names it, and a process that ends first leaves
// the run's downtime.
func TestHookCaptureFailingAfterItsAnswerIsAGap(t *testing.T) {
	missed, downtime := sidecar.RecordCoverageGapMissedEvent, sidecar.RecordCoverageGapDowntime
	for _, test := range []struct {
		name string
		// what follows the failure, the disk still full
		then func(env *hookKillTestEnv)
		code string
	}{
		{name: "the next event", code: missed, then: func(env *hookKillTestEnv) {
			env.network.store.FailWritesAfter(-1)
			env.hook("Stop", nil)
		}},
		{name: "a coverage first", code: missed, then: func(env *hookKillTestEnv) {
			// the record's own disk takes it
			env.clock.Advance(env.ingest.record.CoverageIdleTimeout)
			if gaps := env.coveredGaps(); !namesGap(gaps, missed) {
				env.t.Errorf("a coverage written with the disk still full: %v", gaps)
			}
			env.network.store.FailWritesAfter(-1)
			env.hook("Stop", nil)
		}},
		{name: "a kill first", code: downtime, then: func(env *hookKillTestEnv) {
			env.network.store.FailWritesAfter(-1)
			env.startAgain()
			env.hook("Stop", nil)
		}},
	} {
		release := make(chan struct{})
		env := newHookKillTestEnv(t, func(captured *HookCaptured) bool {
			if captured.Event.Kind == HookEventPostToolUse {
				<-release
			}
			return true
		})
		runId := env.runOf(sidecartest.FakeHarnessClaudeCode, "s1")
		env.hook("PostToolUse", map[string]any{"tool_name": "Read", "tool_input": map[string]any{"file_path": "/tmp/sidecartest/elsewhere.txt"}, "tool_use_id": "toolu_1"})
		// answered; the disk fills before the capture
		env.network.store.FailWritesAfter(0)
		env.ingest.writers = func(network McpNetwork) (sidecar.RecordWriter, error) {
			return &fullRecordWriter{RecordWriter: env.writer}, nil
		}
		close(release)
		env.waitFollowers()
		if calls := env.writer.of(sidecar.RecordKindToolCall); len(calls) != 0 {
			t.Fatalf("%s: %d entries on a full disk", test.name, len(calls))
		}
		env.ingest.writers = func(network McpNetwork) (sidecar.RecordWriter, error) { return env.writer, nil }
		test.then(env)
		env.waitFollowers()
		if !env.hasGap(runId, test.code) {
			t.Errorf("%s: no %s gap: %v", test.name, test.code, env.runFile(runId).Gaps)
		}
		env.hook("SessionEnd", map[string]any{"reason": "exit"})
		env.waitFollowers()
		if gaps := env.coveredGaps(); !namesGap(gaps, test.code) {
			t.Errorf("%s: the run's coverage names no %s: %v", test.name, test.code, gaps)
		}
	}
}

// A context that says when it is first waited on.
type waitedContext struct {
	context.Context
	waited func()
}

func (self *waitedContext) Done() <-chan struct{} {
	self.waited()
	return self.Context.Done()
}

// A tool that `ur hook` lets begin with the capture of the tool before it still to come: the run counts a hook_failure
// gap, that capture's scan reads both tools' changes as foreign, never as the first tool's, and the scan after it reads
// its own again.
func TestHookThatDoesNotWaitIsAGap(t *testing.T) {
	release := make(chan struct{})
	env := newHookKillTestEnv(t, func(captured *HookCaptured) bool {
		if captured.Event.Kind == HookEventPostToolUse && captured.Event.ToolUseId == "toolu_1" {
			<-release
		}
		return true
	})
	runId := env.runOf(sidecartest.FakeHarnessClaudeCode, "s1")
	command := func(toolUseId string) map[string]any {
		return map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "make"}, "tool_use_id": toolUseId}
	}
	env.hook("PreToolUse", command("toolu_1"))
	env.repo.write("committed.txt", "one\n2\nthree\n")
	env.hook("PostToolUse", command("toolu_1"))

	// the second call's hook waits for the first's capture until its time is out
	waiting, giveUp := context.WithCancel(t.Context())
	env.hookContext = &waitedContext{Context: waiting, waited: giveUp}
	env.hook("PreToolUse", command("toolu_2"))
	env.hookContext = context.Background()
	env.repo.write("dir/nested.txt", "changed by the second\n")
	if !env.hasGap(runId, sidecar.RecordCoverageGapHookFailure) {
		t.Errorf("no gap for a tool that did not wait: %v", env.runFile(runId).Gaps)
	}
	close(release)
	env.waitFollowers()
	for _, path := range []string{"committed.txt", "dir/nested.txt"} {
		rows := env.changeRows(path)
		if len(rows) != 1 || RestoreAttribution(rows[0].Attribution) != RestoreAttributionForeign {
			t.Errorf("%s, found by a scan the second tool overtook: %+v", path, rows)
		}
	}

	env.repo.write("committed.txt", "one\ntwo again\nthree\n")
	env.hook("PostToolUse", command("toolu_2"))
	env.waitFollowers()
	rows := env.changeRows("committed.txt")
	if len(rows) != 2 || RestoreAttribution(rows[1].Attribution) != RestoreAttributionShell {
		t.Errorf("the second tool's own scan: %+v", rows)
	}
}
