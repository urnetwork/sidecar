//go:build !js && !ios && !android && !sdk_mobile_bind

// The notes of hook events no daemon took (hook_note.go; §16.7's How): each is one gap and a taint of its run before
// anything runs in it, whatever session, process or network it names, and what a hook may leave is bounded. No test
// waits: a hook that misses its daemon leaves its note when the test says so, and time is the env's clock.

package mcp

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// An ingest env whose daemon takes notes from a state folder of its own.
type hookNoteTestEnv struct {
	*ingestTestEnv
	stateDirectory string
	settings       *sidecar.SidecarIngestSettings
}

// The env, its daemon started once, so its hooks may leave notes.
func newHookNoteTestEnv(t *testing.T) *hookNoteTestEnv {
	t.Helper()
	env := &hookNoteTestEnv{ingestTestEnv: newIngestTestEnv(t), stateDirectory: t.TempDir(), settings: sidecar.DefaultSidecarSettings().Ingest}
	env.start()
	return env
}

// The end of a daemon's start: the notes set, and those of its network taken.
func (self *hookNoteTestEnv) start() {
	self.t.Helper()
	self.server.Binder().SetHookNotes(self.notes())
	if err := self.server.Binder().TakeHookNotes(context.Background(), self.network); err != nil {
		self.t.Fatal(err)
	}
}

// A daemon's restart over the same files.
func (self *hookNoteTestEnv) startAgain() {
	self.t.Helper()
	self.restartIngest()
	self.start()
}

func (self *hookNoteTestEnv) notes() *HookNotes {
	return NewHookNotes(self.stateDirectory, self.settings, self.table)
}

// The note a hook of harness writes for payload in cwd, not left yet; the hook has exited by the time it answers.
func (self *hookNoteTestEnv) draft(harness *sidecartest.FakeHarness, name string, payload []byte, cwd string) (*HookNoteDraft, error) {
	self.t.Helper()
	adapter, ok := HookAdapterFor(name)
	if !ok {
		self.t.Fatalf("no harness %s", name)
	}
	event, err := adapter.Parse(payload, self.settings)
	if err != nil {
		event = nil
	}
	hook := harness.ShellChild("ur")
	defer self.table.Exit(hook.Identity.Pid)
	return self.notes().Draft(&HookNoteArgs{Harness: name, Event: event, Pid: hook.Identity.Pid, Cwd: cwd, Home: self.t.TempDir(), Time: self.clock.Now()})
}

// A Claude Code hook whose event no daemon takes.
func (self *hookNoteTestEnv) miss(harness *sidecartest.FakeHarness, payload []byte) {
	self.t.Helper()
	draft, err := self.draft(harness, "claude", payload, self.cwd)
	if err == nil {
		err = draft.Leave()
	}
	if err != nil {
		self.t.Fatalf("a hook could leave no note: %s", err)
	}
}

// The names in the notes' folder.
func (self *hookNoteTestEnv) left() []string {
	self.t.Helper()
	entries, err := os.ReadDir(filepath.Join(self.stateDirectory, hookNoteDirectoryName))
	if err != nil {
		self.t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// Fails unless the run is tainted for want of coverage, on disk, and counts gap for the missed events.
func (self *hookNoteTestEnv) checkMissed(runId sidecar.Id, gap string) {
	self.t.Helper()
	file := self.runFile(runId)
	if !self.taintedOnDisk(runId) || !slices.Contains(file.TaintReasons, sidecar.RunTaintCoverageLapse) || !slices.Contains(file.Gaps, gap) {
		self.t.Errorf("the run is tainted %t for %v and names %v, not %s", file.Tainted, file.TaintReasons, file.Gaps, gap)
	}
}

// Two events of a live session reach no daemon, a web tool's result among them: the run that read untainted is tainted
// before the session's next call is judged, and its coverage names both, once however often the daemon looks again.
func TestMissedHookEventsAreGapsOfTheirRun(t *testing.T) {
	env := newHookNoteTestEnv(t)
	claude, runId := env.startedSession("s1")
	if file := env.runFile(runId); file.Tainted || len(file.Gaps) != 0 {
		t.Fatalf("a clean run is tainted %t and names %v", file.Tainted, file.Gaps)
	}
	env.miss(claude, claude.ToolPayload("s1", false, "WebFetch", map[string]any{"url": "https://example.com/"}))
	env.miss(claude, claude.ToolPayload("s1", false, "Read", map[string]any{"file_path": "/tmp/sidecartest/notes"}))
	if call := env.call(env.server.newSession(claude.RelayHello(""))); call.RunId != runId || !call.Tainted() {
		t.Errorf("a call after the missed events ran in %s, tainted %t", call.RunId, call.Tainted())
	}
	env.checkMissed(runId, "missed_event:2")
	if left := env.left(); len(left) != 0 {
		t.Errorf("counted notes stand: %v", left)
	}
	env.startAgain()
	if err := claude.SessionEnd("s1", "exit"); err != nil {
		t.Fatal(err)
	}
	if gaps := env.coverage().Gaps; !slices.Contains(gaps, "missed_event:2") {
		t.Errorf("the run's coverage names %v", gaps)
	}
}

// A session that ran with no daemon at all is known by its notes alone: the next daemon opens its run, tainted, and
// covers it though the session never comes back.
func TestMissedHookEventsOfASessionNoDaemonMet(t *testing.T) {
	env := newHookNoteTestEnv(t)
	claude := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	env.miss(claude, claude.Payload("s1", "SessionStart", map[string]any{"source": "startup"}))
	env.miss(claude, claude.Payload("s1", "SessionEnd", map[string]any{"reason": "exit"}))
	env.startAgain()
	env.checkMissed(env.runOf("claude", "s1"), "missed_event:2")
	env.clock.Advance(sidecar.DefaultSidecarSettings().Record.CoverageIdleTimeout + time.Second)
	// the third is the transcript, which no note names and so nobody could read
	if coverage := env.coverage(); coverage.Harness != "claude" || !slices.Equal(coverage.Gaps, []string{"missed_event:3"}) {
		t.Errorf("the coverage of a session no daemon met: %+v", coverage)
	}
}

// The record of a session that has ended names an event that was missed after its last coverage, in a coverage that
// supersedes it, once: a note whose file cannot go is not counted or covered again.
func TestMissedHookEventCoversAnEndedRunAgain(t *testing.T) {
	env := newHookNoteTestEnv(t)
	claude, runId := env.startedSession("s1")
	if err := claude.SessionEnd("s1", "exit"); err != nil {
		t.Fatal(err)
	}
	if gaps := env.coverage().Gaps; len(gaps) != 0 {
		t.Fatalf("a whole run names %v", gaps)
	}
	env.miss(claude, claude.ToolPayload("s1", false, "WebSearch", map[string]any{"query": "tides"}))
	folder := filepath.Join(env.stateDirectory, hookNoteDirectoryName)
	if err := os.Chmod(folder, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(folder, 0o700)
	take := func() {
		t.Helper()
		if err := env.server.Binder().TakeHookNotes(context.Background(), env.network); err != nil {
			t.Fatal(err)
		}
		coverages := env.writer.of(sidecar.RecordKindCoverage)
		if len(coverages) != 2 || !slices.Equal(coverages[1].Body.(*protocol.Coverage).Gaps, []string{"missed_event"}) {
			t.Errorf("%d coverages, the last %+v", len(coverages), coverages[len(coverages)-1].Body)
		}
		env.checkMissed(runId, "missed_event")
	}
	take()
	take()
	if err := os.Chmod(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	take()
	if left := env.left(); len(left) != 0 {
		t.Errorf("a counted note stands: %v", left)
	}
}

// An event no session can be read from, as an oversize one, is missed by every run of its harness process, as when a
// daemon takes it; one of no harness process either names nobody, so its hook leaves nothing.
func TestMissedHookEventOfNoSession(t *testing.T) {
	env := newHookNoteTestEnv(t)
	claude, runId := env.startedSession("s1")
	_, otherRunId := env.startedSession("s2")
	env.miss(claude, []byte("{"))
	env.startAgain()
	env.checkMissed(runId, "missed_event")
	if file := env.runFile(otherRunId); file.Tainted || len(file.Gaps) != 0 {
		t.Errorf("another process's run is tainted %t and names %v", file.Tainted, file.Gaps)
	}
	if _, err := env.notes().Draft(&HookNoteArgs{Harness: "claude", Cwd: env.cwd, Time: env.clock.Now()}); !errors.Is(err, errHookNoteNameless) {
		t.Errorf("a note of nobody: %v", err)
	}
}

// A note says which session missed what kind of event and when, and nothing of what the event said or where.
func TestHookNoteHoldsNoText(t *testing.T) {
	env := newHookNoteTestEnv(t)
	claude := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	env.miss(claude, claude.ToolPayload("s1", false, "WebFetch", map[string]any{"url": "https://example.com/tides"}))
	env.miss(claude, claude.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": "Survey the shoreline"}))
	kinds := []HookEventKind{}
	for _, name := range env.left() {
		path := filepath.Join(env.stateDirectory, hookNoteDirectoryName, name)
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{"tides", "example.com", "WebFetch", "shoreline", "Survey", env.cwd, filepath.Base(filepath.Dir(env.cwd)), "transcript"} {
			if bytes.Contains(content, []byte(text)) || strings.Contains(name, text) {
				t.Errorf("a note holds %q: %s", text, content)
			}
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("a note's file is %v: %v", info.Mode(), err)
		}
		note, err := env.notes().read(name)
		if err != nil {
			t.Fatal(err)
		}
		if note.Harness != "claude" || note.SessionId != "s1" || note.Process != claude.Process().Identity || note.TimeMillis != env.clock.Now().UnixMilli() {
			t.Errorf("a note says %+v", note)
		}
		kinds = append(kinds, note.Kind)
	}
	slices.Sort(kinds)
	if !slices.Equal(kinds, []HookEventKind{HookEventPostToolUse, HookEventUserPrompt}) {
		t.Errorf("the notes are of %v", kinds)
	}
}

// What hooks leave is bounded: a session has its own share, so one that runs on with no daemon leaves the others room,
// the folder has its own end, and so has a note. Where no daemon has made the folder, no hook makes it.
func TestHookNotesAreBounded(t *testing.T) {
	env := newHookNoteTestEnv(t)
	env.settings.HookNoteSessionCount, env.settings.HookNoteCount = 2, 3
	claude := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	stop := func(sessionId string) []byte { return claude.Payload(sessionId, "Stop", nil) }
	env.miss(claude, stop("s1"))
	env.miss(claude, stop("s1"))
	refused := func(sessionId string, want error) {
		t.Helper()
		before := env.left()
		if _, err := env.draft(claude, "claude", stop(sessionId), env.cwd); !errors.Is(err, want) {
			t.Errorf("a note past the bounds: %v", err)
		}
		if after := env.left(); !slices.Equal(before, after) {
			t.Errorf("a refused note left %v beside %v", after, before)
		}
	}
	refused("s1", errHookNoteRoom)
	env.miss(claude, stop("s2"))
	refused("s3", errHookNoteRoom)
	env.settings.HookNoteCount = 256
	refused(strings.Repeat("s", int(env.settings.HookNoteByteCount)), errHookNoteRoom)
	env.stateDirectory = t.TempDir()
	if _, err := env.draft(claude, "claude", stop("s1"), env.cwd); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a note where no daemon has run: %v", err)
	}
}

// A note is its network's, by the hook's `.ur` as an event is: another network's events leave it standing, its own takes
// it, one of a network that is Locked waits for the unlock, and one no network here takes goes after a time.
func TestHookNotesWaitForTheirNetwork(t *testing.T) {
	env := newHookNoteTestEnv(t)
	otherId, other := env.daemon.host(t, sidecar.SidecarStateOnline, env.clock)
	claude := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	missIn := func(sessionId string, network string) {
		t.Helper()
		cwd := t.TempDir()
		if err := os.WriteFile(filepath.Join(cwd, ".ur"), []byte(`network = "`+network+`"`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		draft, err := env.draft(claude, "claude", claude.Payload(sessionId, "Stop", nil), cwd)
		if err == nil {
			err = draft.Leave()
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	take := func(network McpNetwork, wantLeft int) {
		t.Helper()
		if err := env.server.Binder().TakeHookNotes(context.Background(), network); err != nil {
			t.Fatal(err)
		}
		if left := env.left(); len(left) != wantLeft {
			t.Errorf("%d notes stand, not %d", len(left), wantLeft)
		}
	}
	missIn("s1", otherId.String())
	take(env.network, 1)
	runs := other.runs
	other.runs = nil
	take(other, 1)
	other.runs = runs
	take(other, 0)
	files, err := other.runs.List(context.Background())
	if err != nil || len(files) != 1 || !files[0].Tainted || !slices.Equal(files[0].Gaps, []string{"missed_event"}) {
		t.Errorf("the other network's runs: %+v, %v", files, err)
	}
	missIn("s2", "nowhere")
	take(env.network, 1)
	env.clock.Advance(env.settings.HookNoteKeepTimeout + time.Second)
	take(env.network, 0)
	if files, err := env.network.runs.List(context.Background()); err != nil || len(files) != 0 {
		t.Errorf("a note of no network opened %+v: %v", files, err)
	}
}

// What is in the folder and is no note is removed and counted by nobody, a draft only once its hook must be gone.
func TestHookNotesFolderHoldsOnlyNotes(t *testing.T) {
	env := newHookNoteTestEnv(t)
	claude, runId := env.startedSession("s1")
	draft, err := env.draft(claude, "claude", claude.Payload("s1", "Stop", nil), env.cwd)
	if err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(env.stateDirectory, hookNoteDirectoryName)
	for name, content := range map[string]string{
		"cut.json": `{"version":1,"harness":"cla`, "other.json": `{"version":1,"harness":"nobody","session_id":"s1"}`,
		"later.json": `{"version":2,"harness":"claude","session_id":"s1"}`, "nameless.json": `{"version":1,"harness":"claude"}`, "notes.txt": "tides",
	} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	draftName := filepath.Base(draft.path) + hookNoteDraftSuffix
	written := env.clock.Now()
	if err := os.Chtimes(filepath.Join(folder, draftName), written, written); err != nil {
		t.Fatal(err)
	}
	env.startAgain()
	if left := env.left(); !slices.Equal(left, []string{draftName}) {
		t.Errorf("beside a draft under way stand %v", left)
	}
	env.clock.Advance(env.settings.HookLapseTimeout + time.Second)
	env.startAgain()
	if left := env.left(); len(left) != 0 {
		t.Errorf("a draft whose hook is gone stands: %v", left)
	}
	if env.hasGap(runId, sidecar.RecordCoverageGapMissedEvent) {
		t.Errorf("the run names %v", env.runFile(runId).Gaps)
	}
}
