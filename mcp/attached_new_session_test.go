//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A release that starts sessions of a synthetic harness. No process runs.
type testAttachedOpener struct {
	*testAttachedInstallation
	openings []sidecar.AttachedSessionOpening
	started  *testAttachedStarted
	// Runs between the session's name and its first turn, as its process does.
	run func(session string)
	// The name announced, where it is not the session's own.
	announce string
}

func (self *testAttachedOpener) ability(context.Context, attachedSessionIdentity) sidecar.AttachedSessionAbility {
	return sidecar.AttachedSessionAbility{Start: true, Prompt: true, ReadOnly: true}
}

func (self *testAttachedOpener) open(ctx context.Context, identity attachedSessionIdentity, opening sidecar.AttachedSessionOpening, starting func(string)) (attachedStartedSession, error) {
	self.openings = append(self.openings, opening)
	session := self.started.facts.Session
	if self.announce != "" {
		session = self.announce
	}
	starting(session)
	if self.run != nil {
		self.run(session)
	}
	return self.started, ctx.Err()
}

// One such session, which keeps what it was given.
type testAttachedStarted struct {
	facts sidecar.AttachedNewSessionFacts
	peer  sidecar.ProcessIdentity
	calls []string
}

func (self *testAttachedStarted) Facts() sidecar.AttachedNewSessionFacts { return self.facts }

func (self *testAttachedStarted) process() sidecar.ProcessIdentity { return self.peer }

func (self *testAttachedStarted) Submit(ctx context.Context, text string) error {
	self.calls = append(self.calls, "submit "+text)
	return nil
}

func (self *testAttachedStarted) Steer(ctx context.Context, text string) (bool, error) {
	self.calls = append(self.calls, "steer "+text)
	return true, nil
}

func (self *testAttachedStarted) Stop(context.Context) error {
	self.calls = append(self.calls, "stop")
	return nil
}

func (self *testAttachedStarted) Answer(ctx context.Context, prompt string, decision string) error {
	self.calls = append(self.calls, decision+" "+prompt)
	return nil
}

func (self *testAttachedStarted) Poll(context.Context) (*sidecar.AttachedNewSessionEvent, error) {
	return nil, nil
}

func (self *testAttachedStarted) Close() { self.calls = append(self.calls, "close") }

// A busy session of a verified synthetic release and the record beside it.
type testAttachedStarterEnv struct {
	*ingestTestEnv
	commands *attachedSessionCommands
	relay    *sidecar.AttachedHarnessRelay
	hook     *sidecar.AttachedHarnessHook
	opener   *testAttachedOpener
}

func newTestAttachedStarterEnv(t *testing.T) *testAttachedStarterEnv {
	t.Helper()
	env := newIngestTestEnv(t)
	busy, own := env.harnessIn(claudeHookHarness), env.harnessIn(claudeHookHarness)
	process := busy.Process().Identity
	relay := &sidecar.AttachedHarnessRelay{NetworkId: env.networkId, Process: process, Binary: claudeHookHarness, Version: "2.1.334",
		Agent: "synthetic", Client: "claude-code", Current: func() bool { return true }}
	identity := attachedSessionIdentity{network: env.networkId, process: process, binary: claudeHookHarness, version: relay.Version,
		path: sidecar.AttachedNewSessionPath, agent: relay.Agent, session: "busy", directory: env.cwd, generation: sidecar.NewId(),
		executable: filepath.Join(env.cwd, claudeHookHarness), sha256: sha256.Sum256([]byte("synthetic image"))}
	opener := &testAttachedOpener{testAttachedInstallation: &testAttachedInstallation{id: identity}, started: &testAttachedStarted{
		facts: sidecar.AttachedNewSessionFacts{Session: "own", Directory: env.cwd, Permission: "default", ReadOnly: true}, peer: own.Process().Identity}}
	opener.run = func(session string) {
		if err := own.SessionStart(session, "startup"); err != nil {
			t.Error(err)
		}
	}
	env.server.settings.Ingest.InstallHarnesses = []string{claudeHookHarness}
	return &testAttachedStarterEnv{ingestTestEnv: env, commands: env.server.attached.commands, relay: relay, opener: opener,
		hook: &sidecar.AttachedHarnessHook{NetworkId: env.networkId, Process: process, Binary: claudeHookHarness, Session: "busy", Directory: env.cwd,
			Start: true, RecordStart: func(context.Context, sidecar.AttachedTaskOrigin) error { return nil }}}
}

// Pins the synthetic release, as a passing live row of this exact path would.
func (self *testAttachedStarterEnv) pass() {
	commit := strings.Repeat("a", 40)
	self.commands.pin = func(binary, version, path string) (string, bool) {
		return commit, binary == claudeHookHarness && version == self.relay.Version && path == sidecar.AttachedNewSessionPath
	}
	self.commands.releases = []attachedSessionRelease{{binary: claudeHookHarness, version: self.relay.Version,
		path: sidecar.AttachedNewSessionPath, commit: commit, adapter: self.opener}}
}

// The busy session's starter, and one session opened by it.
func (self *testAttachedStarterEnv) open(t *testing.T) (sidecar.AttachedNewSession, error) {
	t.Helper()
	starter := self.commands.starter(t.Context(), &self.server.attached.own, self.relay, self.hook)
	if starter == nil {
		t.Fatal("a verified release has no starter")
	}
	if ability := starter.Ability(t.Context()); !ability.Start || !ability.Prompt || !ability.ReadOnly {
		t.Fatalf("the release can %+v", ability)
	}
	return starter.Open(t.Context(), sidecar.AttachedSessionOpening{Process: self.relay.Process, Beside: "busy", Directory: self.cwd,
		Permission: "default", ReadOnly: true, Model: "claude-opus-5-5", Effort: "max"})
}

// The run entries the record holds.
func (self *testAttachedStarterEnv) runs() []*protocol.AttachedRun {
	runs := []*protocol.AttachedRun{}
	for _, draft := range self.writer.of(sidecar.RecordKindContext) {
		if body, ok := draft.Body.(*protocol.ContextBody); ok && body.GetRun() != nil {
			runs = append(runs, body.GetRun())
		}
	}
	return runs
}

// The origin a run arrives with.
func testAttachedOrigin() sidecar.AttachedTaskOrigin {
	return sidecar.AttachedTaskOrigin{ThreadId: sidecar.AgentThreadId{7}, SidecarId: sidecar.NewId(), MemberId: sidecar.NewId(), Agent: "codex"}
}

// No shipped release starts a session: neither the manifest nor the adapters
// admit one. With both, only the session a start hook opened gets a starter.
func TestAttachedStarterReleases(t *testing.T) {
	env := newTestAttachedStarterEnv(t)
	starter := func() sidecar.AttachedSessionStarter {
		return env.commands.starter(t.Context(), &env.server.attached.own, env.relay, env.hook)
	}
	if starter() != nil {
		t.Fatal("a shipped release starts sessions")
	}
	env.pass()
	if starter() == nil {
		t.Fatal("a verified release has no starter")
	}
	env.commands.releases[0].adapter = env.opener.testAttachedInstallation
	if starter() != nil {
		t.Fatal("an adapter that starts nothing is a starter")
	}
	env.pass()
	for name, change := range map[string]func(*sidecar.AttachedHarnessHook){
		"no start":        func(hook *sidecar.AttachedHarnessHook) { hook.Start = false },
		"an end":          func(hook *sidecar.AttachedHarnessHook) { hook.End = true },
		"no record":       func(hook *sidecar.AttachedHarnessHook) { hook.RecordStart = nil },
		"no folder":       func(hook *sidecar.AttachedHarnessHook) { hook.Directory = "" },
		"another process": func(hook *sidecar.AttachedHarnessHook) { hook.Process.Pid++ },
		"another network": func(hook *sidecar.AttachedHarnessHook) { hook.NetworkId = sidecar.NewId() },
	} {
		original := *env.hook
		change(env.hook)
		if starter() != nil {
			t.Fatalf("%s: the hook got a starter", name)
		}
		*env.hook = original
	}
}

// A started session's own start hook binds its record: the run's entry is
// written there before a word of the run, and the session is offered to nobody.
func TestAttachedStarterRecordsBeforeTheTask(t *testing.T) {
	env := newTestAttachedStarterEnv(t)
	env.pass()
	session, err := env.open(t)
	if err != nil {
		t.Fatal(err)
	}
	if len(env.opener.started.calls) != 0 || len(env.runs()) != 0 {
		t.Fatalf("opening alone did %q", env.opener.started.calls)
	}
	origin := testAttachedOrigin()
	if err := session.RecordStart(t.Context(), origin); err != nil {
		t.Fatal(err)
	}
	if runs := env.runs(); len(runs) != 1 || !slices.Equal(runs[0].GetThreadId(), origin.ThreadId[:]) || runs[0].GetAgent() != "codex" {
		t.Fatalf("the record holds %v", runs)
	}
	if len(env.server.attached.starts) != 0 {
		t.Fatal("the started session waits to be offered")
	}
	if err := session.Submit(t.Context(), "read the project"); err != nil {
		t.Fatal(err)
	}
	if took, err := session.Steer(t.Context(), "and the index"); err != nil || !took {
		t.Fatal("the steer was not taken", err)
	}
	if err := session.Answer(t.Context(), "7", "always"); err == nil {
		t.Fatal("a standing permission was given")
	}
	// the person signs out of the harness: nothing more goes in, and a denial still does
	env.opener.denied = true
	if err := session.Submit(t.Context(), "more"); err == nil {
		t.Fatal("a changed login took text")
	}
	if err := session.Answer(t.Context(), "7", "allow"); err == nil {
		t.Fatal("a changed login took a permission")
	}
	if err := session.Answer(t.Context(), "7", "deny"); err != nil {
		t.Fatal(err)
	}
	session.Close()
	if want := []string{"submit read the project", "steer and the index", "deny 7", "close"}; !slices.Equal(env.opener.started.calls, want) {
		t.Fatalf("the harness was given %q, want %q", env.opener.started.calls, want)
	}
	if len(env.server.attached.own.records) != 0 {
		t.Fatal("a closed session is still remembered")
	}
}

// Without the session's own start, seen from its own process, no entry is
// written, so no task starts.
func TestAttachedStarterUnboundRecord(t *testing.T) {
	for name, change := range map[string]func(*testAttachedStarterEnv, *sidecartest.FakeHarness){
		"no hook": func(env *testAttachedStarterEnv, _ *sidecartest.FakeHarness) { env.opener.run = nil },
		"another process": func(env *testAttachedStarterEnv, other *sidecartest.FakeHarness) {
			env.opener.run = func(session string) { other.SessionStart(session, "startup") }
		},
		"a resumed session": func(env *testAttachedStarterEnv, other *sidecartest.FakeHarness) {
			env.opener.started.peer = other.Process().Identity
			env.opener.run = func(session string) { other.SessionStart(session, "resume") }
		},
	} {
		env := newTestAttachedStarterEnv(t)
		env.pass()
		change(env, env.harnessIn(claudeHookHarness))
		session, err := env.open(t)
		if err != nil {
			t.Fatal(name, err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		if name != "another process" {
			cancel()
		}
		if err := session.RecordStart(ctx, testAttachedOrigin()); !errors.Is(err, errAttachedRecord) || len(env.runs()) != 0 {
			t.Fatalf("%s: the record took %d entries: %v", name, len(env.runs()), err)
		}
		cancel()
	}
}

// A session under another name than the one announced, or none, is closed
// unused, and so is one opened for another process or beside another session.
func TestAttachedStarterRefusesAnotherSession(t *testing.T) {
	for _, name := range []string{"another", "busy"} {
		env := newTestAttachedStarterEnv(t)
		env.pass()
		env.opener.announce, env.opener.run = name, nil
		if session, err := env.open(t); err == nil || session != nil {
			t.Fatalf("%s: the session was taken", name)
		}
		if !slices.Equal(env.opener.started.calls, []string{"close"}) {
			t.Fatalf("%s: the harness was given %q", name, env.opener.started.calls)
		}
	}
	env := newTestAttachedStarterEnv(t)
	env.pass()
	starter := env.commands.starter(t.Context(), &env.server.attached.own, env.relay, env.hook)
	for _, opening := range []sidecar.AttachedSessionOpening{
		{Process: sidecar.ProcessIdentity{Pid: 1, StartMillis: 1}, Beside: "busy", Directory: env.cwd},
		{Process: env.relay.Process, Beside: "another", Directory: env.cwd},
		{Process: env.relay.Process, Beside: "busy"},
	} {
		if _, err := starter.Open(t.Context(), opening); err == nil || len(env.opener.openings) != 0 {
			t.Fatalf("the harness was asked for %+v", opening)
		}
	}
}

// A session closed before its own start hook came is offered to nobody when it
// does come, once. What opens under that name later is a session as any other.
func TestAttachedStarterLateStart(t *testing.T) {
	env := newTestAttachedStarterEnv(t)
	env.pass()
	start := env.opener.run
	env.opener.run = nil
	session, err := env.open(t)
	if err != nil {
		t.Fatal(err)
	}
	session.Close()
	start("own")
	if starts := len(env.server.attached.starts); starts != 0 || len(env.server.attached.own.records) != 0 {
		t.Fatalf("the late start of a closed session waits to be offered: %d", starts)
	}
	start("own")
	if starts := len(env.server.attached.starts); starts != 1 {
		t.Fatalf("a session opened since waits %d times to be offered", starts)
	}
}
