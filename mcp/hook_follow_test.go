//go:build !js && !ios && !android && !sdk_mobile_bind

// What of a hook event waits for its answer (hook_follow.go; DESIGN-COMPUTE §53.10's Q-MANY-5): the taint and the holds
// always, the entry only where something needs it first or the Team requires the record.

package mcp

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A network whose Team settings this device honors, over the env's.
type teamMcpNetwork struct {
	*fakeMcpNetwork
	settings *sidecar.ConfigTeamSettings
}

func (self *teamMcpNetwork) TeamSettings() (*sidecar.ConfigTeamSettings, error) {
	if self.settings == nil {
		return nil, sidecar.ErrSidecarActNoAuthority
	}
	return self.settings, nil
}

// The hook env with the recommended answer on, and a log of what ran in which order.
type hookFollowTestEnv struct {
	*hookTestEnv
	team *teamMcpNetwork

	logLock sync.Mutex
	log     []string
}

// The env, each capture and hold logged by its tool, and capture run inside each capture where it is set.
func newHookFollowTestEnv(t *testing.T, capture func(captured *HookCaptured)) *hookFollowTestEnv {
	t.Helper()
	hook := newHookTestEnv(t)
	env := &hookFollowTestEnv{hookTestEnv: hook, team: &teamMcpNetwork{fakeMcpNetwork: hook.network, settings: &sidecar.ConfigTeamSettings{Known: true}}}
	env.server.settings.Ingest.HookAnswersFirst = true
	env.server.SetHookCapture(func(ctx context.Context, captured *HookCaptured) error {
		if capture != nil {
			capture(captured)
		}
		env.note("capture " + captured.Event.ToolName)
		// as Ingest does once the run's state is written
		env.server.hooks.followers.noteOpen(restorePointKey{networkId: captured.NetworkId, runId: captured.RunId})
		return nil
	})
	env.server.SetHookHolds(func(ctx context.Context, network McpNetwork, networkId sidecar.Id, runId sidecar.Id, event *HookEvent) error {
		env.note("hold " + event.ToolName)
		return nil
	})
	return env
}

func (self *hookFollowTestEnv) note(line string) {
	self.logLock.Lock()
	defer self.logLock.Unlock()
	self.log = append(self.log, line)
}

func (self *hookFollowTestEnv) lines() []string {
	self.logLock.Lock()
	defer self.logLock.Unlock()
	return slices.Clone(self.log)
}

// A Claude Code whose hooks reach the server on the env's Team network.
func (self *hookFollowTestEnv) claude() *sidecartest.FakeHarness {
	return sidecartest.NewFakeHarness(self.table, self.terminal.Identity.Pid, sidecartest.FakeHarnessClaudeCode, hookTestCwd,
		func(hello *sidecar.DaemonHello, payload []byte) error {
			return self.server.HandleHook(context.Background(), hello, self.networkId, self.team,
				&HookEventParams{Payload: payload, ByteCount: int64(len(payload))})
		})
}

// A hook is answered with its entry still to be captured: its taint is on disk by then, and the run's next holds and
// captures come after that entry, in order.
func TestHookAnswersBeforeItsEntry(t *testing.T) {
	release := make(chan struct{})
	env := newHookFollowTestEnv(t, func(captured *HookCaptured) {
		if captured.Event.ToolName == "WebFetch" {
			<-release
		}
	})
	claude := env.claude()
	if err := claude.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	if err := claude.ToolCall("s1", false, "WebFetch", map[string]any{"url": "https://docs.example/x"}); err != nil {
		t.Fatal(err)
	}
	if !env.taintedOnDisk(env.runOf(sidecartest.FakeHarnessClaudeCode, "s1")) {
		t.Error("a web tool's hook was answered with its taint not on disk")
	}
	if lines := env.lines(); !slices.Equal(lines, []string{"capture "}) {
		t.Errorf("before the capture was let go: %q", lines)
	}
	// a command names no path, and would change files under the scan all the same
	answered := make(chan error)
	var atAnswer []string
	go func() {
		err := claude.ToolCall("s1", true, "Bash", map[string]any{"command": "make"})
		atAnswer = env.lines()
		answered <- err
	}()
	close(release)
	if err := <-answered; err != nil {
		t.Fatal(err)
	}
	if len(atAnswer) < 3 || !slices.Equal(atAnswer[:3], []string{"capture ", "capture WebFetch", "hold Bash"}) {
		t.Errorf("a command was let go after %q", atAnswer)
	}
	if err := claude.ToolCall("s1", true, "Edit", map[string]any{"file_path": hookTestCwd + "/a.go", "old_string": "a", "new_string": "b"}); err != nil {
		t.Fatal(err)
	}
	if err := env.server.hooks.followers.waitAll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if lines, want := env.lines(), []string{"capture ", "capture WebFetch", "hold Bash", "capture Bash", "hold Edit", "capture Edit"}; !slices.Equal(lines, want) {
		t.Errorf("the run's order: %q, want %q", lines, want)
	}
}

// Which hooks are answered first, by the Team's settings, the owner's switch, the bound and the event.
func TestHookWaitsWhereItsEntryIsNeeded(t *testing.T) {
	known := &sidecar.ConfigTeamSettings{Known: true}
	tool := func(claude *sidecartest.FakeHarness) error {
		return claude.ToolCall("s1", false, "Read", map[string]any{"file_path": hookTestCwd + "/a.go"})
	}
	hook := func(event string, fields map[string]any) func(claude *sidecartest.FakeHarness) error {
		return func(claude *sidecartest.FakeHarness) error { return claude.Hook(claude.Payload("s1", event, fields)) }
	}
	for _, test := range []struct {
		name        string
		team        *sidecar.ConfigTeamSettings
		send        func(claude *sidecartest.FakeHarness) error
		isOff       bool
		followCount int
		// whether the payload is past the bytes that may follow
		isPastBytes bool
		isFollowing bool
	}{
		{name: "a tool's result", team: known, send: tool, followCount: 1, isFollowing: true},
		{name: "a stop", team: known, send: hook("Stop", nil), followCount: 1, isFollowing: true},
		{name: "a required record", team: &sidecar.ConfigTeamSettings{Known: true, RecordRequired: true}, send: tool, followCount: 1},
		{name: "a head not opened", team: &sidecar.ConfigTeamSettings{}, send: tool, followCount: 1},
		{name: "no verified state", send: tool, followCount: 1},
		{name: "the switch off", team: known, send: tool, isOff: true, followCount: 1},
		{name: "the bound reached", team: known, send: tool},
		{name: "the bytes reached", team: known, send: tool, followCount: 1, isPastBytes: true},
		{name: "a prompt", team: known, send: hook("UserPromptSubmit", map[string]any{"prompt": "go on"}), followCount: 1},
		{name: "a start", team: known, send: hook("SessionStart", map[string]any{"source": "resume"}), followCount: 1},
		{name: "a question", team: known, followCount: 1,
			send: hook("PermissionRequest", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "ls"}})},
		{name: "a mode that asks nothing", team: known, followCount: 1,
			send: hook("PostToolUse", map[string]any{"tool_name": "Read", "tool_input": map[string]any{}, "permission_mode": "bypassPermissions"})},
	} {
		followings := []bool{}
		env := newHookFollowTestEnv(t, func(captured *HookCaptured) {
			followings = append(followings, captured.IsFollowing)
		})
		env.team.settings = test.team
		env.server.settings.Ingest.HookAnswersFirst = !test.isOff
		env.server.settings.Ingest.HookFollowCount = test.followCount
		if test.isPastBytes {
			env.server.settings.Ingest.HookFollowByteCount = 1
		}
		claude := env.claude()
		if err := claude.SessionStart("s1", "startup"); err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if err := test.send(claude); err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if err := env.server.hooks.followers.waitAll(t.Context()); err != nil {
			t.Fatal(err)
		}
		if want := []bool{false, test.isFollowing}; !slices.Equal(followings, want) {
			t.Errorf("%s: the start and the event followed their answers %v, want %v", test.name, followings, want)
		}
	}
}

// Which events may follow, by harness: a tool's end only where the harness names its next call before it runs.
func TestHookFollowsOnlyWhereTheNextCallIsNamed(t *testing.T) {
	env := newHookFollowTestEnv(t, nil)
	for harness, entry := range mcpHarnesses {
		for _, kind := range []HookEventKind{HookEventPreToolUse, HookEventPostToolUse, HookEventStop} {
			event := &HookEvent{Harness: harness, Kind: kind, ToolName: "Read"}
			want := kind != HookEventPostToolUse || entry.holdsPaths
			if harnessAskingEvent(event) || HookAnswerFor(event) != nil {
				want = false
			}
			if follows := env.server.captureFollows(env.team, event, false); follows != want {
				t.Errorf("%s's %s follows %t, want %t", harness, kind, follows, want)
			}
		}
	}
}

// A run's captures run one after another in the order of their hooks, another run's beside them, up to the bound.
func TestHookFollowersKeepEachRunsOrder(t *testing.T) {
	followers := &hookFollowers{}
	limit := hookFollowLimit{count: 5, byteCount: 64}
	one, two := restorePointKey{runId: sidecar.NewId()}, restorePointKey{runId: sidecar.NewId()}
	release, twoDone := make(chan struct{}), make(chan struct{})
	if followers.follow(one, 1, limit, func() {}) {
		t.Fatal("followed in a run not known to be open")
	}
	followers.noteOpen(one)
	followers.noteOpen(two)
	order := []int{}
	for i := range 4 {
		if !followers.follow(one, 1, limit, func() {
			if i == 0 {
				<-release
			}
			order = append(order, i)
		}) {
			t.Fatal("refused under its bound")
		}
	}
	if !followers.follow(two, 1, limit, func() { close(twoDone) }) {
		t.Fatal("refused under its bound")
	}
	// the other run's ends with the first run's still held
	<-twoDone
	if err := followers.wait(t.Context(), two); err != nil {
		t.Fatal(err)
	}
	if !followers.follow(two, 1, limit, func() {}) || followers.follow(two, 1, hookFollowLimit{count: 1, byteCount: 64}, func() {}) {
		t.Error("the bound is not on the captures under way")
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if err := followers.wait(ended, one); !errors.Is(err, context.Canceled) {
		t.Errorf("a wait past its context: %v", err)
	}
	close(release)
	if err := followers.waitAll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(order, []int{0, 1, 2, 3}) {
		t.Errorf("one run's captures ran as %v", order)
	}
	if len(followers.runDones) != 0 || len(followers.runCounts) != 0 || followers.count != 0 || followers.byteCount != 0 {
		t.Errorf("%d runs and %d captures of %d bytes are left", len(followers.runDones), followers.count, followers.byteCount)
	}
	if !followers.noteCovered(one, false) || followers.follow(one, 1, limit, func() {}) {
		t.Error("followed in a covered run")
	}
}

// The payloads that captures hold until they run are bounded in bytes over every run: one that does not fit waits for its
// own entry, and there is room again once a capture is done.
func TestHookFollowersHoldSoManyBytes(t *testing.T) {
	followers := &hookFollowers{}
	limit := hookFollowLimit{count: 8, byteCount: 100}
	one, two := restorePointKey{runId: sidecar.NewId()}, restorePointKey{runId: sidecar.NewId()}
	followers.noteOpen(one)
	followers.noteOpen(two)
	release := make(chan struct{})
	hold := func() { <-release }
	if followers.follow(one, 101, limit, hold) {
		t.Error("a payload past the bound by itself follows")
	}
	if !followers.follow(one, 60, limit, hold) || !followers.follow(two, 40, limit, hold) {
		t.Fatal("refused within the bound")
	}
	if followers.follow(two, 1, limit, hold) {
		t.Error("another run's payload follows past the bound")
	}
	close(release)
	if err := followers.waitAll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !followers.follow(two, 100, limit, hold) {
		t.Error("no room once the captures are done")
	}
	if err := followers.waitAll(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// The daemon's orderly end waits for the captures whose hooks were answered.
func TestIngestCloseWaitsForItsFollowers(t *testing.T) {
	env := newIngestTestEnv(t)
	release := make(chan struct{})
	captured := false
	key := restorePointKey{networkId: env.networkId, runId: sidecar.NewId()}
	env.server.hooks.followers.noteOpen(key)
	if !env.server.hooks.followers.follow(key, 1, hookFollowLimit{count: 1, byteCount: 1}, func() {
		<-release
		captured = true
	}) {
		t.Fatal("refused under its bound")
	}
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		env.ingest.Close(t.Context())
	}()
	close(release)
	<-closed
	if !captured {
		t.Error("closed over a capture under way")
	}
}
