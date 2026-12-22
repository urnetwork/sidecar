//go:build !js && !ios && !android && !sdk_mobile_bind

// Exercise the real daemon registration checks with a private release
// fixture. No installation, executable, live conversation or credential.

package mcp

import (
	"context"
	"crypto/sha256"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// One synthetic process and its authenticated session. The callback
// can withdraw the proof while a model response is in flight.
type testSubagentSource struct {
	identity attachedSessionIdentity
	claude   *attachedClaudeCatalog
	grok     *attachedGrokCatalog
	reads    int
	onRead   func()
}

// A fixed local process supplies its own facts independently of the query.
func (self *testSubagentSource) inspect(context.Context, attachedSessionIdentity) (attachedSessionIdentity, error) {
	return self.identity, nil
}

// Refuse a query against another login or installation.
func (self *testSubagentSource) read(id attachedSessionIdentity) error {
	self.reads++
	if id != self.identity {
		return errHookTaskUnavailable
	}
	if self.onRead != nil {
		self.onRead()
	}
	return nil
}

// The adapter's eligible aliases and verified file entries.
func (self *testSubagentSource) claudeModels(_ context.Context, id attachedSessionIdentity) (*attachedClaudeCatalog, error) {
	return self.claude, self.read(id)
}

// The result of the registered session's grok models.
func (self *testSubagentSource) grokModels(_ context.Context, id attachedSessionIdentity) (*attachedGrokCatalog, error) {
	return self.grok, self.read(id)
}

// A private pass for exactly one release. The daemon still checks the
// installation, relay, image, generation and session on each operation.
func testSubagentObservation(t *testing.T, binary, version, path string) (*attachedObservation, *testSubagentSource) {
	t.Helper()
	directory := t.TempDir()
	id := attachedSessionIdentity{
		network: sidecar.NewId(), process: sidecar.ProcessIdentity{Pid: 17, StartMillis: 9}, agent: "worker",
		binary: binary, version: version, session: "one", path: path, directory: directory,
		executable: filepath.Join(directory, binary), sha256: sha256.Sum256([]byte(binary)), generation: sidecar.NewId(),
	}
	source := &testSubagentSource{identity: id}
	relay := &sidecar.AttachedHarnessRelay{NetworkId: id.network, Process: id.process, Binary: binary, Version: version,
		Agent: id.agent, Current: func() bool { return true }}
	hook := &sidecar.AttachedHarnessHook{
		NetworkId: id.network, Process: id.process, Binary: binary, Directory: directory, Session: id.session,
		ModelPath: path, Paths: []string{path}, RecordStart: func(context.Context, sidecar.AttachedTaskOrigin) error { return nil },
	}
	switch binary {
	case claudeHookHarness:
		relay.Client = "claude-code"
		if path == "channel" {
			relay.Channel = func(string) error { return errHookTaskUnavailable }
		}
		hook.Start = true
		hook.Model = "claude-sonnet-5"
		source.claude = &attachedClaudeCatalog{
			session: attachedSubagentSession{identity: id, model: hook.Model, effort: "medium"},
			models: []attachedClaudeModel{
				{id: "opus", efforts: []string{"max", "high", "low"}},
				{id: "sonnet", efforts: []string{"medium"}},
				{id: "claude-opus-5-5", efforts: []string{"xhigh"}, fileSha256: sha256.Sum256([]byte("subagent"))},
			},
		}
	case grokHookHarness:
		relay.Client = "grok-shell-local"
		hook.Version, hook.FirstCapture, hook.Model = version, true, "grok-1"
		source.grok = &attachedGrokCatalog{session: attachedSubagentSession{identity: id, model: hook.Model, effort: "high"},
			modelIds: []string{"grok-1", "grok-2"}}
	}
	processes := &testClaimProcessTable{process: &sidecar.ProcessInfo{Identity: id.process, Name: binary}}
	commands := newAttachedSessionCommands(processes)
	commands.binder = &RunBinder{server: &McpServer{settings: NewMcpServerSettings(sidecar.DefaultSidecarSettings(), sidecar.Version)},
		configCheck: func(context.Context, string, string) (bool, error) { return false, nil }}
	commit := strings.Repeat("a", 40)
	commands.releases = []attachedSessionRelease{{binary: binary, version: version, path: path, commit: commit, adapter: source}}
	commands.pin = func(harness, release, route string) (string, bool) {
		return commit, harness == binary && release == version && route == path
	}
	return &attachedObservation{commands: commands, relay: relay, hook: hook}, source
}

// Exercise the observation used by both handshake orders. Keep each
// effort set independent and copy it out of the provider's snapshot.
func TestAttachedSubagentClaudeOffers(t *testing.T) {
	for _, path := range []string{"hook", "channel", "mod"} {
		observation, source := testSubagentObservation(t, "claude", "2.1.334", path)
		hook := observation.hook
		if path == "mod" {
			hook.Start = false
			observation.commands.bindSubagentModels(t.Context(), observation.relay, hook, path)
		} else {
			observation.bindModels(t.Context())
		}
		source.claude.models[0].efforts[0] = "other"
		if source.reads != 1 || hook.ModelPath != path || hook.Model != "claude-sonnet-5" || hook.Effort != "medium" ||
			hook.RestoreModel || len(hook.Models) != 3 || hook.Models[0].Id != "opus" ||
			!slices.Equal(hook.Models[0].Efforts, []string{"low", "high", "max"}) ||
			hook.Models[1].Id != "sonnet" || !slices.Equal(hook.Models[1].Efforts, []string{"medium"}) ||
			hook.Models[2].Id != "claude-opus-5-5" || !slices.Equal(hook.Models[2].Efforts, []string{"xhigh"}) ||
			hook.ModelsCurrent == nil || !hook.ModelsCurrent(t.Context()) {
			t.Fatalf("%s did not preserve verified choices: %+v", path, hook.Models)
		}
		source.identity.generation = sidecar.NewId()
		if hook.ModelsCurrent(t.Context()) || source.reads != 1 {
			t.Fatal("stale model proof survived login replacement")
		}
	}
}

// Grok has no per-model effort request. A malformed replacement must
// withdraw the earlier choices even if the current model is unchanged.
func TestAttachedSubagentGrokOffers(t *testing.T) {
	for _, path := range []string{"hook", "monitor"} {
		observation, source := testSubagentObservation(t, "grok", "1.0.97", path)
		hook := observation.hook
		observation.commands.bindSubagentModels(t.Context(), observation.relay, hook, path)
		source.grok.modelIds[1] = "grok-1"
		if source.reads != 1 || hook.Model != "grok-1" || hook.Effort != "high" || hook.RestoreModel || len(hook.Models) != 2 ||
			hook.Models[0].Id != "grok-1" || hook.Models[1].Id != "grok-2" || len(hook.Models[0].Efforts)+len(hook.Models[1].Efforts) != 0 ||
			hook.ModelsCurrent == nil || !hook.ModelsCurrent(t.Context()) {
			t.Fatalf("%s did not bind the session's own effort: %+v", path, hook.Models)
		}
		source.grok.modelIds[1] = "grok-2"
		source.grok.session.effort = ""
		observation.commands.bindSubagentModels(t.Context(), observation.relay, hook, path)
		if hook.Effort != "current" || len(hook.Models) != 2 || hook.ModelsCurrent == nil {
			t.Fatal("inherited an effort the session no longer reports")
		}
		source.grok.session.effort = "high"
		source.onRead = func() { source.identity.generation = sidecar.NewId() }
		observation.commands.bindSubagentModels(t.Context(), observation.relay, hook, path)
		if hook.Effort != "current" || hook.Models == nil || len(hook.Models) != 0 || hook.ModelsCurrent != nil {
			t.Fatal("retained an effort or models after losing the login")
		}
		source.onRead = nil
		source.identity = source.grok.session.identity
		for _, bad := range []string{"grok-1", "", "other/agent", "grok\ntext", "--option"} {
			source.grok.modelIds[1] = bad
			observation.commands.bindSubagentModels(t.Context(), observation.relay, hook, path)
			if hook.Models == nil || len(hook.Models) != 0 || hook.ModelsCurrent != nil || hook.Model != "grok-1" {
				t.Fatal("kept alternate model", bad)
			}
		}
	}
}

// Even a passing fixture cannot widen the documented version boundary.
func TestAttachedSubagentVersion(t *testing.T) {
	for _, version := range []string{"2.1.291", "2.1.292", "2.1.292-preview", "2.1.0292", "2.2.0"} {
		observation, source := testSubagentObservation(t, "claude", version, "hook")
		observation.bindModels(t.Context())
		want := version == "2.1.292" || version == "2.2.0"
		if (source.reads == 1) != want || (len(observation.hook.Models) > 0) != want {
			t.Fatal("wrong Claude effort availability", version)
		}
	}
	observation, source := testSubagentObservation(t, "grok", "2.0.0", "monitor")
	observation.commands.bindSubagentModels(t.Context(), observation.relay, observation.hook, "monitor")
	if source.reads != 0 || len(observation.hook.Models) != 0 {
		t.Fatal("unconfirmed Grok generation")
	}
}

// A stale hook, an invalid installation or a missing release must not
// reach the account lookup. An in-flight change invalidates its reply.
func TestAttachedSubagentWithdraw(t *testing.T) {
	for _, reason := range []string{
		"release", "pin", "duplicate", "install", "seal", "agent", "network", "session", "path", "process", "closed",
		"changed image", "changed session", "changed login", "cancelled", "other model", "stale snapshot",
		"unsealed full id", "unknown alias", "duplicate id", "duplicate effort", "unsupported effort", "missing effort",
	} {
		testAttachedSubagentWithdraw(t, reason)
	}
}

// Give each refusal its own registration and cancel the lookup before
// moving to the next case, including when a refusal check fails.
func testAttachedSubagentWithdraw(t *testing.T, reason string) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	observation, source := testSubagentObservation(t, "claude", "2.1.334", "hook")
	commands, relay, hook := observation.commands, observation.relay, observation.hook
	hook.Models = []sidecar.AttachedHarnessModel{{Id: "stale"}}
	hook.ModelsCurrent = func(context.Context) bool { return true }
	hook.RestoreModel = true
	expectedReads := 0
	switch reason {
	case "release":
		commands.releases = nil
	case "pin":
		commands.pin = sidecar.AttachedDeliveryPin
	case "duplicate":
		commands.releases = append(commands.releases, commands.releases[0])
	case "install":
		commands.binder.server.settings.Ingest.InstallHarnesses = nil
	case "seal":
		commands.binder.configCheck = func(context.Context, string, string) (bool, error) { return true, nil }
	case "agent":
		relay.Agent = "different"
	case "network":
		hook.NetworkId = sidecar.NewId()
	case "session":
		hook.Session = "other"
	case "path":
		hook.ModelPath = "channel"
	case "process":
		commands.processes.(*testClaimProcessTable).process.Identity.StartMillis++
	case "closed":
		relay.Current = func() bool { return false }
	default:
		expectedReads = 1
		switch reason {
		case "changed image":
			source.onRead = func() { source.identity.sha256[0]++ }
		case "changed session":
			source.onRead = func() { source.identity.session = "changed" }
		case "changed login":
			source.onRead = func() { source.identity.generation = sidecar.NewId() }
		case "cancelled":
			source.onRead = cancel
		case "other model":
			source.claude.session.model = "other"
		case "stale snapshot":
			source.claude.session.identity.path = "channel"
		case "unsealed full id":
			source.claude.models[2].fileSha256 = [sha256.Size]byte{}
		case "unknown alias":
			source.claude.models[1].id = "default"
		case "duplicate id":
			source.claude.models[1].id = "opus"
		case "duplicate effort":
			source.claude.models[1].efforts = []string{"low", "low"}
		case "unsupported effort":
			source.claude.models[1].efforts = []string{"ultra"}
		case "missing effort":
			source.claude.models[1].efforts = nil
		}
	}
	commands.bindSubagentModels(ctx, relay, hook, "hook")
	if source.reads != expectedReads || hook.Model != "claude-sonnet-5" || hook.Models == nil ||
		len(hook.Models) != 0 || hook.RestoreModel || hook.ModelsCurrent != nil {
		t.Errorf("%s: account reads %d, want %d, model %q, offers %#v, restore %t, current proof %t",
			reason, source.reads, expectedReads, hook.Model, hook.Models, hook.RestoreModel, hook.ModelsCurrent != nil)
	}
}
