//go:build !js && !ios && !android && !sdk_mobile_bind

// A synthetic local endpoint covers the process and release checks
// without using a socket, real command, environment or user account.
package mcp

import (
	"context"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// An established connection is returned only to its own installation.
type testCodexRegistration struct {
	*testAttachedInstallation
	connection attachedCodexConnection
	calls      int
}

// Never construct or infer a socket name.
func (self *testCodexRegistration) codex(ctx context.Context, id attachedSessionIdentity) (*attachedCodexConnection, error) {
	if id != self.id {
		return nil, errHookTaskUnavailable
	}
	return &self.connection, ctx.Err()
}

// Only a single synthetic process serves this conversation.
func (self *testCodexRegistration) Hosted(ctx context.Context, process sidecar.ProcessIdentity, session string) bool {
	return self.id.process == process && self.id.session == session && ctx.Err() == nil
}

// Report an authenticated model and effort for the initial hook.
func (self *testCodexRegistration) Settings(ctx context.Context) (sidecar.AttachedCodexSettings, error) {
	return sidecar.AttachedCodexSettings{Session: self.id.session, Model: "original", Effort: "medium", Idle: true, CanRestore: true}, ctx.Err()
}

// Count only requests that made it through the ownership checks.
func (self *testCodexRegistration) Exchange(ctx context.Context, frame []byte) ([]byte, error) {
	self.calls++
	return nil, ctx.Err()
}

// This fixture has no event or permission requests.
func (self *testCodexRegistration) Poll(context.Context) (*sidecar.AttachedCodexEvent, error) {
	return nil, nil
}

// An absent approval cannot be forwarded.
func (self *testCodexRegistration) Pending(context.Context, uint64, string, string) bool {
	return false
}

// No terminal answer is inferred.
func (self *testCodexRegistration) Resolve(context.Context, uint64, string, string, string) bool {
	return false
}

// Only the exact registered conversation of a shared daemon may select
// the app-server. Private and mismatched sessions retain their hook.
func TestAttachedCodexRegistration(t *testing.T) {
	ctx := t.Context()
	commands, relay, install := testAttachedSessionOwner(t, "codex", "0.172.0", "app-server", "codex")
	source := &testCodexRegistration{testAttachedInstallation: install}
	commands.releases[0].adapter = source
	original := sidecar.AttachedHarnessHook{Session: install.id.session, Directory: install.id.directory, Process: relay.Process,
		NetworkId: relay.NetworkId, Binary: "codex", Version: relay.Version, Paths: []string{"hook"}, FirstCapture: true, Model: "original",
		RecordStart: func(context.Context, sidecar.AttachedTaskOrigin) error { return nil }}
	connection := attachedCodexConnection{identity: install.id, shared: true, peer: source}
	for _, edit := range []func(*attachedCodexConnection){
		func(c *attachedCodexConnection) { c.shared = false },
		func(c *attachedCodexConnection) { c.overrides = true },
		func(c *attachedCodexConnection) { c.profile = true },
		func(c *attachedCodexConnection) { c.noDaemon = true },
		func(c *attachedCodexConnection) { c.identity.session = "foreign" },
		func(c *attachedCodexConnection) { c.identity.generation = sidecar.NewId() },
	} {
		hook := original
		source.connection = connection
		edit(&source.connection)
		commands.bindCodex(ctx, relay, &hook)
		if hook.Codex != nil || !slices.Equal(hook.Paths, []string{"hook"}) {
			t.Fatal("foreign or private daemon offered")
		}
	}
	source.connection = connection
	hook := original
	commands.bindCodex(ctx, relay, &hook)
	if hook.Codex == nil || hook.Codex.App == nil || !slices.Equal(hook.Paths, []string{"app-server", "hook"}) || hook.Effort != "medium" || !hook.Idle {
		t.Fatal("missing shared session")
	}
	if _, err := hook.Codex.App.Exchange(ctx, nil); err != nil || source.calls != 1 {
		t.Fatal("current transport unavailable", err)
	}
	install.id.generation = sidecar.NewId()
	if _, err := hook.Codex.App.Exchange(ctx, nil); err == nil || source.calls != 1 {
		t.Fatal("replaced installation inherited a connection")
	}
}

// A queue release never inherits the shared daemon's models or events.
func TestAttachedCodexRegistrationQueue(t *testing.T) {
	commands, relay, install := testAttachedSessionOwner(t, "codex", "0.172.0", "queue", "codex")
	hook := &sidecar.AttachedHarnessHook{Session: install.id.session, Directory: install.id.directory, Process: relay.Process,
		NetworkId: relay.NetworkId, Binary: "codex", Paths: []string{"hook"}, Start: true, Model: "original",
		RecordStart: func(context.Context, sidecar.AttachedTaskOrigin) error { return nil }}
	commands.bindCodex(t.Context(), relay, hook)
	if hook.Codex == nil || hook.Codex.Queue == nil || hook.Codex.App != nil || !slices.Equal(hook.Paths, []string{"queue", "hook"}) {
		t.Fatal("queue unavailable")
	}
	if err := hook.Codex.Queue.Submit(t.Context(), relay.Process, install.id.executable, []string{"queue", "--resume", hook.Session, "--", "synthetic task"}); err != nil || len(install.messages) != 1 {
		t.Fatal("wrong session", err)
	}
}
