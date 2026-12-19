//go:build !js && !ios && !android && !sdk_mobile_bind

// Synthetic local session evidence. No shell, executable, login or
// vendor server is involved in these command and binding checks.
package mcp

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The installed image and the authorization it supplies can be revoked
// independently of the relay while a task is being prepared.
type testAttachedInstallation struct {
	id          attachedSessionIdentity
	inspections int
	messages    []string
	denied      bool
	ambiguous   bool
}

// Simulate an attested installation resolving one conversation.
func (self *testAttachedInstallation) inspect(ctx context.Context, key attachedSessionIdentity) (attachedSessionIdentity, error) {
	self.inspections++
	if self.denied || self.ambiguous {
		return attachedSessionIdentity{}, errHookTaskUnavailable
	}
	return self.id, ctx.Err()
}

// Capture one message and never interpret it as an executable command.
func (self *testAttachedInstallation) message(ctx context.Context, identity attachedSessionIdentity, text string) error {
	if identity != self.id || self.denied {
		return errHookTaskUnavailable
	}
	self.messages = append(self.messages, text)
	return ctx.Err()
}

// The synthetic pin belongs to this isolated server. Production still
// reads only the embedded manifest and supplies no release adapter.
func testAttachedSessionOwner(t *testing.T, binary, version, path, executable string) (*attachedSessionCommands, *sidecar.AttachedHarnessRelay, *testAttachedInstallation) {
	t.Helper()
	process := sidecar.ProcessIdentity{Pid: 17, StartMillis: 43}
	relay := &sidecar.AttachedHarnessRelay{NetworkId: sidecar.NewId(), Process: process, Binary: binary,
		Version: version, Agent: "synthetic", Client: "codex-mcp-client", Current: func() bool { return true }}
	if binary == "agy" {
		relay.Client = "antigravity-client"
	}
	dir := t.TempDir()
	identity := attachedSessionIdentity{network: relay.NetworkId, process: process, binary: binary, version: version, path: path,
		session: "synthetic-session", agent: relay.Agent, generation: sidecar.NewId(), executable: filepath.Join(dir, executable),
		directory: dir, sha256: sha256.Sum256([]byte("synthetic image"))}
	install := &testAttachedInstallation{id: identity}
	processes := &testClaimProcessTable{process: &sidecar.ProcessInfo{Identity: process, Name: binary}}
	commands := newAttachedSessionCommands(processes)
	if _, ok := commands.pin(binary, version, path); ok || len(commands.releases) != 0 {
		t.Fatal("unverified release")
	}
	commands.pin = func(b, v, p string) (string, bool) {
		return strings.Repeat("a", 40), b == binary && v == version && p == path
	}
	commands.releases = []attachedSessionRelease{{binary: binary, version: version, path: path, commit: strings.Repeat("a", 40), adapter: install}}
	commands.binder = &RunBinder{server: &McpServer{settings: &McpServerSettings{Ingest: &sidecar.SidecarIngestSettings{InstallHarnesses: []string{binary}}}}}
	commands.binder.SetConfigCheck(func(ctx context.Context, harness, cwd string) (bool, error) {
		return harness != binary || cwd != dir, ctx.Err()
	})
	return commands, relay, install
}

// The first App lookup cannot take a caller's session. Renewal and
// dispatch require the same executable, process and conversation.
func TestAttachedAppSessionCommand(t *testing.T) {
	ctx := t.Context()
	commands, relay, install := testAttachedSessionOwner(t, "agy", "1.5.24", "sidecar", "agentapi")
	install.ambiguous = true
	if _, err := commands.Bind(ctx, relay, "sidecar"); err == nil {
		t.Fatal("ambiguous conversation")
	}
	install.ambiguous = false
	owner, err := commands.Bind(ctx, relay, "sidecar")
	if err != nil || owner.(*attachedSessionOwner).Session() != install.id.session {
		t.Fatal("missing conversation", err)
	}
	path, err := owner.VerifiedPath(ctx, relay.Process, "agentapi")
	if err != nil || path != install.id.executable {
		t.Fatal("missing executable", err)
	}
	for _, args := range [][]string{
		{"send-message", "other", "--", "fail"},
		{"send-message", install.id.session, "fail"},
		{"send-message", install.id.session, "--", "fail", "extra"},
		{"send-message", install.id.session, "--", "bad\x00task"},
		{"queue", "--resume", install.id.session, "--", "wrong"},
	} {
		if err := owner.Submit(ctx, relay.Process, path, args); err == nil {
			t.Fatal("unbound arguments")
		}
	}
	args := []string{"send-message", install.id.session, "--", "a single synthetic task"}
	if err := owner.Submit(ctx, relay.Process, path, args); err != nil || len(install.messages) != 1 || install.messages[0] != args[3] {
		t.Fatal("missing submission", err)
	}
	install.id.session = "replacement"
	if err := owner.Submit(ctx, relay.Process, path, args); err == nil || len(install.messages) != 1 {
		t.Fatal("replaced conversation")
	}
}

// No unlisted, mismatched or ambiguous release can even inspect the
// session. A detached queue can only receive a task on the sealed image.
func TestAttachedCodexSessionCommand(t *testing.T) {
	ctx := t.Context()
	commands, relay, install := testAttachedSessionOwner(t, "codex", "0.172.0", "queue", "codex")
	id := install.id
	bind := func() (*attachedSessionOwner, error) {
		return commands.verified(ctx, relay, id.session, id.path, id.directory)
	}
	release := commands.releases[0]
	bad := release
	bad.commit = strings.Repeat("b", 40)
	for _, releases := range [][]attachedSessionRelease{nil, {bad}, {release, release}} {
		commands.releases = releases
		if _, err := bind(); err == nil || install.inspections != 0 {
			t.Fatal("unregistered adapter")
		}
	}
	commands.releases = []attachedSessionRelease{release}
	relay.Version = "0.172.1"
	if _, err := bind(); err == nil || install.inspections != 0 {
		t.Fatal("inherited release")
	}
	relay.Version = id.version
	owner, err := bind()
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"queue", "--resume", id.session, "--", "--synthetic 'task'"}
	for _, edit := range []func(*attachedSessionIdentity){
		func(x *attachedSessionIdentity) { x.process.StartMillis++ },
		func(x *attachedSessionIdentity) { x.generation = sidecar.NewId() },
		func(x *attachedSessionIdentity) { x.network = sidecar.NewId() },
		func(x *attachedSessionIdentity) { x.agent = "other" },
		func(x *attachedSessionIdentity) { x.executable = "codex" },
		func(x *attachedSessionIdentity) { x.sha256[0] ^= 1 },
		func(x *attachedSessionIdentity) { x.directory = "relative" },
		func(x *attachedSessionIdentity) { x.path = "app-server" },
	} {
		edit(&install.id)
		if err := owner.Submit(ctx, id.process, id.executable, args); !errors.Is(err, errHookTaskUnavailable) {
			t.Fatal("stale identity", err)
		}
		install.id = id
	}
	process := commands.processes.(*testClaimProcessTable).process
	process.Identity.StartMillis++
	if owner.current(ctx) {
		t.Fatal("recycled pid")
	}
	process.Identity = id.process
	if err := owner.Submit(ctx, id.process, id.executable, args); err != nil || len(install.messages) != 1 || install.messages[0] != args[4] {
		t.Fatal("unexpected submission", err)
	}
	commands.binder.SetConfigCheck(nil)
	if err := owner.Submit(ctx, id.process, id.executable, args); err == nil || len(install.messages) != 1 {
		t.Fatal("missing installation seal")
	}
}
