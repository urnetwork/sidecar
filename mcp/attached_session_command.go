//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// A verified process can submit a single reviewed message through its
// documented session interface. The daemon has no general command path.
package mcp

import (
	"context"
	"crypto/sha256"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar"
)

// Scope and executable supplied by the local installation. The session
// and directory are selected independently on the App's first request.
type attachedSessionIdentity struct {
	network    sidecar.Id
	process    sidecar.ProcessIdentity
	binary     string
	version    string
	path       string
	agent      string
	session    string
	directory  string
	generation sidecar.Id
	executable string
	sha256     [sha256.Size]byte
}

// Only a release with a matching live pass may attest these facts.
// Verify the installed process image, its exact active login and session,
// and any required owner opt-in. An ambiguous conversation is an error.
type attachedSessionAdapter interface {
	inspect(context.Context, attachedSessionIdentity) (attachedSessionIdentity, error)
}

// Keep the attested image pinned through the final typed operation. The
// only variable input is the message. No command line is accepted here.
type attachedMessageAdapter interface {
	attachedSessionAdapter
	message(context.Context, attachedSessionIdentity, string) error
}

// Installed at build time with the exact passing conformance commit.
type attachedSessionRelease struct {
	binary  string
	version string
	path    string
	commit  string
	adapter attachedSessionAdapter
}

// Immutable per server after initialization. Neither hooks nor callers
// can register releases, choose executable paths or set a conformance pin.
type attachedSessionCommands struct {
	processes sidecar.ProcessTable
	binder    *RunBinder
	pin       func(string, string, string) (string, bool)
	releases  []attachedSessionRelease
}

// QD-2223. There is currently no confirmed process adapter to install.
func newAttachedSessionCommands(processes sidecar.ProcessTable) *attachedSessionCommands {
	return &attachedSessionCommands{processes: processes, pin: sidecar.AttachedDeliveryPin}
}

// A held session is specific to its original process and registration.
type attachedSessionOwner struct {
	commands *attachedSessionCommands
	relay    *sidecar.AttachedHarnessRelay
	release  *attachedSessionRelease
	adapter  attachedSessionAdapter
	identity attachedSessionIdentity
}

// Refuse ambiguous registrations and recheck both independent gates.
func (self *attachedSessionCommands) release(relay *sidecar.AttachedHarnessRelay, path string) *attachedSessionRelease {
	if self == nil || self.processes == nil || self.pin == nil || self.binder == nil || self.binder.server == nil ||
		self.binder.server.settings == nil || relay == nil || relay.Current == nil || relay.Agent == "" ||
		relay.NetworkId == (sidecar.Id{}) || !relay.Process.Known() || relay.Process.StartMillis <= 0 ||
		!sidecar.AttachedHarnessClient(relay.Binary, relay.Client) || HarnessReleased(relay.Binary, self.binder.server.settings.Ingest) != nil {
		return nil
	}
	commit, ok := self.pin(relay.Binary, relay.Version, path)
	if !ok || commit == "" {
		return nil
	}
	var found *attachedSessionRelease
	for i := range self.releases {
		row := &self.releases[i]
		if row.binary != relay.Binary || row.version != relay.Version || row.path != path {
			continue
		}
		if found != nil || row.adapter == nil || row.commit != commit {
			return nil
		}
		found = row
	}
	return found
}

// The peer's name alone cannot prove its executable. Compare both the
// daemon's original process and its current parent identity before use.
func (self *attachedSessionCommands) live(relay *sidecar.AttachedHarnessRelay, id attachedSessionIdentity) bool {
	if relay.Process != id.process || relay.NetworkId != id.network || relay.Binary != id.binary || relay.Version != id.version ||
		relay.Agent != id.agent || relay.Current == nil || !relay.Current() {
		return false
	}
	peer, err := self.processes.Process(id.process.Pid)
	return err == nil && peer != nil && peer.Identity == id.process &&
		strings.TrimSuffix(strings.ToLower(filepath.Base(peer.Name)), ".exe") == id.binary && relay.Current()
}

// Bind only the documented target. An App companion may ask the local
// owner to resolve one conversation. A hook must supply the exact scope.
func (self *attachedSessionCommands) verified(ctx context.Context, relay *sidecar.AttachedHarnessRelay, session, path, directory string) (*attachedSessionOwner, error) {
	release := self.release(relay, path)
	if release == nil || ctx.Err() != nil {
		return nil, errHookTaskUnavailable
	}
	if (session == "" || directory == "") && !(relay.Binary == "agy" && path == "sidecar" && session == "" && directory == "") {
		return nil, errHookTaskUnavailable
	}
	key := attachedSessionIdentity{network: relay.NetworkId, process: relay.Process, binary: relay.Binary, version: relay.Version,
		agent: relay.Agent, session: session, path: path, directory: directory}
	if !self.live(relay, key) {
		return nil, errHookTaskUnavailable
	}
	id, err := release.adapter.inspect(ctx, key)
	if err != nil || id.generation == (sidecar.Id{}) || id.sha256 == ([sha256.Size]byte{}) ||
		id.session == "" || id.session[0] == '-' || strings.Trim(id.session, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:") != "" ||
		!filepath.IsAbs(id.directory) || filepath.Clean(id.directory) != id.directory || !filepath.IsAbs(id.executable) ||
		filepath.Clean(id.executable) != id.executable || strings.ContainsAny(id.executable+id.directory, "\x00\r\n") {
		return nil, errHookTaskUnavailable
	}
	binary := key.binary
	if binary == "agy" && path == "sidecar" {
		binary = "agentapi"
	}
	if strings.TrimSuffix(filepath.Base(id.executable), ".exe") != binary {
		return nil, errHookTaskUnavailable
	}
	if key.session == "" {
		key.session, key.directory = id.session, id.directory
	}
	key.generation, key.sha256, key.executable = id.generation, id.sha256, id.executable
	if key != id {
		return nil, errHookTaskUnavailable
	}
	owner := &attachedSessionOwner{commands: self, relay: relay, release: release, adapter: release.adapter, identity: id}
	if !owner.current(ctx) {
		return nil, errHookTaskUnavailable
	}
	return owner, nil
}

// Compare the original attestation after the daemon independently checks
// its installed hook and relay hashes. No state lock crosses either read.
func (self *attachedSessionOwner) current(ctx context.Context) bool {
	id := self.identity
	commands := self.commands
	if ctx.Err() != nil || commands.release(self.relay, id.path) != self.release || !commands.live(self.relay, id) {
		return false
	}
	check := func() HarnessConfigCheck {
		commands.binder.stateLock.Lock()
		defer commands.binder.stateLock.Unlock()
		return commands.binder.configCheck
	}()
	if check == nil {
		return false
	}
	if changed, err := check(ctx, id.binary, id.directory); err != nil || changed {
		return false
	}
	proof, err := self.adapter.inspect(ctx, id)
	return err == nil && proof == id && commands.live(self.relay, id) && commands.release(self.relay, id.path) == self.release && ctx.Err() == nil
}

// The App supplies no caller-selected session and no executable name.
func (self *attachedSessionCommands) Bind(ctx context.Context, relay *sidecar.AttachedHarnessRelay, path string) (sidecar.AttachedSessionCommand, error) {
	if relay == nil || relay.Binary != "agy" || path != "sidecar" {
		return nil, errHookTaskUnavailable
	}
	owner, err := self.verified(ctx, relay, "", path, "")
	if err != nil {
		return nil, err
	}
	if _, ok := owner.adapter.(attachedMessageAdapter); !ok {
		return nil, errHookTaskUnavailable
	}
	return owner, nil
}

// Match the App's attested conversation against the host's signed offer.
func (self *attachedSessionOwner) Session() string {
	return self.identity.session
}

// Resolve a path only on the original live session. Model adapters and
// the shared daemon transport cannot act as detached commands.
func (self *attachedSessionOwner) VerifiedPath(ctx context.Context, process sidecar.ProcessIdentity, binary string) (string, error) {
	id := self.identity
	if id.process != process || !(id.binary == "codex" && id.path == "queue" && binary == "codex" ||
		id.binary == "agy" && id.path == "sidecar" && binary == "agentapi") {
		return "", errHookTaskUnavailable
	}
	if _, ok := self.adapter.(attachedMessageAdapter); !ok || !self.current(ctx) {
		return "", errHookTaskUnavailable
	}
	return id.executable, nil
}

// The host reserves the task before it enters here. A refused or
// ambiguous submission can never fall through to a second delivery.
func (self *attachedSessionOwner) Submit(ctx context.Context, process sidecar.ProcessIdentity, program string, args []string) error {
	id := self.identity
	var binary, text string
	switch {
	case id.path == "queue" && len(args) == 5 && args[0] == "queue" && args[1] == "--resume" && args[2] == id.session && args[3] == "--":
		binary, text = "codex", args[4]
	case id.path == "sidecar" && len(args) == 4 && args[0] == "send-message" && args[1] == id.session && args[2] == "--":
		binary, text = "agentapi", args[3]
	default:
		return errHookTaskUnavailable
	}
	if text == "" || !utf8.ValidString(text) || strings.ContainsRune(text, 0) || program != id.executable {
		return errHookTaskUnavailable
	}
	actual, err := self.VerifiedPath(ctx, process, binary)
	if err != nil || actual != program {
		return errHookTaskUnavailable
	}
	if err := self.adapter.(attachedMessageAdapter).message(ctx, id, text); err != nil || !self.current(ctx) {
		return errHookTaskUnavailable
	}
	return nil
}

// Compare the approved installation scope with the captured session
// before the App's wait can select any queued task.
func (self *attachedSessionOwner) Directory() string {
	return self.identity.directory
}
