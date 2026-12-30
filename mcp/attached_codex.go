//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The daemon may bind only a session on its verified Codex process.
// No hook or task provides a socket address, launch arguments or credential.
package mcp

import (
	"context"
	"slices"

	"github.com/urnetwork/sidecar"
)

// The approved owner supplies the established shared-daemon transport
// and launch facts. Private profiles remain eligible only for the queue
// and the ordinary hook, subject to their own release checks.
type attachedCodexSource interface {
	attachedSessionAdapter
	codex(context.Context, attachedSessionIdentity) (*attachedCodexConnection, error)
}

// No raw arguments, environment variables or filesystem searches.
type attachedCodexConnection struct {
	identity  attachedSessionIdentity
	shared    bool
	profile   bool
	overrides bool
	noDaemon  bool
	peer      sidecar.AttachedCodexPeer
}

// One immutable proof around the approved endpoint. Even two sessions
// served by the same process have different owners.
type attachedCodexPeer struct {
	owner *attachedSessionOwner
	peer  sidecar.AttachedCodexPeer
}

// A later registration is unusable even if the old thread id survives.
func (self *attachedCodexPeer) Hosted(ctx context.Context, process sidecar.ProcessIdentity, session string) bool {
	id := self.owner.identity
	return process == id.process && session == id.session && self.owner.current(ctx) &&
		self.peer.Hosted(ctx, process, session) && self.owner.current(ctx)
}

// Recheck the same host on both sides of every operation.
func (self *attachedCodexPeer) current(ctx context.Context) bool {
	return self.Hosted(ctx, self.owner.identity.process, self.owner.identity.session)
}

// Only current local settings can permit a later model restoration.
func (self *attachedCodexPeer) Settings(ctx context.Context) (sidecar.AttachedCodexSettings, error) {
	if self.current(ctx) {
		settings, err := self.peer.Settings(ctx)
		if err == nil && settings.Session == self.owner.identity.session && self.current(ctx) {
			return settings, nil
		}
	}
	return sidecar.AttachedCodexSettings{}, errHookTaskUnavailable
}

// Method selection and strict parsing belong to the native client.
func (self *attachedCodexPeer) Exchange(ctx context.Context, frame []byte) ([]byte, error) {
	if !self.current(ctx) {
		return nil, errHookTaskUnavailable
	}
	reply, err := self.peer.Exchange(ctx, frame)
	if !self.current(ctx) {
		return nil, errHookTaskUnavailable
	}
	return reply, err
}

// The release adapter demultiplexes at the socket. No event from an
// unrelated session is admitted into this task.
func (self *attachedCodexPeer) Poll(ctx context.Context) (*sidecar.AttachedCodexEvent, error) {
	if self.current(ctx) {
		event, err := self.peer.Poll(ctx)
		if err == nil && (event == nil || event.Thread == self.owner.identity.session) && self.current(ctx) {
			return event, nil
		}
	}
	return nil, errHookTaskUnavailable
}

// A terminal answer may have won while the relay was waiting.
func (self *attachedCodexPeer) Pending(ctx context.Context, id uint64, session, turn string) bool {
	return session == self.owner.identity.session && self.current(ctx) &&
		self.peer.Pending(ctx, id, session, turn) && self.current(ctx)
}

// Bind the only two permitted one-shot answers to this exact turn.
func (self *attachedCodexPeer) Resolve(ctx context.Context, id uint64, session, turn, answer string) bool {
	return (answer == "allow" || answer == "deny") && self.Pending(ctx, id, session, turn) &&
		self.peer.Resolve(ctx, id, session, turn, answer) && self.current(ctx)
}

// A verified initial capture can back a harness without SessionStart.
// Each rank is independently admitted before it appears on an offer.
func (self *attachedSessionCommands) bindCodex(ctx context.Context, relay *sidecar.AttachedHarnessRelay, hook *sidecar.AttachedHarnessHook) {
	if self == nil || relay == nil || relay.Binary != "codex" || hook == nil || hook.Binary != relay.Binary ||
		hook.NetworkId != relay.NetworkId || hook.Process != relay.Process || hook.Session == "" || hook.Model == "" ||
		hook.RecordStart == nil || hook.End || !hook.Start && !hook.FirstCapture || hook.Version != "" && hook.Version != relay.Version {
		return
	}
	paths := []string{}
	delivery := &sidecar.AttachedCodexDelivery{}
	if owner, err := self.verified(ctx, relay, hook.Session, "app-server", hook.Directory); err == nil {
		if source, ok := owner.adapter.(attachedCodexSource); ok {
			link, err := source.codex(ctx, owner.identity)
			if err == nil && link != nil && link.identity == owner.identity && link.shared && !link.profile && !link.overrides && !link.noDaemon && link.peer != nil {
				peer := &attachedCodexPeer{owner: owner, peer: link.peer}
				if settings, err := peer.Settings(ctx); err == nil && settings.Model == hook.Model {
					delivery.App = peer
					hook.Effort = settings.Effort
					hook.Idle = settings.Idle
					paths = append(paths, "app-server")
				}
			}
		}
	}
	if queue, err := self.verified(ctx, relay, hook.Session, "queue", hook.Directory); err == nil {
		if _, err := queue.VerifiedPath(ctx, relay.Process, "codex"); err == nil {
			delivery.Queue = queue
			paths = append(paths, "queue")
		}
	}
	if len(paths) == 0 || ctx.Err() != nil {
		return
	}
	if slices.Contains(hook.Paths, "hook") {
		paths = append(paths, "hook")
	}
	hook.Paths = paths
	hook.Codex = delivery
	hook.Models = nil
	hook.RestoreModel = false
}
