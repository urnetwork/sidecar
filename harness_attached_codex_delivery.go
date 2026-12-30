//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// The existing session poller drives one trusted Codex registration.
// A protocol failure can choose a fallback only before admission.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
)

// An explicit refusal of optional model selection keeps the user's
// original settings. A malformed reply instead disables this transport.
var ErrAttachedCodexCurrentModel = errors.New("only the current model is available")

// These are local facts from the release-specific process owner. Profile,
// configuration override and no-daemon launches cannot supply this peer.
type AttachedCodexSettings struct {
	Session    string
	Model      string
	Effort     string
	CanRestore bool
	Idle       bool
}

// A single notification or prompt decoded by the approved release.
// Prompt ids apply only to the exact active thread and turn.
type AttachedCodexEvent struct {
	Thread    string
	Turn      string
	Method    string
	Value     string
	RequestId uint64
}

// Already attached to this thread. Poll takes at most one available
// event, without waiting for a new message or consuming another thread.
type AttachedCodexPeer interface {
	AttachedCodexTransport
	AttachedCodexApproval
	Settings(context.Context) (AttachedCodexSettings, error)
	Poll(context.Context) (*AttachedCodexEvent, error)
}

// The two paths have independent release and executable proofs.
type AttachedCodexDelivery struct {
	App   AttachedCodexPeer
	Queue AttachedSessionCommand
}

// One bounded pass at a time. No host lock crosses the transport.
type attachedCodexController struct {
	delivery AttachedCodexDelivery
	busy     atomic.Bool
	thread   *AttachedCodexThread
	// Under the host lock. A model policy ended a run whose turn may go on, so
	// the terminal can still show that run's model instead of the person's.
	leaving bool
}

// A queued poll may have raced a new registration of the same name.
type attachedCodexQueueOwner struct {
	AttachedSessionCommand
	registration Id
}

// Switch only before delivery. Update both the signed offer and the
// local model view. A later hook can never re-enable a failed rank.
func (self *AttachedHarnessHost) updateCodex(ctx context.Context, candidate *attachedHostSession, paths []string, models []AttachedHarnessModel, effort string, idle bool) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	name := candidate.session.Session
	if self.sessions[name] != candidate || candidate.watch != nil || ctx.Err() != nil {
		return errAttachedStale
	}
	for _, held := range candidate.tasks {
		if held.inSession() {
			return errAttachedStale
		}
	}
	vault, err := self.vault()
	if err != nil || !self.holdsSession(ctx, vault, candidate) {
		return errAttachedStale
	}
	current := *candidate
	row := *candidate.session
	row.Idle = idle
	current.hook.Idle = idle
	row.Path = vault.paths.selectPath(row.Harness, row.Version, paths)
	current.hook.Paths = slices.Clone(paths)
	current.hook.Models = models
	current.hook.RestoreModel = row.Path == "app-server" && len(models) != 0
	current.hook.Effort = effort
	row.Models = attachedDeliveryModels(current.relay, &current.hook, row.Path)
	if !row.valid(vault.agents.settings) {
		self.forget(name)
		return self.publish(ctx)
	}
	current.session = &row
	self.sessions[name] = &current
	return self.publish(ctx)
}

// A failed upper rank never supplies another route's models. A queue
// must independently attest the original executable before publication.
func (self *AttachedHarnessHost) fallbackCodex(ctx context.Context, candidate *attachedHostSession) {
	paths := []string{}
	if candidate.session.Path == "app-server" && slices.Contains(candidate.hook.Paths, "queue") {
		queue := candidate.codex.delivery.Queue
		if queue != nil {
			if _, err := queue.VerifiedPath(ctx, candidate.relay.Process, "codex"); err == nil {
				paths = append(paths, "queue")
			}
		}
	}
	if slices.Contains(candidate.hook.Paths, "hook") {
		paths = append(paths, "hook")
	}
	self.updateCodex(ctx, candidate, paths, nil, candidate.hook.Effort, candidate.hook.Idle)
}

// A lost response after Take ends the attempt. Prevent another task
// from entering an uncertain session until a new verified registration.
func (self *AttachedHarnessHost) retireCodex(ctx context.Context, candidate *attachedHostSession, task AgentThreadId) {
	name := candidate.session.Session
	if task != (AgentThreadId{}) {
		self.Complete(ctx, candidate.relay, name, candidate.session.Path, task, "", "delivery_unknown", "")
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if row := self.sessions[name]; row != nil && row.registration == candidate.registration && row.codex == candidate.codex {
		// A policy that turned on during the pass refuses the adapter every step,
		// the answer above among them, so the run ends in words here. It says
		// nothing against a transport that had confirmed the run's turn, and that
		// session stays open.
		refused := false
		if vault, err := self.vault(); err == nil {
			cause := self.eligible(ctx, vault, row.relay)
			refused = attachedPolicyRefusal(row.session.Harness, cause)
			if refused {
				self.closeIneligible(ctx, vault, row, cause)
			}
		}
		if thread := candidate.codex.thread; !refused || thread == nil || thread.turn == "" {
			self.forget(name)
		}
		self.publish(ctx)
	}
}

// A model policy ended the run while its turn went on in the terminal. Until
// that turn is over a new task can only wait.
func (self *AttachedHarnessHost) leaveCodex(ctx context.Context, candidate *attachedHostSession, thread *AttachedCodexThread, peer AttachedCodexPeer) {
	self.Next(ctx, candidate.relay, candidate.session.Session, candidate.session.Path, false)
	over, err := thread.leave(ctx, peer)
	if err != nil {
		self.retireCodex(ctx, candidate, AgentThreadId{})
		return
	}
	if over {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		candidate.codex.leaving = false
	}
}

// Start from the verified current offer and a single exact registration.
// A queue has no vendor events. Its normal Stop hook supplies completion.
func (self *AttachedHarnessHost) pollCodex(ctx context.Context, candidate *attachedHostSession) {
	controller := candidate.codex
	if !controller.busy.CompareAndSwap(false, true) {
		return
	}
	defer controller.busy.Store(false)
	name := candidate.session.Session
	relay := candidate.relay
	route, err := self.Route(ctx, relay, name)
	if err != nil || route.Path != candidate.session.Path {
		return
	}
	self.stateLock.Lock()
	current := self.sessions[name] == candidate
	self.stateLock.Unlock()
	if !current {
		return
	}
	if route.Path == "queue" {
		if route.Active != (AgentThreadId{}) {
			self.Next(ctx, relay, name, route.Path, false)
			self.Control(ctx, relay, name, route.Path, false)
			return
		}
		queue := controller.delivery.Queue
		if queue == nil {
			self.fallbackCodex(ctx, candidate)
			return
		}
		if _, err := queue.VerifiedPath(ctx, relay.Process, "codex"); err != nil {
			self.fallbackCodex(ctx, candidate)
			return
		}
		owner := &attachedCodexQueueOwner{AttachedSessionCommand: queue, registration: candidate.registration}
		// A policy met before the handoff leaves nothing uncertain.
		if err := self.SubmitSession(ctx, relay, name, route.Path, owner); err != nil && !attachedPolicyRefusal(relay.Binary, err) {
			self.retireCodex(ctx, candidate, AgentThreadId{})
		}
		return
	}
	peer := controller.delivery.App
	thread := controller.thread
	if route.Active != (AgentThreadId{}) {
		if peer == nil || thread == nil || thread.task != route.Active || !thread.current(ctx) {
			if !self.closedUnder(candidate) {
				self.retireCodex(ctx, candidate, route.Active)
			}
			return
		}
		// what arrives behind the running task still queues, or starts beside it
		self.Next(ctx, relay, name, route.Path, false)
		event, err := peer.Poll(ctx)
		if err != nil {
			self.retireCodex(ctx, candidate, route.Active)
			return
		}
		if event != nil {
			if event.RequestId != 0 {
				// A timeout or a local terminal decision stays local.
				thread.Approval(ctx, peer, event.RequestId, event.Thread, event.Turn, event.Method, event.Value)
				return
			}
			if err := thread.Changed(ctx, event.Thread, event.Turn, event.Method, event.Value); err != nil {
				self.retireCodex(ctx, candidate, route.Active)
				return
			}
			if thread.turn == "" {
				return
			}
		}
		if err := thread.Control(ctx); err != nil && !self.closedUnder(candidate) {
			self.retireCodex(ctx, candidate, route.Active)
		}
		return
	}
	if peer == nil || !peer.Hosted(ctx, relay.Process, name) {
		self.fallbackCodex(ctx, candidate)
		return
	}
	if thread != nil && thread.task != (AgentThreadId{}) {
		self.leaveCodex(ctx, candidate, thread, peer)
		return
	}
	settings, err := peer.Settings(ctx)
	if err != nil || settings.Session != name || settings.Model != candidate.hook.Model {
		self.fallbackCodex(ctx, candidate)
		return
	}
	if thread == nil || thread.model != settings.Model || thread.effort != settings.Effort || !settings.CanRestore && thread.canRestore {
		hook := candidate.hook
		hook.Effort = settings.Effort
		thread, err = self.CodexThread(ctx, relay, &hook, peer)
		if err != nil || thread.registration != candidate.registration {
			self.fallbackCodex(ctx, candidate)
			return
		}
		models, err := thread.Models(ctx, settings.CanRestore)
		if err != nil {
			self.fallbackCodex(ctx, candidate)
			return
		}
		if self.updateCodex(ctx, candidate, candidate.hook.Paths, models, settings.Effort, settings.Idle) == nil {
			controller.thread = thread
		}
		return
	}
	if settings.Idle != candidate.session.Idle {
		self.updateCodex(ctx, candidate, candidate.hook.Paths, candidate.hook.Models, settings.Effort, settings.Idle)
		return
	}
	if !settings.Idle {
		self.Next(ctx, relay, name, route.Path, false)
		return
	}
	if err := thread.Start(ctx); err != nil && thread.task != (AgentThreadId{}) {
		self.retireCodex(ctx, candidate, thread.task)
	}
}
