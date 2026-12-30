//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Join the local adapters to a verified relay. Only the daemon can
// select a delivery path or consult a process's model catalogue.

package mcp

import (
	"context"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

// Removal cancels the entire chain, including the active driver.
type attachedObservationQueue struct {
	ctx  context.Context
	end  context.CancelFunc
	tail chan struct{}
}

// Serialize events for each relay, including a start that arrived before
// its handshake. No server or host lock spans an adapter lookup.
type attachedObservation struct {
	bindings *mcpAttachedBindings
	queue    *attachedObservationQueue
	ingest   *sidecar.SidecarIngestSettings
	commands *attachedSessionCommands
	host     *sidecar.AttachedHarnessHost
	relay    *sidecar.AttachedHarnessRelay
	hook     *sidecar.AttachedHarnessHook
	prior    <-chan struct{}
	done     chan struct{}
}

// Called under the bindings lock. A new handshake has its own sequence.
func (self *mcpAttachedBindings) observe(host *sidecar.AttachedHarnessHost, relay *sidecar.AttachedHarnessRelay, hook *sidecar.AttachedHarnessHook, ingest *sidecar.SidecarIngestSettings) *attachedObservation {
	if self.observations == nil {
		self.observations = map[*sidecar.AttachedHarnessRelay]*attachedObservationQueue{}
	}
	queue := self.observations[relay]
	if queue == nil {
		ctx, end := context.WithCancel(context.Background())
		queue = &attachedObservationQueue{ctx: ctx, end: end}
		self.observations[relay] = queue
	}
	next := &attachedObservation{bindings: self, queue: queue, ingest: ingest, commands: self.commands, host: host, relay: relay, hook: hook, prior: queue.tail, done: make(chan struct{})}
	queue.tail = next.done
	return next
}

// A missing observation breaks the ordering proof. Withdraw only the
// original registration, even if its driver has not returned yet.
func (self *attachedObservation) abort() {
	bindings := self.bindings
	bindings.stateLock.Lock()
	defer bindings.stateLock.Unlock()
	if bindings.observations[self.relay] != self.queue {
		return
	}
	for session, relay := range bindings.relays {
		if relay == self.relay {
			bindings.remove(context.Background(), session)
			return
		}
	}
}

// Runs the observation for as long as its relay lives, and holds the caller
// no longer than wait. A hook's process exits and a handshake is answered
// well before a session's lease, card and offer reach the network, so neither
// caller's end may cut the registration short.
func (self *attachedObservation) start(ctx context.Context, wait time.Duration) {
	go self.run(self.queue.ctx)
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	select {
	case <-self.done:
	case <-ctx.Done():
	}
}

// A delayed reply from a closed or recycled process cannot publish a
// replacement session. Host admission rechecks the enrolled claim.
func (self *attachedObservation) run(ctx context.Context) {
	defer close(self.done)
	if self.ingest == nil || self.ingest.AttachedObserveTimeout <= 0 {
		self.abort()
		return
	}
	ctx, cancel := context.WithTimeout(ctx, self.ingest.AttachedObserveTimeout)
	defer cancel()
	stopRelay := context.AfterFunc(self.queue.ctx, cancel)
	defer stopRelay()
	stop := context.AfterFunc(ctx, self.abort)
	defer func() {
		// Join any in-progress withdrawal before releasing the successor.
		if !stop() || ctx.Err() != nil {
			self.abort()
		}
	}()
	if self.prior != nil {
		select {
		case <-self.prior:
		case <-self.queue.ctx.Done():
			return
		case <-ctx.Done():
			return
		}
	}
	if ctx.Err() != nil || self.queue.ctx.Err() != nil {
		return
	}
	// The adapters read what another program wrote, and no caller is left
	// to take their panic. One that panics observed nothing: its end is the
	// bound's, which withdraws the session before a successor runs.
	connect.HandleError(func() {
		self.report(ctx)
	}, cancel)
}

// Completes the hook through its adapter and gives it to the host.
func (self *attachedObservation) report(ctx context.Context) {
	relay, hook := self.relay, self.hook
	if relay.Current == nil || !relay.Current() {
		return
	}
	if !hook.End && hook.RecordStart != nil && hook.NetworkId == relay.NetworkId && hook.Process == relay.Process &&
		hook.Binary == relay.Binary && (hook.Version == "" || hook.Version == relay.Version) && ctx.Err() == nil {
		switch relay.Binary {
		case "codex":
			if (hook.Start || hook.FirstCapture) && self.commands != nil {
				self.commands.bindCodex(ctx, relay, hook)
			}
		case "claude", "grok":
			self.bindModels(ctx)
		}
		if starter := self.commands.starter(ctx, &self.bindings.own, relay, hook); starter != nil {
			hook.Starter = starter
		}
	}
	if ctx.Err() == nil && self.queue.ctx.Err() == nil && relay.Current() {
		self.host.Observe(ctx, relay, hook)
	}
}

// Grok reports a first capture on every complete event. An already
// armed monitor takes precedence over a new hook-only registration.
func (self *attachedObservation) bindModels(ctx context.Context) {
	hook, relay := self.hook, self.relay
	hook.Models = []sidecar.AttachedHarnessModel{}
	hook.ModelsCurrent = nil
	hook.RestoreModel = false
	hook.Effort = "current"
	if self.commands == nil {
		return
	}
	path := "hook"
	if hook.Start {
		if relay.Binary == "claude" && relay.Channel != nil {
			path = "channel"
		}
	} else if current, err := self.host.Route(ctx, relay, hook.Session); err == nil {
		path = current.Path
	} else if !hook.FirstCapture {
		return
	}
	hook.ModelPath = path
	self.commands.bindSubagentModels(ctx, relay, hook, path)
}
