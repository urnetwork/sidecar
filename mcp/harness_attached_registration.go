//go:build !js && !ios && !android && !sdk_mobile_bind

// Join the local adapters to a verified relay. Only the daemon can
// select a delivery path or consult a process's model catalogue.

package mcp

import (
	"context"

	"github.com/urnetwork/sidecar"
)

// Serialize events for each relay, including a start that arrived before
// its handshake. No server or host lock spans an adapter lookup.
type attachedObservation struct {
	commands *attachedSessionCommands
	host     *sidecar.AttachedHarnessHost
	relay    *sidecar.AttachedHarnessRelay
	hook     *sidecar.AttachedHarnessHook
	prior    <-chan struct{}
	done     chan struct{}
}

// Called under the bindings lock. A new handshake has its own sequence.
func (self *mcpAttachedBindings) observe(host *sidecar.AttachedHarnessHost, relay *sidecar.AttachedHarnessRelay, hook *sidecar.AttachedHarnessHook) *attachedObservation {
	if self.observations == nil {
		self.observations = map[*sidecar.AttachedHarnessRelay]chan struct{}{}
	}
	next := &attachedObservation{commands: self.commands, host: host, relay: relay, hook: hook, prior: self.observations[relay], done: make(chan struct{})}
	self.observations[relay] = next.done
	return next
}

// A delayed reply from a closed or recycled process cannot publish a
// replacement session. Host admission rechecks the enrolled claim.
func (self *attachedObservation) run(ctx context.Context) {
	defer close(self.done)
	if self.prior != nil {
		<-self.prior
	}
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
	}
	if relay.Current() {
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
