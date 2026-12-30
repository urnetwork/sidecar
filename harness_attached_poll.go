//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// Poll for attached tasks while the host still owns the session.
package sidecar

import (
	"context"
)

// The MCP server can advertise the preview only for an explicitly
// eligible client. Every task still verifies the signed active offer.
func AttachedDeliveryEnabled(binary, version, path string) bool {
	release, err := parseAttachedPaths(attachedRelease)
	return err == nil && release.enabled(binary, version, path)
}

// A channel may take an idle task without a hook. A failed submission is
// ambiguous, so seal a terminal result and never reuse this request on
// the next-ranked path. The other adapters pick up on their own events.
func (self *AttachedHarnessHost) pollDelivery(ctx context.Context, candidate *attachedHostSession) {
	relay := candidate.relay
	session := candidate.session.Session
	path := candidate.session.Path
	if candidate.codex != nil && relay.Binary == "codex" && (path == "app-server" || path == "queue") {
		self.pollCodex(ctx, candidate)
		return
	}
	if path != "channel" || relay.Channel == nil {
		self.Next(ctx, relay, session, path, false)
		return
	}
	route, err := self.Route(ctx, relay, session)
	if err != nil || route.Path != path {
		return
	}
	if route.Active != (AgentThreadId{}) {
		// what arrives behind the running task still queues, or starts beside it
		self.Next(ctx, relay, session, path, false)
		return
	}
	task, err := self.Next(ctx, relay, session, path, true)
	if err != nil || task == nil {
		return
	}
	if relay.Channel(task.Text) != nil {
		self.Complete(ctx, relay, session, path, task.Thread, "", "delivery_unknown", "")
	}
}

// Return exact release evidence for a trusted process adapter. Inheriting
// a stable fallback never authorizes a new model source or executable.
func AttachedDeliveryPin(binary, version, path string) (string, bool) {
	manifest, err := parseAttachedPaths(attachedRelease)
	if err != nil || !manifest.enabled(binary, version, path) {
		return "", false
	}
	for _, row := range manifest.Paths {
		if row.Binary == binary && row.Version == version && row.Path == path && row.State == "pass" {
			return row.Commit, true
		}
	}
	return "", false
}
