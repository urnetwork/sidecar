//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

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
	if path != "channel" || relay.Channel == nil {
		self.Next(ctx, relay, session, path, false)
		return
	}
	route, err := self.Route(ctx, relay, session)
	if err != nil || route.Path != path || route.Active != (AgentThreadId{}) {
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
