//go:build !js && !ios && !android && !sdk_mobile_bind

// What an attached session starts with (DESIGN-COMPUTE §36.14's attached): the open threads of the folder its
// SessionStart reports, those dropped lately and the repository's open pull requests, as context its harness adds to
// the session. `ur hook` waits for it up to Ingest.HookContextTimeout. A vault or a host that does not answer in time
// gives none, and threads_list reads the threads later.

package mcp

import (
	"context"

	"github.com/urnetwork/sidecar"
)

// Whether event starts a session of a harness that takes context from the hook: Claude Code, and Codex in the same
// shape.
func HookTakesContext(event *HookEvent) bool {
	return event != nil && event.Kind == HookEventSessionStart && event.HarnessEvent == "SessionStart" && !event.Unknown && !event.Drifted &&
		event.SessionId != "" && (event.Harness == claudeHookHarness || event.Harness == codexHookHarness)
}

// The context of the session event starts, nil for none. The folder is the one the capture recorded, never the
// caller's word. The session's runs are tainted, and private where a connection of the person's was read, before the
// text leaves, so a run that could not be marked gets none.
func (self *McpServer) contextAtHook(ctx context.Context, network McpNetwork, networkId sidecar.Id, event *HookEvent) *HookTaskReply {
	target := event.attached
	if !HookTakesContext(event) || target == nil || target.taint == nil || target.private == nil {
		return nil
	}
	host, ok := network.(ingestThreadHost)
	if !ok {
		return nil
	}
	source, ok := target.ingest.threadSource(networkId, target.run.runId)
	if !ok {
		return nil
	}
	harness, err := host.Harness()
	if err != nil || harness == nil {
		return nil
	}
	opening, err := harness.SessionThreadOpening(ctx, source, self.settings.Ingest.HookContextByteCount)
	if err != nil || opening.Context == "" {
		return nil
	}
	err = target.taint(ctx)
	if err == nil && opening.Private {
		err = target.private(ctx)
	}
	if err != nil {
		self.log.Warningf("[mcp]a session started without its open threads: %s", err)
		return nil
	}
	return &HookTaskReply{Version: 1, Session: event.SessionId, Kind: "context", Text: opening.Context}
}
