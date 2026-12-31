//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// What an attached session starts with: the text on ur (DESIGN-COMPUTE §60.7a), then §36.14's attached, the open threads
// of the folder its SessionStart reports, those dropped lately and the repository's open pull requests, as context its
// harness adds to the session. `ur hook` waits for it up to Ingest.HookContextTimeout. A vault or a host that does not answer in time
// gives none, and threads_list reads the threads later. Under TEE only or a Team's floor they go, as threads_list's
// answer does, only to a harness whose model calls pass the gateway (§47.6; read_floor.go).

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

// The opening a session of source starts with, read from host's Harness. A test replaces it.
var hookThreadOpening = func(ctx context.Context, host ingestThreadHost, source sidecar.ThreadSource, limit int) (*sidecar.ThreadOpening, error) {
	harness, err := host.Harness()
	if err != nil {
		return nil, err
	}
	if harness == nil {
		return nil, sidecar.ErrHarnessThreadsUnavailable
	}
	return harness.SessionThreadOpening(ctx, source, limit)
}

// What a hook hands caller's session of the network's own, held to the floor as a read is (§47.6), or the floor's refusal.
// recheckReadFloor is asked again before it leaves.
func (self *McpServer) floorAtHook(ctx context.Context, hello *sidecar.DaemonHello, network McpNetwork, networkId sidecar.Id, caller mcpCallerProcess) (*McpResult, error) {
	// a hook's network is the bare Sidecar, which answers no policy: the floor is read on the view the tools have of it
	view, ok := self.daemon.Network(networkId)
	if !ok || mcpSidecarOf(view) != mcpSidecarOf(network) {
		return nil, errMcpFloorUnknown
	}
	floor := newMcpResult(&McpCall{Session: &McpSession{server: self, hello: *hello, caller: caller}, NetworkId: networkId, Network: view})
	if err := floor.UnderReadFloor(ctx, nil); err != nil {
		return nil, err
	}
	return floor, nil
}

// What a session starts with, nil for nothing: the text on ur (sidecar.SkillStandingText), which is the release's own and
// taints nothing, then the open threads. A harness takes Ingest.HookContextByteCount from one hook, so the threads get
// what the text leaves of it. A session that goes on with an earlier one's context has the text from its first start.
func (self *McpServer) startAtHook(ctx context.Context, hello *sidecar.DaemonHello, network McpNetwork, networkId sidecar.Id, caller mcpCallerProcess, event *HookEvent) *HookTaskReply {
	settings := self.settings.Skill
	if settings == nil {
		settings = sidecar.DefaultSkillSettings()
	}
	limit := self.settings.Ingest.HookContextByteCount
	if !settings.StandingText || event.ContextKept {
		return self.contextAtHook(ctx, hello, network, networkId, caller, event, limit)
	}
	const between = "\n\n"
	text := sidecar.SkillStandingText()
	threads := self.contextAtHook(ctx, hello, network, networkId, caller, event, limit-len(text)-len(between))
	if threads == nil {
		return &HookTaskReply{Version: 1, Session: event.SessionId, Kind: "context", Text: text}
	}
	threads.Text = text + between + threads.Text
	return threads
}

// The open threads for the session event starts, in at most limit bytes, nil for none. The folder is the one the capture
// recorded, never the caller's word. The floor is read for caller, the harness process hello's hook runs under, before
// the threads are and again before they leave. The session's runs are tainted, and private where a connection of the
// person's was read, before the text leaves, so a run that could not be marked gets none.
func (self *McpServer) contextAtHook(ctx context.Context, hello *sidecar.DaemonHello, network McpNetwork, networkId sidecar.Id, caller mcpCallerProcess, event *HookEvent, limit int) *HookTaskReply {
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
	floor, err := self.floorAtHook(ctx, hello, network, networkId, caller)
	if err != nil {
		// ur status names the session with the rule, and threads_list answers its agent with it
		return nil
	}
	opening, err := hookThreadOpening(ctx, host, source, limit)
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
	if err := floor.recheckReadFloor(ctx, nil); err != nil {
		return nil
	}
	return &HookTaskReply{Version: 1, Session: event.SessionId, Kind: "context", Text: opening.Context}
}
