//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// QD-2141. Old hook acknowledgements never consume a task. The wait
// request and ordinary event are disjoint and carry no authority.
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"

	"github.com/urnetwork/sidecar"
)

// Explicit client opt-in. Only a waiter can narrow an existing binding
// to a session. An event uses the session observed by ingest.
type HookTaskRequest struct {
	Version uint32 `json:"version"`
	Sidecar bool   `json:"sidecar,omitempty"`
	Wait    bool   `json:"wait,omitempty"`
	// Whether a task waits for Session, whose turn has ended: asked before
	// its event, which then waits for the task or does not.
	Ask     bool   `json:"ask,omitempty"`
	Session string `json:"session,omitempty"`
}

// The typed local reply remains separate from ordinary file notices.
// The terminal adapter, never the sender, constructs the hook output.
type HookTaskReply struct {
	Version  uint32 `json:"version"`
	Session  string `json:"session"`
	Kind     string `json:"kind"`
	Text     string `json:"text,omitempty"`
	Decision string `json:"decision,omitempty"`
}

var errHookTaskUnavailable = errors.New("no current verified session of a connected harness")

// Refuse incompatible or cross-form requests before touching a queue.
func (self *HookEventParams) validTask() bool {
	request := self.Attached
	if request == nil {
		return true
	}
	if request.Ask {
		return request.Version == 1 && !request.Wait && !request.Sidecar && !self.Oversize && self.ByteCount == 0 && len(self.Payload) == 0 &&
			request.Session != "" && !strings.ContainsAny(request.Session, "/\r\n\x00")
	}
	if request.Sidecar {
		return request.Version == 2 && !request.Wait && !self.Oversize && self.ByteCount == 0 && len(self.Payload) == 0 && !strings.ContainsAny(request.Session, "/\r\n\x00")
	}
	if request.Version != 1 || self.Oversize {
		return false
	}
	if request.Wait {
		return self.ByteCount == 0 && len(self.Payload) == 0 && !strings.ContainsAny(request.Session, "/\r\n\x00")
	}
	return request.Session == "" && len(self.Payload) > 0 && self.ByteCount > 0
}

// Bind both modes to the same independently verified real process and
// network. The caller's own claimed pid is never used.
func (self *McpServer) taskPeer(hello *sidecar.DaemonHello, network sidecar.Id) (*sidecar.AttachedHarnessHost, *sidecar.AttachedHarnessRelay, error) {
	if hello == nil {
		return nil, nil, errHookTaskUnavailable
	}
	return self.taskPeerOf(hello, network, self.binder.callerProcessOf(hello))
}

// taskPeer for a caller whose place was read as its event came. `ur hook` leaves
// after HookExitTimeout, and its place cannot be read once it has. A hook of
// another version, as between `ur update` and the daemon's restart, is handed
// nothing: it may read an answer of ours as something else.
func (self *McpServer) taskPeerOf(hello *sidecar.DaemonHello, network sidecar.Id, caller mcpCallerProcess) (*sidecar.AttachedHarnessHost, *sidecar.AttachedHarnessRelay, error) {
	if hello == nil || hello.Version != self.settings.Version {
		return nil, nil, errHookTaskUnavailable
	}
	return self.toldTaskPeerOf(hello, network, caller)
}

// taskPeerOf for what an event alone tells of a session's task, which hands the
// hook nothing, so its version does not matter. Otherwise the asking device
// would wait on a task that is over until the daemon restarts.
func (self *McpServer) toldTaskPeerOf(hello *sidecar.DaemonHello, network sidecar.Id, caller mcpCallerProcess) (*sidecar.AttachedHarnessHost, *sidecar.AttachedHarnessRelay, error) {
	if hello == nil || hello.Mode != sidecar.DaemonModeHook || hello.PeerPid <= 0 {
		return nil, nil, errHookTaskUnavailable
	}
	id, err := self.daemon.ResolveNetwork(hello, "")
	if err != nil || id != network {
		return nil, nil, errHookTaskUnavailable
	}
	if !caller.harness.Known() || caller.harness.StartMillis <= 0 {
		return nil, nil, errHookTaskUnavailable
	}
	info, err := self.processes.Process(caller.harness.Pid)
	if err != nil || info == nil || info.Identity != caller.harness || strings.TrimSuffix(strings.ToLower(filepath.Base(info.Name)), ".exe") != hello.Harness {
		return nil, nil, errHookTaskUnavailable
	}
	bindings := &self.attached
	bindings.stateLock.Lock()
	defer bindings.stateLock.Unlock()
	var found *sidecar.AttachedHarnessRelay
	for _, relay := range bindings.relays {
		if relay.Process != caller.harness || relay.Binary != hello.Harness || relay.NetworkId != network {
			continue
		}
		if found != nil {
			return nil, nil, errHookTaskUnavailable
		}
		found = relay
	}
	host := bindings.hosts[network]
	if found == nil || host == nil {
		return nil, nil, errHookTaskUnavailable
	}
	return host, found, nil
}

// A single bounded poll on an authenticated watcher. The client must
// renew it and the same process and relay must still be present.
func (self *McpServer) waitTask(ctx context.Context, call *sidecar.DaemonCall, request *HookTaskRequest) (reply *HookTaskReply, resultErr error) {
	host, relay, err := self.taskPeer(call.Hello, call.NetworkId)
	if err != nil {
		return nil, err
	}
	settings := self.settings.Skill
	if settings == nil {
		settings = sidecar.DefaultSkillSettings()
	}
	if settings.Attached.WatchTimeout <= 0 || settings.WatchPassMinInterval <= 0 {
		return nil, errHookTaskUnavailable
	}
	connection, err := self.attached.claimWatch(call.SessionDone, relay, request)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-call.SessionDone:
			cancel()
		case <-ctx.Done():
		}
	}()
	var watch *sidecar.AttachedHarnessWatch
	defer func() { self.attached.finishWatch(connection, watch, reply) }()
	if connection.watch != nil {
		watch, err = connection.watch.Renew(ctx)
	} else if request.Sidecar {
		app, bindErr := self.attached.appOwner(ctx, relay)
		if bindErr != nil {
			return nil, errHookTaskUnavailable
		}
		watch, err = host.BeginAppWatch(ctx, relay, "", app)
	} else {
		watch, err = host.BeginWatch(ctx, relay, request.Session)
	}
	if err != nil {
		return nil, errHookTaskUnavailable
	}
	defer watch.Close(context.WithoutCancel(ctx))
	if connection.watch != nil && !watch.SameRegistration(connection.watch) {
		return nil, errHookTaskUnavailable
	}
	deadline := self.clock.Now().Add(settings.Attached.WatchTimeout)
	session := request.Session
	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		select {
		case <-call.SessionDone:
			return nil, context.Canceled
		default:
		}
		current, binding, err := self.taskPeer(call.Hello, call.NetworkId)
		if err != nil || current != host || binding != relay {
			return nil, errHookTaskUnavailable
		}
		route, err := host.Route(ctx, relay, session)
		if err != nil || !watch.Current(route) {
			return nil, errHookTaskUnavailable
		}
		session = route.Session
		switch route.Path {
		case "sidecar":
			if !request.Sidecar {
				return nil, errHookTaskUnavailable
			}
			limit := deadline.Sub(self.clock.Now())
			if limit <= 0 {
				return &HookTaskReply{Version: 2, Session: session, Kind: "timeout"}, nil
			}
			attempt, stop := context.WithTimeout(ctx, limit)
			submitted, err := watch.Submit(attempt)
			stop()
			if err != nil {
				return nil, errHookTaskUnavailable
			}
			if submitted {
				return &HookTaskReply{Version: 2, Session: session, Kind: "submitted"}, nil
			}
		case "monitor", "pull", "mod":
			task, err := watch.Next(ctx)
			if err != nil {
				return nil, errHookTaskUnavailable
			}
			if task != nil {
				return &HookTaskReply{Version: 1, Session: session, Kind: "task", Text: task.Text}, nil
			}
		case "notification":
			if route.Waiting && watch.Wake() {
				return &HookTaskReply{Version: 1, Session: session, Kind: "wake"}, nil
			}
		default:
			return nil, errHookTaskUnavailable
		}
		wait := min(deadline.Sub(self.clock.Now()), settings.WatchPassMinInterval)
		if wait <= 0 {
			return &HookTaskReply{Version: request.Version, Session: session, Kind: "timeout"}, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-call.SessionDone:
			return nil, context.Canceled
		case <-self.clock.After(wait):
		}
	}
}

// What `ur hook` asks at the end of a session's turn: "waiting" where this
// daemon already has a task for the caller's session, else nil. It reads
// memory alone, since the turn waits for the answer.
func (self *McpServer) taskWaiting(call *sidecar.DaemonCall, session string) *HookTaskReply {
	_, relay, err := self.taskPeer(call.Hello, call.NetworkId)
	if err != nil || !relay.HasTask(self.attached.taskQueue(), session) {
		return nil
	}
	return &HookTaskReply{Version: 1, Session: session, Kind: "waiting"}
}

// The task that runs in the caller's session, zero for none, from memory alone.
func (self *McpServer) runningTask(hello *sidecar.DaemonHello, network sidecar.Id, caller mcpCallerProcess, session string) sidecar.AgentThreadId {
	_, relay, err := self.toldTaskPeerOf(hello, network, caller)
	if err != nil {
		return sidecar.AgentThreadId{}
	}
	return relay.RunningTask(self.attached.taskQueue(), session)
}

// The device's queue of tasks, nil before its first attached session.
func (self *mcpAttachedBindings) taskQueue() *sidecar.HarnessSessionQueue {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.queue
}

// A turn ended whose hook asks for no task, as where this daemon did not say in
// time that it has one. The task that ran in the turn ends with it all the
// same: its result needs no hook, and the session would never take another.
func (self *McpServer) endedAtHook(ctx context.Context, hello *sidecar.DaemonHello, network sidecar.Id, caller mcpCallerProcess, event *HookEvent, task sidecar.AgentThreadId) {
	if event.attached == nil && !event.locked {
		return
	}
	host, relay, err := self.toldTaskPeerOf(hello, network, caller)
	if err == nil && event.attached == nil {
		// what the turn answered was not captured, and the run would hold the session's place for good
		host.EndUncaptured(ctx, relay, event.SessionId, task)
		return
	}
	if err == nil {
		ctx, cancel := self.toldAfterHook(ctx)
		defer cancel()
		err = self.endTurn(ctx, host, relay, event, task)
	}
	if err != nil {
		self.log.Warningf("[mcp]a task that ended with its session's turn was not answered: %s", err)
	}
}

// Ends task with the turn event ended, which a plan's error may have cut short.
func (self *McpServer) endTurn(ctx context.Context, host *sidecar.AttachedHarnessHost, relay *sidecar.AttachedHarnessRelay, event *HookEvent, task sidecar.AgentThreadId) error {
	reason, limit := "done", ""
	if event.StopError != "" {
		reason, limit = hookTurnFailure(event.StopError)
	}
	return host.EndTurn(ctx, relay, event.SessionId, task, event.attached.finalAnswer(), reason, limit)
}

// End-of-turn delivery does not append a task to a user's prompt. The
// returned final answer comes only from the captured assistant text.
func (self *McpServer) taskAtHook(ctx context.Context, hello *sidecar.DaemonHello, network sidecar.Id, caller mcpCallerProcess, event *HookEvent, payload []byte) *HookTaskReply {
	if event == nil || event.attached == nil || event.Unknown || event.Drifted || event.SessionId == "" || HookAnswerFor(event) != nil {
		return nil
	}
	ctx, cancel := self.taskHookContext(ctx, event)
	defer cancel()
	peerOf := self.taskPeerOf
	if hookTaskUnanswered(event) {
		peerOf = self.toldTaskPeerOf
	}
	host, relay, err := peerOf(hello, network, caller)
	if err != nil {
		return nil
	}
	route, err := host.Route(ctx, relay, event.SessionId)
	if err != nil {
		// no task goes to a session that can't be read now, as while the store is
		// away, and the turn that ended there still ends its own
		task := relay.RunningTask(self.attached.taskQueue(), event.SessionId)
		if task != (sidecar.AgentThreadId{}) && (event.StopError != "" || HookTakesTask(event)) {
			if err := self.endTurn(ctx, host, relay, event, task); err != nil {
				self.log.Warningf("[mcp]a task that ended with its session's turn was not answered: %s", err)
			}
		}
		return nil
	}
	reply := &HookTaskReply{Session: route.Session, Version: 1}
	active := route.Active != (sidecar.AgentThreadId{})
	if active && event.Kind == HookEventPermissionRequest && event.Harness == "claude" && event.ToolServer != urMcpServerName {
		// Send only this actual request, never permission suggestions,
		// credentials from the environment or a second operation.
		tool, input := hookPermissionPrompt(payload)
		if tool == "" || input == "" {
			return nil
		}
		answer, err := host.PermissionFor(ctx, relay, route.Session, route.Path, route.Active, tool, tool+"\n"+input, true)
		if err != nil || answer != "allow" && answer != "deny" {
			return nil
		}
		reply.Kind, reply.Decision = "permission", answer
		return reply
	}
	if active && route.Path != "app-server" && event.Kind == HookEventPermissionRequest && event.ToolServer != urMcpServerName {
		// This harness takes no answer from ur, so the prompt waits at the
		// session and the asking device is told where.
		tool, input := hookPermissionPrompt(payload)
		if tool != "" {
			if _, err := host.PermissionFor(ctx, relay, route.Session, route.Path, route.Active, tool, tool+"\n"+input, false); err != nil {
				self.log.Warningf("[mcp]a prompt that waits at its session was not told to the asking device: %s", err)
			}
		}
		return nil
	}
	if active && event.StopError != "" {
		// The turn ended on an error of the plan the session runs on. The
		// harness reads no answer here, so nothing is handed to it.
		result := event.attached.finalAnswer()
		reason, limit := hookTurnFailure(event.StopError)
		if err := host.Complete(ctx, relay, route.Session, route.Path, route.Active, result, reason, limit); err != nil {
			self.log.Warningf("[mcp]the asking device was not told of a task whose turn failed: %s", err)
		}
		return nil
	}
	if event.StopError != "" || route.Path != "hook" && !(active && route.Path != "app-server" && event.Kind == HookEventStop) {
		return nil
	}
	switch event.Kind {
	case HookEventNotification:
		if event.Harness != "copilot" || active || event.HarnessEvent != "notification" {
			return nil
		}
		next, err := host.Notification(ctx, relay, route.Session)
		if err != nil || next == nil {
			return nil
		}
		reply.Kind, reply.Text = "notification", next.Text
		return reply
	case HookEventUserPrompt:
		if !active && route.Waiting {
			reply.Kind = "waiting"
			return reply
		}
	case HookEventStop:
		if event.HarnessEvent == "SubagentStop" {
			return nil
		}
		if active {
			// a control that cannot be read or answered leaves the result as it is
			action, err := host.Control(ctx, relay, route.Session, route.Path, true)
			if err != nil {
				action = nil
			}
			if action != nil && action.Op == "steer" {
				reply.Kind, reply.Text = "task", action.Text
				return reply
			}
			reason := "done"
			if action != nil && action.Op == "stop" {
				reason = "stopped"
			}
			result := event.attached.finalAnswer()
			if err := host.Complete(ctx, relay, route.Session, route.Path, route.Active, result, reason, ""); err != nil {
				return nil
			}
			if reason == "stopped" {
				reply.Kind = "stop"
				return reply
			}
		}
		if route.Path != "hook" {
			return nil
		}
		next, err := host.Next(ctx, relay, route.Session, route.Path, true)
		if err != nil {
			// the hook has nowhere to say it, and the asking device reads only that the task was refused
			self.log.Warningf("[mcp]a waiting task was not handed over at its session's turn end: %s", err)
			return nil
		}
		if next == nil {
			return nil
		}
		reply.Kind, reply.Text = "task", next.Text
		return reply
	}
	return nil
}

// Whether this event ends a session's own turn, when a waiting task may start
// the next one. A subagent's end and a turn that failed take none.
func HookTakesTask(event *HookEvent) bool {
	return event != nil && event.Kind == HookEventStop && event.HarnessEvent != "SubagentStop" && event.StopError == ""
}

// Whether the daemon answered a hook's question that a task waits for its session.
func (self *HookTaskReply) Waits(session string) bool {
	return self != nil && self.Version == 1 && self.Kind == "waiting" && self.Session == session && self.Text == "" && self.Decision == ""
}

// The context an event's task is found and answered under. A harness that reads
// no answer to event leaves `ur hook` nothing to stay for, so finding the task
// goes on after it has left too. Otherwise a slow vault loses the only word
// that the turn ended, and the asking device waits on a run that is over.
func (self *McpServer) taskHookContext(ctx context.Context, event *HookEvent) (context.Context, context.CancelFunc) {
	if hookTaskUnanswered(event) {
		return self.toldAfterHook(ctx)
	}
	return ctx, func() {}
}

// Whether event's harness reads no answer to it, so that taskAtHook only tells
// the asking device of it.
func hookTaskUnanswered(event *HookEvent) bool {
	return event.StopError != "" || event.Kind == HookEventPermissionRequest && event.Harness != "claude"
}

// What the asking device is told of an event the harness takes no answer to
// goes on after `ur hook` has left, within a bound of its own.
func (self *McpServer) toldAfterHook(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), self.settings.Ingest.HookPathTimeout)
}

// A tool call ended in a session: the task that waited at its prompt goes on.
func (self *McpServer) resumedAtHook(ctx context.Context, hello *sidecar.DaemonHello, network sidecar.Id, caller mcpCallerProcess, event *HookEvent) {
	if event.Kind != HookEventPostToolUse || event.Unknown || event.Drifted || event.SessionId == "" {
		return
	}
	host, relay, err := self.toldTaskPeerOf(hello, network, caller)
	if err != nil {
		return
	}
	ctx, cancel := self.toldAfterHook(ctx)
	defer cancel()
	if err := host.Resumed(ctx, relay, event.SessionId); err != nil {
		self.log.Warningf("[mcp]the asking device is still to be told that a task went on from its prompt: %s", err)
	}
}

// How a run ends whose turn failed with the harness's own error word, and the
// limit it reports where the plan's own limit ended it.
func hookTurnFailure(word string) (reason string, limit string) {
	switch word {
	case "rate_limit", "billing_error":
		return "limit", word
	}
	return "failed", ""
}

// The tool and its input as a permission event names them, Copilot CLI's
// spelling beside the others'. The person reads the input to decide, so its
// characters stand as the command has them, and not as JSON for a page escapes
// them.
func hookPermissionPrompt(payload []byte) (tool string, input string) {
	var request struct {
		Tool      string          `json:"tool_name"`
		Input     json.RawMessage `json:"tool_input"`
		ToolName  string          `json:"toolName"`
		ToolInput json.RawMessage `json:"toolArgs"`
	}
	if json.Unmarshal(payload, &request) != nil {
		return "", ""
	}
	if request.Tool == "" {
		request.Tool, request.Input = request.ToolName, request.ToolInput
	}
	var shown bytes.Buffer
	encoder := json.NewEncoder(&shown)
	encoder.SetEscapeHTML(false)
	var value any
	decoder := json.NewDecoder(bytes.NewReader(request.Input))
	decoder.UseNumber()
	if len(request.Input) == 0 || decoder.Decode(&value) != nil || encoder.Encode(value) != nil {
		return request.Tool, ""
	}
	return request.Tool, strings.TrimSuffix(shown.String(), "\n")
}

// Produce only the documented shape for this harness and matching event.
// The reply never takes precedence over an existing refusal or ask.
func (self *HookTaskReply) Answer(event *HookEvent, limit int64) []byte {
	if self == nil || self.Version != 1 || event == nil || event.SessionId == "" || self.Session != event.SessionId ||
		event.Drifted || event.Unknown || HookAnswerFor(event) != nil || int64(len(self.Text)) > limit {
		return nil
	}
	var answer any
	switch self.Kind {
	case "notification":
		if self.Text == "" || self.Decision != "" || event.Harness != "copilot" || event.HarnessEvent != "notification" || event.Kind != HookEventNotification {
			return nil
		}
		answer = map[string]string{"additionalContext": self.Text}
	case "task":
		if self.Text == "" || self.Decision != "" || event.Kind != HookEventStop || event.HarnessEvent == "SubagentStop" {
			return nil
		}
		switch event.Harness {
		case "claude", "codex", "grok", "copilot":
			answer = map[string]any{"decision": "block", "reason": self.Text}
		case "gemini":
			answer = map[string]any{"decision": "deny", "reason": self.Text}
		case "agy":
			answer = map[string]any{"decision": "continue", "reason": self.Text}
		}
	case "context":
		if self.Text == "" || self.Decision != "" || !HookTakesContext(event) {
			return nil
		}
		answer = map[string]any{"hookSpecificOutput": map[string]string{"hookEventName": event.HarnessEvent, "additionalContext": self.Text}}
	case "waiting":
		if event.Kind != HookEventUserPrompt || self.Text != "" || self.Decision != "" {
			return nil
		}
		return []byte("A queued task will start after this turn.")
	case "stop":
		if event.Kind != HookEventStop || self.Text != "" || self.Decision != "" || event.Harness != "claude" && event.Harness != "gemini" {
			return nil
		}
		answer = map[string]bool{"continue": false}
	case "permission":
		if event.Harness != "claude" || event.Kind != HookEventPermissionRequest || event.ToolServer == urMcpServerName ||
			self.Text != "" || self.Decision != "allow" && self.Decision != "deny" {
			return nil
		}
		answer = map[string]any{"hookSpecificOutput": map[string]any{"hookEventName": "PermissionRequest", "decision": map[string]string{"behavior": self.Decision}}}
	}
	if answer == nil {
		return nil
	}
	data, err := json.Marshal(answer)
	if err != nil || int64(len(data)) > limit {
		return nil
	}
	return data
}
