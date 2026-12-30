//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// QD-1613. A local app-server session can be used only when the pinned
// release has passed live conformance and this exact thread belongs to
// its shared daemon. The adapter takes an established transport. It
// never opens a guessed socket or looks up a command by name.

package sidecar

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"strings"
)

// The transport belongs to the session's verified process. Its thread
// check excludes private profiles and sessions outside the shared daemon.
type AttachedCodexTransport interface {
	Hosted(context.Context, ProcessIdentity, string) bool
	Exchange(context.Context, []byte) ([]byte, error)
}

// All operations for one thread run serially in its local event loop.
type AttachedCodexThread struct {
	registration Id
	host         *AttachedHarnessHost
	relay        *AttachedHarnessRelay
	link         AttachedCodexTransport
	session      string
	model        string
	effort       string
	request      uint64
	task         AgentThreadId
	turn         string
	last         string
	limit        string
	canRestore   bool
	requests     map[uint64]bool
	maxByteCount int
}

// Refuse a peer that does not currently host this specific open thread.
func (self *AttachedHarnessHost) CodexThread(ctx context.Context, relay *AttachedHarnessRelay, hook *AttachedHarnessHook, link AttachedCodexTransport) (*AttachedCodexThread, error) {
	if relay == nil || hook == nil || relay.Binary != "codex" || hook.Binary != relay.Binary || hook.NetworkId != relay.NetworkId || hook.Process != relay.Process || hook.Session == "" || !relay.Process.Known() || relay.Process.StartMillis <= 0 || link == nil || !link.Hosted(ctx, relay.Process, hook.Session) {
		return nil, errAttachedSession
	}
	vault, err := self.vault()
	if err != nil || self.eligible(ctx, vault, relay) != nil || !vault.paths.enabled("codex", relay.Version, "app-server") {
		return nil, errAttachedSession
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	row := self.sessions[hook.Session]
	if row == nil || row.relay != relay || row.session.Path != "app-server" || !self.holdsSession(ctx, vault, row) {
		return nil, errAttachedSession
	}
	return &AttachedCodexThread{host: self, registration: row.registration, relay: relay, session: hook.Session, model: hook.Model, effort: hook.Effort, link: link, maxByteCount: vault.agents.settings.Attached.OfferMaxByteCount}, nil
}

// A thread id and process can survive a second registration. Bind the
// adapter to the original lease before and after transport calls.
func (self *AttachedCodexThread) current(ctx context.Context) bool {
	if ctx.Err() != nil || !self.link.Hosted(ctx, self.relay.Process, self.session) {
		return false
	}
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	vault, err := self.host.vault()
	row := self.host.sessions[self.session]
	return err == nil && row != nil && row.registration == self.registration &&
		row.relay == self.relay && row.session.Path == "app-server" && self.host.holdsSession(ctx, vault, row)
}

// Require one complete bounded reply to this request. Reject duplicate
// fields, unknown revisions and responses from unrelated requests.
func (self *AttachedCodexThread) exchange(ctx context.Context, method string, params any, result any) error {
	if !self.current(ctx) {
		return errAttachedSession
	}
	self.request += 1
	frame, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": self.request, "method": method, "params": params})
	if err != nil {
		return err
	}
	response, err := self.link.Exchange(ctx, frame)
	if err != nil {
		return err
	}
	var reply struct {
		Protocol string          `json:"jsonrpc"`
		Id       uint64          `json:"id"`
		Result   json.RawMessage `json:"result"`
	}
	strict := jsonv2.RejectUnknownMembers(true)
	if len(response) > self.maxByteCount || jsonv2.Unmarshal(response, &reply, strict) != nil || reply.Protocol != "2.0" || reply.Id != self.request ||
		len(reply.Result) == 0 || string(reply.Result) == "null" || jsonv2.Unmarshal(reply.Result, result, strict) != nil || !self.current(ctx) {
		return errAttachedSession
	}
	return nil
}

// Only an endpoint that can restore the original settings may offer
// alternate models. A refusal leaves the session's own model alone.
func (self *AttachedCodexThread) Models(ctx context.Context, canRestore bool) ([]AttachedHarnessModel, error) {
	self.canRestore = false
	if !canRestore || self.model == "" || self.effort == "" || self.turn != "" {
		return nil, nil
	}
	var reply struct {
		Data []struct {
			Id      string `json:"id"`
			Name    string `json:"displayName"`
			Efforts []struct {
				Effort string `json:"reasoningEffort"`
			} `json:"supportedReasoningEfforts"`
		} `json:"data"`
	}
	if err := self.exchange(ctx, "model/list", struct{}{}, &reply); err != nil {
		if errors.Is(err, ErrAttachedCodexCurrentModel) && self.current(ctx) {
			return nil, nil
		}
		return nil, err
	}
	rows := []AttachedHarnessModel{}
	for _, model := range reply.Data {
		item := AttachedHarnessModel{Id: model.Id, Name: model.Name}
		for _, effort := range model.Efforts {
			item.Efforts = append(item.Efforts, effort.Effort)
		}
		if !attachedModelToken(item.Id) || len(attachedEfforts(item.Efforts, []string{"low", "medium", "high", "xhigh", "max", "ultra"})) == 0 || slices.ContainsFunc(rows, func(row AttachedHarnessModel) bool { return row.Id == item.Id }) {
			return nil, errAttachedSession
		}
		rows = append(rows, item)
	}
	self.canRestore = len(rows) > 0
	return rows, nil
}

// A selected request can be consumed once. Any ambiguous delivery
// closes this attempt instead of also handing the task to a fallback.
func (self *AttachedCodexThread) Start(ctx context.Context) error {
	if self.task != (AgentThreadId{}) || !self.current(ctx) {
		return errAttachedSession
	}
	route, err := self.host.Route(ctx, self.relay, self.session)
	if err != nil || route.Path != "app-server" || route.Active != (AgentThreadId{}) {
		return errAttachedSession
	}
	task, err := self.host.nextRegistered(ctx, self.relay, self.session, "app-server", self.registration)
	if err != nil || task == nil {
		return err
	}
	self.task = task.Thread
	self.requests = map[uint64]bool{}
	input := []map[string]string{{"type": "text", "text": task.Text}}
	params := map[string]any{"threadId": self.session, "input": input}
	if self.canRestore {
		params["model"] = strings.TrimPrefix(task.Model, "harness/codex/")
		params["effort"] = task.Effort
	} else if task.Model != "harness/codex/"+self.model || task.Effort != "current" && task.Effort != self.effort {
		return self.failStart(ctx, errAttachedStale)
	}
	var started struct {
		Turn struct {
			Id string `json:"id"`
		} `json:"turn"`
	}
	if err := self.exchange(ctx, "turn/start", params, &started); err != nil {
		return self.failStart(ctx, err)
	}
	if started.Turn.Id == "" {
		return self.failStart(ctx, errAttachedSession)
	}
	self.turn = started.Turn.Id
	return nil
}

// Only controls signed by this task's original sender can reach its turn.
func (self *AttachedCodexThread) Control(ctx context.Context) error {
	if self.turn == "" || !self.current(ctx) {
		return errAttachedSession
	}
	action, err := self.host.Control(ctx, self.relay, self.session, "app-server", false)
	if err != nil || action == nil {
		return err
	}
	if action.Thread != self.task {
		return errAttachedStale
	}
	switch action.Op {
	case "steer":
		return self.exchange(ctx, "turn/steer", map[string]any{"threadId": self.session, "expectedTurnId": self.turn, "input": []map[string]string{{"type": "text", "text": action.Text}}}, &struct{}{})
	case "stop":
		return self.exchange(ctx, "turn/interrupt", map[string]string{"threadId": self.session, "turnId": self.turn}, &struct{}{})
	}
	return errAttachedSession
}

// Continue using the touched thread only. Never forward output from a
// tool as the assistant's message. Restore the previous pair before the
// task can make the device queue available again.
func (self *AttachedCodexThread) Changed(ctx context.Context, thread, turn, method, value string) error {
	if self.turn == "" || thread != self.session || turn != self.turn || !self.current(ctx) {
		return errAttachedSession
	}
	switch method {
	case "item/agentMessage/delta":
		if len(value) > self.maxByteCount-len(self.last) {
			return errAttachedSession
		}
		self.last += value
		return nil
	case "usageLimitExceeded":
		self.limit = method
		return nil
	case "thread/status/changed":
		if value != "idle" && value != "interrupted" {
			return errAttachedSession
		}
	default:
		return errAttachedSession
	}
	reason := "done"
	if value == "interrupted" {
		reason = "stopped"
	}
	var reset error
	if self.canRestore {
		reset = self.exchange(ctx, "thread/settings/update", map[string]string{"threadId": thread, "model": self.model, "effort": self.effort}, &struct{}{})
	}
	err := self.host.Complete(ctx, self.relay, thread, "app-server", self.task, self.last, reason, self.limit)
	if reset == nil && err == nil {
		self.task, self.turn, self.last, self.limit = AgentThreadId{}, "", "", ""
	}
	return errors.Join(reset, err)
}

// Read past the turn of a run that a model policy ended, one event a pass. Its
// words answer nobody, and its prompts stay at the terminal. Once it is over,
// restore the person's own settings before the next task. True once restored.
func (self *AttachedCodexThread) leave(ctx context.Context, peer AttachedCodexPeer) (bool, error) {
	event, err := peer.Poll(ctx)
	if err != nil || event != nil {
		return false, err
	}
	settings, err := peer.Settings(ctx)
	if err != nil || settings.Session != self.session {
		return false, errors.Join(errAttachedSession, err)
	}
	if !settings.Idle {
		return false, nil
	}
	if self.canRestore {
		if err := self.exchange(ctx, "thread/settings/update", map[string]string{"threadId": self.session, "model": self.model, "effort": self.effort}, &struct{}{}); err != nil {
			return false, err
		}
	}
	self.task, self.turn, self.last, self.limit = AgentThreadId{}, "", "", ""
	return true, nil
}

// Keep a failed or ambiguous start closed. Do not submit a second task
// until the session is rebound and the documented state is known again.
func (self *AttachedCodexThread) failStart(ctx context.Context, cause error) error {
	closed := self.host.Complete(ctx, self.relay, self.session, "app-server", self.task, "", "delivery_unknown", "")
	return errors.Join(cause, closed)
}

// The app-server also accepts the person's local answer. Its request
// remains open at the terminal unless the server atomically accepts
// this one answer first. No client calls back with a proposed approval.
type AttachedCodexApproval interface {
	Pending(context.Context, uint64, string, string) bool
	Resolve(context.Context, uint64, string, string, string) bool
}

// Bind a supported vendor prompt to this turn. A terminal answer wins
// if it is already present when the sending device replies. Only local
// command and file prompts are relayed. Outward calls keep their gates.
func (self *AttachedCodexThread) Approval(ctx context.Context, peer AttachedCodexApproval, id uint64, thread, turn, method, display string) error {
	if peer == nil || id == 0 || self.turn == "" || thread != self.session || turn != self.turn || self.requests[id] ||
		!self.current(ctx) || !peer.Pending(ctx, id, thread, turn) {
		return errAttachedSession
	}
	var tool string
	switch method {
	case "item/commandExecution/requestApproval":
		tool = "command"
	case "item/fileChange/requestApproval":
		tool = "file"
	default:
		return errAttachedSession
	}
	self.requests[id] = true
	answer, err := self.host.PermissionFor(ctx, self.relay, thread, "app-server", self.task, tool, display, true)
	if err != nil {
		return err
	}
	if answer != "allow" && answer != "deny" || !self.current(ctx) || !peer.Resolve(ctx, id, thread, turn, answer) {
		return errAttachedStale
	}
	return nil
}
