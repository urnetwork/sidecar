//go:build !ios_extension && !sidecar_http

// sidecar's events, after Pi's (DESIGN-COMPUTE §7.6): approvals, attestation badges, usage and the cost meter,
// sub-agents, the attach link's status, and ui requests, which carry Pi's extension_ui_request members under
// sidecar's ui_request and ui_response types. Their members are named as Pi names its own, camelCase, since every
// view of the stream reads one convention.
//
// Nothing here carries a disclosure's text: a disclosure request names its id and version alone, and a view renders
// the signed policy's text for them (D-HARN-10, §2.8). An approval relayed from a remote Harness renders from the
// approval log's entry alone, never from the event (HARN-M14-03), and an automatic decision is a note in the run,
// never the person's approval (§27.9).

package sidecar

import (
	"encoding/json"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/urnetwork/sidecar/protocol"
)

// sidecar's event types (§7.6).
const (
	HarnessEventApprovalPending  HarnessEventType = "approval_pending"
	HarnessEventApprovalResolved HarnessEventType = "approval_resolved"
	HarnessEventAttestation      HarnessEventType = "attestation"
	HarnessEventUsage            HarnessEventType = "usage"
	HarnessEventPlanLimit        HarnessEventType = "plan_limit"
	HarnessEventAgentSpawned     HarnessEventType = "agent_spawned"
	HarnessEventAgentExited      HarnessEventType = "agent_exited"
	HarnessEventAttachStatus     HarnessEventType = "attach_status"
	HarnessEventUiRequest        HarnessEventType = "ui_request"
	HarnessEventUiResponse       HarnessEventType = "ui_response"
	HarnessEventWorkUpdate       HarnessEventType = "work_update"
	HarnessEventHosts            HarnessEventType = "hosts"
	HarnessEventJobStart         HarnessEventType = "job_start"
	HarnessEventJobUpdate        HarnessEventType = "job_update"
	HarnessEventJobEnd           HarnessEventType = "job_end"
	HarnessEventLoop             HarnessEventType = "loop"
	HarnessEventSessionLeft      HarnessEventType = "session_left"
	HarnessEventRedaction        HarnessEventType = "redaction"
	// a provider chosen for always that is used this once: the person didn't confirm the change of their settings
	HarnessEventProviderOnce HarnessEventType = "provider_once"
)

// The work update's agent is in the event envelope. A nil Work clears the goal.
type HarnessWorkUpdate struct {
	RunId     Id                 `json:"run"`
	ProgramId *Id                `json:"program,omitempty"`
	Revision  uint64             `json:"revision"`
	Work      *AgentWorkSnapshot `json:"work"`
	// Orders changes to progress for the same report within one subscription.
	ProgressRevision uint64 `json:"progress_revision,omitempty"`
}

// Makes a work event for the run's private views.
func NewHarnessWorkUpdateEvent(update *HarnessWorkUpdate) *HarnessEvent {
	event := newHarnessEventOf(HarnessEventWorkUpdate, "run", update.RunId, "revision", update.Revision, "work", update.Work)
	if update.ProgramId != nil {
		event.SetField("program", update.ProgramId)
	}
	if update.Work != nil && update.ProgressRevision != 0 {
		event.SetField("progress_revision", update.ProgressRevision)
	}
	return event
}

// Reads a work update, including an explicit goal clear.
func (self *HarnessEvent) WorkUpdate() *HarnessWorkUpdate {
	update := &HarnessWorkUpdate{}
	if self.Type != HarnessEventWorkUpdate ||
		!self.Decode("run", &update.RunId) || update.RunId == (Id{}) ||
		!self.Decode("revision", &update.Revision) || update.Revision == 0 ||
		!self.Decode("work", &update.Work) || update.Work != nil && update.Work.Revision != update.Revision {
		return nil
	}
	if self.Field("program") != nil && !self.Decode("program", &update.ProgramId) {
		return nil
	}
	if self.Field("progress_revision") != nil && (update.Work == nil ||
		!self.Decode("progress_revision", &update.ProgressRevision) || update.ProgressRevision == 0) {
		return nil
	}
	return update
}

// Withholds work payloads for an event view without the person's authorization.
// It preserves event sequences and other tool calls in mixed messages.
func (self *HarnessEvent) WithholdWork() *HarnessEvent {
	if self.privateReview() {
		event := self.Clone()
		event.fields = harnessPiObject{}
		event.fields.set("withheld", true)
		return event
	}
	switch self.Type {
	case HarnessEventWait, HarnessEventCallParked, HarnessEventCallResumed, HarnessEventJobStart, HarnessEventJobUpdate, HarnessEventJobEnd:
		event := self.Clone()
		for _, name := range []string{"wait", "parked", "run", "job", "call", "tool", "status", "error", "queuedMs", "elapsedMs", "why", "output", "stopReason", "revision"} {
			event.fields.remove(name)
		}
		event.fields.set("withheld", true)
		return event
	case HarnessEventHosts, HarnessEventDeadline, HarnessEventFirstPass, HarnessEventLaterStep, HarnessEventPlanCut, HarnessEventProviderOnce, HarnessEventHumanInput:
		event := newHarnessEventOf(self.Type, "withheld", true)
		event.Agent = self.Agent
		event.Seq = self.Seq
		return event
	case HarnessEventWorkUpdate:
		event := self.Clone()
		event.fields.remove("work")
		event.fields.remove("progress_revision")
		event.fields.set("withheld", true)
		return event
	case HarnessEventToolExecutionStart, HarnessEventToolExecutionUpdate, HarnessEventToolExecutionEnd:
		if harnessWorkToolName(self.fields.str("toolName")) {
			event := self.Clone()
			for _, name := range []string{"args", "result", "partialResult"} {
				if event.fields.has(name) {
					event.fields.setRaw(name, json.RawMessage(`{}`))
				}
			}
			event.fields.set("withheld", true)
			return event
		}
	case HarnessEventMessageUpdate:
		nested := self.AssistantMessageEvent()
		if nested != nil && (nested.workPayload || nested.ToolCall != nil && harnessWorkToolName(nested.ToolCall.Name)) {
			event := self.Clone()
			nested.Delta = ""
			if nested.ToolCall != nil {
				nested.ToolCall.Arguments = json.RawMessage(`{}`)
			}
			event.fields.set("assistantMessageEvent", nested.object())
			return event
		}
	case HarnessEventMessageStart, HarnessEventMessageEnd, HarnessEventTurnEnd, HarnessEventAgentEnd:
		event := self
		if self.Field("longWaits") != nil {
			event = self.Clone()
			event.fields.remove("longWaits")
		}
		edit := func(name string, value any) {
			if event == self {
				event = self.Clone()
			}
			event.fields.set(name, value)
		}
		if message := self.Message(); message != nil && withholdHarnessWorkMessage(message) {
			edit("message", message)
		}
		for _, name := range []string{"messages", "toolResults"} {
			var messages []*HarnessPiMessage
			if !self.Decode(name, &messages) {
				continue
			}
			changed := false
			for _, message := range messages {
				if message != nil && withholdHarnessWorkMessage(message) {
					changed = true
				}
			}
			if changed {
				edit(name, messages)
			}
		}
		return event
	}
	return self
}

// Leaves only the tool identity and a fixed stub in a restricted view.
func withholdHarnessWorkMessage(message *HarnessPiMessage) bool {
	if message.Role() == HarnessPiRoleToolResult && harnessWorkToolName(message.ToolName()) {
		message.object.set("content", []*HarnessPiBlock{NewHarnessPiTextBlock("Work report withheld.")})
		message.object.remove("details")
		return true
	}
	if message.Role() != HarnessPiRoleAssistant {
		return false
	}
	blocks := message.Blocks()
	changed := false
	for _, block := range blocks {
		if block != nil && block.Type() == HarnessPiBlockToolCall && harnessWorkToolName(block.object.str("name")) {
			block.object.setRaw("arguments", json.RawMessage(`{}`))
			changed = true
		}
	}
	if changed {
		message.object.set("content", blocks)
	}
	return changed
}

// The note an automatic decision shows in its run, never as the person's approval (§27.9).
const HarnessAutomaticDecisionNote = "approved automatically by this device's check"

// What approval_pending shows of a request (DESIGN §16.6): its id, kind, the action's canonical text as the daemon
// built it, and the evidence a decision may carry.
type HarnessApprovalPending struct {
	ApprovalId Id
	// record.proto's name for the kind, lowercased past its prefix.
	Kind string
	// The canonical action's text, as an approver's device renders it (ApprovalRender.Text).
	Text string
	// The same as an app draws it (ApprovalRender.Page); nil where the request did not render.
	Page *ApprovalPage
	// The channels a decision may come by: device, presence, and harness where the run may take it.
	Evidence []string
	// Filed in a tainted run (TS1).
	Tainted bool
	// An act that may already have been done, which this one may repeat; nil for none.
	Earlier *ApprovalEarlierAct
}

// approval_pending.
func NewHarnessApprovalPendingEvent(pending *HarnessApprovalPending) *HarnessEvent {
	evidence := pending.Evidence
	if evidence == nil {
		evidence = []string{}
	}
	event := newHarnessEventOf(HarnessEventApprovalPending, "approvalId", pending.ApprovalId.String(),
		"kind", pending.Kind, "text", pending.Text, "evidence", evidence, "tainted", pending.Tainted)
	if pending.Page != nil {
		event.fields.set("page", pending.Page)
	}
	if pending.Earlier != nil {
		event.fields.set("earlier", pending.Earlier.view())
	}
	return event
}

// An automatic decision's verdict (§27.9): why the device's check let the action go ahead, and its score, each left
// out where SAFE's record of it is not read.
type HarnessAutoVerdict struct {
	Reason string   `json:"reason,omitempty"`
	Score  *float64 `json:"score,omitempty"`
}

// What approval_resolved shows: how the approval stands, the channels its kept decisions came by, and for an
// automatic decision its verdict and the note the run shows.
type HarnessApprovalResolved struct {
	ApprovalId Id
	// ApprovalStatusState's word: approved, denied, cancelled, expired, spent or uncertain; or HarnessApprovalAlreadyDone or
	// HarnessApprovalOutdated.
	State    string
	Channels []string
	// Set where the decision was the device's automatic one alone.
	Auto *HarnessAutoVerdict
	// With HarnessApprovalAlreadyDone: which device did the act, and when.
	Earlier *ApprovalEarlierAct
}

// What a request is that nobody has decided and that its call waits on no more.
const (
	// another device of the person did the act already
	HarnessApprovalAlreadyDone = "already_done"
	// the call went on without it, or waits on another request now
	HarnessApprovalOutdated = "outdated"
)

// approval_resolved. An automatic decision carries auto and the note, never the person's approval.
func NewHarnessApprovalResolvedEvent(resolved *HarnessApprovalResolved) *HarnessEvent {
	channels := resolved.Channels
	if channels == nil {
		channels = []string{}
	}
	event := newHarnessEventOf(HarnessEventApprovalResolved, "approvalId", resolved.ApprovalId.String(),
		"state", resolved.State, "channels", channels)
	if resolved.Auto != nil {
		event.fields.set("auto", resolved.Auto)
		event.fields.set("note", HarnessAutomaticDecisionNote)
	}
	if resolved.Earlier != nil {
		event.fields.set("earlier", resolved.Earlier.view())
	}
	return event
}

// attestation: a remote call's verified result (§5.8), or for a model without a TEE its label alone. The badge's
// disclosure line comes from the signed policy by the provider, never from this event (§7.6).
func NewHarnessAttestationEvent(model string, label ComputeLabel, result *protocol.AttestationResult) *HarnessEvent {
	event := newHarnessEventOf(HarnessEventAttestation, "model", model, "label", string(label))
	if result != nil {
		encoded, err := protojson.Marshal(result)
		if err == nil {
			if compacted, err := harnessPiCompact(encoded); err == nil {
				event.fields.setRaw("result", compacted)
			}
		}
	}
	return event
}

// The event with the pill the call had and who ran it (§59.4). holder is the machine's, by the call's own evidence,
// empty for one that isn't named.
func (self *HarnessEvent) withTier(tier ModelTier, provider string, holder string) *HarnessEvent {
	self.fields.set("tier", string(tier))
	self.fields.set("provider", provider)
	if holder != "" {
		self.fields.set("holder", holder)
	}
	return self
}

// What usage shows (§7.6's cost meter; entry 25 §50.5, §50.13): the call's tokens, all its input with the fresh part,
// the cache's reads and writes by lifetime as the provider reported them, its output and reasoning, and its charge; the
// run's total charge, in nano-USD; and the call's cache miss as the device labeled it.
type HarnessUsage struct {
	Parallel     *HarnessParallelMeter
	Model        string
	InputTokens  uint64
	OutputTokens uint64
	CachedTokens uint64
	// Every lifetime's cache writes, and the longer lifetime's part of them (InferUsage).
	CacheWriteTokens     uint64
	CacheWriteLongTokens uint64
	ReasoningTokens      uint64
	ChargeNanoUsd        uint64
	RunNanoUsd           uint64
	// The call's cache miss, nil where it had none (D-CACHE-23): the latest a run's usage shows.
	CacheMiss *InferCacheMiss
	// What a direct call charged past a budget, or for another model than the one declared (§44.4); nil for neither.
	DirectCharge *InferDirectChargeNote
	// Present after a tool-using turn journals its last result, on the delivery consult, and on the answer that follows
	// parallel attempts.
	TurnMeter *HarnessTurnMeter
}

// usage.
func NewHarnessUsageEvent(usage *HarnessUsage) *HarnessEvent {
	counts := &InferUsage{InputTokens: usage.InputTokens, CachedTokens: usage.CachedTokens, CacheWriteTokens: usage.CacheWriteTokens}
	event := newHarnessEventOf(HarnessEventUsage, "model", usage.Model, "inputTokens", usage.InputTokens,
		"freshInputTokens", counts.FreshInputTokens(), "outputTokens", usage.OutputTokens, "cachedTokens", usage.CachedTokens,
		"cacheWriteTokens", usage.CacheWriteTokens, "cacheWriteLongTokens", usage.CacheWriteLongTokens,
		"reasoningTokens", usage.ReasoningTokens, "chargeNanoUsd", usage.ChargeNanoUsd, "runNanoUsd", usage.RunNanoUsd)
	if usage.CacheMiss != nil {
		event.SetField(harnessCacheMissMember, usage.CacheMiss)
	}
	if usage.DirectCharge != nil {
		event.SetField(harnessDirectChargeMember, usage.DirectCharge)
	}
	if usage.Parallel != nil {
		event.SetField("parallel", usage.Parallel)
	}
	if usage.TurnMeter != nil {
		event.SetField(harnessTurnMeterMember, usage.TurnMeter)
	}
	return event
}

// The usage event's cache miss member.
const harnessCacheMissMember = "cacheMiss"

// The cache miss a usage event carries, or nil for one with none or that does not read.
func (self *HarnessEvent) CacheMiss() *InferCacheMiss {
	if self.Type != HarnessEventUsage {
		return nil
	}
	raw := self.Field(harnessCacheMissMember)
	if raw == nil {
		return nil
	}
	miss := &InferCacheMiss{}
	if json.Unmarshal(raw, miss) != nil || !miss.valid() {
		return nil
	}
	return miss
}

// The usage event's member for a charge past a budget or for another model.
const harnessDirectChargeMember = "directCharge"

// What a usage event says of a direct call's charge past a budget or for another model, nil for an ordinary one.
func (self *HarnessEvent) DirectCharge() *InferDirectChargeNote {
	if self.Type != HarnessEventUsage {
		return nil
	}
	raw := self.Field(harnessDirectChargeMember)
	if raw == nil {
		return nil
	}
	note := &InferDirectChargeNote{}
	if json.Unmarshal(raw, note) != nil || note.Provider == "" || note.OverrunNanoUsd == 0 && note.ServedModel == "" {
		return nil
	}
	return note
}

// The settled snapshot on a usage event, or nil for calls without one.
func (self *HarnessEvent) TurnMeter() *HarnessTurnMeter {
	if self.Type != HarnessEventUsage {
		return nil
	}
	return harnessReadTurnMeter(self.Field(harnessTurnMeterMember))
}

// A child agent as agent_spawned and agent_exited name it (§7.9).
type HarnessAgentLink struct {
	ChildId Id
	Name    string
	Model   string
	// local, or enclave:<name>
	Where string
	RunId Id
}

// agent_spawned, which an app's agent tree nests the child's events under.
func NewHarnessAgentSpawnedEvent(link *HarnessAgentLink) *HarnessEvent {
	return newHarnessEventOf(HarnessEventAgentSpawned, "child", link.ChildId.String(), "name", link.Name,
		"model", link.Model, "where", link.Where, "run", link.RunId.String())
}

// agent_exited, with the child's stop reason.
func NewHarnessAgentExitedEvent(link *HarnessAgentLink, stopReason string) *HarnessEvent {
	return newHarnessEventOf(HarnessEventAgentExited, "child", link.ChildId.String(), "name", link.Name,
		"model", link.Model, "where", link.Where, "run", link.RunId.String(), "stopReason", stopReason)
}

// session_left, an agent's last event where another device has its session now: moved where the session went on there for good, else
// somebody takes it there just now, and it may still be open here again.
func NewHarnessSessionLeftEvent(deviceId Id, moved bool) *HarnessEvent {
	return newHarnessEventOf(HarnessEventSessionLeft, "device", deviceId.String(), "moved", moved)
}

// attach_status's states and modes (§7.10).
const (
	HarnessAttachAttached     = "attached"
	HarnessAttachDetached     = "detached"
	HarnessAttachReconnecting = "reconnecting"

	// One session of the remote Harness.
	HarnessAttachModeSession = "session"
	// The whole remote Harness, its management mode.
	HarnessAttachModeManage = "manage"
)

// attach_status: the link's state, the remote Harness's name and the link's mode.
func NewHarnessAttachStatusEvent(state string, harness string, mode string) *HarnessEvent {
	return newHarnessEventOf(HarnessEventAttachStatus, "state", state, "harness", harness, "mode", mode)
}

// ui_request: Pi's extension_ui_request members under sidecar's type. A disclosure's request carries its id, method,
// disclosure id and version and nothing else (D-HARN-10).
func NewHarnessUiRequestEvent(request *HarnessUiRequest) *HarnessEvent {
	event := NewHarnessEvent(HarnessEventUiRequest)
	event.fields = request.object()
	return event
}

// ui_response: how a request ended, which closes its dialog in every view.
func NewHarnessUiResponseEvent(response *HarnessUiResponse) *HarnessEvent {
	event := NewHarnessEvent(HarnessEventUiResponse)
	event.fields = response.object()
	return event
}

// The request a ui_request event carries, or nil.
func (self *HarnessEvent) UiRequest() *HarnessUiRequest {
	if self.Type != HarnessEventUiRequest {
		return nil
	}
	encoded, err := self.fields.MarshalJSON()
	if err != nil {
		return nil
	}
	request := &HarnessUiRequest{}
	if json.Unmarshal(encoded, request) != nil {
		return nil
	}
	return request
}

// A plan's reset time, 0 where its company names none, when it is asked again, and the choices options, those this device
// can carry out, delivered to every view.
func NewHarnessPlanLimitEvent(limit *PlanLimit, options []string) *HarnessEvent {
	return newHarnessEventOf(HarnessEventPlanLimit, "plan", limit.Plan, "resetAtMs", limit.ResetAtMs, "retryAtMs", limit.RetryAtMs, "wait", limit.Wait, "options", options)
}

// The same for a limit that stopped only the run's mentor, with the choices options: the worker goes on. Once the person
// picked a model in the mentor's place the event comes again, with it as standIn and no choice left.
func newHarnessMentorLimitEvent(limit *PlanLimit, options []string) *HarnessEvent {
	return newHarnessEventOf(HarnessEventPlanLimit, "plan", limit.Plan, "resetAtMs", limit.ResetAtMs, "retryAtMs", limit.RetryAtMs, "wait", limit.Wait, "options", options, "mentor", true)
}
