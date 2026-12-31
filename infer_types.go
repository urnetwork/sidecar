//go:build !ios_extension && !sidecar_http

// The router's request and its events (DESIGN-COMPUTE §6.4): one InferRequest a call, as the Harness and the gateway
// build it, and one stream of InferEvents a request, ending in exactly one end or error (infer_router.go). These are the
// shapes every engine and path speaks: the desktop engine's helper sends its events as JSON lines
// (infer_engine_protocol.go) and an app's host as JSON (§6.5's SidecarLocalInferenceListener), so each type carries its
// JSON names.
//
// A request is its caller's: the router reads it and never changes it, and what it resolves and checks rides beside it
// in an InferCall.
//
// A value here is not safe for concurrent change; the router copies what it keeps.

package sidecar

import (
	"context"
	"encoding/json"
	"math/bits"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Who wrote a message (§6.4): the system text, the person or the run, the model, or a tool's result.
type InferRole string

const (
	InferRoleSystem    InferRole = "system"
	InferRoleUser      InferRole = "user"
	InferRoleAssistant InferRole = "assistant"
	InferRoleTool      InferRole = "tool"
)

// What one part of a message holds.
type InferPartKind string

const (
	InferPartText  InferPartKind = "text"
	InferPartImage InferPartKind = "image"
)

// One part of a message's content, in order: text, or an image.
type InferPart struct {
	// Gateway markers stay in memory, outside the request recorded by §24.8.
	cacheMarker string
	Kind        InferPartKind `json:"kind"`
	// A text part's text.
	Text string `json:"text,omitempty"`
	// An image part's media type, such as image/png, and its bytes, already at the model's input size (§8.5).
	MediaType string `json:"media_type,omitempty"`
	Data      []byte `json:"data,omitempty"`
}

// One message of a request (§6.4): the system text, a user's text and images, an assistant's answer with its reasoning
// and tool calls, or a tool's result naming the call it answers.
type InferMessage struct {
	// A private receipt, understood by its issuing plan alone.
	planReasoning *planReasoning
	// A gateway tool result's marker belongs to the whole result.
	cacheMarker string
	// A compaction entry, set by the journal renderer rather than inferred from a user's text.
	cacheSummary bool
	// A journaled instruction before a program’s variable inputs.
	cacheOpening bool
	// The positions of deferred tools loaded in a Messages result.
	cacheToolReferences []inferCacheToolReference
	Role                InferRole `json:"role"`
	// The content, in order.
	Parts []*InferPart `json:"parts,omitempty"`
	// An assistant's reasoning, where the model gave it and the request sends it back.
	Reasoning string `json:"reasoning,omitempty"`
	// An assistant's tool calls, each whole.
	ToolCalls []*InferToolCall `json:"tool_calls,omitempty"`
	// A tool result's call id.
	ToolCallId string `json:"tool_call_id,omitempty"`
}

// The message's text parts, joined in order.
func (self *InferMessage) Text() string {
	text := ""
	for _, part := range self.Parts {
		if part != nil && part.Kind == InferPartText {
			text += part.Text
		}
	}
	return text
}

// A tool a request offers the model: its name, what it does, and the JSON schema of its arguments.
type InferTool struct {
	// A Messages tool precedes the salt. Only a personal account may receive its marker.
	cacheMarker  string
	deferLoading *bool
	Name         string          `json:"name"`
	Description  string          `json:"description,omitempty"`
	Schema       json.RawMessage `json:"schema,omitempty"`
}

// A request's sampling: each nil or empty leaves the engine's or provider's own default.
type InferSampling struct {
	Temperature *float64 `json:"temperature,omitempty"`
	TopP        *float64 `json:"top_p,omitempty"`
	Stops       []string `json:"stops,omitempty"`
}

// A gateway call's run handle (§8.9): the grant its token belongs to and the harness process the token binds, which the
// router hands to its mark source for the union of the marks of every run the handle may name. Opaque to the router.
type InferBinding struct {
	// The gateway grant the call's token belongs to (§8.6).
	GrantId Id `json:"grant_id"`
	// The gateway's key for the harness process the token binds; empty for an unbound token, whose calls are checked
	// against every run of the grant's live harness processes.
	Handle string `json:"handle,omitempty"`
	// The gateway that made the binding, which reads its runs' marks (infer_check_marks_source.go); nil for one no
	// gateway of this process made, whose call the router refuses.
	gateway inferBindingMarks
}

// Whose budget a call spends (§16.4).
type InferBudgetKind string

const (
	// A gateway grant's budget (§8.6).
	InferBudgetGrant InferBudgetKind = "grant"
	// A Harness agent's budget (§7.4's HarnessBudget).
	InferBudgetHarness InferBudgetKind = "harness"
)

// The budget a call spends (§16.4): a gateway grant's or a Harness agent's, which the device-side budget gate reads.
// Opaque to the router.
type InferBudgetRef struct {
	Kind InferBudgetKind `json:"kind"`
	// The grant's id, or the Harness budget's.
	Id Id `json:"id"`
}

// One call to a model (§6.4).
type InferRequest struct {
	// Set only by the authenticated local gateway, never from caller JSON.
	gatewayPlan func(string) bool
	// Whose work it is, stated by the agent that makes the call (plan_work.go), never from caller JSON.
	planWork *planWork
	// The same for a person's own key, by the key as it stands.
	gatewayKey func(entry *ProviderKeyEntry) bool
	// Set only by a tuning's gate (harness_trial.go): its run reads nothing of the person's and is in none of their stores.
	trial bool
	// Told where the call waits for its model to load on this device, before the stream's start and maybe twice; nil for
	// nobody. Never blocks.
	loading func()
	// An approved route for this exact request, private to native dispatch.
	alternate  *inferAlternate
	turnCharge *inferTurnCharge
	// A canonical name, <provider>-<model>-<effort>, or an alias without the effort (§6.3).
	Model string `json:"model"`
	// The conversation, in order.
	Messages []*InferMessage `json:"messages"`
	// The tools the model may call.
	Tools []*InferTool `json:"tools,omitempty"`
	// auto, none, required or a tool's name; empty reads auto.
	ToolChoice string `json:"tool_choice,omitempty"`
	// A JSON schema the answer must follow, or nil.
	Schema json.RawMessage `json:"schema,omitempty"`
	// The request's effort, none to max (§6.3): an alias runs at it, mapped to the nearest the model lists; a full
	// name's own effort wins over it (Q-INFER-5).
	Reasoning string `json:"reasoning,omitempty"`
	// The most tokens the answer may hold; 0 for the model's own maximum.
	MaxOutput int            `json:"max_output,omitempty"`
	Sampling  *InferSampling `json:"sampling,omitempty"`
	// The run and the agent the call belongs to (DESIGN §5.5), or nil.
	RunId   *Id `json:"run_id,omitempty"`
	AgentId *Id `json:"agent_id,omitempty"`
	// A gateway call's run handle, or nil for a call of the Harness's (§8.9).
	Binding *InferBinding `json:"binding,omitempty"`
	// The budget it spends, or nil (§16.4).
	Budget *InferBudgetRef `json:"budget,omitempty"`
	// The signed Harness registration for accounting. AgentId is the live
	// session handle for local conversations and disclosure events.
	billingAgentId *Id
	// The run's agent has no card yet (harness_late_card.go), so only a model on this device takes the call.
	awaitsCard bool
	// The rendered Harness skill sections' byte counts, excluding the cache salt and instructions.
	harnessSkillSectionByteCounts []int
	// Where the call's prefix is warm (DESIGN-SECOND-PASS.md entry 25 §50.6, D-CACHE-8): nil for a call that shares no
	// prefix with another, which the router places as it would any.
	affinity *InferAffinity
	// The tools of Tools the model may call, in Tools' order, where the request lists more than the caller may call: a
	// child's head carrying its parent's whole list on Messages and Responses (entry 25 §50.4 rule 9, D-CACHE-5). nil
	// where every tool listed may be called. Responses' form sends it as allowed_tools; on every form the Harness's own
	// tool gate refuses a call outside it (harness_cache_affinity.go).
	allowedTools []string
	// The front and per-call hints are never part of the recorded request.
	gatewayForm         InferApiForm
	gatewayCacheKey     string
	gatewayCacheControl string
	// In-band changes live at the same message boundaries as their journal entries.
	cacheEfforts []inferCacheEffort
	// The caller knows this call ends the conversation (classifier, reviewer or title).
	cacheOneShot bool
	// A question of a feature's own to this device's model, which runs only while no other call wants the engine and
	// ends as soon as one does (infer_question_line.go).
	yields bool
	// The bench's own probe, which alone still reaches a pair that failed one (harness_probe.go).
	harnessProbe bool
	// A person's single call through the daemon, which belongs to no run of the Harness.
	outsideHarness bool

	// What it reads is private, whatever its run is marked: it takes a sealed machine as a private run does.
	private bool
	// A local observation only. The hedge gets fresh evidence and a new invocation.
	teeRace       *inferTeeRace
	teeHedge      *inferTeeHedge
	teeFirstToken time.Duration
	// Catalog or measured first-token p95 for this model and prompt band.
	// Never taken from a caller's JSON or persisted into a session.
	cacheFirstTokenP95 time.Duration
	// The call a summary's fork extends, on that call and on the fork: the fork goes after the call's first token.
	cacheLead    *inferCacheLead
	cacheFollows *inferCacheLead
	// A hedge already waited on this prefix. A Harness follower records K-140.
	cacheBypassFanout bool
	cachePing         *harnessCacheHead
	cacheWait         func(context.Context, time.Time, <-chan struct{}, func()) error
	// Local program and template identity for start-to-start prediction.
	cacheProgramId Id
	cacheTaskType  string
	cacheBurst     *harnessCacheBurst
	// The program's agent a run's own turn counts for (infer_program_usage.go).
	programUse *inferProgramUse
}

// Marks a final call for the provider's write policy. This dispatch hint never enters the journal.
func (self *InferRequest) SetCacheOneShot(oneShot bool) {
	self.cacheOneShot = oneShot
}

// The agent whose balance lines and charges a call uses. Callers outside a
// registered Harness, and reopened runs written before attribution, use AgentId.
func (self *InferRequest) agentForBilling() *Id {
	if self.billingAgentId != nil && *self.billingAgentId != (Id{}) {
		return self.billingAgentId
	}
	return self.AgentId
}

// Where a request's prefix is warm, nil for nowhere in particular.
func (self *InferRequest) cacheAffinity() *InferAffinity {
	return self.affinity
}

// The tools the request's model may call where it lists more, nil where it may call every one listed.
func (self *InferRequest) callableTools() []string {
	return self.allowedTools
}

// The calls that share one prefix (DESIGN-SECOND-PASS.md entry 25 §50.6, D-CACHE-8 to D-CACHE-10): the router keeps
// the calls of one affinity on one model where their prefix is warm, the TEE path on the instance the first of them
// took (D-CACHE-20), and derives the provider's routing key from its run (D-CACHE-9). Calls name one affinity when
// they share a head and a conversation:
//
//	an agent's calls        every turn, each retry within §6.4's tries, a retry the failure choice takes, and each
//	                        compaction's summary call, which is a fork of the agent's own request (D-CACHE-22)
//	a launched child's      its root run's affinity, so a child on its parent's model reads the head its parent wrote,
//	                        and a child on another model shares with its siblings there (the router keys by model too)
//	a continuation's        the continued run's, whose salt and context it takes over
//	a mentor's consults     the run's root and the mentor's own conversation, one instance for each mentor in a run
//	                        (§50.12, D-CACHE-17); §31.10's mentor is not built yet, so no call names one
//	a gateway call's        its run handle's run, else its session within the grant's run of unbound calls, else the
//	                        hash of its head (gateway_cache_affinity.go)
//
// The affinity is a placement hint and never an isolation: the cache salt is the isolation (D-ATTEST-4).
type InferAffinity struct {
	// The root run whose calls share the head: the run itself for a run with no parent.
	RunId Id
	// The conversation within the root run: empty for the agents' own, a mentor's name for its consults, a gateway
	// call's session or head by its hash.
	Conversation string
	// For a call kept by the hash of its head alone, the head's estimated tokens: a head under the model's minimum
	// prefix, which no provider's cache keeps, keeps no instance, and such a call draws per call (§50.6). 0 for every
	// other affinity.
	HeadTokenCount int64
}

// The wire form a model's route speaks, which decides what a provider's cache keys on (DESIGN-SECOND-PASS.md entry
// 25 §50.4 rule 9, §50.10).
type InferApiForm string

const (
	// OpenAI's Chat Completions, which every route of this build speaks, and a local engine's chat template: an
	// automatic block cache, where the tools follow the system text and a prefix is served up to its first change.
	InferApiChatCompletions InferApiForm = "chat_completions"
	// OpenAI's Responses: the tools come before the input, and allowed_tools narrows what may be called in-band.
	InferApiResponses InferApiForm = "responses"
	// Anthropic's Messages: the tools come first, and the cache keeps entries only at markers.
	InferApiMessages InferApiForm = "messages"
)

// The form entry's route speaks: Chat Completions on every route this build has, local engines', the TEE path's and
// the direct path's sellers alike. Entry 20's frontier routes bring Messages and Responses (cache-markers-forms
// writes their bodies); until a route speaks one, no catalog entry reads as it.
func inferApiFormOf(entry *InferCatalogEntry) InferApiForm {
	if entry != nil && entry.Kind == InferCatalogKindPlan {
		return InferApiResponses
	}
	if entry != nil && entry.Kind == InferCatalogKindKey && entry.Key != nil {
		if definition := ProviderKeyDefinitionOf(entry.Key.Provider); definition != nil {
			return definition.Form
		}
	}
	return InferApiChatCompletions
}

// Whether form keeps a prefix only where every tool before it is the same, so a child that shares its parent's head
// lists its parent's whole tool list (entry 25 §50.4 rule 9).
func (self InferApiForm) toolsLeadThePrefix() bool {
	return self == InferApiMessages || self == InferApiResponses
}

// Whether form changes a setting the prefix counts in-band, Messages' mid-conversation system message or Responses'
// configuration_update item, so the change breaks no prefix (entry 25 §50.4 rule 2, D-CACHE-27).
func (self InferApiForm) changesSettingsInBand() bool {
	return self == InferApiMessages || self == InferApiResponses
}

// Whether a change of effort on entry goes in-band over a route that speaks form. OpenAI's Responses takes the
// configuration_update item. Neither OpenAI's pages on calls with a person's plan nor xAI's name it, and a request the
// company refused would stop a run, so on a plan the change is the next request's own effort, a planned break (entry 25
// §50.4 rule 2).
func (self InferApiForm) changesEffortInBand(entry *InferCatalogEntry) bool {
	if entry != nil && entry.Kind == InferCatalogKindPlan {
		return false
	}
	return self.changesSettingsInBand()
}

// Whether form takes a tool's definition deferred: left out of the prefix, and read where a tool result refers to it, so
// a load moves no byte that came before it (entry 25 §50.4 rules 1 and 9, D-CACHE-31).
func (self InferApiForm) defersTools() bool {
	return self == InferApiMessages
}

// A tool call the model makes: its id, the tool's name, and its arguments as JSON text, whole on tool_call_end and a
// delta on tool_call_args.
type InferToolCall struct {
	// The gateway marker after this call and the number of text parts that preceded it.
	cacheMarker string
	afterParts  int
	Id          string `json:"id"`
	Name        string `json:"name,omitempty"`
	Arguments   string `json:"arguments,omitempty"`
}

// What a call used (§6.4; DESIGN-SECOND-PASS.md entry 25 §50.5): all its input, of which some was read from a cache,
// some written to one, by lifetime, and the rest fresh; its output and the reasoning within it; the label of the
// cache miss the device saw, where it saw one; and for a remote call what the broker charged, in nano-USD (§9.6).
type InferUsage struct {
	// Recorded by the native Harness only, outside all usage and gateway JSON.
	planReasoning *planReasoning
	modelExit     ModelEgress
	// The broker's catalog version a TEE or direct call named, for its model_call (§6.8).
	catalogVersion uint64
	// The device's own request id of a TEE or direct call, which the network's charge for it names (§9.4's subject_ref),
	// for its model_call; zero for a local or plan call, which no broker charges.
	requestId Id
	// See ChargeUnknown.
	chargeUnknown bool
	// The provider's own word that the answer stopped at its output limit, where its API gives one. See CutByLength.
	outputCut bool
	// All the call's input, the provider's input fields summed (InferOpenAiUsage, InferResponsesUsage and
	// InferMessagesUsage read each API's): reads, writes and fresh input together.
	InputTokens  uint64 `json:"input_tokens"`
	OutputTokens uint64 `json:"output_tokens"`
	// The input read from a provider's cache, or a local engine's reused prefix: h's numerator (InferCacheHitRate).
	CachedTokens    uint64 `json:"cached_tokens"`
	ReasoningTokens uint64 `json:"reasoning_tokens"`
	// The input written to a provider's cache, every lifetime's (QD-1884): input the cache did not serve. A provider
	// that caches by itself and reports no write, as Chat Completions' engines, leaves it 0 and its writes in the fresh
	// input.
	CacheWriteTokens uint64 `json:"cache_write_tokens,omitempty"`
	// The part of CacheWriteTokens written at the model's longer lifetime, Messages' hour or Responses' extended
	// retention, never more than CacheWriteTokens; the shorter lifetime's writes are the difference (QD-1884).
	CacheWriteLongTokens uint64 `json:"cache_write_long_tokens,omitempty"`
	ChargeNanoUsd        uint64 `json:"charge_nano_usd,omitempty"`
	// A remote call's whole charge, equal to the amount charged to the network (QD-1678).
	ProviderChargeNanoUsd uint64 `json:"provider_charge_nano_usd,omitempty"`
	// Part of the call's full amount past the budget reservation (§44.4).
	OverrunNanoUsd uint64 `json:"overrun_nano_usd,omitempty"`
	// The budget that part ran past, by category and period (agent_day), empty where the broker names none.
	BindingBudget string `json:"binding_budget,omitempty"`
	// The model a direct provider served in place of the one declared, by its catalog name without the provider, or
	// "other" for one outside the catalog; empty where it served what was declared (§6.6).
	ServedModel string `json:"served_model,omitempty"`
	// Legacy covered amounts from older broker replies. New settlements return zero.
	CoveredNanoUsd uint64 `json:"covered_nano_usd,omitempty"`
	// Why the call's cache served less than its request shared with the one before, as the device labeled it
	// (D-CACHE-23, infer_cache_miss.go); nil where it missed nothing or nothing compared it. It stays on the device.
	CacheMiss *InferCacheMiss `json:"cache_miss,omitempty"`
}

// Whether the provider counted the call and no charge for it has come from the broker, so ChargeNanoUsd says nothing. It
// stays on the device.
func (self *InferUsage) ChargeUnknown() bool {
	return self.chargeUnknown
}

// Whether the answer was cut at its output limit, so its last words or a tool call's arguments may be missing (§7.4's
// Length stop row, §8.5): the provider said so, or the output reached maxOutput, the request's maximum or, with none
// asked, the model's; 0 for one nobody gave. The router's end names no reason, so an engine that says nothing of how it
// stopped is judged by its count alone. False without a usage.
func (self *InferUsage) CutByLength(maxOutput int64) bool {
	return self != nil && (self.outputCut || (0 < maxOutput && uint64(maxOutput) <= self.OutputTokens))
}

// The input that was neither read from a cache nor written to one: all input less reads and writes, never below 0.
func (self *InferUsage) FreshInputTokens() uint64 {
	served := min(self.CachedTokens, self.InputTokens)
	return self.InputTokens - served - min(self.CacheWriteTokens, self.InputTokens-served)
}

// The call's hit rate, h (InferCacheHitRate).
func (self *InferUsage) CacheHitRate() float64 {
	return InferCacheHitRate(self.CachedTokens, self.InputTokens)
}

// The hit rate h (entry 25 §50.5, D-CACHE-24): cache reads over all input, token-weighted, so a cache write counts as
// input the cache did not serve, and Messages' input is its three fields summed. The one definition the meter, the
// bench, the release gate and the fleet's share use: a run's or a model's h is its reads summed over its input
// summed, never a mean of the calls' rates. A read past all input, which no honest provider reports, counts as all
// of it, and no input at all reads 0.
func InferCacheHitRate(readTokens uint64, inputTokens uint64) float64 {
	if inputTokens == 0 {
		return 0
	}
	return float64(min(readTokens, inputTokens)) / float64(inputTokens)
}

// h as a whole percent, rounded down, as the meter shows it (`cached 0.94M, 78%`): 0 to 100, exact for any count.
func InferCacheHitPercent(readTokens uint64, inputTokens uint64) uint64 {
	if inputTokens == 0 {
		return 0
	}
	// read × 100 has its high word under 100, which is under inputTokens whenever it is nonzero, so Div64 holds
	high, low := bits.Mul64(min(readTokens, inputTokens), 100)
	percent, _ := bits.Div64(high, low, inputTokens)
	return percent
}

// What an event is (§6.4).
type InferEventKind string

const (
	// The engine or path began the call: until it, a local call waits its turn at a shared engine (§6.5).
	InferEventStart InferEventKind = "start"
	// A delta of the answer's text.
	InferEventText InferEventKind = "text"
	// A delta of the model's reasoning.
	InferEventReasoning InferEventKind = "reasoning"
	// A tool call began: its id and name.
	InferEventToolCallStart InferEventKind = "tool_call_start"
	// A delta of a tool call's arguments.
	InferEventToolCallArgs InferEventKind = "tool_call_args"
	// A tool call is whole: its id, name and arguments.
	InferEventToolCallEnd InferEventKind = "tool_call_end"
	// The call's usage, and a remote call's charge.
	InferEventUsage InferEventKind = "usage"
	// A remote call's verified attestation, before its first token (§5.8).
	InferEventAttestation InferEventKind = "attestation"
	// The call failed: the stream's last event.
	InferEventError InferEventKind = "error"
	// The call finished: the stream's last event.
	InferEventEnd InferEventKind = "end"
)

// The kinds an engine or a path may emit; error and end are the router's alone.
var inferEmittedEventKinds = []InferEventKind{
	InferEventStart,
	InferEventText,
	InferEventReasoning,
	InferEventToolCallStart,
	InferEventToolCallArgs,
	InferEventToolCallEnd,
	InferEventUsage,
	InferEventAttestation,
}

// One event of a call's stream (§6.4). Each kind carries only its own fields: Text for text and reasoning, ToolCall
// for the tool call kinds, Usage, Attest and Error for theirs, Cut beside Usage; start and end carry none.
type InferEvent struct {
	// The device's own request id of a TEE or direct call (InferUsage's requestId), on the event that says its provider
	// answered: a TEE call's attestation, a direct call's start. A call that ends before its usage can still be charged,
	// and its model_call names this id as the charge does (§6.8, §9.4). Zero elsewhere, and for a call no broker charges.
	requestId Id

	Kind     InferEventKind              `json:"kind"`
	Text     string                      `json:"text,omitempty"`
	ToolCall *InferToolCall              `json:"tool_call,omitempty"`
	Usage    *InferUsage                 `json:"usage,omitempty"`
	Attest   *protocol.AttestationResult `json:"attest,omitempty"`
	Error    *InferError                 `json:"error,omitempty"`

	// Beside Usage: a local engine's own word that the answer stopped at its output limit. InferUsage says so in no JSON,
	// and an engine's events cross to the router as JSON. inferEventEmitted puts it into the usage.
	Cut bool `json:"cut,omitempty"`
}

// The event with only its kind's fields, each copied, so nothing a provider or a server sent rides outside the field
// its kind names; nil for a kind an engine or path may not emit, for a delta with nothing in it, and for a tool call
// event without the call's id.
func inferEventEmitted(event *InferEvent) *InferEvent {
	if event == nil {
		return nil
	}
	switch event.Kind {
	case InferEventStart:
		return &InferEvent{Kind: InferEventStart, requestId: event.requestId}
	case InferEventText, InferEventReasoning:
		if event.Text == "" {
			return nil
		}
		return &InferEvent{Kind: event.Kind, Text: event.Text}
	case InferEventToolCallStart, InferEventToolCallArgs, InferEventToolCallEnd:
		if event.ToolCall == nil || event.ToolCall.Id == "" {
			return nil
		}
		toolCall := &InferToolCall{Id: event.ToolCall.Id}
		switch event.Kind {
		case InferEventToolCallStart:
			toolCall.Name = event.ToolCall.Name
		case InferEventToolCallArgs:
			if event.ToolCall.Arguments == "" {
				return nil
			}
			toolCall.Arguments = event.ToolCall.Arguments
		case InferEventToolCallEnd:
			toolCall.Name = event.ToolCall.Name
			toolCall.Arguments = event.ToolCall.Arguments
		}
		return &InferEvent{Kind: event.Kind, ToolCall: toolCall}
	case InferEventUsage:
		if event.Usage == nil {
			return nil
		}
		usage := *event.Usage
		usage.outputCut = usage.outputCut || event.Cut
		return &InferEvent{Kind: InferEventUsage, Usage: &usage}
	case InferEventAttestation:
		if event.Attest == nil {
			return nil
		}
		return &InferEvent{Kind: InferEventAttestation, Attest: proto.Clone(event.Attest).(*protocol.AttestationResult),
			requestId: event.requestId}
	}
	// error and end are the router's, and an unknown kind carries nothing a reader knows
	return nil
}

// Roughly the bytes an event holds, for the bound on what a slow reader may leave waiting: its strings, and a fixed
// share for its structure.
func inferEventByteCount(event *InferEvent) int {
	// a pointer, a kind and a small struct or two
	byteCount := 64 + len(event.Text)
	if event.ToolCall != nil {
		byteCount += len(event.ToolCall.Id) + len(event.ToolCall.Name) + len(event.ToolCall.Arguments)
	}
	if event.Attest != nil {
		byteCount += proto.Size(event.Attest)
	}
	if event.Error != nil {
		byteCount += len(event.Error.Message)
	}
	return byteCount
}

// The event next folded into last, where both are deltas of one thing: text after text, reasoning after reasoning, or
// one tool call's arguments after its arguments. nil where they do not fold. Neither is changed: the fold is a new event,
// since last may already be on its way to the reader.
func inferEventFold(last *InferEvent, next *InferEvent) *InferEvent {
	if last == nil || last.Kind != next.Kind {
		return nil
	}
	switch next.Kind {
	case InferEventText, InferEventReasoning:
		return &InferEvent{Kind: next.Kind, Text: last.Text + next.Text}
	case InferEventToolCallArgs:
		if last.ToolCall.Id != next.ToolCall.Id {
			return nil
		}
		return &InferEvent{Kind: next.Kind, ToolCall: &InferToolCall{
			Id:        next.ToolCall.Id,
			Arguments: last.ToolCall.Arguments + next.ToolCall.Arguments,
		}}
	}
	return nil
}
