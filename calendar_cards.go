//go:build !ios_extension && !sidecar_http

// Calendar Add's local notices (§7.6, §23.11). Only the native Harness can publish them, after it journals the
// ordinary tool result. A notice carries the event's time and the approved batch's declined state or the reason an
// addition became a proposal.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"sync"
	"time"
)

// The Calendar event, reserved to the journaled-result publisher.
const harnessEventCalendarProposal HarnessEventType = "calendar_event"

// The renderer's refusal, independent of the input's content.
var errCalendarProposalNotice = errors.New("calendar: invalid proposal notice")

// The notices and the component that produced them. The native adapter binds its host at handoff.
type calendarProposalProjection struct {
	core    *CalendarTools
	host    *Sidecar
	notices []calendarProposalNotice
	// Only a local proposal carries an event for manual import, keyed by the index in the original call.
	events   map[int]*CalendarEvent
	writeKey []byte
}

// The live card's body. An index of zero and a false all-day value are required on the wire too.
type calendarProposalNotice struct {
	State     string            `json:"state"`
	Reason    CalendarErrorCode `json:"reason"`
	Index     *int              `json:"index"`
	Start     string            `json:"start"`
	End       string            `json:"end"`
	AllDay    *bool             `json:"all_day"`
	ResultSeq uint64            `json:"result_seq"`
}

// Returns the closed card's formatted dates where both are canonical and in order.
func (self calendarProposalNotice) dates() (string, string, bool) {
	switch {
	case self.State == "proposed" && (self.Reason == CalendarCodeNoLink || self.Reason == CalendarCodeReadOnlyLink):
	case self.State == CalendarStateDeclined && self.Reason == CalendarCodeDeclined:
	default:
		return "", "", false
	}
	if self.Index == nil || *self.Index < 0 || self.AllDay == nil {
		return "", "", false
	}
	layout := calendarActionTimeLayout
	if *self.AllDay {
		layout = calendarActionDateLayout
	}
	start, err := time.Parse(layout, self.Start)
	if err != nil {
		return "", "", false
	}
	end, err := time.Parse(layout, self.End)
	if err != nil || end.Before(start) {
		return "", "", false
	}
	// The parser accepts offsets outside RFC 3339. The strict encoder rejects them.
	_, startErr := start.MarshalText()
	_, endErr := end.MarshalText()
	from, to := start.Format(layout), end.Format(layout)
	if from != self.Start || to != self.End || startErr != nil || endErr != nil {
		return "", "", false
	}
	return from, to, true
}

// Owns the displayable part of each actual proposal, leaving the tool response intact even for omitted dates.
func calendarProposalsOf(core *CalendarTools, items []*calendarWriteItem, reason CalendarErrorCode) *calendarProposalProjection {
	projection := &calendarProposalProjection{core: core, events: map[int]*CalendarEvent{}}
	for _, item := range items {
		event := item.event
		if item.operation != approvalComputeEventOperationAdd || event == nil {
			continue
		}
		notice := calendarProposalNotice{
			State: "proposed", Reason: reason, Index: new(item.index), AllDay: new(event.AllDay),
			Start: calendarActionTime(event.Start, event.AllDay), End: calendarActionTime(event.End, event.AllDay),
		}
		if _, _, ok := notice.dates(); ok {
			projection.notices = append(projection.notices, notice)
			projection.events[item.index] = event
		}
	}
	if len(projection.notices) == 0 {
		return nil
	}
	return projection
}

// Identifies a native Calendar Add and returns its Sidecar when the call binds it to this write.
func calendarNativeAddSidecar(ctx context.Context, env *CalendarToolEnv) (*Sidecar, bool) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.Profile() != HarnessProfileLocal || call.ToolName() != CalendarToolAdd {
		return nil, false
	}
	if call.ToolCallId() != env.ToolCallId || call.Run() == nil || call.Run().Id() != env.RunId || call.AgentId() != env.AgentId {
		return nil, true
	}
	sidecar, _ := call.Run().gate.(*Sidecar)
	return sidecar, true
}

// The private witness of one native effect invocation, before the stock gate records its outcome.
type calendarWriteAttempt struct {
	spend            *ApprovalSpend
	effectKey        []byte
	nextOutcomeIndex int
	answers          []byte
}

// Passes the stock gate's call through to the Calendar effect. Its temporary witness belongs to this caller alone.
type calendarNativeWriteEffect struct {
	gate      *ApprovalGate
	component *CalendarComponent

	stateLock sync.Mutex
	runCount  int
	attempt   *calendarWriteAttempt
}

// Wraps a native Calendar Add's effect when the Sidecar has a stock approval gate.
func newCalendarNativeWriteEffect(sidecar *Sidecar, effect SidecarEffect) *calendarNativeWriteEffect {
	calendar, ok := effect.(*CalendarWriteEffect)
	if sidecar == nil || !ok {
		return nil
	}
	gate, err := sidecar.ApprovalGate()
	if err != nil {
		return nil
	}
	return &calendarNativeWriteEffect{gate: gate, component: calendar.component}
}

// See SidecarEffect. Delegates one invocation, preserving the answer and error the gate already handles.
func (self *calendarNativeWriteEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	self.stateLock.Lock()
	self.runCount += 1
	self.attempt = nil
	self.stateLock.Unlock()

	spend, ok := ApprovalSpendFromContext(ctx)
	if ok {
		ctx = withApprovalSpend(ctx, spend)
		spend, _ = ApprovalSpendFromContext(ctx)
	}
	effect := self.component.Effect()
	ref, err := effect.Run(ctx, effectKey)
	answers := effect.Answers()
	if !ok || answers == nil {
		return ref, err
	}
	encoded, encodeErr := json.Marshal(answers)
	state, stateErr := self.gate.args.Ledger.State(spend.ApprovalId)
	if encodeErr == nil && stateErr == nil {
		self.stateLock.Lock()
		if self.runCount == 1 {
			self.attempt = &calendarWriteAttempt{spend: spend, effectKey: bytes.Clone(effectKey),
				nextOutcomeIndex: len(state.Outcomes), answers: encoded}
		}
		self.stateLock.Unlock()
	}
	return ref, err
}

// One invocation and its exact next outcome. A coalesced caller or a turnover has no live witness here.
func (self *calendarNativeWriteEffect) attemptFor(state *ApprovalLedgerState, recorded *ApprovalOutcome, key []byte) *calendarWriteAttempt {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	attempt := self.attempt
	if attempt == nil || attempt.spend.ApprovalId != state.ApprovalId || !bytes.Equal(attempt.effectKey, key) ||
		len(state.Outcomes) != attempt.nextOutcomeIndex+1 || state.Outcomes[attempt.nextOutcomeIndex] != recorded {
		return nil
	}
	return attempt
}

// Reads a native Add's saved use and Calendar receipts. The gate's key locates the use, while the decisions and
// receipts determine its answer. Reading the use can neither run its effect nor open a calendar link.
func (self *CalendarTools) verifiedCalendarWriteAnswers(sidecar *Sidecar, env *CalendarToolEnv, stored *StoredCanonicalAction,
	outcome *SidecarOutcome, effect *calendarNativeWriteEffect) *CalendarWriteAnswers {
	if effect == nil || outcome == nil || len(outcome.effectKey) != recordHashByteCount {
		return nil
	}
	core, err := sidecar.CalendarTools()
	if err != nil || core != self {
		return nil
	}
	gate, err := sidecar.ApprovalGate()
	if err != nil || gate != effect.gate {
		return nil
	}
	ledger, err := effect.component.ledger()
	if err != nil || ledger != gate.args.Ledger {
		return nil
	}
	for _, candidate := range gate.Inbox().candidates(stored, nil, &env.RunId, &env.AgentId) {
		request := candidate.request
		approvalId := request.ApprovalId()
		actionId := stored.ActionId(approvalId)
		key := ApprovalEffectKey(approvalId, actionId)
		if !bytes.Equal(key[:], outcome.effectKey) || !bytes.Equal(request.Action.Bytes, stored.Bytes) ||
			recordIdOf(request.Request.GetRequesterSidecarId()) != gate.args.SidecarId {
			continue
		}
		state, err := ledger.State(approvalId)
		if err != nil || !bytes.Equal(state.Request, request.Bytes) {
			return nil
		}
		reserve, recorded := state.FindReserve(actionId[:]), state.Outcome(actionId[:])
		payload := stored.PayloadSha256()
		if reserve == nil || !bytes.Equal(reserve.EffectKey, key[:]) || !bytes.Equal(reserve.PayloadSha256, payload[:]) ||
			(len(reserve.Canonical) != 0 && !bytes.Equal(reserve.Canonical, stored.Bytes)) ||
			recorded == nil || recorded.State != outcome.State {
			return nil
		}
		attempt := effect.attemptFor(state, recorded, key[:])
		return effect.component.calendarAnswersFromLedger(stored, request, state, reserve, recorded, attempt)
	}
	return nil
}

// The rows the recorded outcome follows. Decisions and receipts written later belong to a different observation.
func calendarLedgerBeforeOutcome(state *ApprovalLedgerState, recorded *ApprovalOutcome) *ApprovalLedgerState {
	decisionCount, outcomeIndex := 0, 0
	for i, row := range state.Rows {
		switch row.Kind {
		case ApprovalLedgerDecision:
			decisionCount += 1
		case ApprovalLedgerOutcome:
			if state.Outcomes[outcomeIndex] == recorded {
				return &ApprovalLedgerState{ApprovalId: state.ApprovalId, Rows: state.Rows[:i], Decisions: state.Decisions[:decisionCount]}
			}
			outcomeIndex += 1
		}
	}
	return nil
}

// Rebuilds what the reserved use came to from one ledger read, including which items its approving set left out.
func (self *CalendarComponent) calendarAnswersFromLedger(stored *StoredCanonicalAction, request *StoredApprovalRequest,
	state *ApprovalLedgerState, reserve *ApprovalReserve, recorded *ApprovalOutcome, attempt *calendarWriteAttempt) *CalendarWriteAnswers {
	if attempt == nil && !recorded.State.final() {
		return nil
	}
	state = calendarLedgerBeforeOutcome(state, recorded)
	if state == nil {
		return nil
	}
	spend := &ApprovalSpend{ApprovalId: state.ApprovalId, Action: stored.Bytes}
	kept, _ := approvalKeptDecisions(state)
	if attempt != nil {
		if !bytes.Equal(attempt.spend.Action, stored.Bytes) || len(kept) < len(attempt.spend.Decisions) {
			return nil
		}
		for i, decision := range attempt.spend.Decisions {
			if !bytes.Equal(decision, kept[i].stored) {
				return nil
			}
		}
		kept = kept[:len(attempt.spend.Decisions)]
	}
	for _, decision := range kept {
		if !decision.decision.Binds(request) {
			return nil
		}
		spend.Decisions = append(spend.Decisions, decision.stored)
	}
	use, err := calendarUseOf(spend, stored.Bytes, reserve.EffectKey)
	if err != nil {
		return nil
	}
	events := stored.Action.GetCalendarEvents()
	receipts, err := CalendarReceiptsOf(state, use.actionId[:], len(events))
	if err != nil {
		return nil
	}
	for index, receipt := range receipts {
		event := events[index]
		if receipt.Uid != event.GetUid() || receipt.Operation != event.GetOperation() ||
			receipt.Occurrence != event.GetOccurrence() || receipt.Expected != event.GetExpected() {
			return nil
		}
	}
	rebuilt, err := self.outcome(use, receipts)
	if err != nil || rebuilt.State != recorded.State ||
		(len(recorded.EffectRef) != 0 && !bytes.Equal(recorded.EffectRef, rebuilt.EffectRef)) ||
		(attempt != nil && !bytes.Equal(attempt.answers, rebuilt.EffectRef)) {
		return nil
	}
	answers := &CalendarWriteAnswers{}
	if err := jsonv2.Unmarshal(rebuilt.EffectRef, answers); err != nil {
		return nil
	}
	if attempt == nil {
		// Every spend includes the first kept approval. A later signer can narrow its selection during an effect,
		// so only the first approval can prove an exclusion when reopening with no live witness.
		firstSelection := kept[0].decision.Decision.GetSelected()
		for _, answer := range answers.Events {
			if answer.State == calendarWriteDeclined && slices.Contains(firstSelection, answer.Index) {
				answer.State = string(CalendarReceiptUncertain)
			}
		}
	}
	return answers
}

// Projects the additions the approval left out, from the component's matching per-event answers and the action's times.
func calendarDeclinesOf(core *CalendarTools, stored *StoredCanonicalAction, live []*calendarWriteItem,
	answers *CalendarWriteAnswers) *calendarProposalProjection {
	events := stored.Action.GetCalendarEvents()
	if answers == nil || len(answers.Events) != len(events) || len(live) != len(events) {
		return nil
	}
	var notices []calendarProposalNotice
	for i, event := range events {
		answer := answers.Events[i]
		if event.GetOperation() != approvalComputeEventOperationAdd || answer == nil || answer.Index != uint32(i) ||
			answer.Uid == "" || answer.Uid != event.GetUid() {
			return nil
		}
		if answer.State != calendarWriteDeclined {
			continue
		}
		if answer.Code != "" || answer.Revision != "" || answer.Ref != "" {
			return nil
		}
		notice := calendarProposalNotice{
			State: CalendarStateDeclined, Reason: CalendarCodeDeclined, Index: new(live[i].index),
			Start: event.GetStart(), End: event.GetEnd(), AllDay: new(event.GetAllDay()),
		}
		if _, _, ok := notice.dates(); ok {
			notices = append(notices, notice)
		}
	}
	if len(notices) == 0 {
		return nil
	}
	return &calendarProposalProjection{core: core, notices: notices}
}

// Carries a projection only from this Harness's native Calendar Add, with its own Sidecar bound to it.
func (self *harnessAgent) bindCalendarProposals(tool HarnessTool, result *harnessCallResult, proposals *calendarProposalProjection) *calendarProposalProjection {
	if proposals == nil || result.toolCall.Name != CalendarToolAdd || !result.builtIn || self.profile != HarnessProfileLocal {
		return nil
	}
	calendar, ok := tool.(*calendarHarnessTool)
	if !ok || calendar.name != CalendarToolAdd || calendar.proposalHarness != self.harness {
		return nil
	}
	network, ok := self.harness.network.(*harnessSidecarNetwork)
	if !ok || network == nil || network.sidecar == nil || calendar.proposalSidecar != network.sidecar {
		return nil
	}
	bound := *proposals
	bound.host = network.sidecar
	if len(bound.events) != 0 {
		// A call without a usable key can still show a notice. It cannot offer an import with a made-up uid.
		bound.writeKey, _ = CalendarWriteKey(self.run.Id(), result.toolCall.Id)
	}
	return &bound
}

// Emits notices tied to the durable result's original message-end stamp while the producing component is installed.
func (self *harnessAgent) emitCalendarProposals(proposals *calendarProposalProjection, resultSeq uint64) {
	if proposals == nil || resultSeq == 0 {
		return
	}
	for _, notice := range proposals.notices {
		notice.ResultSeq = resultSeq
		event := newHarnessEventOf(harnessEventCalendarProposal, "card", notice)
		if len(event.Field("card")) > proposals.core.settings.ProposalNoticeMaxByteCount {
			continue
		}
		event.calendarOffer = proposals.offer(notice, event.Field("card"))
		seq, err := self.harness.publishEvent(self.id, event, proposals)
		if err != nil {
			self.harness.log.Warningf("[harness]a calendar proposal notice did not emit: %v", err)
		}
		if seq == 0 {
			return
		}
	}
}

// Reads and renders the bounded local notice with dates formatted from validated values.
func renderCalendarProposalNotice(event *HarnessEvent) ([]string, error) {
	agentId, err := ParseId(event.Agent)
	raw := event.Field("card")
	if err != nil || agentId.String() != event.Agent || event.Enclave != "" ||
		len(event.fields) != 1 || len(raw) > DefaultCalendarSettings().ProposalNoticeMaxByteCount {
		return nil, errCalendarProposalNotice
	}
	notice := calendarProposalNotice{}
	if err := jsonv2.Unmarshal(raw, &notice, jsonv2.RejectUnknownMembers(true)); err != nil ||
		notice.ResultSeq == 0 || event.Seq <= notice.ResultSeq {
		return nil, errCalendarProposalNotice
	}
	from, to, ok := notice.dates()
	if !ok {
		return nil, errCalendarProposalNotice
	}
	label := "Proposed calendar event "
	if notice.State == CalendarStateDeclined {
		label = "Declined calendar event "
	}
	return []string{label + from + " to " + to}, nil
}

// Installs the informational card in the ordinary Harness renderer registry.
func init() {
	RegisterHarnessEventType(harnessEventCalendarProposal, renderCalendarProposalNotice)
}
