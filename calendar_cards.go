//go:build !ios_extension && !sidecar_http

// Calendar Add's local notices (§7.6, §23.11). Only the native Harness can publish them, after it journals the
// ordinary tool result. A notice carries the event's time and the approved batch's declined state or the reason an
// addition became a proposal.

package sidecar

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"time"
)

// The Calendar event, reserved to the journaled-result publisher.
const harnessEventCalendarProposal HarnessEventType = "calendar_event"

// A notice body holds seven small fields, including two calendar dates and one event sequence.
const calendarProposalNoticeMaxByteCount = 512

// The renderer's refusal, independent of the input's content.
var errCalendarProposalNotice = errors.New("calendar: invalid proposal notice")

// The notices and the component that produced them. The native adapter binds its host at handoff.
type calendarProposalProjection struct {
	core    *CalendarTools
	host    *Sidecar
	notices []calendarProposalNotice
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
	_, startOffset := start.Zone()
	_, endOffset := end.Zone()
	const secondsPerDay = 24 * 60 * 60
	from, to := start.Format(layout), end.Format(layout)
	if from != self.Start || to != self.End ||
		startOffset <= -secondsPerDay || secondsPerDay <= startOffset ||
		endOffset <= -secondsPerDay || secondsPerDay <= endOffset {
		return "", "", false
	}
	return from, to, true
}

// Owns the displayable part of each actual proposal, leaving the tool response intact even for omitted dates.
func calendarProposalsOf(core *CalendarTools, proposals []*CalendarProposal, reason CalendarErrorCode) *calendarProposalProjection {
	if len(proposals) == 0 {
		return nil
	}
	notices := make([]calendarProposalNotice, 0, len(proposals))
	for _, proposal := range proposals {
		notice := calendarProposalNotice{
			State: "proposed", Reason: reason, Index: new(proposal.Index), Start: proposal.Start, End: proposal.End,
			AllDay: new(proposal.AllDay),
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
		len(event.fields) != 1 || len(raw) > calendarProposalNoticeMaxByteCount {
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
