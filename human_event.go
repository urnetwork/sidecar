//go:build !ios_extension && !sidecar_http

// human_input, what a run's views and its record keep of a stand-in (DESIGN-COMPUTE §7.6, §37.17, §37.22): that it
// waits for the person, was answered or was declined, the call it fills, and once answered who by, on which device, when
// and how each value was filled. Never the value, its hash or the proof (QD-2000), never the field's label or where the
// value goes, which the call itself and ur's own dialog say, and never anything a view could answer by.
//
// An answer is on record before its call can use it, and an answer that does not record fills nothing. The entry stands
// beside the run, off the path the model reads: a session entry of an agent's run, and a hook_event entry, source
// observed, in an attached harness's, whose calls wait at the dialog itself (recordHeldHumanInput).

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The event's type, and its record entry's customType.
const HarnessEventHumanInput HarnessEventType = "human_input"

// How a stand-in stands with its person.
type HarnessHumanInputState string

const (
	HarnessHumanInputWaiting  HarnessHumanInputState = "waiting"
	HarnessHumanInputAnswered HarnessHumanInputState = "answered"
	HarnessHumanInputDeclined HarnessHumanInputState = "declined"
)

// How a field was filled (§37.17): typed, or picked from what the person kept.
const (
	// The person typed it for this call.
	HarnessHumanFilledTyped = "typed"
	// A value the person kept for the run, with no new question.
	HarnessHumanFilledRun = "run"
	// A value from the person's vault.
	HarnessHumanFilledSaved = "saved"
)

// Why a wait ended with nothing filled.
const (
	// The person cancelled, or their presence was not shown.
	harnessHumanWhyDeclined = "declined"
	// No answer came before the call expired (K-100).
	harnessHumanWhyExpired = "expired"
	// The person answered, and the call was no longer the one they saw, or was refused before it took the answer.
	harnessHumanWhyChanged = "changed"
	// The call that waited at the dialog, or its run, ended before the person answered.
	harnessHumanWhyEnded = "ended"
)

// One stand-in of the call, in the order the person was asked, with how it was filled once it was.
type HarnessHumanInputField struct {
	Filled string `json:"filled,omitempty"`
}

// What human_input and its record entry carry. The event's envelope and the entry's header name the agent.
type HarnessHumanInput struct {
	State    HarnessHumanInputState    `json:"state"`
	RunId    Id                        `json:"run"`
	CallId   string                    `json:"call"`
	ToolName string                    `json:"tool"`
	Fields   []*HarnessHumanInputField `json:"fields"`
	Tainted  bool                      `json:"tainted"`
	// The person asked, zero where the dialog is bound to no member.
	MemberId Id `json:"member"`
	// The device whose dialog asks, and the person's own (§37.15), with what they called it then where that is known.
	DeviceId   Id        `json:"device"`
	DeviceName string    `json:"device_name,omitempty"`
	At         time.Time `json:"at"`
	// Set for a declined one alone.
	Why string `json:"why,omitempty"`
}

// Registers the card with its terminal rendering.
func init() {
	RegisterHarnessEventType(HarnessEventHumanInput, renderHarnessHumanInput)
}

// The stand-in a human_input carries, nil for any other event and for a view it is withheld from.
func (self *HarnessEvent) HumanInput() *HarnessHumanInput {
	input := &HarnessHumanInput{}
	if self.Type != HarnessEventHumanInput || !self.Decode("input", input) || input.RunId == (Id{}) || len(input.Fields) == 0 {
		return nil
	}
	return input
}

// What request asks of the person for callId, at the state it is in.
func newHarnessHumanInput(state HarnessHumanInputState, callId string, request *HumanInputRequest, at time.Time) *HarnessHumanInput {
	input := &HarnessHumanInput{
		State: state, RunId: request.RunId, CallId: callId, ToolName: request.Tool, Fields: []*HarnessHumanInputField{},
		Tainted: request.Tainted, MemberId: request.MemberId, DeviceId: request.DeviceId, DeviceName: request.DeviceName, At: at,
	}
	for range request.Fields {
		input.Fields = append(input.Fields, &HarnessHumanInputField{})
	}
	return input
}

// Tells the run's views. An event nobody receives changes nothing of the call, so one that fails is logged.
func (self *harnessAgent) emitHumanInput(input *HarnessHumanInput) {
	if _, err := self.harness.publishEvent(self.id, newHarnessEventOf(HarnessEventHumanInput, "input", input), nil); err != nil &&
		!errors.Is(err, ErrHarnessAgentClosed) {
		self.harness.log.Warningf("[harness]a private input's event did not emit: %v", err)
	}
}

// Records input beside the run, then tells its views. Its error says input is not on record.
func (self *harnessAgent) recordHumanInput(ctx context.Context, input *HarnessHumanInput) error {
	data, err := json.Marshal(input)
	if err != nil {
		return err
	}
	entry := NewHarnessPiCustomEntry(NewHarnessPiEntryId(), self.turnPoint().leaf, input.At, string(HarnessEventHumanInput), data)
	if err := self.appendJournalNode(ctx, entry, nil, false, "", nil); err != nil {
		return err
	}
	self.emitHumanInput(input)
	return nil
}

// Whether entry is a stand-in's record, which no run continues from.
func harnessHumanInputEntry(entry *HarnessPiEntry) bool {
	return entry.Type() == HarnessPiEntryCustom && entry.object.str("customType") == string(HarnessEventHumanInput)
}

// Records how every stand-in of the call was filled, before the call can use a value. fields are the call's own, afresh
// what the dialog asked in place of one saved for another destination, and standIns the ones the person was asked for.
// call is nil for one with no agent of ur's, whose run HumanInputSettings.Record keeps it beside.
func (self *HumanInput) recordFilled(ctx context.Context, call *HarnessCall, request *HumanInputRequest, fields []HumanInputField,
	afresh map[HumanInputField]HumanInputField, standIns []HumanInputField) error {
	clock, callId := self.settings.Clock, ""
	if call != nil && call.agent != nil {
		clock, callId = call.agent.harness.clock, call.toolCallId
	}
	input := newHarnessHumanInput(HarnessHumanInputAnswered, callId, request, clock.Now())
	input.Fields = []*HarnessHumanInputField{}
	for _, field := range fields {
		shown := field
		if asked, ok := afresh[field]; ok {
			shown = asked
		}
		filled := HarnessHumanFilledRun
		if shown.Saved {
			filled = HarnessHumanFilledSaved
		} else if slices.Contains(standIns, field) {
			filled = HarnessHumanFilledTyped
		}
		input.Fields = append(input.Fields, &HarnessHumanInputField{Filled: filled})
	}
	if call != nil && call.agent != nil {
		return call.agent.recordHumanInput(ctx, input)
	}
	if self.settings.Record == nil {
		return nil
	}
	return self.settings.Record(ctx, request.AgentId, input)
}

// Records that a held call's stand-ins were not filled, as humanDeclined does a parked one's. The caller logs nothing of
// it, so Record does.
func (self *HumanInput) recordUnfilled(ctx context.Context, request *HumanInputRequest, why string) {
	if self.settings.Record == nil || why == "" {
		return
	}
	input := newHarnessHumanInput(HarnessHumanInputDeclined, "", request, self.settings.Clock.Now())
	input.Why = why
	// a caller that left was still asked
	_ = self.settings.Record(context.WithoutCancel(ctx), request.AgentId, input)
}

// Seals input beside the run it names, an attached harness's: a hook_event entry of the daemon's own, source observed,
// which the member's vault alone holds. A command of the person's own at their terminal is of no run and has none.
func (self *Sidecar) recordHeldHumanInput(ctx context.Context, agentId Id, input *HarnessHumanInput) error {
	err := func() error {
		runs, err := self.Runs()
		if err != nil {
			return err
		}
		if _, err := runs.Get(input.RunId); errors.Is(err, ErrSidecarStoreAbsent) {
			return nil
		} else if err != nil {
			return err
		}
		record, err := self.Record()
		if err != nil {
			return err
		}
		payload, err := json.Marshal(input)
		if err != nil {
			return err
		}
		runId := input.RunId
		draft := &RecordDraft{Kind: RecordKindHookEvent, Source: RecordSourceObserved, RunId: &runId, TimeMillis: input.At.UnixMilli(),
			Body: &protocol.HookEventBody{Event: string(HarnessEventHumanInput), Payload: payload}}
		if agentId != (Id{}) {
			draft.AgentId = &agentId
		}
		_, err = record.Writer().Append(draft)
		return err
	}()
	if err != nil {
		self.log.Warningf("[human]a private input was not recorded: %v", err)
	}
	return err
}

// Records that entry's stand-ins were not filled. The call never ran either way, so a record that fails is logged.
func (self *harnessParkedCalls) humanDeclined(ctx context.Context, entry *harnessParkedCall, request *HumanInputRequest, why string) {
	input := newHarnessHumanInput(HarnessHumanInputDeclined, entry.view.CallId, request, self.harness.clock.Now())
	input.Why = why
	if err := entry.agent.recordHumanInput(ctx, input); err != nil && ctx.Err() == nil {
		self.harness.log.Warningf("[harness]a declined private input was not recorded: %v", err)
	}
}

// Records that the person's answer filled nothing, once the call it was for is over: it changed, was refused, or asks
// again. Nothing where no person was asked, or the answer was used.
func (self *harnessParkedCalls) humanUnused(ctx context.Context, entry *harnessParkedCall, pending *harnessHumanPrompt) {
	if pending != nil && !pending.filled.Load() && ctx.Err() == nil {
		self.humanDeclined(ctx, entry, &pending.request, harnessHumanWhyChanged)
	}
}

// One call's stand-ins as a line, by how many there are and how each was filled.
func renderHarnessHumanInput(event *HarnessEvent) ([]string, error) {
	input := event.HumanInput()
	if input == nil {
		return nil, ErrHarnessEventInvalid
	}
	tool, asked := HarnessSanitizeLine(input.ToolName), ""
	if count := len(input.Fields); 1 < count {
		asked = fmt.Sprintf(" (%d fields)", count)
	}
	switch input.State {
	case HarnessHumanInputWaiting:
		lines := []string{}
		if input.Tainted {
			lines = append(lines, "This run read outside content. Check where this goes.")
		}
		return append(lines, fmt.Sprintf("%s waits for your private input%s", tool, asked)), nil
	case HarnessHumanInputAnswered:
		device := HarnessSanitizeLine(input.DeviceName)
		if device == "" {
			device = "device " + input.DeviceId.String()
		}
		filled := []string{}
		for _, field := range input.Fields {
			if field.Filled != "" {
				filled = append(filled, HarnessSanitizeLine(field.Filled))
			}
		}
		return []string{fmt.Sprintf("%s was given your private input on %s at %s: %s", tool, device,
			input.At.Format("15:04"), strings.Join(filled, ", "))}, nil
	case HarnessHumanInputDeclined:
		return []string{fmt.Sprintf("%s was given no private input%s: %s", tool, asked, HarnessSanitizeLine(input.Why))}, nil
	}
	return nil, ErrHarnessEventInvalid
}
