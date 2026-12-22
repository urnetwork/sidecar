//go:build !ios_extension && !sidecar_http

// human_input, what a run's views and its record keep of a stand-in (DESIGN-COMPUTE §7.6, §37.17, §37.22): that it
// waits for the person, was answered or was declined, with its label and kind, the call it fills, where the value goes,
// and once answered the device, the time and how each value was filled. Never the value, its hash or the proof
// (QD-2000), and never anything a view could answer by: ur's own dialog alone does that.
//
// An answer is on record before its call can use it, and an answer that does not record fills nothing. The entry stands
// beside the run, off the path the model reads.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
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

// How a field was filled (§37.17).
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
)

// One stand-in of the call, by what the person was asked.
type HarnessHumanInputField struct {
	Kind   string `json:"kind,omitempty"`
	Label  string `json:"label"`
	Saved  bool   `json:"saved,omitempty"`
	Filled string `json:"filled,omitempty"`
}

// What human_input and its record entry carry. The event's envelope and the entry's header name the agent.
type HarnessHumanInput struct {
	State       HarnessHumanInputState    `json:"state"`
	RunId       Id                        `json:"run"`
	CallId      string                    `json:"call"`
	ToolName    string                    `json:"tool"`
	Fields      []*HarnessHumanInputField `json:"fields"`
	Destination HumanDestination          `json:"destination"`
	Tainted     bool                      `json:"tainted"`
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
		Destination: request.Destination, Tainted: request.Tainted, DeviceId: request.DeviceId, DeviceName: request.DeviceName, At: at,
	}
	// the dialog's warning can name where another saved value goes, which is the person's alone
	input.Destination.Warning = ""
	for _, field := range request.Fields {
		input.Fields = append(input.Fields, &HarnessHumanInputField{Kind: field.Kind, Label: field.Label, Saved: field.Saved})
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
// A caller outside a run's agent has no record here.
func (self *HarnessCall) humanFilled(ctx context.Context, request *HumanInputRequest, fields []HumanInputField,
	afresh map[HumanInputField]HumanInputField, standIns []HumanInputField) error {
	if self == nil || self.agent == nil {
		return nil
	}
	input := newHarnessHumanInput(HarnessHumanInputAnswered, self.toolCallId, request, self.agent.harness.clock.Now())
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
		input.Fields = append(input.Fields, &HarnessHumanInputField{Kind: shown.Kind, Label: shown.Label, Saved: shown.Saved, Filled: filled})
	}
	return self.agent.recordHumanInput(ctx, input)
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

// One stand-in as a line. The label is the agent's words and the destination is where the value goes.
func renderHarnessHumanInput(event *HarnessEvent) ([]string, error) {
	input := event.HumanInput()
	if input == nil {
		return nil, ErrHarnessEventInvalid
	}
	fields := []string{}
	for _, field := range input.Fields {
		text := fmt.Sprintf("%q", field.Label)
		if field.Kind != "" {
			text += " (" + field.Kind + ")"
		}
		if field.Filled != "" {
			text += ", " + field.Filled
		}
		fields = append(fields, text)
	}
	asked, tool, origin := strings.Join(fields, "; "), HarnessSanitizeLine(input.ToolName), HarnessSanitizeLine(input.Destination.Origin)
	switch input.State {
	case HarnessHumanInputWaiting:
		lines := []string{}
		if input.Tainted {
			lines = append(lines, "This run read outside content. Check where this goes.")
		}
		return append(lines, fmt.Sprintf("%s waits for your private input: %s, to %s", tool, asked, origin)), nil
	case HarnessHumanInputAnswered:
		device := HarnessSanitizeLine(input.DeviceName)
		if device == "" {
			device = "device " + input.DeviceId.String()
		}
		return []string{fmt.Sprintf("%s was given your private input on %s at %s: %s, to %s", tool, device,
			input.At.Format("15:04"), asked, origin)}, nil
	case HarnessHumanInputDeclined:
		return []string{fmt.Sprintf("%s was given no private input (%s): %s", tool, HarnessSanitizeLine(input.Why), asked)}, nil
	}
	return nil, ErrHarnessEventInvalid
}
