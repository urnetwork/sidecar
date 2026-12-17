//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"testing"
	"time"
)

// Tool ordinals count calls, including siblings. A matching Pi entry alone
// says nothing about approval, publication or eligibility for editing.
func TestHarnessContextEditMatchesOnlyTheCapturedToolSlot(t *testing.T) {
	now := time.Unix(123, 0)
	call := func(id, name, args string) *HarnessPiBlock {
		return NewHarnessPiToolCallBlock(&HarnessPiToolCall{Id: id, Name: name, Arguments: []byte(args)})
	}
	entry := func(stop string, blocks ...*HarnessPiBlock) *HarnessPiEntry {
		message := NewHarnessPiAssistantMessage(&HarnessPiAssistant{
			Content: blocks, StopReason: stop, TimestampMs: now.UnixMilli(),
		})
		return NewHarnessPiMessageEntry("12345678", "", now, message)
	}
	read := call("first", "read", "{}")
	edit := call("second", harnessToolContextEdit, `{"op":"shorten","ids":["earlier"]}`)
	list := call("third", "ls", "{}")
	want := `{"ids":["earlier"],"op":"shorten"}`
	batch := entry(HarnessPiStopToolUse, NewHarnessPiTextBlock("plan"), read, NewHarnessPiThinkingBlock("review"), edit, list)
	calls, ok := batch.contextEditCalls(1, "second", []byte(want))
	if !ok || len(calls) != 3 || calls[0].Id != "first" || calls[1].Name != harnessToolContextEdit || calls[2].Id != "third" {
		t.Fatal("the edit lost its position among the tool calls")
	}
	refuse := func(item *HarnessPiEntry, slot int, id, args string) {
		t.Helper()
		if _, ok := item.contextEditCalls(slot, id, []byte(args)); ok {
			t.Fatal("an unrelated or ambiguous invocation matched the edit")
		}
	}
	refuse(batch, -1, "second", want)
	refuse(batch, 0, "second", want)
	refuse(batch, 2, "second", want)
	refuse(batch, 3, "second", want)
	refuse(batch, 1, "first", want)
	refuse(batch, 1, "second", `{"ids":["other"],"op":"shorten"}`)
	refuse(batch, 1, "second", `{"ids":["earlier"],"op":"drop","op":"shorten"}`)
	refuse(entry(HarnessPiStopToolUse, read, edit, call("third", harnessToolContextEdit, want)), 1, "second", want)
	refuse(entry(HarnessPiStopToolUse, read, call("second", "read", want)), 1, "second", want)
	refuse(entry(HarnessPiStopStop, read, edit), 1, "second", want)
	refuse(entry("", read, edit), 1, "second", want)
	refuse(NewHarnessPiMessageEntry("12345678", "", now, NewHarnessPiUserMessage(want, nil, now.UnixMilli())), 1, "second", want)
}

// Existing Pi type. Its presence, including on imported entries, grants no
// editing rights. The private renderer also needs the native publication.
const harnessPiContextEdit HarnessPiEntryType = "context_edit"

// Match one captured edit to the exact tool ordinal in a complete assistant
// response. Text and thinking do not consume ordinals. A second edit in the
// batch would make the next view ambiguous.
func (self *HarnessPiEntry) contextEditCalls(slot int, callId string, arguments []byte) ([]*HarnessPiToolCall, bool) {
	message := self.Message()
	if message == nil || message.Role() != HarnessPiRoleAssistant || message.StopReason() != HarnessPiStopToolUse || slot < 0 {
		return nil, false
	}
	var calls []*HarnessPiToolCall
	for _, block := range message.Blocks() {
		if block == nil {
			return nil, false
		}
		switch block.Type() {
		case HarnessPiBlockText, HarnessPiBlockThinking:
			continue
		case HarnessPiBlockToolCall:
			call := block.ToolCall()
			if (call.Name == string(harnessPiContextEdit)) != (len(calls) == slot) {
				return nil, false
			}
			calls = append(calls, call)
		default:
			return nil, false
		}
	}
	if len(calls) <= slot || calls[slot].Id != callId {
		return nil, false
	}
	// The journal canonicalizes the whole item. The native read separately
	// binds the original arguments byte for byte before canonicalization.
	want, err := CanonicalJson(arguments)
	if err != nil {
		return nil, false
	}
	got, err := CanonicalJson(calls[slot].Arguments)
	return calls, err == nil && string(got) == string(want)
}
