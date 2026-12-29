//go:build !ios_extension && !sidecar_http

// Count only complete recorded evidence in the same order the renderer
// supplies the model. The action carries no parts or private results.
package sidecar

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// ContextFields uses fixed uint32 counts. Overflow or missing references
// cannot turn an unknown count into a zero on the person's review.
func harnessCrossingCount(field *uint32, n int) bool {
	if n < 0 || uint64(n) > math.MaxUint32-uint64(*field) {
		return false
	}
	*field += uint32(n)
	return true
}

// Recover counts only from the recorded tool result. An errored call
// with no result contributes nothing. No attempt is made to infer a
// number from a natural language summary or a truncated body.
// asked holds each call the context's assistant messages made, by its id.
func harnessCrossingResult(fields *protocol.ContextFields, node *sessionContinueNode, message *HarnessPiMessage, asked map[string]*HarnessPiToolCall) bool {
	name := message.ToolName()
	if name == "" {
		return false
	}
	if message.IsError() {
		return true
	}
	switch name {
	case HarnessToolMailList, HarnessToolMailRead:
		ref, _, err := sessionMailReferenceOf(node.itemNode.Body.GetItem())
		if err != nil || ref == nil || ref.RepoId == (Id{}) || ref.MessageIds == nil ||
			name == HarnessToolMailRead && len(ref.MessageIds) != 1 {
			return false
		}
		for _, id := range ref.MessageIds {
			if id == "" {
				return false
			}
		}
		return harnessCrossingCount(&fields.MailMessages, len(ref.MessageIds))
	case CalendarToolList, CalendarToolAdd, CalendarToolUpdate, CalendarToolDelete:
		if call := asked[message.ToolCallId()]; name != CalendarToolList && harnessCrossingParked(message, call) {
			// the write waited for its person: the events it named, whichever way they decided
			var named struct {
				Events  []json.RawMessage `json:"events"`
				Changes []json.RawMessage `json:"changes"`
				Items   []json.RawMessage `json:"items"`
			}
			if json.Unmarshal(call.recordedArguments(), &named) != nil {
				return false
			}
			count := len(named.Events) + len(named.Changes) + len(named.Items)
			return count != 0 && harnessCrossingCount(&fields.CalendarEvents, count)
		}
		var detail struct {
			Kind   string            `json:"kind"`
			Tool   string            `json:"tool"`
			Events []json.RawMessage `json:"events"`
		}
		if json.Unmarshal(message.Details(), &detail) != nil || detail.Events == nil {
			return false
		}
		if name == CalendarToolList {
			if detail.Kind != name {
				return false
			}
		} else if detail.Kind != "calendar_write" || detail.Tool != name {
			return false
		}
		for _, event := range detail.Events {
			var object map[string]json.RawMessage
			if json.Unmarshal(event, &object) != nil || len(object) == 0 {
				return false
			}
		}
		return harnessCrossingCount(&fields.CalendarEvents, len(detail.Events))
	case WebFetchToolName:
		return harnessCrossingCount(&fields.FetchedPages, 1)
	case ServiceToolCall, ServiceToolConnectionsList:
		return harnessCrossingCount(&fields.ServiceResults, 1)
	}
	// Unknown or future tools may carry a service result of their own.
	spec, known := harnessToolSpecs[name]
	return known && spec != nil && spec.BuiltIn
}

// Whether message is what call was answered as it parked (harnessParkedCalls.park), by its recorded details alone.
func harnessCrossingParked(message *HarnessPiMessage, call *HarnessPiToolCall) bool {
	parked := &HarnessParkedCall{}
	return call != nil && call.Name == message.ToolName() && json.Unmarshal(message.Details(), parked) == nil &&
		parked.Id != (Id{}) && parked.CallId == call.Id && parked.ToolName == call.Name
}

// Whether entry holds no result a tool answered, and so counts as a node alone: the run's opening, a note the Harness
// wrote of its own, or a change of model or effort or a count of usage, of which the model reads nothing. A
// compaction's summary, the problems of a program and what a check of the workspace found may hold one.
func harnessCrossingNote(entry *HarnessPiEntry) bool {
	switch entry.Type() {
	case HarnessPiEntryModelChange, HarnessPiEntryThinkingLevelChange, HarnessPiEntryUsage:
		return true
	}
	return slices.ContainsFunc([]string{harnessOpeningCustomType, harnessSituationCustomType, harnessGraphReminderCustomType, harnessBatchReminderCustomType,
		harnessDeadlineCustomType, harnessGuardCustomType}, func(customType string) bool { return harnessIsCustomMessageOf(entry, customType) })
}

// A name for the log: one of the Harness's own identifiers as it is, and no other's, which may be its person's word.
func harnessCrossingNamed(name string) string {
	spec, known := harnessToolSpecs[name]
	switch {
	case name == "":
		return "unnamed"
	case known && spec != nil && spec.BuiltIn, strings.HasPrefix(name, "ur-"):
		return name
	}
	return "not the Harness's own"
}

// The hash is the concatenation of 16-byte node ids. The tip's entry id
// (a record id) and the run id are bound separately in the same action.
func harnessCrossingContext(work *sessionContinueWork) (*protocol.ContextFields, []byte, error) {
	return harnessContextFields(work, approvalComputeContextActCross)
}

// Crossings use the current live run. A continuation requires a
// verified settled selection. Counts and hashes have identical order.
func harnessContextFields(work *sessionContinueWork, act uint32) (*protocol.ContextFields, []byte, error) {
	refuse := func(why string) (*protocol.ContextFields, []byte, error) {
		return nil, nil, fmt.Errorf("%w: %s", ErrConnectionPrivateContainer, why)
	}
	if act != approvalComputeContextActCross && act != approvalComputeContextActContinue {
		return refuse("an act that is no crossing or continuation")
	}
	if work == nil || work.plan == nil || work.tip == nil || work.tip.read == nil || work.tip.entry == nil || work.liveErr != nil {
		return refuse("its run has no plan to count")
	}
	plan := work.plan
	if plan.Live != (act == approvalComputeContextActCross) || plan.LiveUnknown != "" || plan.Cut || plan.PrunedPartCount != 0 ||
		plan.EntryId == (Id{}) || plan.RunId == (Id{}) || work.tip.runId != plan.RunId ||
		work.tip.read.EntryId != plan.EntryId || work.tip.read.WriterSidecarId != plan.WriterSidecarId ||
		plan.NodeCount != len(work.context) || plan.NodeCount == 0 {
		return refuse("its run is cut, pruned or not live, or its plan is of another entry")
	}
	tip, ok := work.tip.read.NodeId()
	if !ok || tip == (Id{}) || tip != plan.NodeId {
		return refuse("its last entry is not the plan's")
	}
	fields := &protocol.ContextFields{RunId: plan.RunId.Bytes(), EntryId: plan.EntryId.Bytes(), Act: act}
	hash := sha256.New()
	seen, asked := map[Id]bool{}, map[string]*HarnessPiToolCall{}
	for _, node := range work.context {
		if node == nil || node.read == nil || node.itemNode == nil || node.itemNode.Body == nil ||
			node.entry == nil || node.read.Invalid != nil || node.itemNode.Invalid != nil ||
			node.read.Source != RecordSourceObserved || node.itemNode.Source != RecordSourceObserved ||
			len(node.pruned) != 0 || node.read.EntryId == (Id{}) || len(node.read.Body.GetNodeId()) != recordIdByteCount {
			return refuse("an entry of its context is not whole")
		}
		for _, part := range node.itemNode.Body.GetParts() {
			if part == nil || part.GetOmitted() {
				return refuse("a part of its context was left out")
			}
			if _, ok := node.itemNode.PartBytes[part.GetPointer()]; !ok {
				return refuse("a part of its context is not held")
			}
		}
		id, _ := node.read.NodeId()
		if id == (Id{}) || seen[id] || !harnessCrossingCount(&fields.Nodes, 1) {
			return refuse("its context names an entry twice")
		}
		seen[id] = true
		hash.Write(id[:])
		if node.read.Flagged {
			fields.Flagged++
		}
		if node.read.Untrusted || node.untrusted {
			fields.Untrusted++
		}
		if harnessCrossingNote(node.entry) {
			continue
		}
		msg := node.entry.Message()
		if msg == nil {
			return refuse(fmt.Sprintf("its context holds a %s entry, %s", node.entry.Type(), harnessCrossingNamed(node.entry.object.str("customType"))))
		}
		switch msg.Role() {
		case HarnessPiRoleToolResult:
			if !harnessCrossingResult(fields, node, msg, asked) {
				return refuse("its context holds the result of a tool it cannot count, " + harnessCrossingNamed(msg.ToolName()))
			}
		case HarnessPiRoleAssistant:
			for _, call := range msg.ToolCalls() {
				asked[call.Id] = call
			}
		case HarnessPiRoleSystem, HarnessPiRoleUser:
		default:
			// Compactions and custom nodes may conceal prior results.
			return refuse("its context holds a message that may hide results, " + string(msg.Role()))
		}
	}
	if int(fields.Flagged) != plan.FlaggedCount || int(fields.Untrusted) != plan.UntrustedCount {
		return refuse("its counts are not the plan's")
	}
	return fields, hash.Sum(nil), nil
}
