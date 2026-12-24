//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The receiver replays its own incarnation's journal and tails changes
// through the same ordered cursor. A roster permission is never a subscription.
package sidecar

import (
	"encoding/json"
	"slices"
)

// A missing list selects the person's entire remote Harness. An explicit
// list never expands to new agents. Omitted cursors start at the live edge, and 0 at the oldest event the receiver keeps.
type HarnessWatchOptions struct {
	Agents []string          `json:"agents,omitempty"`
	From   map[string]uint64 `json:"from,omitempty"`
	Level  string            `json:"level,omitempty"`
}

// What a success says of the agents a watch has as it begins: the seq each one's events come after, by its id. An asker
// from 0 is told of the oldest event kept, so a start past 0 says that the agent has earlier events which are gone here:
// what comes is not the whole. A receiver from an earlier version says nothing, and refuses that instead.
type harnessWatchStarted struct {
	Starts map[string]uint64 `json:"starts"`
}

// The seq that each agent's events come after, as the receiver's success to a watch of opts says it: only of an agent that
// was asked for, and only past the cursor asked where that is 0. A receiver from an earlier version says nothing, and
// has every event past the cursors asked, for it would have refused.
func harnessWatchStarts(data json.RawMessage, opts *HarnessWatchOptions) (starts map[string]uint64, ok bool) {
	starts = map[string]uint64{}
	for name, after := range opts.From {
		starts[name] = after
	}
	if len(data) == 0 || string(data) == "null" {
		return starts, true
	}
	var started harnessWatchStarted
	if json.Unmarshal(data, &started) != nil {
		return nil, false
	}
	for name, start := range started.Starts {
		if _, ok := harnessWatchId(name); !ok || len(opts.Agents) != 0 && !slices.Contains(opts.Agents, name) {
			return nil, false
		}
		if after := opts.From[name]; after != 0 && start != after {
			return nil, false
		}
		starts[name] = start
	}
	return starts, true
}

// Accept the canonical id spelling and no extra origin or authority fields.
func harnessWatchId(value string) (Id, bool) {
	id, err := ParseId(value)
	return id, err == nil && id != (Id{}) && id.String() == value
}

// A session's target is established by the receiver, never supplied by
// the subscription. A caller may request status instead of content.
func harnessWatchOptions(cmd *HarnessRpcCommand, session Id) (*HarnessWatchOptions, bool) {
	if cmd == nil || cmd.Id == "" || cmd.Origin == nil || cmd.Origin.Kind != HarnessOriginPerson {
		return nil, false
	}
	opts := &HarnessWatchOptions{}
	if session != (Id{}) {
		if cmd.Type != HarnessRpcSubscribe || len(cmd.fields) > 1 {
			return nil, false
		}
		opts.Agents = []string{session.String()}
		if len(cmd.fields) == 1 {
			var after uint64
			if !cmd.Decode("from_seq", &after) || string(cmd.Field("from_seq")) == "null" {
				return nil, false
			}
			opts.From = map[string]uint64{session.String(): after}
		}
		return opts, true
	}
	if cmd.Type != HarnessRpcManageSubscribe {
		return nil, false
	}
	count := 0
	if cmd.Field("agents") != nil {
		count++
		if !cmd.Decode("agents", &opts.Agents) || len(opts.Agents) == 0 {
			return nil, false
		}
	}
	if cmd.Field("from") != nil {
		count++
		if !cmd.Decode("from", &opts.From) || opts.From == nil {
			return nil, false
		}
	}
	if cmd.Field("level") != nil {
		count++
		if !cmd.Decode("level", &opts.Level) || opts.Level != "status" && opts.Level != "all" {
			return nil, false
		}
	}
	if len(cmd.fields) != count {
		return nil, false
	}
	ids := map[string]bool{}
	for _, name := range opts.Agents {
		if _, ok := harnessWatchId(name); !ok || ids[name] {
			return nil, false
		}
		ids[name] = true
	}
	for name := range opts.From {
		if _, ok := harnessWatchId(name); !ok || len(ids) != 0 && !ids[name] {
			return nil, false
		}
	}
	return opts, true
}

// Contacts, disclosures and payment decisions have their own channels.
// Reconstruct only known dialog choices, discarding any supplied labels
// and text. A remote input dialog is never a credential or approval UI.
func harnessRelayedDialog(request *HarnessUiRequest) *HarnessUiRequest {
	if request == nil || request.Id == "" || request.continuationReview != "" || request.stopWitness != ([32]byte{}) {
		return nil
	}
	clean := &HarnessUiRequest{Id: request.Id, Method: request.Method}
	switch request.Method {
	case HarnessUiDisclosure:
		if request.DisclosureId == "" || request.DisclosureVersion == 0 {
			return nil
		}
		clean.DisclosureId = request.DisclosureId
		clean.DisclosureVersion = request.DisclosureVersion
	case HarnessUiSelect:
		clean.Title = "Remote model failure"
		clean.Purpose = HarnessUiPurposeModelFailure
		for _, choice := range request.Options {
			switch choice {
			case HarnessFailureRetry, HarnessFailureAnotherModel, HarnessFailureLocal:
				if !slices.Contains(clean.Options, choice) {
					clean.Options = append(clean.Options, choice)
				}
			}
		}
		if len(clean.Options) == 0 {
			return nil
		}
	case HarnessUiConfirm:
		// The only confirmation that can be reconstituted from the model
		// failure choices is a retry. No approval or tool prompt qualifies.
		if request.Title != HarnessFailureRetry || request.Message != "" {
			return nil
		}
		clean.Title = HarnessFailureRetry
	default:
		return nil
	}
	return clean
}

// That a dialog ended, and nothing of how: its id alone, for whoever shows it still.
func harnessRelayedDialogEnd(event *HarnessEvent) *HarnessEvent {
	id := ""
	if !event.Decode("id", &id) || id == "" {
		return nil
	}
	return NewHarnessUiResponseEvent(&HarnessUiResponse{Id: id})
}

// Filter independently at both ends. Never accept a relayed local
// approval, input, link state or attestation as genuine, and of a dialog's
// answer only that there was one.
func harnessRemoteEvent(event *HarnessEvent, status bool) *HarnessEvent {
	if event == nil || event.Seq == 0 || event.Enclave != "" || !HarnessEventTypeRegistered(event.Type) {
		return nil
	}
	if _, ok := harnessWatchId(event.Agent); !ok {
		return nil
	}
	if status {
		switch event.Type {
		case HarnessEventAgentStart, HarnessEventAgentEnd, HarnessEventAgentSettled, HarnessEventAgentExited, HarnessEventAgentSpawned:
			state := NewHarnessEvent(event.Type)
			state.Agent, state.Seq = event.Agent, event.Seq
			return state
		}
		return nil
	}
	switch event.Type {
	case HarnessEventApprovalPending, HarnessEventApprovalResolved, HarnessEventAttachStatus, HarnessEventAttestation:
		return nil
	case HarnessEventUiResponse:
		clean := harnessRelayedDialogEnd(event)
		if clean == nil {
			return nil
		}
		clean.Agent, clean.Seq = event.Agent, event.Seq
		return clean
	case HarnessEventUiRequest:
		request := harnessRelayedDialog(event.UiRequest())
		if request == nil {
			return nil
		}
		clean := NewHarnessUiRequestEvent(request)
		clean.Agent, clean.Seq = event.Agent, event.Seq
		return clean
	}
	return event.Clone()
}
