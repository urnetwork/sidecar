//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The receiver replays its own incarnation's journal and tails changes
// through the same ordered cursor. A roster permission is never a subscription.
package sidecar

import (
	"encoding/json"
	"maps"
	"slices"
)

// A missing list selects the person's entire remote Harness. An explicit
// list never expands to new agents. Omitted cursors start at the live edge, and 0 at the oldest event the receiver keeps.
type HarnessWatchOptions struct {
	Agents []string          `json:"agents,omitempty"`
	From   map[string]uint64 `json:"from,omitempty"`
	Level  string            `json:"level,omitempty"`
	// Set where From is what a watch had shown when its link ended (harnessWatchResumeNamed, harnessWatchResumeAll).
	resume string
}

// How a watch is taken up again on a new link. A cursor of a first watch that
// the host can't read from is refused. One of a watch taken up again is
// answered at what the host still has, and names the agent as lost, since a
// refusal would be met again at every dial.
const (
	// The agents the options name, or those that stand now.
	harnessWatchResumeNamed = "named"
	// The whole Harness: an agent without a cursor was launched since, and is
	// read from its first event.
	harnessWatchResumeAll = "all"
)

// What a subscription's success says: the seq each agent's events begin after, by its id. A link that ends before the first
// event resumes from there. An asker from 0 is told of the oldest event kept, so a start past 0 says that the agent has
// earlier events which are gone here: what comes is not the whole.
type harnessWatchStarted struct {
	Starts map[string]uint64 `json:"starts"`
	// The agents whose events since the cursor given are not all kept, of a watch taken up again.
	Lost []string `json:"lost,omitempty"`
}

// A start names only agents the options select, and never moves a cursor they gave but from 0 or where it says so.
func (self *harnessWatchStarted) valid(options *HarnessWatchOptions) bool {
	for _, name := range self.Lost {
		_, given := options.From[name]
		if _, ok := harnessWatchId(name); !ok || options.resume == "" || !given && options.resume != harnessWatchResumeAll {
			return false
		}
	}
	for name, seq := range self.Starts {
		if _, ok := harnessWatchId(name); !ok || len(options.Agents) != 0 && !slices.Contains(options.Agents, name) {
			return false
		}
		if after := options.From[name]; after != 0 && after != seq && !slices.Contains(self.Lost, name) {
			return false
		}
	}
	return true
}

// Whether a watch of options that begins with this start has all it asks: each agent it names, and every event past a
// cursor it brings. From 0 it takes what is kept.
func (self *harnessWatchStarted) serves(options *HarnessWatchOptions) bool {
	for _, name := range options.Agents {
		if _, open := self.Starts[name]; !open {
			return false
		}
	}
	for name, after := range options.From {
		seq, open := self.Starts[name]
		if !open && slices.Contains(self.Lost, name) || open && after != 0 && after < seq {
			return false
		}
	}
	return true
}

// The start in the receiver's success to a watch of options, or false for one that nobody asked for. A receiver from an
// earlier version says nothing, and has every event past the cursors asked, for it would have refused.
func harnessWatchStartOf(data json.RawMessage, options *HarnessWatchOptions) (start *harnessWatchStarted, ok bool) {
	start = &harnessWatchStarted{}
	if len(data) == 0 || string(data) == "null" {
		start.Starts = maps.Clone(options.From)
		return start, true
	}
	if json.Unmarshal(data, start) != nil || !start.valid(options) {
		return nil, false
	}
	return start, true
}

// The seq that each agent's events come after, of a first watch of options: its own cursor for an agent that the start
// does not name, which closed and said nothing more.
func (self *harnessWatchStarted) seqs(options *HarnessWatchOptions) map[string]uint64 {
	seqs := map[string]uint64{}
	maps.Copy(seqs, options.From)
	maps.Copy(seqs, self.Starts)
	return seqs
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
	if cmd.Field("resume") != nil {
		count++
		if !cmd.Decode("resume", &opts.resume) || opts.resume != harnessWatchResumeNamed && opts.resume != harnessWatchResumeAll ||
			opts.resume == harnessWatchResumeAll && len(opts.Agents) != 0 {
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
		if request.Title == harnessFailureModelTitle {
			// what a person who took another model picks from: names the catalog's grammar takes, and no other text
			clean.Title = harnessFailureModelTitle
			for _, choice := range request.Options {
				if _, err := InferParseModelName(choice, DefaultInferSettings()); err == nil && !slices.Contains(clean.Options, choice) {
					clean.Options = append(clean.Options, choice)
				}
			}
			if len(clean.Options) == 0 {
				return nil
			}
			break
		}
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
		if request.Facts != nil && request.Facts.MaybeCharged {
			// a retry from here may pay a second time too
			clean.Message = HarnessUiMaybeChargedText
			clean.Facts = &HarnessUiFacts{MaybeCharged: true}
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
		if !harnessStatusWatched(event.Type) {
			return nil
		}
		state := NewHarnessEvent(event.Type)
		state.Agent, state.Seq = event.Agent, event.Seq
		return state
	}
	switch event.Type {
	case HarnessEventApprovalPending, HarnessEventApprovalResolved, HarnessEventAttachStatus, HarnessEventAttestation,
		// each device has its own views drawn again, once its own list holds the decision (harness_remote_shown.go)
		HarnessEventRedaction:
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
