//go:build !ios_extension && !sidecar_http && !js

// The receiver replays its own incarnation's journal and tails changes
// through the same ordered cursor. A roster permission is never a subscription.
package sidecar

import (
	"context"
	"encoding/json"
	"slices"
)

// A missing list selects the person's entire remote Harness. An explicit
// list never expands to new agents. Omitted cursors start at the live edge.
type HarnessWatchOptions struct {
	Agents []string          `json:"agents,omitempty"`
	From   map[string]uint64 `json:"from,omitempty"`
	Level  string            `json:"level,omitempty"`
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
	if request == nil || request.Id == "" || request.continuationReview != "" {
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

// Filter independently at both ends. Never accept a relayed local
// approval, input, dialog response, link state or attestation as genuine.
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
	case HarnessEventApprovalPending, HarnessEventApprovalResolved, HarnessEventUiResponse, HarnessEventAttachStatus, HarnessEventAttestation:
		return nil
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

// One verified session or sponsor link. Waiting on changed only tails
// this connection's log, without creating an agent wait or work claim.
type harnessWatchSender struct {
	codec     *HarnessRpcCodec
	harness   *Harness
	selected  Id
	authorize func(context.Context) bool
	options   *HarnessWatchOptions
	cancel    context.CancelFunc
}

// The selector carries no rights. Check the actual host, live person
// link and current enrollment before each release of journal bytes.
func (self *harnessWatchSender) allowed(ctx context.Context) bool {
	link := self.codec.link
	session := self.selected != (Id{}) && self.codec.Mode() == HarnessRpcModeSession && sshJoinLink(link, sshJoinedRun(link))
	return ctx.Err() == nil && self.codec.endedErr() == nil && (sshAgentManagement(link) || session) &&
		!sshRequestedManagement(self.codec.link) && self.authorize(ctx)
}

// Terminate any journal wait even if no further events are emitted.
func (self *harnessWatchSender) close() {
	if self.cancel != nil {
		self.cancel()
	}
}

// Pin the starting cursor before acknowledgement, so the first event
// after the caller sees success cannot disappear between read and tail.
func (self *harnessWatchSender) subscribe(ctx context.Context, cmd *HarnessRpcCommand) error {
	refuse := func() error {
		return self.codec.WriteResponse(NewHarnessRpcFailure(cmd.Id, cmd.Type, harnessRpcManageRefusal))
	}
	opts, ok := harnessWatchOptions(cmd, self.selected)
	if !ok || self.cancel != nil || !self.allowed(ctx) || self.harness.stamper == nil {
		return refuse()
	}
	view := self.harness.viewLog()
	rows, err := self.harness.manageListAgents()
	if err != nil {
		return refuse()
	}
	next := map[Id]uint64{}
	for _, row := range rows.Agents {
		name := row.Id.String()
		if len(opts.Agents) > 0 && !slices.Contains(opts.Agents, name) {
			continue
		}
		seq := self.harness.stamper.seqOf(row.Id)
		view.open(row.Id, seq)
		if after, specified := opts.From[name]; specified {
			if after > seq || view.read(row.Id, after, 1, self.codec.settings.RpcLineByteCount).gap {
				return refuse()
			}
			seq = after
		}
		next[row.Id] = seq
	}
	if len(opts.Agents) > 0 && len(opts.Agents) != len(next) {
		return refuse()
	}
	for name := range opts.From {
		id, _ := harnessWatchId(name)
		if _, open := next[id]; !open {
			return refuse()
		}
	}
	if !self.allowed(ctx) {
		return refuse()
	}
	life, cancel := context.WithCancel(ctx)
	self.cancel, self.options = cancel, opts
	reply, err := NewHarnessRpcSuccess(cmd.Id, cmd.Type, nil)
	if err != nil {
		return err
	}
	// Attach before acknowledging. A prompt sent immediately after
	// success already has the person's listener on its run.
	attached := map[Id]func(){}
	if sshJoinedRun(self.codec.link) == (Id{}) && opts.Level != "status" && self.harness.ui != nil {
		for _, row := range rows.Agents {
			if _, selected := next[row.Id]; selected && attached[row.Run] == nil {
				attached[row.Run] = self.harness.ui.AttachPerson(row.Run)
			}
		}
	}
	if !self.allowed(ctx) {
		for _, detach := range attached {
			detach()
		}
		return ErrHarnessRpcRefused
	}
	if err := self.codec.WriteResponse(reply); err != nil {
		for _, detach := range attached {
			detach()
		}
		return err
	}
	go self.tail(life, view, next, attached)
	return nil
}

// A gap is a failed subscription, never silently resumed at newer data.
// The journal wake is sampled before enumerating agents to include a
// newly launched root even when the initial roster was empty.
func (self *harnessWatchSender) tail(ctx context.Context, view *harnessViewLog, next map[Id]uint64, attached map[Id]func()) {
	defer self.codec.Close()
	defer func() {
		for _, detach := range attached {
			detach()
		}
	}()
	for self.allowed(ctx) {
		view.stateLock.Lock()
		changed := view.changed
		view.stateLock.Unlock()
		rows, err := self.harness.manageListAgents()
		if err != nil {
			return
		}
		active := map[Id]bool{}
		for _, row := range rows.Agents {
			if len(self.options.Agents) != 0 && !slices.Contains(self.options.Agents, row.Id.String()) {
				continue
			}
			active[row.Run] = true
			if sshJoinedRun(self.codec.link) == (Id{}) && self.options.Level != "status" && attached[row.Run] == nil && self.harness.ui != nil {
				attached[row.Run] = self.harness.ui.AttachPerson(row.Run)
			}
			if _, known := next[row.Id]; !known {
				next[row.Id] = 0
			}
		}
		for run, detach := range attached {
			if !active[run] {
				detach()
				delete(attached, run)
			}
		}
		for id, after := range next {
			read := view.read(id, after, max(1, self.codec.settings.DaemonViewReplyEventCount), self.codec.settings.DaemonViewReplyByteCount)
			if read.gap {
				return
			}
			for _, raw := range read.events {
				var event HarnessEvent
				if json.Unmarshal(raw, &event) != nil || event.Agent != id.String() || event.Seq <= after {
					return
				}
				if event.Type == HarnessEventWorkUpdate {
					if !self.workCurrent(ctx, id, &event) {
						continue
					}
				}
				send := harnessRemoteEvent(&event, self.options.Level == "status")
				if send == nil || sshJoinedRun(self.codec.link) != (Id{}) && send.UiRequest() != nil {
					continue
				}
				if !self.allowed(ctx) || self.codec.WriteEvent(send) != nil {
					return
				}
			}
			next[id] = read.next
			if read.closed {
				delete(next, id)
			}
			if len(read.events) > 0 {
				changed = nil
			}
		}
		if changed == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
	}
}

// Check the same open agent and run before forwarding work state.
func (self *harnessWatchSender) workCurrent(ctx context.Context, id Id, event *HarnessEvent) bool {
	update := event.WorkUpdate()
	if update == nil || !self.allowed(ctx) {
		return false
	}
	_, err := self.harness.workAgent(id, update.RunId)
	return err == nil
}
