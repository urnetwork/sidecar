//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// One subscription per link. The caller supplies its verified host
// name through the original roster binding, never in a received event.
type harnessRemoteEventStream struct {
	name    string
	agents  []string
	status  bool
	cursor  map[string]uint64
	replies chan *HarnessRpcResponse
	deliver func(*HarnessEvent)
	// a management watch's options, whose success says where each agent's
	// events begin, and what it said
	options *HarnessWatchOptions
	start   *harnessWatchStart
}

// Takes where the host says the events begin, before the first is read. An
// older host names none.
func (self *harnessRemoteEventStream) begin(response *HarnessRpcResponse) error {
	if self.options == nil || response.Data == nil {
		return nil
	}
	start := &harnessWatchStart{}
	if json.Unmarshal(response.Data, start) != nil || !start.valid(self.options) {
		return fmt.Errorf("%w: a watch that begins where none was asked", ErrHarnessRpcMalformed)
	}
	for name, seq := range start.From {
		self.cursor[name] = seq
	}
	self.start = start
	return nil
}

// Subscribe a sponsor management link to every agent or to one exact
// selection. The event sink only forwards to a person's view.
func (self *HarnessRemoteSession) Watch(ctx context.Context, options *HarnessWatchOptions, deliver func(*HarnessEvent)) error {
	_, err := self.watchFrom(ctx, options, deliver)
	return err
}

// As Watch, and answers the cursor each agent's events begin after, so that a view that has shown nothing yet can
// resume. Nil from an older host, which names none.
func (self *HarnessRemoteSession) watchFrom(ctx context.Context, options *HarnessWatchOptions, deliver func(*HarnessEvent)) (*harnessWatchStart, error) {
	if self == nil || options == nil || self.codec.Mode() != HarnessRpcModeManage || !sshAgentManagement(self.codec.link) ||
		sshRequestedManagement(self.codec.link) || deliver == nil {
		return nil, ErrHarnessRpcRefused
	}
	cmd := NewHarnessRpcCommand(self.codec.newId(), HarnessRpcManageSubscribe)
	if options.Agents != nil && cmd.SetField("agents", options.Agents) != nil ||
		options.From != nil && cmd.SetField("from", options.From) != nil ||
		options.Level != "" && cmd.SetField("level", options.Level) != nil ||
		options.resume != "" && cmd.SetField("resume", options.resume) != nil {
		return nil, ErrHarnessRpcRefused
	}
	stream, err := self.watchCommand(ctx, cmd, options, deliver)
	if err != nil {
		return nil, err
	}
	return stream.start, nil
}

// A session command never names an agent: the authenticated agent is
// read back from the fixed session before enabling replay. A nil after
// asks for no replay: a view that has shown nothing yet starts at the
// next event, while an app's Harness holds none before its first view.
func (self *HarnessRemoteSession) WatchSession(ctx context.Context, after *uint64, deliver func(*HarnessEvent)) error {
	if self == nil || self.codec.Mode() != HarnessRpcModeSession || (!sshAgentManagement(self.codec.link) && !sshJoinLink(self.codec.link, self.sessionId)) ||
		sshRequestedManagement(self.codec.link) || deliver == nil {
		return ErrHarnessRpcRefused
	}
	row, err := self.SessionAgent(ctx)
	if err != nil {
		return err
	}
	cmd := NewHarnessRpcCommand(self.codec.newId(), HarnessRpcSubscribe)
	agent := row.Id.String()
	opts := &HarnessWatchOptions{Agents: []string{agent}}
	if after != nil {
		if cmd.SetField("from_seq", *after) != nil {
			return ErrHarnessRpcRefused
		}
		opts.From = map[string]uint64{agent: *after}
	}
	_, err = self.watchCommand(ctx, cmd, opts, deliver)
	return err
}

// Resolve the concrete agent chosen by the receiving session, not the
// caller's session id. Never use this identity after grant withdrawal.
func (self *HarnessRemoteSession) SessionAgent(ctx context.Context) (*HarnessManageAgent, error) {
	if self == nil || self.codec.Mode() != HarnessRpcModeSession || (!sshAgentManagement(self.codec.link) && !sshJoinLink(self.codec.link, self.sessionId)) || sshRequestedManagement(self.codec.link) {
		return nil, ErrHarnessRpcRefused
	}
	cmd := NewHarnessRpcCommand(self.codec.newId(), HarnessRpcGetState)
	response, err := self.Call(ctx, cmd)
	if err != nil {
		return nil, err
	}
	row := &HarnessManageAgent{}
	if response == nil || !response.Success || json.Unmarshal(response.Data, row) != nil || row.Id == (Id{}) || row.Run == (Id{}) || self.sessionId != (Id{}) && self.sessionId != row.Run {
		return nil, ErrHarnessRpcRefused
	}
	return row, nil
}

// Reserve the receive loop while still holding the ordinary request slot.
func (self *HarnessRemoteSession) watchCommand(ctx context.Context, cmd *HarnessRpcCommand, opts *HarnessWatchOptions, deliver func(*HarnessEvent)) (*harnessRemoteEventStream, error) {
	stream := &harnessRemoteEventStream{name: self.targetName, agents: slices.Clone(opts.Agents), cursor: map[string]uint64{}, status: opts.Level == "status",
		replies: make(chan *HarnessRpcResponse), deliver: deliver}
	if stream.name == "" {
		return nil, ErrHarnessRpcRefused
	}
	for name, seq := range opts.From {
		stream.cursor[name] = seq
	}
	if cmd.Type == HarnessRpcManageSubscribe {
		stream.options = opts
	}
	response, err := self.callStream(ctx, cmd, cmd.Type, nil, stream)
	if err != nil {
		return nil, err
	}
	if response == nil || !response.Success {
		return nil, ErrHarnessRpcRefused
	}
	return stream, nil
}

// A single reader demultiplexes push events and command replies. A
// separate bounded callback queue prevents a slow UI from blocking RPC.
func (self *HarnessRemoteSession) receiveEvents(stream *harnessRemoteEventStream) {
	defer self.Close()
	events := make(chan *HarnessEvent, max(1, self.codec.settings.EventSubscriberBufferCount))
	go func() {
		for {
			select {
			case <-self.closed:
				return
			case event := <-events:
				if err := self.refusal(self.life, self.codec.Mode()); err != nil {
					self.fail(err)
					return
				}
				stream.deliver(event)
			}
		}
	}()
	for {
		response, event, err := self.codec.ReadRecord()
		if err == nil {
			err = self.refusal(self.life, self.codec.Mode())
		}
		if err != nil {
			self.fail(err)
			return
		}
		if response != nil {
			select {
			case <-self.closed:
				return
			case stream.replies <- response:
			}
			continue
		}
		if event == nil || event.Enclave != "" || event.Seq <= stream.cursor[event.Agent] || len(stream.agents) != 0 && !slices.Contains(stream.agents, event.Agent) {
			self.fail(fmt.Errorf("%w: an event out of order, or of another agent", ErrHarnessRpcMalformed))
			return
		}
		clean := harnessRemoteEvent(event, stream.status)
		if clean == nil {
			self.fail(fmt.Errorf("%w: an event of type %.40q does not cross", ErrHarnessRpcMalformed, event.Type))
			return
		}
		stream.cursor[event.Agent] = event.Seq
		clean.Enclave = stream.name
		select {
		case events <- clean:
		default:
			self.fail(errors.New("this device fell behind the events"))
			return
		}
	}
}

// The receive loop owns reads once the remote acknowledges a
// subscription. Cancellation interrupts an unanswered command.
func (self *HarnessRemoteSession) receiveReply(ctx context.Context) (*HarnessRpcResponse, *HarnessEvent, error) {
	if self.stream == nil {
		return self.codec.ReadRecord()
	}
	select {
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case <-self.closed:
		return nil, nil, ErrHarnessRpcClosed
	case response := <-self.stream.replies:
		return response, nil, nil
	}
}
