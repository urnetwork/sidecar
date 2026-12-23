//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// ErrHarnessRemoteOutdated: the other device answers, and declines to begin a session's events at the oldest it keeps. It
// runs a version that knows only a watch of every event since the first, and no longer has the first: it needs an update,
// and the session goes on there.
var ErrHarnessRemoteOutdated = errors.New("the other device needs an update before this session can be shown here")

// ErrHarnessRemoteMissed: while the connection was down the other device let go of events that a view of it had not had, or
// one of the agents it showed closed there. The view ends, since it can't go on without saying so. Opened again it begins
// at the oldest event that the device keeps.
var ErrHarnessRemoteMissed = errors.New("some events of this session were missed while the connection was down: open it again")

// The other device answered a watch with a refusal, as against one that this device did not send.
var errHarnessWatchDeclined = fmt.Errorf("%w: watch declined by the receiver", ErrHarnessRpcRefused)

// One subscription per link. The caller supplies its verified host
// name through the original roster binding, never in a received event.
type harnessRemoteEventStream struct {
	name    string
	agents  []string
	status  bool
	cursor  map[string]uint64
	replies chan *HarnessRpcResponse
	deliver func(*HarnessEvent)
}

// Subscribe a sponsor management link to every agent or to one exact
// selection. The event sink only forwards to a person's view. starts is
// the seq that each agent's events come after (harnessWatchStarts).
func (self *HarnessRemoteSession) Watch(ctx context.Context, options *HarnessWatchOptions, deliver func(*HarnessEvent)) (starts map[string]uint64, err error) {
	if self == nil || options == nil || self.codec.Mode() != HarnessRpcModeManage || !sshAgentManagement(self.codec.link) ||
		sshRequestedManagement(self.codec.link) || deliver == nil {
		return nil, ErrHarnessRpcRefused
	}
	cmd := NewHarnessRpcCommand(self.codec.newId(), HarnessRpcManageSubscribe)
	if options.Agents != nil && cmd.SetField("agents", options.Agents) != nil ||
		options.From != nil && cmd.SetField("from", options.From) != nil ||
		options.Level != "" && cmd.SetField("level", options.Level) != nil {
		return nil, ErrHarnessRpcRefused
	}
	return self.watchCommand(ctx, cmd, options, deliver)
}

// A session command never names an agent: the authenticated agent is
// read back from the fixed session before enabling replay. From 0 the
// events begin at the oldest the receiver keeps: a start past 0 says that
// the earlier ones are gone there, and what comes is not the whole.
func (self *HarnessRemoteSession) WatchSession(ctx context.Context, after uint64, deliver func(*HarnessEvent)) (start uint64, err error) {
	if self == nil || self.codec.Mode() != HarnessRpcModeSession || (!sshAgentManagement(self.codec.link) && !sshJoinLink(self.codec.link, self.sessionId)) ||
		sshRequestedManagement(self.codec.link) || deliver == nil {
		return 0, ErrHarnessRpcRefused
	}
	row, err := self.SessionAgent(ctx)
	if err != nil {
		return 0, err
	}
	cmd := NewHarnessRpcCommand(self.codec.newId(), HarnessRpcSubscribe)
	if cmd.SetField("from_seq", after) != nil {
		return 0, ErrHarnessRpcRefused
	}
	agent := row.Id.String()
	starts, err := self.watchCommand(ctx, cmd, &HarnessWatchOptions{Agents: []string{agent}, From: map[string]uint64{agent: after}}, deliver)
	if after == 0 && errors.Is(err, errHarnessWatchDeclined) {
		// one that only lacks the first event answers this still, as against one that ended the session or the grant
		if again, stateErr := self.SessionAgent(ctx); stateErr == nil && again.Id == row.Id && again.Run == row.Run {
			return 0, ErrHarnessRemoteOutdated
		}
	}
	if err != nil {
		return 0, err
	}
	return starts[agent], nil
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
func (self *HarnessRemoteSession) watchCommand(ctx context.Context, cmd *HarnessRpcCommand, opts *HarnessWatchOptions, deliver func(*HarnessEvent)) (starts map[string]uint64, err error) {
	stream := &harnessRemoteEventStream{name: self.targetName, agents: slices.Clone(opts.Agents), cursor: map[string]uint64{}, status: opts.Level == "status",
		replies: make(chan *HarnessRpcResponse), deliver: deliver}
	if stream.name == "" {
		return nil, ErrHarnessRpcRefused
	}
	for name, seq := range opts.From {
		stream.cursor[name] = seq
	}
	response, err := self.callStream(ctx, cmd, cmd.Type, nil, stream)
	if err != nil {
		return nil, err
	}
	if response == nil || !response.Success {
		return nil, errHarnessWatchDeclined
	}
	starts, ok := harnessWatchStarts(response.Data, opts)
	if !ok {
		self.Close()
		return nil, ErrHarnessRpcMalformed
	}
	return starts, nil
}

// A single reader demultiplexes push events and command replies. A
// separate bounded callback queue prevents a slow UI from blocking RPC.
func (self *HarnessRemoteSession) receiveEvents(stream *harnessRemoteEventStream) {
	defer self.Close()
	events := NewHarnessEventQueue(self.codec.settings)
	go func() {
		for {
			event := events.Take()
			if event == nil {
				select {
				case <-self.closed:
					return
				case <-events.Wake():
				}
				continue
			}
			select {
			case <-self.closed:
				return
			default:
			}
			if !self.allowed(self.life) {
				self.Close()
				return
			}
			stream.deliver(event)
		}
	}()
	for self.allowed(self.life) {
		response, event, err := self.codec.ReadRecord()
		if err != nil || !self.allowed(self.life) {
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
			return
		}
		clean := harnessRemoteEvent(event, stream.status)
		if clean == nil {
			return
		}
		stream.cursor[event.Agent] = event.Seq
		clean.Enclave = stream.name
		// text joins what a slow view has waiting; one that falls further behind ends, and resumes from its cursor
		if !events.Offer(clean) {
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
