//go:build !ios_extension && !sidecar_http && !js

// The local UI and a confirmed daemon person use the same restricted
// session channel. Join cannot open or reuse a management connection.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
)

// Only the exact wire form produced by this caller. Duplicate fields,
// alternate spellings and hidden arguments must never broaden a join.
func harnessJoinExact(body json.RawMessage, args any) bool {
	data, err := json.Marshal(args)
	return err == nil && bytes.Equal(bytes.TrimSpace(body), data)
}

// A live link must still address the same session and grant. A lost
// lease invalidates even buffered material, with no automatic redial.
func (self *harnessRemoteControlView) joinedCurrent(ctx context.Context) bool {
	self.lock.Lock()
	live := !self.closed && !self.overflow
	self.lock.Unlock()
	session := self.session
	return live && self.joined && self.link == nil && session != nil && self.attached != (Id{}) && sshJoinLink(session.codec.link, session.sessionId) && session.allowed(ctx)
}

// Confirm the binding again before displaying buffered events. Empty
// polls need only the live link and never read the session vault.
func (self *harnessRemoteControlView) joinedAgent(ctx context.Context) (*HarnessManageAgent, error) {
	row, err := self.session.SessionAgent(ctx)
	if err != nil || row == nil || row.Id != self.attached || row.Run != self.session.sessionId {
		return nil, ErrHarnessRpcRefused
	}
	return row, nil
}

// Use the session's own command slot for prompts and watch. Management,
// file operations, dialogs and all other agent commands are unreachable.
func (self *harnessRemoteControlView) joinedCall(ctx context.Context, p *HarnessRemoteParams) (*HarnessRemoteReply, error) {
	if !self.joinedCurrent(ctx) {
		return nil, ErrHarnessRpcRefused
	}
	session := self.session
	agent := self.attached.String()
	reply := &HarnessRemoteReply{Joined: true}
	switch p.Operation {
	case "join":
		args := map[string]string{"session": session.sessionId.String()}
		if !harnessJoinExact(p.Body, args) {
			return nil, ErrHarnessRpcRefused
		}
		row, err := self.joinedAgent(ctx)
		if err != nil {
			return nil, err
		}
		reply.View, reply.Agent = self.id.String(), agent
		reply.Agents = []HarnessManageAgent{*row}
	case "command":
		var args HarnessRemoteCommand
		if !harnessRemoteBody(p.Body, &args) || !harnessJoinExact(p.Body, args) || args.Agent != agent || args.Mode != HarnessRpcPrompt || args.Text == "" {
			return nil, ErrHarnessRpcRefused
		}
		cmd := NewHarnessRpcCommand(session.codec.newId(), HarnessRpcPrompt)
		if cmd.SetField("message", args.Text) != nil {
			return nil, ErrHarnessRpcRefused
		}
		result, err := session.Call(ctx, cmd)
		if err != nil {
			return nil, fmt.Errorf("%w: joined prompt transport", ErrHarnessRpcRefused)
		}
		if result == nil || !result.Success {
			return nil, fmt.Errorf("%w: joined prompt declined by receiver", ErrHarnessRpcRefused)
		}
	case "watch":
		var options HarnessWatchOptions
		if !harnessRemoteBody(p.Body, &options) || !harnessJoinExact(p.Body, options) ||
			options.Level != "" && options.Level != "all" ||
			len(options.Agents) != 0 && (len(options.Agents) != 1 || options.Agents[0] != agent) {
			return nil, ErrHarnessRpcRefused
		}
		for name := range options.From {
			if name != agent {
				return nil, ErrHarnessRpcRefused
			}
		}
		var after *uint64
		if seq, resumes := options.From[agent]; resumes {
			after = &seq
		}
		start, err := session.WatchSession(ctx, after, func(event *HarnessEvent) { self.deliver(session, event) })
		if err != nil {
			return nil, err
		}
		reply.Starts = map[string]uint64{agent: start}
	case "events":
		if !harnessRemoteBody(p.Body, &struct{}{}) {
			return nil, ErrHarnessRpcRefused
		}
		events, _, err := self.read()
		if err != nil {
			return nil, err
		}
		if len(events) > 0 {
			if _, err := self.joinedAgent(ctx); err != nil {
				return nil, err
			}
		}
		reply.Events = events
	default:
		return nil, ErrHarnessRpcRefused
	}
	if !self.joinedCurrent(ctx) {
		return nil, ErrHarnessRpcRefused
	}
	return reply, nil
}
