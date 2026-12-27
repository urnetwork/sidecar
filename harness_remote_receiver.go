//go:build !ios_extension && !sidecar_http && !js

// Receiving end of a verified native Harness link. One session names
// one open run and one agent in the receiving Harness.

package sidecar

import (
	"context"
)

// The editor holds read versions and the allowed paths for one link.
type remoteHarnessFileReceiver interface {
	FileSessionHandler(agentId Id) func(context.Context, *HarnessRpcCommand) (*HarnessRpcResponse, error)
}

// A session id is a run id, as in the management listing and a session
// export. The caller never supplies the file editor's agent id.
func (self *Harness) remoteSessionAgent(sessionId Id) (*harnessAgent, error) {
	if self == nil || sessionId == (Id{}) {
		return nil, ErrHarnessRpcRefused
	}
	var selected *harnessAgent
	for _, entry := range self.Agents() {
		agent, ok := entry.(*harnessAgent)
		if !ok || agent.harness != self {
			continue
		}
		row, live := agent.manageListRow()
		if live && row.Run == sessionId {
			if selected != nil || row.Id == (Id{}) {
				return nil, ErrHarnessRpcRefused
			}
			selected = agent
		}
	}
	if selected == nil {
		return nil, ErrHarnessRpcRefused
	}
	return selected, nil
}

// Serve one previously authenticated channel, keeping the transport's
// grant check in force through the last response. A zero session selects
// management only, which has no editor.
func (self *Harness) serveRemoteAttach(ctx context.Context, args *HarnessRemoteSessionArgs, sessionId Id, editor remoteHarnessFileReceiver) error {
	if args == nil || args.Link == nil {
		return ErrHarnessRpcRefused
	}
	defer args.Link.Close()
	if runId := sshJoinedRun(args.Link); runId != (Id{}) && runId != sessionId {
		return ErrHarnessRpcRefused
	}
	header := args.Link.Header()
	if self != nil && header != nil && sessionId == (Id{}) && sshDeviceRunLaunch(args.Link, header.Origin) {
		return self.serveRemoteChild(ctx, args)
	}
	if self == nil || header == nil || header.Mode != HarnessAttachModeCarried || header.SidecarId == (Id{}) ||
		harnessOriginCheck(header.Origin) != nil ||
		(header.Origin.Kind != HarnessOriginPerson && (sessionId != (Id{}) || !sshDeviceRunList(args.Link, header.Origin) && !sshDeviceRunHosts(args.Link, header.Origin))) ||
		args.Authorize == nil || args.Authorize(ctx, args.Link, header.SidecarId) != nil {
		return ErrHarnessRpcRefused
	}
	if sessionId == (Id{}) {
		server, err := NewHarnessRpcServer(self, func(ctx context.Context, link HarnessAttachLink, peer Id, target *Harness) error {
			if target != self || peer != header.SidecarId {
				return ErrHarnessRpcRefused
			}
			return args.Authorize(ctx, link, peer)
		})
		if err != nil {
			return err
		}
		// Only the authenticated SSH endpoint supplies this target from
		// a current device or sponsor admission. Listing alone grants no sample.
		if sshJoinedRun(args.Link) == (Id{}) && args.target != (Id{}) && (header.Origin.Kind == HarnessOriginPerson || sshDeviceRunHosts(args.Link, header.Origin)) {
			id := args.target
			server.AllowHosts(func(ctx context.Context, link HarnessAttachLink, peer Id, target *Harness) error {
				pool := self.hostPool()
				// a paired device takes no sample, whatever its link asks for (D-ACL-29)
				if target != self || pool == nil || link != args.Link || peer != header.SidecarId || sshPairedLink(link) ||
					args.Authorize(ctx, link, peer) != nil {
					return ErrHarnessRpcRefused
				}
				source, ok := pool.sources[id]
				if !ok || !source.Local || !source.Allowed(ctx) {
					return ErrHarnessRpcRefused
				}
				return nil
			})
		}
		if args.enclaveEntry && header.Origin.Kind == HarnessOriginPerson && self.profile() == HarnessProfileEnclave {
			server.programEntry = func(ctx context.Context, command *HarnessRpcCommand) (*HarnessRpcResponse, error) {
				self.stateLock.Lock()
				entry := self.programEntry
				self.stateLock.Unlock()
				if entry == nil {
					return nil, ErrHarnessRpcRefused
				}
				return entry(ctx, header.SidecarId, command, func(ctx context.Context) error {
					return args.Authorize(ctx, args.Link, header.SidecarId)
				})
			}
		}
		return server.ServeManage(ctx, args.Link)
	}
	agent, err := self.remoteSessionAgent(sessionId)
	if err != nil {
		return err
	}
	joining := sshJoinedRun(args.Link) != (Id{})
	if joining {
		if !sshJoinLink(args.Link, sessionId) {
			return ErrHarnessRpcRefused
		}
		// a joined session stays here though nothing works in it, and one that was given up while idle is taken again first
		defer agent.lease.hold()()
		if !agent.sessionHeld(ctx) || !sshJoinHolder(args.Link, agent, sessionId) {
			return ErrHarnessRpcRefused
		}
		stop := context.AfterFunc(agent.lease.proved(), func() { args.Link.Close() })
		defer stop()
	}
	session := *args
	session.sessionId = sessionId
	session.receivingAgent = agent
	session.Settings = self.Settings()
	session.Authorize = func(ctx context.Context, link HarnessAttachLink, peer Id) error {
		if peer != header.SidecarId || args.Authorize(ctx, link, peer) != nil {
			return ErrHarnessRpcRefused
		}
		current, err := self.remoteSessionAgent(sessionId)
		if err != nil || current != agent ||
			joining && !sshJoinHolder(link, agent, sessionId) {
			return ErrHarnessRpcRefused
		}
		return ctx.Err()
	}
	var files HarnessRemoteHandler
	if !joining && editor != nil && args.enclaveEntry == (self.profile() == HarnessProfileEnclave) {
		files = editor.FileSessionHandler(agent.Id())
	}
	return ServeHarnessRemoteSession(ctx, &session, func(ctx context.Context, command *HarnessRpcCommand) (*HarnessRpcResponse, error) {
		if joining {
			if !sshJoinCommandAllowed(command) || !agent.lease.live() {
				return nil, ErrHarnessRpcRefused
			}
			if command.Type == HarnessRpcPrompt {
				return agent.joinedPrompt(ctx, sessionId, command)
			}
		}
		if command.Type == HarnessRpcGetMessages {
			if len(command.fields) != 0 {
				return nil, ErrHarnessRpcRefused
			}
			return agent.remoteMessages(ctx, args.Link, command)
		}
		if fileSessionCommand(command) && files != nil {
			return files(ctx, command)
		}
		return agent.remoteSessionCommand(ctx, command)
	})
}

// Ordinary commands on the one server-selected run. An unsupported
// option or operation must never silently select a different session.
func (self *harnessAgent) remoteSessionCommand(ctx context.Context, command *HarnessRpcCommand) (*HarnessRpcResponse, error) {
	var err error
	switch command.Type {
	case HarnessRpcGetState:
		row, live := self.manageListRow()
		if !live || len(command.fields) != 0 {
			return nil, ErrHarnessRpcRefused
		}
		return NewHarnessRpcSuccess(command.Id, command.Type, row)
	case HarnessRpcPrompt, HarnessRpcSteer, HarnessRpcFollowUp:
		var message string
		if len(command.fields) != 1 || !command.Decode("message", &message) || message == "" {
			return nil, ErrHarnessRpcRefused
		}
		switch command.Type {
		case HarnessRpcPrompt:
			err = self.PromptAs(ctx, command.Origin.elsewhere(), message, nil)
		case HarnessRpcSteer:
			err = self.SteerAs(ctx, command.Origin.elsewhere(), message)
		case HarnessRpcFollowUp:
			err = self.FollowUpAs(ctx, command.Origin.elsewhere(), message)
		}
	case HarnessRpcAbort:
		if len(command.fields) != 0 {
			return nil, ErrHarnessRpcRefused
		}
		err = self.abortUntilStopped(ctx, command.Origin)
	default:
		return nil, ErrHarnessRpcRefused
	}
	if err != nil {
		return nil, err
	}
	return NewHarnessRpcSuccess(command.Id, command.Type, nil)
}
