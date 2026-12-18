//go:build !ios_extension && !sidecar_http && !js

// A person's native session on an already admitted link (§7.10 and
// §39.18). The endpoint owns one codec. The transport and its host own
// the binding to the target device, incarnation, agent and open session.
package sidecar

import (
	"context"
	"errors"
	"sync"
)

// A session operation bound by the receiving host to one opened agent.
// The command never chooses the agent or the session.
type HarnessRemoteHandler func(context.Context, *HarnessRpcCommand) (*HarnessRpcResponse, error)

// Both endpoints require the current grant for the verified person on
// this exact link. Close must interrupt any in-flight read or write.
type HarnessRemoteSessionArgs struct {
	targetName     string
	sessionId      Id
	receivingAgent *harnessAgent
	// Installed only by the verified enclave transport, never a device list grant.
	enclaveEntry bool
	fileGuest    Id
	Link         HarnessAttachLink
	Settings     *HarnessSettings
	Authorize    func(context.Context, HarnessAttachLink, Id) error
	// The caller's local registration after the handshake. Closing the
	// session removes only this registration, even on a failed read.
	OnOpen func(*HarnessRemoteSession) (detach func(), err error)
}

// The calling end of one native session. A single request occupies the
// link until its matching response or closure. Waiting calls may cancel.
type HarnessRemoteSession struct {
	life         context.Context
	targetName   string
	sessionId    Id
	stream       *harnessRemoteEventStream
	enclaveEntry bool
	fileGuest    Id
	codec        *HarnessRpcCodec
	authorize    func(context.Context, HarnessAttachLink, Id) error
	peer         Id
	runList      bool
	runLaunch    bool
	busy         chan struct{}
	closed       chan struct{}

	stateLock sync.Mutex
	detach    func()
	stop      func() bool
}

// Check the fixed header as well as the host's current admission.
func (self *HarnessRemoteSession) allowed(ctx context.Context) bool {
	header := self.codec.Header()
	return ctx.Err() == nil && self.codec.endedErr() == nil && self.peer != (Id{}) &&
		header.SidecarId == self.peer && header.Mode == HarnessAttachModeCarried &&
		harnessOriginCheck(header.Origin) == nil &&
		(header.Origin.Kind == HarnessOriginPerson || self.runList && sshDeviceRunList(self.codec.link, header.Origin) || self.runLaunch && sshDeviceRunLaunch(self.codec.link, header.Origin)) &&
		self.authorize(ctx, self.codec.link, self.peer) == nil && ctx.Err() == nil && self.codec.endedErr() == nil
}

// Own a previously verified link for the lifetime of the host context.
func newHarnessRemoteEndpoint(ctx context.Context, args *HarnessRemoteSessionArgs, role HarnessRpcRole, mode HarnessRpcMode) (*HarnessRemoteSession, error) {
	if args == nil || args.Link == nil {
		return nil, ErrHarnessRpcRefused
	}
	codec := NewHarnessRpcCodec(args.Link, role, args.Settings)
	session := &HarnessRemoteSession{
		life: ctx, targetName: args.targetName, sessionId: args.sessionId, codec: codec, authorize: args.Authorize, peer: codec.Header().SidecarId,
		enclaveEntry: args.enclaveEntry && mode == HarnessRpcModeManage && codec.Header().Origin != nil && codec.Header().Origin.Kind == HarnessOriginPerson,
		runLaunch:    mode == HarnessRpcModeManage && sshDeviceRunLaunch(args.Link, codec.Header().Origin),
		runList:      mode == HarnessRpcModeManage && sshDeviceRunList(args.Link, codec.Header().Origin),
		busy:         make(chan struct{}, 1), closed: make(chan struct{}),
	}
	if args.enclaveEntry && mode == HarnessRpcModeSession && codec.Header().Origin != nil &&
		codec.Header().Origin.Kind == HarnessOriginPerson && role == HarnessRpcCaller {
		session.fileGuest = args.fileGuest
	}
	session.stateLock.Lock()
	session.stop = context.AfterFunc(ctx, func() { session.Close() })
	session.stateLock.Unlock()
	if args.Authorize == nil || !session.allowed(ctx) {
		session.Close()
		return nil, ErrHarnessRpcRefused
	}
	hello := NewHarnessRpcHelloArgs(mode, HarnessRpcHarnessUr)
	var err error
	if role == HarnessRpcCaller {
		_, err = codec.Hello(hello)
	} else {
		_, err = codec.AcceptHello(hello)
	}
	if err != nil || !session.allowed(ctx) {
		session.Close()
		if err != nil {
			return nil, err
		}
		return nil, ErrHarnessRpcRefused
	}
	return session, nil
}

// Register the caller only after both ends have agreed to session mode.
func NewHarnessRemoteSession(ctx context.Context, args *HarnessRemoteSessionArgs) (*HarnessRemoteSession, error) {
	session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeSession)
	if err != nil {
		return nil, err
	}
	if args.OnOpen != nil {
		detach, err := args.OnOpen(session)
		if err != nil || detach == nil {
			session.Close()
			if detach != nil {
				detach()
			}
			if err == nil {
				err = ErrHarnessRpcRefused
			}
			return nil, err
		}
		session.stateLock.Lock()
		if session.stop == nil {
			session.stateLock.Unlock()
			detach()
			return nil, ErrHarnessRpcClosed
		}
		session.detach = detach
		session.stateLock.Unlock()
	}
	return session, nil
}

// Release the host registration and interrupt both directions of the link.
func (self *HarnessRemoteSession) Close() error {
	self.stateLock.Lock()
	stop, detach := self.stop, self.detach
	self.stop, self.detach = nil, nil
	self.stateLock.Unlock()
	if stop != nil {
		stop()
		close(self.closed)
		self.codec.Close()
		if detach != nil {
			detach()
		}
	}
	return nil
}

// Perform one request. Once sent, cancellation ends this link so a late
// answer cannot be consumed by the next request. Never retry a write.
func (self *HarnessRemoteSession) Call(ctx context.Context, cmd *HarnessRpcCommand) (*HarnessRpcResponse, error) {
	return self.call(ctx, cmd, HarnessRpcListAgents)
}

// Internal management operations name just their own command. A restricted run can list only.
func (self *HarnessRemoteSession) call(ctx context.Context, cmd *HarnessRpcCommand, commandType string) (*HarnessRpcResponse, error) {
	return self.callAddressed(ctx, cmd, commandType, nil)
}

// Serialize the signed message and its command in one management slot.
func (self *HarnessRemoteSession) callAddressed(ctx context.Context, cmd *HarnessRpcCommand, commandType string, explicit *harnessManagementAddress) (*HarnessRpcResponse, error) {
	return self.callStream(ctx, cmd, commandType, explicit, nil)
}

// An acknowledged subscription switches the single reader to the event
// stream while this command still holds the transport request slot.
func (self *HarnessRemoteSession) callStream(ctx context.Context, cmd *HarnessRpcCommand, commandType string, explicit *harnessManagementAddress, watch *harnessRemoteEventStream) (*HarnessRpcResponse, error) {
	if self.runLaunch && (commandType != HarnessRpcLaunchAgent && commandType != HarnessRpcManageSubscribe) || cmd == nil || cmd.Origin != nil ||
		self.codec.Mode() == HarnessRpcModeManage && (cmd.Type != commandType || self.runList && cmd.Type != HarnessRpcListAgents) {
		return nil, ErrHarnessRpcRefused
	}
	if join := sshJoinedRun(self.codec.link); join != (Id{}) {
		check := *cmd
		check.Origin = self.codec.Header().Origin
		if self.codec.Mode() != HarnessRpcModeSession || !sshJoinLink(self.codec.link, self.sessionId) || !sshJoinCommandAllowed(&check) {
			return nil, ErrHarnessRpcRefused
		}
	}
	if cmd.Type == HarnessRpcContinue {
		if self.codec.Mode() != HarnessRpcModeManage || commandType != HarnessRpcContinue ||
			!self.enclaveEntry || self.runList || self.runLaunch || !harnessSponsorPerson(self.codec.link) {
			return nil, ErrHarnessRpcRefused
		}
	} else if cmd.Field("agent") != nil {
		if self.codec.Mode() != HarnessRpcModeManage || !sshAgentManagement(self.codec.link) {
			return nil, ErrHarnessRpcRefused
		}
		if _, ok := harnessManageCommand(cmd, sshRequestedManagement(self.codec.link)); !ok && !(cmd.Type == HarnessRpcUiResponse && harnessSponsorPerson(self.codec.link)) && cmd.Type != HarnessRpcPrompt && cmd.Type != HarnessRpcSteer && cmd.Type != HarnessRpcFollowUp {
			return nil, ErrHarnessRpcRefused
		}
	} else if sshRequestedManagement(self.codec.link) && cmd.Type != HarnessRpcListAgents {
		return nil, ErrHarnessRpcRefused
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-self.closed:
		return nil, ErrHarnessRpcClosed
	case self.busy <- struct{}{}:
		defer func() { <-self.busy }()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if watch != nil && self.stream != nil || watch == nil && (cmd.Type == HarnessRpcSubscribe || cmd.Type == HarnessRpcManageSubscribe && !self.runLaunch) {
		return nil, ErrHarnessRpcRefused
	}
	if !self.allowed(ctx) {
		self.Close()
		return nil, ErrHarnessRpcRefused
	}
	stop := context.AfterFunc(ctx, func() { self.Close() })
	defer stop()
	if cmd.Field("agent") != nil && (cmd.Type == HarnessRpcPrompt || cmd.Type == HarnessRpcSteer || cmd.Type == HarnessRpcFollowUp) {
		if self.publishManagement(ctx, cmd, explicit) != nil {
			return nil, ErrHarnessRpcRefused
		}
		if _, ok := harnessManageCommand(cmd, sshRequestedManagement(self.codec.link)); !ok || !self.allowed(ctx) {
			return nil, ErrHarnessRpcRefused
		}
	}
	if err := self.codec.WriteCommand(nil, cmd); err != nil {
		if !errors.Is(err, ErrHarnessRpcRefused) {
			self.Close()
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	response, event, err := self.receiveReply(ctx)
	if err != nil || event != nil || response == nil || response.Id != cmd.Id || response.Command != cmd.Type {
		self.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			return nil, err
		}
		return nil, ErrHarnessRpcMalformed
	}
	if !stop() || !self.allowed(ctx) {
		self.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrHarnessRpcRefused
	}
	if watch != nil && response.Success {
		self.stream = watch
		go self.receiveEvents(watch)
	}
	return response, nil
}

// Serve a person's requests for one fixed session. The host supplies a
// handler limited to this grant's operations. Recheck the decoded origin
// and the current grant before dispatch and before returning any data.
func ServeHarnessRemoteSession(ctx context.Context, args *HarnessRemoteSessionArgs, handle HarnessRemoteHandler) error {
	if handle == nil {
		if args != nil && args.Link != nil {
			args.Link.Close()
		}
		return ErrHarnessRpcRefused
	}
	session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcReceiver, HarnessRpcModeSession)
	if err != nil {
		return err
	}
	defer session.Close()
	var sender *harnessWatchSender
	if agent := args.receivingAgent; agent != nil {
		sender = &harnessWatchSender{codec: session.codec, harness: agent.harness, selected: agent.id, authorize: session.allowed}
		defer sender.close()
	}
	for {
		cmd, err := session.codec.ReadCommand()
		if _, answered := err.(*HarnessRpcRefusal); answered {
			continue
		}
		if err == ErrHarnessRpcClosed {
			return ctx.Err()
		}
		if err != nil {
			return err
		}
		if harnessOriginCheck(cmd.Origin) != nil || cmd.Origin.Kind != HarnessOriginPerson ||
			cmd.Field("agent") != nil || !session.allowed(ctx) {
			return ErrHarnessRpcRefused
		}
		if joined := sshJoinedRun(args.Link); joined != (Id{}) {
			if !sshJoinHolder(args.Link, args.receivingAgent, joined) || !sshJoinCommandAllowed(cmd) || cmd.Type != HarnessRpcPrompt && !args.receivingAgent.sessionHeld(ctx) {
				return ErrHarnessRpcRefused
			}
		}
		if cmd.Type == HarnessRpcUiResponse && sender != nil {
			if err := sender.answer(ctx, cmd); err != nil {
				return err
			}
			continue
		}
		if cmd.Type == HarnessRpcSubscribe && sender != nil {
			if err := sender.subscribe(ctx, cmd); err != nil {
				return err
			}
			continue
		}
		id, kind := cmd.Id, cmd.Type
		response, err := handle(ctx, cmd)
		if !session.allowed(ctx) {
			return ErrHarnessRpcRefused
		}
		if err != nil || response == nil || response.Command != kind || response.Id != id {
			response = NewHarnessRpcFailure(id, kind, "The session could not perform that request.")
		}
		if err := session.codec.WriteResponse(response); err != nil {
			return err
		}
	}
}

// Only the caller's verified agents' transport sets this identity, once
// for this session. An ordinary device and a management link return zero.
func (self *HarnessRemoteSession) fileSessionGuest() Id { return self.fileGuest }
