//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A person's native session on an already admitted link (§7.10 and
// §39.18). The endpoint owns one codec. The transport and its host own
// the binding to the target device, incarnation, agent and open session.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// A session operation bound by the receiving host to one opened agent.
// The command never chooses the agent or the session.
type HarnessRemoteHandler func(context.Context, *HarnessRpcCommand) (*HarnessRpcResponse, error)

// Both endpoints require the current grant for the verified person on
// this exact link. Close must interrupt any in-flight read or write.
type HarnessRemoteSessionArgs struct {
	target         Id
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
	target       Id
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
	runHosts     bool
	runLaunch    bool
	busy         chan struct{}
	closed       chan struct{}

	stateLock sync.Mutex
	detach    func()
	stop      func() bool
}

// Check the fixed header as well as the host's current admission.
func (self *HarnessRemoteSession) allowed(ctx context.Context) bool {
	return self.allowedInMode(ctx, self.codec.Mode())
}

// Before Hello only the proposed mode is known. Once it succeeds,
// every authorization check uses the actual negotiated mode.
func (self *HarnessRemoteSession) allowedInMode(ctx context.Context, mode HarnessRpcMode) bool {
	return self.refusal(ctx, mode) == nil
}

// Why the session may not be used now, for this device's own log, or nil
// where it may.
func (self *HarnessRemoteSession) refusal(ctx context.Context, mode HarnessRpcMode) error {
	header := self.codec.Header()
	if err := errors.Join(ctx.Err(), self.codec.endedErr()); err != nil {
		return err
	}
	if self.peer == (Id{}) || header.SidecarId != self.peer || header.Mode != HarnessAttachModeCarried ||
		harnessOriginCheck(header.Origin) != nil || !self.validOrigin(header.Origin, mode) {
		return ErrHarnessRpcRefused
	}
	if err := self.authorize(ctx, self.codec.link, self.peer); err != nil {
		return err
	}
	return errors.Join(ctx.Err(), self.codec.endedErr())
}

// Whether the session ended.
func (self *HarnessRemoteSession) down() bool {
	select {
	case <-self.closed:
		return true
	default:
		return self.codec.endedErr() != nil
	}
}

// Own a previously verified link for the lifetime of the host context.
func newHarnessRemoteEndpoint(ctx context.Context, args *HarnessRemoteSessionArgs, role HarnessRpcRole, mode HarnessRpcMode) (*HarnessRemoteSession, error) {
	if args == nil || args.Link == nil {
		return nil, ErrHarnessRpcRefused
	}
	codec := NewHarnessRpcCodec(args.Link, role, args.Settings)
	session := &HarnessRemoteSession{
		life: ctx, targetName: args.targetName, sessionId: args.sessionId, target: args.target, codec: codec, authorize: args.Authorize, peer: codec.Header().SidecarId,
		enclaveEntry: args.enclaveEntry && mode == HarnessRpcModeManage && codec.Header().Origin != nil && codec.Header().Origin.Kind == HarnessOriginPerson,
		runLaunch:    mode == HarnessRpcModeManage && sshDeviceRunLaunch(args.Link, codec.Header().Origin),
		runList:      mode == HarnessRpcModeManage && sshDeviceRunList(args.Link, codec.Header().Origin),
		runHosts:     mode == HarnessRpcModeManage && sshDeviceRunHosts(args.Link, codec.Header().Origin),
		busy:         make(chan struct{}, 1), closed: make(chan struct{}),
	}
	if args.enclaveEntry && mode == HarnessRpcModeSession && codec.Header().Origin != nil &&
		codec.Header().Origin.Kind == HarnessOriginPerson && role == HarnessRpcCaller {
		session.fileGuest = args.fileGuest
	}
	session.stateLock.Lock()
	session.stop = context.AfterFunc(ctx, func() { session.Close() })
	session.stateLock.Unlock()
	if args.Authorize == nil || !session.allowedInMode(ctx, mode) {
		session.Close()
		return nil, ErrHarnessRpcRefused
	}
	hello := NewHarnessRpcHelloArgs(mode, HarnessRpcHarnessUr)
	hello.DialogEnds = role == HarnessRpcCaller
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

// Has the session's end call release, at once where it has ended.
func (self *HarnessRemoteSession) onClose(release func()) {
	self.stateLock.Lock()
	open, detach := self.stop != nil, self.detach
	if open {
		self.detach = func() {
			release()
			if detach != nil {
				detach()
			}
		}
	}
	self.stateLock.Unlock()
	if !open {
		release()
	}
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

// End the session for a reason this device's own log then shows. The first
// one stands.
func (self *HarnessRemoteSession) fail(why error) {
	if why != nil {
		self.codec.end(fmt.Errorf("%w: %w", ErrHarnessRpcClosed, why))
	}
	self.Close()
}

// Perform one request. Once sent, cancellation ends this link so a late
// answer cannot be consumed by the next request. Never retry a write.
func (self *HarnessRemoteSession) Call(ctx context.Context, cmd *HarnessRpcCommand) (*HarnessRpcResponse, error) {
	return self.call(ctx, cmd, HarnessRpcListAgents)
}

// A management channel admits only its negotiated command.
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
		self.codec.Mode() == HarnessRpcModeManage && (cmd.Type != commandType || self.runList && cmd.Type != HarnessRpcListAgents ||
			self.runHosts && (cmd.Type != HarnessRpcHosts || explicit != nil || watch != nil || len(cmd.fields) != 0)) {
		return nil, ErrHarnessRpcRefused
	}
	if self.runLaunch && cmd.Type == HarnessRpcLaunchAgent && sshLaunchWasTaken(self.codec.link) {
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
		device := strings.HasPrefix(cmd.Id, harnessDeviceContinuePrefix)
		if self.codec.Mode() != HarnessRpcModeManage || commandType != HarnessRpcContinue ||
			device == self.enclaveEntry || device && !harnessDeviceManagement(self.codec.link) || self.runList || self.runHosts || self.runLaunch || !harnessSponsorPerson(self.codec.link) {
			return nil, ErrHarnessRpcRefused
		}
	} else if cmd.Field("agent") != nil {
		if self.codec.Mode() != HarnessRpcModeManage || !sshAgentManagement(self.codec.link) {
			return nil, ErrHarnessRpcRefused
		}
		if _, ok := harnessManageCommand(cmd, sshRequestedManagement(self.codec.link)); !ok && !((cmd.Type == HarnessRpcUiResponse || cmd.Type == HarnessRpcAnswerQuestion) && harnessSponsorPerson(self.codec.link)) && cmd.Type != HarnessRpcPrompt && cmd.Type != HarnessRpcSteer && cmd.Type != HarnessRpcFollowUp {
			return nil, ErrHarnessRpcRefused
		}
	} else if sshRequestedManagement(self.codec.link) && cmd.Type != HarnessRpcListAgents {
		return nil, ErrHarnessRpcRefused
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-self.closed:
		return nil, &harnessRemoteUnsent{err: ErrHarnessRpcClosed}
	case self.busy <- struct{}{}:
		defer func() { <-self.busy }()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if watch != nil && self.stream != nil || watch == nil && (cmd.Type == HarnessRpcSubscribe || cmd.Type == HarnessRpcManageSubscribe && !self.runLaunch) {
		return nil, ErrHarnessRpcRefused
	}
	if err := self.refusal(ctx, self.codec.Mode()); err != nil {
		ended := self.down()
		self.fail(err)
		if ended || self.runLaunch {
			// a launch is made again under its parent's taint only while it was not sent (launchRemote)
			return nil, &harnessRemoteUnsent{err: ErrHarnessRpcRefused}
		}
		return nil, ErrHarnessRpcRefused
	}
	stop := context.AfterFunc(ctx, func() { self.Close() })
	defer stop()
	if cmd.Field("agent") != nil && (cmd.Type == HarnessRpcPrompt || cmd.Type == HarnessRpcSteer || cmd.Type == HarnessRpcFollowUp) {
		if err := self.publishManagement(ctx, cmd, explicit); err != nil {
			// The screen hears only that it was refused, and this device's own log why.
			if link, ok := self.codec.link.(*sshDeviceLink); ok && link.grant.local.core != nil && link.grant.local.core.log != nil {
				link.grant.local.core.log.Warningf("[harness]a person's text for an agent on another device was not sent: %v", err)
			}
			var unsent *harnessRemoteUnsent
			if errors.As(err, &unsent) {
				return nil, &harnessRemoteUnsent{err: ErrHarnessRpcRefused}
			}
			return nil, ErrHarnessRpcRefused
		}
		if _, ok := harnessManageCommand(cmd, sshRequestedManagement(self.codec.link)); !ok || !self.allowed(ctx) {
			return nil, ErrHarnessRpcRefused
		}
	}
	response, err := self.exchange(ctx, cmd)
	if err != nil {
		return nil, err
	}
	if self.runLaunch && cmd.Type == HarnessRpcLaunchAgent && response.Success {
		sshLaunchTaken(self.codec.link)
	}
	refused := self.refusal(ctx, self.codec.Mode())
	if !stop() || refused != nil {
		self.fail(refused)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrHarnessRpcRefused
	}
	if watch != nil && response.Success {
		if err := watch.begin(response); err != nil {
			self.fail(err)
			return nil, ErrHarnessRpcRefused
		}
		self.stream = watch
		go self.receiveEvents(watch)
	}
	return response, nil
}

// Sends one command and reads its answer, inside the link's request slot. Any other answer ends the link.
func (self *HarnessRemoteSession) exchange(ctx context.Context, cmd *HarnessRpcCommand) (*HarnessRpcResponse, error) {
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
	return response, nil
}

// Only the caller's verified agents' transport sets this identity, once
// for this session. An ordinary device and a management link return zero.
func (self *HarnessRemoteSession) fileSessionGuest() Id { return self.fileGuest }

// A person has no run-only mode. A carried run can use exactly one
// verified management capability on this connection.
func (self *HarnessRemoteSession) validOrigin(origin *HarnessOrigin, mode HarnessRpcMode) bool {
	if mode != HarnessRpcModeManage && mode != HarnessRpcModeSession || origin == nil || self.runHosts && self.runLaunch || self.runList && (self.runHosts || self.runLaunch) {
		return false
	}
	if joined := sshJoinedRun(self.codec.link); joined != (Id{}) {
		return origin.Kind == HarnessOriginPerson && mode == HarnessRpcModeSession &&
			self.sessionId == joined && !self.runHosts && !self.runList && !self.runLaunch &&
			!self.enclaveEntry && self.fileGuest == (Id{}) && sshJoinLink(self.codec.link, joined)
	}
	if origin.Kind == HarnessOriginPerson {
		if device, ok := self.codec.link.(*sshDeviceLink); ok && (device == nil || device.hostsOnly || device.launchOnly) {
			return false
		}
		return !self.runHosts && !self.runLaunch && !self.runList
	}
	if mode != HarnessRpcModeManage || self.enclaveEntry {
		return false
	}
	return self.runHosts && sshDeviceRunHosts(self.codec.link, origin) ||
		self.runLaunch && sshDeviceRunLaunch(self.codec.link, origin) ||
		self.runList && sshDeviceRunList(self.codec.link, origin)
}
