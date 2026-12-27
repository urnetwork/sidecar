//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// Checks the current grant to list agents on target for the verified peer on this exact link.
// The receiving transport binds the link to its authenticated network and target incarnation.
// The check uses the transport's admission state and does not read or write the link.
type HarnessRpcListAgentsAuthorize func(ctx context.Context, link HarnessAttachLink, peerSidecarId Id, target *Harness) error

// What a session the management endpoint does not admit is told: nothing of why, the origin, the grant or the Harness.
const harnessRpcManageRefusal = "this session may not manage this Harness"

// The receiving Harness management endpoint. Listing is independent of control.
type HarnessRpcServer struct {
	programEntry        HarnessRemoteHandler
	harness             *Harness
	authorizeListAgents HarnessRpcListAgentsAuthorize
	authorizeHosts      HarnessRpcListAgentsAuthorize
}

// Binds a receiving server to its local Harness and the transport's list authorization.
func NewHarnessRpcServer(harness *Harness, authorizeListAgents HarnessRpcListAgentsAuthorize) (*HarnessRpcServer, error) {
	if harness == nil || authorizeListAgents == nil {
		return nil, ErrHarnessRpcRefused
	}
	return &HarnessRpcServer{harness: harness, authorizeListAgents: authorizeListAgents}, nil
}

// Takes an admitted link, serves the carried person's native ur_list_agents, and closes the link
// when it ends. The transport supplies a fixed, verified header and a Close safe to call repeatedly
// while unblocking a pending Read or Write.
func (self *HarnessRpcServer) ServeManage(ctx context.Context, link HarnessAttachLink) (returnErr error) {
	if link == nil {
		return ErrHarnessRpcRefused
	}
	if self.harness == nil || self.authorizeListAgents == nil || sshJoinedRun(link) != (Id{}) {
		link.Close()
		return ErrHarnessRpcRefused
	}
	codec := NewHarnessRpcCodec(link, HarnessRpcReceiver, self.harness.Settings())
	closed := make(chan struct{})
	closeCodec := func() {
		codec.Close()
		close(closed)
	}
	stop := context.AfterFunc(ctx, closeCodec)
	defer func() {
		if stop() {
			closeCodec()
		}
		<-closed
		if err := ctx.Err(); err != nil {
			returnErr = err
		}
	}()

	header := codec.Header()
	peer := header.SidecarId
	if peer == (Id{}) || header.Mode != HarnessAttachModeCarried || harnessOriginCheck(header.Origin) != nil ||
		(header.Origin.Kind != HarnessOriginPerson && !sshDeviceRunList(link, header.Origin) && !sshDeviceRunHosts(link, header.Origin)) || !self.mayListAgents(ctx, link, peer) {
		codec.RefuseHello(harnessRpcManageRefusal)
		return ErrHarnessRpcRefused
	}
	if _, err := codec.AcceptHello(NewHarnessRpcHelloArgs(HarnessRpcModeManage, HarnessRpcHarnessUr)); err != nil {
		return err
	}

	threads, endThreads := self.managementThreads(ctx, link, peer)
	defer endThreads()
	sender := &harnessWatchSender{codec: codec, harness: self.harness, authorize: func(ctx context.Context) bool { return self.mayListAgents(ctx, link, peer) }}
	defer sender.close()
	works := &harnessThreadWorkReceiver{server: self, codec: codec, peer: peer}
	for {
		command, err := codec.ReadCommand()
		if _, answered := err.(*HarnessRpcRefusal); answered {
			continue // The codec has already answered this command.
		}
		if err == ErrHarnessRpcClosed {
			return nil
		}
		if err != nil {
			return err
		}
		// Keep the single-purpose link out of both management intercepts.
		if sshDeviceRunHosts(link, header.Origin) && command.Type != HarnessRpcHosts {
			if err := codec.WriteResponse(NewHarnessRpcFailure(command.Id, command.Type, harnessRpcManageRefusal)); err != nil {
				return err
			}
			continue
		}
		if command.Type == HarnessRpcUiResponse {
			if err := sender.answer(ctx, command); err != nil {
				return err
			}
			continue
		}
		if command.Type == HarnessRpcAnswerQuestion {
			if err := sender.answerQuestion(ctx, command); err != nil {
				return err
			}
			continue
		}
		if command.Type == HarnessRpcManageSubscribe {
			if err := sender.subscribe(ctx, command); err != nil {
				return err
			}
			continue
		}
		if command.Type == HarnessRpcThreadWork {
			if err := works.serve(ctx, command); err != nil {
				return err
			}
			continue
		}
		if err := self.serveManageCommand(ctx, codec, peer, command, threads); err != nil {
			return err
		}
	}
}

// Rechecks the admitted link before reading and before releasing agent metadata.
func (self *HarnessRpcServer) mayListAgents(ctx context.Context, link HarnessAttachLink, peer Id) bool {
	if ctx.Err() != nil || self.authorizeListAgents(ctx, link, peer, self.harness) != nil {
		return false
	}
	target := self.harness
	target.stateLock.Lock()
	open := !target.closed
	target.stateLock.Unlock()
	return open && ctx.Err() == nil
}

// Parameterless list and host requests have separate grants.
// A list grant alone authorizes no launch, even on a management link.
func (self *HarnessRpcServer) serveManageCommand(ctx context.Context, codec *HarnessRpcCodec, peer Id, command *HarnessRpcCommand, threads *harnessThreadReceiver) error {
	refuse := func(message string) error {
		return codec.WriteResponse(NewHarnessRpcFailure(command.Id, command.Type, message))
	}
	// A signed capacity request cannot be repurposed as another
	// management operation, even before decoding an optional address.
	if sshDeviceRunHosts(codec.link, codec.Header().Origin) && command.Type != HarnessRpcHosts {
		return refuse(harnessRpcManageRefusal)
	}
	if command.Type == HarnessRpcContinue {
		response, err := self.continueHere(ctx, codec.link, peer, command)
		if err != nil || response == nil {
			return refuse(harnessRpcManageRefusal)
		}
		return codec.WriteResponse(response)
	}
	if sshRequestedManagement(codec.link) && command.Type != HarnessRpcListAgents && command.Field("agent") == nil {
		return refuse(harnessRpcManageRefusal)
	}
	if command.Type == HarnessRpcHosts {
		return self.serveHosts(ctx, codec, peer, command)
	}
	if command.Type == HarnessRpcTune {
		return self.serveTune(ctx, codec, peer, command)
	}
	if command.Type == HarnessRpcNames {
		return self.serveNames(ctx, codec, peer, command)
	}
	if command.Type == HarnessRpcRunAct {
		return self.serveRunAct(ctx, codec, peer, command)
	}
	if command.Type == HarnessRpcStopAsking {
		return codec.WriteResponse(self.stopAsking(ctx, codec, peer, command))
	}
	if command.Type == HarnessRpcModels {
		response, err := self.serveModels(ctx, codec, peer, command)
		if err != nil || response == nil {
			return refuse(harnessRpcManageRefusal)
		}
		return codec.WriteResponse(response)
	}
	if command.Field("agent") != nil && sshAgentManagement(codec.link) {
		response, err := self.manageExisting(ctx, codec.link, peer, command, threads)
		if err != nil || response == nil {
			return refuse(harnessRpcManageRefusal)
		}
		return codec.WriteResponse(response)
	}
	if command.Type == HarnessRpcLaunchAgent && command.Field("program") == nil {
		return self.launchPerson(ctx, codec, peer, command)
	}
	if command.Type == HarnessRpcLaunchAgent && self.programEntry != nil {
		if command.Origin == nil || command.Origin.Kind != HarnessOriginPerson || !self.mayListAgents(ctx, codec.link, peer) {
			return refuse(harnessRpcManageRefusal)
		}
		response, err := self.programEntry(ctx, command)
		if err != nil || response == nil || !self.mayListAgents(ctx, codec.link, peer) {
			return refuse(harnessRpcManageRefusal)
		}
		return codec.WriteResponse(response)
	}
	if command.Type != HarnessRpcListAgents {
		return refuse("this Harness management operation is unavailable")
	}
	if len(command.fields) != 0 {
		return refuse("ur_list_agents takes no parameters")
	}
	if command.Origin == nil || (command.Origin.Kind != HarnessOriginPerson && !sshDeviceRunList(codec.link, command.Origin)) || !self.mayListAgents(ctx, codec.link, peer) {
		return refuse("the agent list is not authorized")
	}
	listing, err := self.harness.manageListAgents()
	if err != nil {
		return refuse("the agent list is unavailable")
	}
	if sshRequestedManagement(codec.link) {
		harnessRequestedList(&listing)
		listing.Agents = slices.DeleteFunc(listing.Agents, func(row HarnessManageAgent) bool {
			_, ok := sshRequestedAgent(codec.link, row.Id, false)
			return !ok
		})
	} else if harnessSponsorPerson(codec.link) {
		harnessRemoteSummaries(ctx, codec.link, listing.Agents)
	}
	response, err := NewHarnessRpcSuccess(command.Id, command.Type, listing)
	if err != nil {
		return err
	}
	encoded, err := response.MarshalJSON()
	if err != nil {
		return err
	}
	if !self.mayListAgents(ctx, codec.link, peer) {
		return refuse("the agent list is not authorized")
	}
	err = codec.writeLine(encoded)
	if errors.Is(err, ErrHarnessRpcLineTooLong) {
		return refuse("the agent list exceeds the RPC line bound")
	}
	return err
}

// The receiving end's refusal of a session before its handshake: reads the caller's first line, answers it failed with
// message, and ends the session, so the caller learns it was refused rather than seeing the link close. Nothing of the
// Harness is sent.
func (self *HarnessRpcCodec) RefuseHello(message string) error {
	if self.role != HarnessRpcReceiver {
		return fmt.Errorf("%w: only the receiving end refuses a handshake", ErrHarnessRpcHandshake)
	}
	line, err := self.readLine()
	if err != nil {
		return err
	}
	id, commandType := "", HarnessRpcHello
	if command, _, err := ParseHarnessRpcCommand(line); err == nil {
		id, commandType = command.Id, command.Type
	}
	self.WriteResponse(NewHarnessRpcFailure(id, commandType, message))
	return self.end(ErrHarnessRpcRefused)
}

// A native host opts into reporting before serving. List permission alone
// never discloses capacity, even on an admitted management connection.
func (self *HarnessRpcServer) AllowHosts(authorize HarnessRpcListAgentsAuthorize) {
	self.authorizeHosts = authorize
}

// Both the original list grant and the current host grant are required.
func (self *HarnessRpcServer) mayReadHosts(ctx context.Context, codec *HarnessRpcCodec, peer Id) bool {
	header := codec.Header()
	return self.authorizeHosts != nil && sshJoinedRun(codec.link) == (Id{}) && !sshRequestedManagement(codec.link) && codec.Mode() == HarnessRpcModeManage &&
		header.Mode == HarnessAttachModeCarried && header.SidecarId == peer &&
		harnessOriginCheck(header.Origin) == nil && (header.Origin.Kind == HarnessOriginPerson || sshDeviceRunHosts(codec.link, header.Origin)) &&
		self.authorizeHosts(ctx, codec.link, peer, self.harness) == nil && self.mayListAgents(ctx, codec.link, peer)
}

// Read the local host only. There is no fan-out, path or selectable target.
func (self *HarnessRpcServer) serveHosts(ctx context.Context, codec *HarnessRpcCodec, peer Id, command *HarnessRpcCommand) error {
	refuse := func() error {
		return codec.WriteResponse(NewHarnessRpcFailure(command.Id, command.Type, harnessRpcManageRefusal))
	}
	if len(command.fields) != 0 || harnessOriginCheck(command.Origin) != nil ||
		command.Origin.Kind != HarnessOriginPerson && !sshDeviceRunHosts(codec.link, command.Origin) || !self.mayReadHosts(ctx, codec, peer) {
		return refuse()
	}
	sample, err := self.harness.hostPool().localSample(ctx)
	if err != nil {
		return refuse()
	}
	response, err := NewHarnessRpcSuccess(command.Id, command.Type, sample)
	if err != nil {
		return refuse()
	}
	data, err := response.MarshalJSON()
	if err != nil || !self.mayReadHosts(ctx, codec, peer) {
		return refuse()
	}
	err = codec.writeLine(data)
	if errors.Is(err, ErrHarnessRpcLineTooLong) {
		return refuse()
	}
	return err
}
