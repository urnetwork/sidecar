//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Approving one request of this computer's own with the computer's own unlock (§16.6; owner decision 1151): on a
// computer without a phone beside it, the person answers what their own agent asks for in the app or with ur approve.
//
//	who       as for a login's secret (mail_secret_daemon.go): a confirmed control call from no agent, no container and
//	          no process under a harness of any network the daemon hosts, each refused before a prompt appears. While a
//	          hosted network's keys are lost, the person too
//	what      one waiting request, by its id and the review of what was shown. The daemon reads the request again from its
//	          own log (ApprovalApprover.UnlockAsk), and where the review is another one no prompt appears. The prompt's
//	          words are the daemon's: what is done and to what, which agent asks, and the code the app shows
//	then      once the person unlocked, it is all read and compared once more, and signed over the stored bytes
//	          (ApproveUnlocked). One unlock is one approval of one request: nothing is kept that a later call could use
//	an end    as for a secret: a caller that leaves, a lock, a sign-out and the daemon's end take the prompt back
//	limits    the daemon's one desk (person_unlock.go), which its other prompts share
//
// What stays open, as §16.6 says: a program of the same person can bring up the prompt for a request that really waits,
// draw over the app, or have the agent file the request it wants approved; and one that reads ur's memory or its key
// store signs without any prompt.

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"time"
)

// How long the prompt waits for the agent's name, which it does without where the name does not come.
const approvalsUnlockNameTimeout = 2 * time.Second

// An approver side as the method uses it: *ApprovalApprover is one, and a test stands a fake in.
type DaemonApprovalsUnlockClient interface {
	UnlockAsk(ctx context.Context, approvalId Id) (*ApprovalUnlockAsk, error)
	ApproveUnlocked(ctx context.Context, asked *ApprovalUnlockAsk, selected []uint32) error
}

var _ DaemonApprovalsUnlockClient = (*ApprovalApprover)(nil)

// What the method is built on outside ur daemon. A nil part takes the closed reading: every caller is a harness's, and
// there is no unlock.
type DaemonApprovalsUnlockArgs struct {
	// As DaemonMailSecretArgs has them.
	UnderHarness func(ctx context.Context, call *DaemonCall) bool
	LostNetwork  func(ctx context.Context, call *DaemonCall) *Id
	Unlock       func() PersonUnlock
	Hosts        func(call *DaemonCall) bool
	// The approver side of a Sidecar; nil for its own as a desktop app decides.
	Approver func(sidecar *Sidecar) (DaemonApprovalsUnlockClient, error)
	// The name of an agent; nil for what the member's agents say.
	AgentName func(ctx context.Context, sidecar *Sidecar, agentId Id) string
	// Nil is DefaultPersonUnlockSettings, real time and no logging.
	Settings *PersonUnlockSettings
	Clock    Clock
	Log      Logger
	// the prompts of the daemon the method is for; nil is one of its own
	desk *personUnlockDesk
}

// The method of one daemon.
type approvalsUnlockDaemon struct {
	args *DaemonApprovalsUnlockArgs
	log  Logger
	desk *personUnlockDesk
}

// The method of this daemon.
func (self *Daemon) ApprovalsUnlockMethods() []*DaemonMethod {
	return DaemonApprovalsUnlockMethods(&DaemonApprovalsUnlockArgs{
		UnderHarness: programDaemonUnderHarness(self),
		LostNetwork:  programDaemonLostNetwork(self),
		desk:         self.sharedUnlockDesk(),
		Hosts: func(call *DaemonCall) bool {
			running, ok := self.SidecarForNetwork(call.NetworkId)
			return ok && running == call.Sidecar
		},
		Clock: self.clock,
		Log:   self.log,
	})
}

// The method over args.
func DaemonApprovalsUnlockMethods(args *DaemonApprovalsUnlockArgs) []*DaemonMethod {
	own := DaemonApprovalsUnlockArgs{}
	if args != nil {
		own = *args
	}
	if own.UnderHarness == nil {
		own.UnderHarness = func(ctx context.Context, call *DaemonCall) bool { return true }
	}
	if own.LostNetwork == nil {
		own.LostNetwork = func(ctx context.Context, call *DaemonCall) *Id { return nil }
	}
	if own.Hosts == nil {
		own.Hosts = func(call *DaemonCall) bool { return true }
	}
	if own.Approver == nil {
		own.Approver = func(sidecar *Sidecar) (DaemonApprovalsUnlockClient, error) {
			approver, err := sidecar.ApprovalApprover()
			if err != nil {
				return nil, err
			}
			return approver.ForHost(ApprovalHostAppRemote), nil
		}
	}
	if own.AgentName == nil {
		own.AgentName = approvalsUnlockAgentName
	}
	if own.desk == nil {
		current := own.Unlock
		if current == nil {
			current = func() PersonUnlock { return nil }
		}
		own.desk = newPersonUnlockDesk(current, own.Clock, own.Log, own.Settings)
	}
	if own.Log == nil {
		own.Log = NewNoopLogger()
	}
	self := &approvalsUnlockDaemon{args: &own, log: own.Log, desk: own.desk}
	return []*DaemonMethod{{Name: DaemonMethodApprovalsUnlock, Network: true, Confirm: true, Handler: self.approve}}
}

// See the file header.
func (self *approvalsUnlockDaemon) approve(ctx context.Context, call *DaemonCall) (any, error) {
	if !daemonCallFromApp(call) {
		return nil, ErrApprovalsUnlockPersonOnly
	}
	if self.args.UnderHarness(ctx, call) {
		if lost := self.args.LostNetwork(ctx, call); lost != nil {
			return &DaemonApprovalsUnlockReply{Refused: PersonUnlockKeysLost, LostNetworkId: lost}, nil
		}
		return nil, ErrApprovalsUnlockPersonOnly
	}
	params := &DaemonApprovalsUnlockParams{}
	if err := decodeDaemonSocketParams(call, params); err != nil || params.ApprovalId == (Id{}) || params.Review == "" {
		return nil, ErrApprovalsUnlockInvalid
	}
	approver, err := self.args.Approver(call.Sidecar)
	if err != nil {
		return nil, err
	}
	ctx, end := mailSecretWhileOpen(ctx, call)
	defer end()
	if err := self.unlocked(ctx, call, approver, params); err != nil {
		reason, ok := approvalsUnlockReason(err)
		if !ok {
			return nil, err
		}
		return &DaemonApprovalsUnlockReply{Refused: reason}, nil
	}
	self.log.Infof("[approval]the person unlocked this computer to approve request %s", params.ApprovalId)
	return &DaemonApprovalsUnlockReply{Approved: true}, nil
}

// Reads the request, asks the person and approves it, or says why not.
func (self *approvalsUnlockDaemon) unlocked(ctx context.Context, call *DaemonCall, approver DaemonApprovalsUnlockClient, params *DaemonApprovalsUnlockParams) error {
	asked, err := approver.UnlockAsk(ctx, params.ApprovalId)
	if err != nil {
		return err
	}
	if asked.Review != params.Review {
		return ErrApprovalUnlockChanged
	}
	var selected []uint32
	if params.Selected != nil {
		// an empty list stays one, which is refused and never read as every event
		selected = slices.Concat([]uint32{}, *params.Selected)
	}
	prompt := &PersonUnlockPrompt{Purpose: PersonUnlockApprove, Act: asked.Act, Code: asked.Code}
	switch {
	case asked.MailDomain != "":
		prompt.Purpose = PersonUnlockMailReceive
	case asked.Outside:
		prompt.Purpose = PersonUnlockApproveOutside
	}
	if asked.AgentId != (Id{}) {
		nameCtx, cancel := context.WithTimeout(ctx, approvalsUnlockNameTimeout)
		prompt.Agent = self.args.AgentName(nameCtx, call.Sidecar, asked.AgentId)
		cancel()
		if promptLine(prompt.Agent) == "" {
			prompt.Agent = hex.EncodeToString(asked.AgentId[:4])
		}
	}
	if err := self.desk.ask(ctx, prompt); err != nil {
		return err
	}
	if !self.args.Hosts(call) || !mailSecretOpen(call) {
		// the prompt may have stood for minutes
		return &PersonUnlockRefusal{Reason: PersonUnlockEnded}
	}
	if err := approver.ApproveUnlocked(ctx, asked, selected); err != nil {
		if ctx.Err() != nil {
			return &PersonUnlockRefusal{Reason: PersonUnlockEnded}
		}
		return err
	}
	return nil
}

// The reason a refusal carries for err, false for a failure that is none.
func approvalsUnlockReason(err error) (PersonUnlockReason, bool) {
	var refusal *PersonUnlockRefusal
	switch {
	case errors.As(err, &refusal):
		return refusal.Reason, true
	case errors.Is(err, ErrApprovalUnlockChanged):
		return PersonUnlockChanged, true
	case errors.Is(err, ErrSidecarApprovalUnknown), errors.Is(err, ErrRecordApprovalUnknown), errors.Is(err, ErrRecordApprovalCancelled):
		return ApprovalsUnlockGone, true
	case errors.Is(err, ErrApprovalUnlockNotOwn), errors.Is(err, ErrSidecarApprovalNotEligible):
		return ApprovalsUnlockNotOwn, true
	case errors.Is(err, ErrApprovalUnlockLasting):
		return ApprovalsUnlockNotSingle, true
	case errors.Is(err, ErrApprovalUnlockPolicy):
		return ApprovalsUnlockPolicy, true
	case errors.Is(err, ErrApprovalUnshown), errors.Is(err, ErrApprovalDetailSealed), errors.Is(err, ErrApprovalListenName),
		errors.Is(err, ErrApprovalCalendarLinkChanged):
		return ApprovalsUnlockUnshown, true
	}
	return "", false
}

// The name on the card of the member's agent agentId, empty where none reads.
func approvalsUnlockAgentName(ctx context.Context, sidecar *Sidecar, agentId Id) string {
	client, err := sidecar.AgentsClient()
	if err != nil {
		return ""
	}
	read, err := client.ReadAgents(ctx, &AgentsReadArgs{IncludeRetired: true})
	if err != nil {
		return ""
	}
	for _, agent := range read.Agents {
		if agent != nil && agent.Card != nil && agent.Card.AgentCardRead != nil && agent.Card.Card != nil && agent.Card.Card.AgentId == agentId {
			return string(agent.Card.Card.Name)
		}
	}
	return ""
}
