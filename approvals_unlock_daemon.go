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
// All but the first row is approvals_unlock.go's, which a Mac app uses without a daemon.
//
// What stays open, as §16.6 says: a program of the same person can bring up the prompt for a request that really waits,
// draw over the app, or have the agent file the request it wants approved; and one that reads ur's memory or its key
// store signs without any prompt.

package sidecar

import (
	"context"
)

// What the method is built on outside ur daemon. A nil part takes the closed reading: every caller is a harness's, and
// there is no unlock.
type DaemonApprovalsUnlockArgs struct {
	// As DaemonMailSecretArgs has them.
	UnderHarness func(ctx context.Context, call *DaemonCall) bool
	LostNetwork  func(ctx context.Context, call *DaemonCall) *Id
	Unlock       func() PersonUnlock
	Hosts        func(call *DaemonCall) bool
	// The computer's key, for a request whose yes lasts; nil, and nil from it, for none.
	Presence func() PresenceProvider
	// The approver side of a Sidecar; nil for its own as a desktop app decides.
	Approver func(sidecar *Sidecar) (DaemonApprovalsUnlockClient, error)
	// The name of an agent; nil for what the member's agents say.
	AgentName func(ctx context.Context, sidecar *Sidecar, agentId Id) string
	// Nil is DefaultPersonUnlockSettings, real time and no logging.
	Settings *PersonUnlockSettings
	Clock    Clock
	Log      Logger
	// the prompts of the daemon the method is for; nil is one of its own
	desk *PersonUnlockDesk
}

// The method of one daemon.
type approvalsUnlockDaemon struct {
	args *DaemonApprovalsUnlockArgs
	log  Logger
	desk *PersonUnlockDesk
}

// The method of this daemon.
func (self *Daemon) ApprovalsUnlockMethods() []*DaemonMethod {
	return DaemonApprovalsUnlockMethods(&DaemonApprovalsUnlockArgs{
		UnderHarness: programDaemonUnderHarness(self),
		LostNetwork:  programDaemonLostNetwork(self),
		desk:         self.sharedUnlockDesk(),
		Presence:     self.PresenceProvider,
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
	if own.Presence == nil {
		own.Presence = func() PresenceProvider { return nil }
	}
	if own.Approver == nil {
		own.Approver = func(sidecar *Sidecar) (DaemonApprovalsUnlockClient, error) {
			approver, err := sidecar.ApprovalApprover()
			if err != nil {
				return nil, err
			}
			return approver.ForHost(ApprovalHostAppRemote).WithPresence(own.Presence()), nil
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
	asking := &approvalsUnlockAsking{
		approver:  approver,
		desk:      self.desk,
		log:       self.log,
		agentName: func(ctx context.Context, agentId Id) string { return self.args.AgentName(ctx, call.Sidecar, agentId) },
		stands:    func() bool { return self.args.Hosts(call) && mailSecretOpen(call) },
		key:       newApprovalsUnlockKey(call.Sidecar, self.args.Presence()),
	}
	return asking.approve(ctx, params)
}
