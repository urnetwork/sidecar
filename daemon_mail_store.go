//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// A desktop app's setup of another device as the mail store, through its daemon (B8; QD-2037, QD-2039, owner decision
// 1101; §15.4). The daemon runs the core's own three calls (mail_store_candidate.go) for the person's own app alone:
//
//	mail.store.allowed                       whether an Owner's device on an island with no standing store asks
//	mail.store.receiver                      the listed, admitted, paired receiver and its free bytes, asked afresh
//	mail.store.designate.begin, .finish      the Owner's choice of that receiver
//
// The choice takes §5.8's two calls (daemon_approvals.go). The first checks the role, the island, the pairing, the
// receiver's own answer and the signer's rules again, builds the one designation and answers its bytes to countersign,
// signing nothing. The second brings the person's presence evidence over those bytes, and only then is it signed; a
// quorum the log asks for stays asked. An act not finished lapses, and ends with the session that began it. Nothing
// here moves mail: a migration stays its own act.

package sidecar

import (
	"context"
	"errors"
)

// The held acts' kind.
const daemonPresenceKindMailStore = "mail.store.designate"

// The setup is the person's own: control mode, no agent's session, no harness process among its ancestors.
var ErrDaemonMailStorePersonOnly = errors.New("only the person's own app sets up a mail store")

// What the setup acts on: the network's Sidecar but in tests.
type daemonMailStoreSetup interface {
	CanSetUpMailStore() bool
	MailStoreReceiver(ctx context.Context, expected Id) (*MailStoreCandidate, error)
	designateMailStoreReceiver(probeCtx context.Context, ctx context.Context, expected Id, origin SidecarActOrigin, check SidecarPresenceCheck) error
}

// mail.store.receiver's reply: the receiver, or the storage refusal of a network that keeps no such store.
type DaemonMailStoreReceiverReply struct {
	Receiver *MailStoreCandidate   `json:"receiver,omitempty"`
	Refusal  *DaemonStorageRefusal `json:"refusal,omitempty"`
}

// err as a storage refusal, nil for any other error.
func daemonMailStoreRefusal(err error) *DaemonStorageRefusal {
	if refusal := StorageActRefusal(err); refusal != nil {
		return &DaemonStorageRefusal{Code: refusal.Code, Message: refusal.Message}
	}
	return nil
}

// The daemon's setup methods.
type daemonMailStore struct {
	daemon       *Daemon
	underHarness func(ctx context.Context, call *DaemonCall) bool
	setup        func(sidecar *Sidecar) daemonMailStoreSetup
}

// The setup methods of this daemon, which its composition registers: a harness of any network it hosts counts as the
// caller's.
func (self *Daemon) MailStoreMethods() []*DaemonMethod {
	return (&daemonMailStore{
		daemon:       self,
		underHarness: programDaemonUnderHarness(self),
		setup:        func(sidecar *Sidecar) daemonMailStoreSetup { return sidecar },
	}).methods()
}

// The four, the designation's two under the person's confirmation.
func (self *daemonMailStore) methods() []*DaemonMethod {
	return []*DaemonMethod{
		{Name: DaemonMethodMailStoreAllowed, Network: true, Handler: self.allowed},
		{Name: DaemonMethodMailStoreReceiver, Network: true, Handler: self.receiver},
		{Name: DaemonMethodMailStoreDesignateBegin, Network: true, Confirm: true, Handler: self.begin},
		{Name: DaemonMethodMailStoreDesignateFinish, Network: true, Confirm: true, Handler: self.finish},
	}
}

// The call's setup, its params read into params. Refuses a call that is not the person's own app's.
func (self *daemonMailStore) admit(ctx context.Context, call *DaemonCall, params any) (daemonMailStoreSetup, error) {
	if call == nil || call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Hello.Agent != "" || call.Hello.fromContainer ||
		call.Agent != nil || call.Sidecar == nil || self.underHarness(ctx, call) {
		return nil, ErrDaemonMailStorePersonOnly
	}
	if err := decodeDaemonSocketParams(call, params); err != nil {
		return nil, err
	}
	return self.setup(call.Sidecar), nil
}

// Whether the setup is this device's to offer. No peer is asked.
func (self *daemonMailStore) allowed(ctx context.Context, call *DaemonCall) (any, error) {
	setup, err := self.admit(ctx, call, &DaemonMailStoreParams{})
	if err != nil {
		return nil, err
	}
	return &DaemonMailStoreAllowedReply{Allowed: setup.CanSetUpMailStore()}, nil
}

// Asks the paired receiver now.
func (self *daemonMailStore) receiver(ctx context.Context, call *DaemonCall) (any, error) {
	setup, err := self.admit(ctx, call, &DaemonMailStoreParams{})
	if err != nil {
		return nil, err
	}
	candidate, err := setup.MailStoreReceiver(ctx, Id{})
	if err != nil {
		if refusal := daemonMailStoreRefusal(err); refusal != nil {
			return &DaemonMailStoreReceiverReply{Refusal: refusal}, nil
		}
		return nil, err
	}
	if candidate == nil {
		return nil, ErrMailRemoteRefused
	}
	return &DaemonMailStoreReceiverReply{Receiver: candidate}, nil
}

// Builds the designation of the receiver the person was shown, and answers its bytes. Nothing is signed.
func (self *daemonMailStore) begin(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonMailStoreDesignateParams{}
	setup, err := self.admit(ctx, call, params)
	if err != nil {
		return nil, err
	}
	if params.SidecarId == (Id{}) || !call.Confirmed {
		return nil, ErrSidecarActRefused
	}
	running := call.Sidecar
	act, step, err := self.daemon.heldActs().begin(ctx, call, daemonPresenceKindMailStore, "store",
		func(actCtx context.Context, act *daemonPresenceAct) (any, error) {
			// the receiver is asked for as long as this first call waits
			if err := setup.designateMailStoreReceiver(ctx, actCtx, params.SidecarId, SidecarActConfirmed, act.check()); err != nil {
				if refusal := daemonMailStoreRefusal(err); refusal != nil {
					return &DaemonStorageReply{Refusal: refusal}, nil
				}
				return nil, err
			}
			return &DaemonStorageReply{Storage: NewDaemonStorageState(running.StorageStatus())}, nil
		})
	if err != nil {
		return nil, err
	}
	return daemonPresenceBeginAnswer(act, step)
}

// Signs the designation begun, with the person's evidence over its bytes.
func (self *daemonMailStore) finish(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonPresenceFinishParams{}
	setup, err := self.admit(ctx, call, params)
	if err != nil {
		return nil, err
	}
	acts := self.daemon.heldActs()
	unsigned := &DaemonStorageReply{Refusal: &DaemonStorageRefusal{Code: StorageRefusalRefused, Message: "the act was not confirmed: nothing was signed"}}
	if !setup.CanSetUpMailStore() {
		// the role or the island changed while the person was asked
		if err := acts.refuse(call, daemonPresenceKindMailStore, params.ActId, ErrSidecarActRefused); err != nil {
			return nil, err
		}
		return unsigned, nil
	}
	step, err := acts.next(ctx, call, daemonPresenceKindMailStore, params.ActId, params.Evidence, false)
	switch {
	case err != nil:
		return nil, err
	case step.hold != nil:
		return nil, errDaemonPresenceHeldTwice
	case daemonPresenceRefusal(step.err) != nil:
		// the presence check failed or the act was refused: nothing was signed
		return unsigned, nil
	case step.err != nil:
		return nil, step.err
	}
	reply, _ := step.result.(*DaemonStorageReply)
	if reply == nil {
		return nil, errDaemonPresenceActFinished
	}
	return reply, nil
}
