//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// A member's recovery code over ur daemon (§5.9's Recovery code, §7.9's Recovery; daemon_recovery_wire.go), for ur's own
// commands and for a desktop app. What each call asks for before it does anything:
//
//	who asks   the person's own control session, confirmed there. The daemon's dispatch refuses a program of an agent's
//	           before any method here that needs confirmation runs, as it does everywhere: whoever binds a code of
//	           their own takes the member's place, since that code admits their device and the person's own code ends.
//	           What a new code's genesis_sig signs is public, and anyone on a control session may read it
//	whose      the member an app is signed in as, where it names one, before anything is read for it or signed
//	presence   the log's own rule for the binding (§7.9). In ur's one call this host's authenticator answers it, and
//	           without one an act the log covers is refused. An app binds in two calls (daemon_approvals.go), so its own
//	           key can answer; each of them asks all of the above
//
// The words of a recovery are cleared with the request that carried them, and no error, reply or log line holds one.

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

// The held act of a binding (daemon_approvals.go).
const daemonPresenceKindRecoveryBind = "keychain.recovery_bind"

// What the calls act on: the call's network's Sidecar, or a test's stand-in.
type DaemonRecoveryTarget interface {
	RecoveryAnchor() (Id, []byte, error)
	IslandRecoveryBindOffer() (bool, error)
	BindRecovery(ctx context.Context, binding *RecoveryBinding, compromise bool, origin SidecarActOrigin, check SidecarPresenceCheck) (*RecoveryRotation, error)
	RecoverWithCode(ctx context.Context, code *RecoveryCode, origin SidecarActOrigin) (*SidecarRecovery, error)
	Enrollment() SidecarEnrollment
}

var _ DaemonRecoveryTarget = (*Sidecar)(nil)

// What the methods are built on.
type DaemonRecoveryArgs struct {
	// this host's authenticator, nil for none
	Presence func() PresenceProvider
	// stands in for the call's network's Sidecar, where a test hosts none
	Target DaemonRecoveryTarget
	// the daemon's held acts, nil serving no binding in two calls
	acts func() *daemonPresenceActs
}

// The recovery methods of this daemon's networks.
func (self *Daemon) RecoveryMethods() []*DaemonMethod {
	return DaemonRecoveryMethods(&DaemonRecoveryArgs{
		Presence: self.PresenceProvider,
		acts:     self.heldActs,
	})
}

// The recovery methods over args, nil for a host with no authenticator and no binding in two calls.
func DaemonRecoveryMethods(args *DaemonRecoveryArgs) []*DaemonMethod {
	if args == nil {
		args = &DaemonRecoveryArgs{}
	}
	self := &recoveryDaemon{args: *args}
	network := args.Target == nil
	methods := []*DaemonMethod{
		{Name: DaemonMethodRecoveryAnchor, Network: network, Handler: self.anchor},
		{Name: DaemonMethodRecoveryBind, Network: network, Confirm: true, Handler: self.bind},
		{Name: DaemonMethodRecoveryRecover, Network: network, Confirm: true, Handler: self.recoverDevice},
	}
	if args.acts != nil {
		methods = append(methods,
			&DaemonMethod{Name: DaemonMethodRecoveryBindBegin, Network: network, Confirm: true, Handler: self.beginBind},
			&DaemonMethod{Name: DaemonMethodRecoveryBindFinish, Network: network, Confirm: true, Handler: self.finishBind})
	}
	return methods
}

type recoveryDaemon struct {
	args DaemonRecoveryArgs
}

// What a call acts on.
func (self *recoveryDaemon) target(call *DaemonCall) (DaemonRecoveryTarget, error) {
	if self.args.Target != nil {
		return self.args.Target, nil
	}
	if call.Sidecar == nil {
		return nil, ErrSidecarNoIdentity
	}
	return call.Sidecar, nil
}

// Refuses a call for another member than target's.
func (self *DaemonRecoveryScope) check(target DaemonRecoveryTarget) error {
	if self.ExpectedMemberId != "" && target.Enrollment().MemberId != self.ExpectedMemberId {
		return ErrSidecarOtherMember
	}
	return nil
}

// Answers what a code's genesis_sig signs. The values are public, so it asks nothing of the person.
func (self *recoveryDaemon) anchor(ctx context.Context, call *DaemonCall) (any, error) {
	target, err := self.target(call)
	if err != nil {
		return nil, err
	}
	params := &DaemonRecoveryScope{}
	if err := decodeDaemonSocketParams(call, params); err != nil {
		return nil, err
	}
	if err := params.check(target); err != nil {
		return nil, err
	}
	networkId, genesisSha256, err := target.RecoveryAnchor()
	if err != nil {
		return nil, err
	}
	reply := &DaemonRecoveryAnchorReply{NetworkId: networkId, GenesisSha256: genesisSha256, MemberId: target.Enrollment().MemberId}
	// an offer that cannot be judged now is no offer: the person can bind the code later
	reply.OfferIslandBind, _ = target.IslandRecoveryBindOffer()
	return reply, nil
}

// The binding a call asks for and what it is bound on. A binding that also asks for the computer's unlock would ask here.
func (self *recoveryDaemon) bindArgs(call *DaemonCall) (DaemonRecoveryTarget, *RecoveryBinding, *DaemonRecoveryBindParams, error) {
	target, err := self.target(call)
	if err != nil {
		return nil, nil, nil, err
	}
	params := &DaemonRecoveryBindParams{}
	if err := decodeDaemonSocketParams(call, params); err != nil {
		return nil, nil, nil, err
	}
	if len(params.SigningPublicKey) == 0 {
		return nil, nil, nil, errors.New("a recovery binding takes its two public keys and its genesis signature")
	}
	if err := params.check(target); err != nil {
		return nil, nil, nil, err
	}
	return target, &RecoveryBinding{SigningPublicKey: params.SigningPublicKey, XwingPublicKey: params.XwingPublicKey, GenesisSig: params.GenesisSig}, params, nil
}

// What a binding answers. One that is signed and whose post still goes, or that waits for a cosign, is an answer and no
// error.
func daemonRecoveryBindAnswer(rotation *RecoveryRotation, err error) (*DaemonRecoveryBindReply, error) {
	if rotation == nil || (err != nil && !errors.Is(err, ErrSidecarActPending)) {
		if err == nil {
			err = ErrRecoveryBindingNotReady
		}
		return nil, err
	}
	return newDaemonRecoveryBindReply(rotation), nil
}

// Signs the binding of a code by its public half.
func (self *recoveryDaemon) bind(ctx context.Context, call *DaemonCall) (any, error) {
	target, binding, params, err := self.bindArgs(call)
	if err != nil {
		return nil, err
	}
	var check SidecarPresenceCheck
	if self.args.Presence != nil && call.Sidecar != nil {
		if provider := self.args.Presence(); provider != nil {
			check = newPresencePromptWithin(ctx, call.Sidecar, provider)
		}
	}
	return daemonRecoveryBindAnswer(target.BindRecovery(ctx, binding, params.Compromise, SidecarActConfirmed, check))
}

// The first of an app's two calls: builds the binding and signs nothing. Another first call ends this one's act.
func (self *recoveryDaemon) beginBind(ctx context.Context, call *DaemonCall) (any, error) {
	target, binding, params, err := self.bindArgs(call)
	if err != nil {
		return nil, err
	}
	act, step, err := self.args.acts().begin(ctx, call, daemonPresenceKindRecoveryBind, "binding",
		func(ctx context.Context, act *daemonPresenceAct) (any, error) {
			return target.BindRecovery(ctx, binding, params.Compromise, SidecarActConfirmed, act.check())
		})
	if err != nil {
		return nil, err
	}
	return daemonPresenceBeginAnswer(act, step)
}

// The second: the presence key's evidence in, where the log asks for it, and the binding signed.
func (self *recoveryDaemon) finishBind(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonPresenceFinishParams{}
	if err := decodeDaemonPresenceParams(call, params); err != nil {
		return nil, err
	}
	step, err := self.args.acts().next(ctx, call, daemonPresenceKindRecoveryBind, params.ActId, params.Evidence, false)
	if err != nil {
		return nil, err
	}
	if step.hold != nil {
		return nil, errDaemonPresenceHeldTwice
	}
	if refusal := daemonPresenceRefusal(step.err); refusal != nil {
		return &DaemonRecoveryBindReply{RefusalCode: refusal.Code}, nil
	}
	rotation, _ := step.result.(*RecoveryRotation)
	return daemonRecoveryBindAnswer(rotation, step.err)
}

// Admits this device by its member's code. The words become a code here and nowhere else in the daemon; a Go string
// cannot be cleared, so their parse's copy stays until collected.
func (self *recoveryDaemon) recoverDevice(ctx context.Context, call *DaemonCall) (any, error) {
	defer clear(call.Params)
	target, err := self.target(call)
	if err != nil {
		return nil, err
	}
	params := &DaemonRecoverParams{}
	defer func() { clear(params.Words) }()
	if err := harnessDaemonParams(call, params); err != nil || len(params.Words) == 0 {
		return nil, errors.New("a recovery takes the code's 12 words")
	}
	if err := params.check(target); err != nil {
		return nil, err
	}
	code, err := ParseRecoveryCode(string(params.Words))
	if err != nil {
		return nil, err
	}
	recovery, err := target.RecoverWithCode(ctx, code, SidecarActConfirmed)
	if recovery == nil {
		if err == nil {
			err = fmt.Errorf("%w: no answer", ErrSidecarRecoveryUnavailable)
		}
		return nil, err
	}
	return newDaemonRecoverReply(recovery, err), nil
}
