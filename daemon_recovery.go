//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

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
//	unlock     where the log asks for no presence key, this computer's own unlock (person_unlock.go; owner decision 1151),
//	           after the binding was built and judged and before it is signed: a confirmation is any program's to send,
//	           and nothing else would stand between one and the member's place. The prompt names the network. A computer
//	           with nothing to ask with binds no code, but for the network's first: on the device that started it, as it
//	           did, from the person's own call (identity_recovery_first.go; owner decision 1475). The code that the person
//	           unlocked for as they set the network up asks no second time (daemon_network_start.go)
//
// The words of a recovery are cleared with the request that carried them, and no error, reply or log line holds one.

package sidecar

import (
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol/bridge"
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
	// Asks the person at this computer to unlock for a new code of the call's network: nil once they did, a
	// *PersonUnlockRefusal otherwise. Nil is a computer with nothing to ask with.
	Unlock func(ctx context.Context, call *DaemonCall) error
	// stands in for the call's network's Sidecar, where a test hosts none
	Target DaemonRecoveryTarget
	// the daemon's held acts, nil serving no binding in two calls
	acts func() *daemonPresenceActs
	// Takes the unlock that the person gave ahead, in the call's session, for the code of keySha256: true once. Nil is a
	// host where none is given ahead.
	unlocked func(call *DaemonCall, keySha256 []byte) bool
	// Takes the network's first code, on a computer that can't ask, for the person's own call: true once, and done says
	// whether its binding was signed. Nil is a host that gives none without an unlock.
	first func(ctx context.Context, call *DaemonCall) (done func(signed bool), ok bool)
}

// The recovery methods of this daemon's networks.
func (self *Daemon) RecoveryMethods() []*DaemonMethod {
	return DaemonRecoveryMethods(&DaemonRecoveryArgs{
		Presence: self.PresenceProvider,
		Unlock:   askRecoveryCodeUnlock,
		acts:     self.heldActs,
		unlocked: self.takeStartUnlock,
		first:    self.takeFirstRecoveryCode,
	})
}

// The first code of call's network without an unlock, where the core gives it (Sidecar.takeFirstRecoveryCode), the person
// made the call and no prompt ever found a person here: a computer that could ask goes on asking.
func (self *Daemon) takeFirstRecoveryCode(ctx context.Context, call *DaemonCall) (done func(signed bool), ok bool) {
	if call.Sidecar == nil || !call.Confirmed || self.unlockEverAsked() || !self.personCalls(ctx, call) {
		return nil, false
	}
	if done, ok = call.Sidecar.takeFirstRecoveryCode(); ok {
		self.log.Infof("[key]the network's first recovery code is made without an unlock of this computer, which can't ask for one")
	}
	return done, ok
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

// What the recovery methods are served from.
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
	if self.ExpectedMemberId != "" && !ToolIdSame(target.Enrollment().MemberId, self.ExpectedMemberId) {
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

// The binding a call asks for and what it is bound on.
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

// Asks the person at this computer to unlock for a new code of call's network, which the prompt names as the server does,
// or by its id where it gave no name.
func askRecoveryCodeUnlock(ctx context.Context, call *DaemonCall) error {
	return call.askPerson(ctx, &PersonUnlockPrompt{Purpose: PersonUnlockRecoveryCode, Network: call.promptNetwork()})
}

// The call's network as a prompt names it.
func (self *DaemonCall) promptNetwork() string {
	if self.Sidecar != nil {
		if name := self.Sidecar.promptNetwork(); name != "" {
			return name
		}
	}
	return self.NetworkId.String()
}

// BindRecovery of the binding that call asks for, held before it is signed. Where the log asks for a presence key, that is
// the person's yes and next answers alone, so nobody is asked twice. Where it asks for none, the person unlocks this
// computer first, for as long as asked stands, and whose the call is is judged again after it. A computer that can't ask
// signs the network's first code alone.
func (self *recoveryDaemon) bindUnlocked(ctx context.Context, asked context.Context, call *DaemonCall, params *DaemonRecoveryBindParams, target DaemonRecoveryTarget, binding *RecoveryBinding,
	next sidecarActHold, check SidecarPresenceCheck) (*RecoveryRotation, error) {
	held := false
	var first func(signed bool)
	unlocked := func() bool {
		return self.args.unlocked != nil && self.args.unlocked(call, RecoveryKeySha256(binding.SigningPublicKey))
	}
	unlock := func() error {
		err := error(&PersonUnlockRefusal{Reason: PersonUnlockUnsupported})
		if self.args.Unlock != nil {
			err = self.args.Unlock(asked, call)
		}
		if refusal := (*PersonUnlockRefusal)(nil); self.args.first != nil && errors.As(err, &refusal) && personUnlockNone[refusal.Reason] {
			if done, ok := self.args.first(asked, call); ok {
				first = done
				return nil
			}
		}
		return err
	}
	heldCtx := withSidecarActHold(ctx, func(countersignedBytes []byte, presence bool) (*bridge.WebAuthnEvidence, error) {
		if held {
			// one unlock is one binding
			return nil, errDaemonPresenceHeldTwice
		}
		held = true
		if !presence && !unlocked() {
			if err := unlock(); err != nil {
				return nil, err
			}
			if err := params.check(target); err != nil {
				return nil, err
			}
		}
		return next(countersignedBytes, presence)
	})
	rotation, err := target.BindRecovery(heldCtx, binding, params.Compromise, SidecarActConfirmed, check)
	if first != nil {
		// one that is signed may land, whatever became of its post
		first(rotation != nil)
	}
	if wraps, ok := target.(interface {
		AwaitRecoveryWraps(ctx context.Context, rotation *RecoveryRotation)
	}); ok {
		wraps.AwaitRecoveryWraps(ctx, rotation)
	}
	return rotation, err
}

// The code of an unlock that was not given, "" for any other error.
func daemonRecoveryUnlockCode(err error) string {
	var refusal *PersonUnlockRefusal
	if !errors.As(err, &refusal) {
		return ""
	}
	return DaemonRecoveryUnlockPrefix + string(refusal.Reason)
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
	rotation, err := self.bindUnlocked(ctx, ctx, call, params, target, binding, func(countersignedBytes []byte, presence bool) (*bridge.WebAuthnEvidence, error) {
		switch {
		case !presence:
			return nil, nil
		case check == nil:
			return nil, errDaemonPresenceNoEvidence
		}
		return check(countersignedBytes)
	}, check)
	if code := daemonRecoveryUnlockCode(err); code != "" {
		return &DaemonRecoveryBindReply{RefusalCode: code}, nil
	}
	return daemonRecoveryBindAnswer(rotation, err)
}

// The first of an app's two calls: builds the binding, has the person unlock where the log asks for no presence key, and
// signs nothing. Another first call ends this one's act.
func (self *recoveryDaemon) beginBind(ctx context.Context, call *DaemonCall) (any, error) {
	target, binding, params, err := self.bindArgs(call)
	if err != nil {
		return nil, err
	}
	// the run's own context outlives the call, and the prompt must not
	callCtx := ctx
	act, step, err := self.args.acts().begin(ctx, call, daemonPresenceKindRecoveryBind, "binding",
		func(ctx context.Context, act *daemonPresenceAct) (any, error) {
			return self.bindUnlocked(ctx, callCtx, call, params, target, binding, act.actHold, act.check())
		})
	if err != nil {
		return nil, err
	}
	if step.hold == nil {
		if code := daemonRecoveryUnlockCode(step.err); code != "" {
			act.end(errDaemonPresenceActFinished)
			return &DaemonPresenceBeginReply{Refusal: &DaemonDeviceRefusal{Code: code}}, nil
		}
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
