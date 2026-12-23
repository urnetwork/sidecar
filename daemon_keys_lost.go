//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Getting back into a network whose keys were lost on this computer, over ur daemon (daemon_keys_lost_wire.go), for ur's
// own commands and for a desktop app. The core does both, as it does for a phone (keys_recovery_unlock.go,
// identity_start_over.go). A start over ends with a new enrollment: ur login's, or the app's next pair.
//
// Both are the person's confirmed acts, and each names the member, whom the core holds to the lost device's own. The
// daemon's dispatch refuses a program of an agent's, as it does for every call that needs confirmation. A network whose
// keys are lost can't say which programs are its agents', so a harness's program is known by its name there: the person
// could never get back in if everybody were refused.
//
// The words are cleared with the request that carried them, and no error, reply or log line holds one.

package sidecar

import (
	"context"
	"errors"
)

// keychain.recover and keychain.start_over for this daemon's networks.
func (self *Daemon) KeysLostMethods() []*DaemonMethod {
	return []*DaemonMethod{
		{Name: DaemonMethodKeychainRecover, Network: true, Confirm: true, Handler: daemonKeychainRecover},
		{Name: DaemonMethodKeychainStartOver, Network: true, Confirm: true, Handler: daemonKeychainStartOver},
	}
}

// The Sidecar a call acts on and the member it is for, whose the sidecar has to be.
func daemonKeysLostMember(call *DaemonCall, scope *DaemonRecoveryScope) (Id, error) {
	if call.Sidecar == nil {
		return Id{}, ErrSidecarNoIdentity
	}
	memberId, err := ParseId(scope.ExpectedMemberId)
	if err != nil || memberId == (Id{}) {
		return Id{}, ErrSidecarOtherMember
	}
	// a record of an earlier build names nobody, and the core looks further for whose it is
	if named := call.Sidecar.Enrollment().MemberId; named != "" && named != memberId.String() {
		return Id{}, ErrSidecarOtherMember
	}
	return memberId, nil
}

// Opens the keys again. A Go string cannot be cleared, so the parse's copy of the words stays until collected.
func daemonKeychainRecover(ctx context.Context, call *DaemonCall) (any, error) {
	defer clear(call.Params)
	params := &DaemonKeychainRecoverParams{}
	defer func() { clear(params.Words) }()
	if err := harnessDaemonParams(call, params); err != nil || len(params.Words) == 0 {
		// the decoder's error can quote what it read
		return nil, errors.New("keychain.recover takes the code's 12 words")
	}
	memberId, err := daemonKeysLostMember(call, &params.DaemonRecoveryScope)
	if err != nil {
		return nil, err
	}
	if err := call.Sidecar.unlockHostWithRecoveryCode(string(params.Words), memberId); err != nil {
		return nil, err
	}
	return &DaemonKeychainRecoverReply{State: string(call.Sidecar.Status().State)}, nil
}

// Retires this computer's lost device. A call whose session ended before the first write changes nothing.
func daemonKeychainStartOver(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonKeychainStartOverParams{}
	if err := decodeDaemonSocketParams(call, params); err != nil {
		return nil, err
	}
	memberId, err := daemonKeysLostMember(call, &params.DaemonRecoveryScope)
	if err != nil {
		return nil, err
	}
	started, err := call.Sidecar.StartOverAsNewDevice(ctx, SidecarSignIn{MemberId: memberId}, SidecarActConfirmed, false)
	if err != nil {
		return nil, err
	}
	return &DaemonKeychainStartOverReply{NetworkId: started.NetworkId, OldSidecarId: started.OldSidecarId}, nil
}
