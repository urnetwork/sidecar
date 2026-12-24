//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Getting back into a network whose keys were lost on this computer, over ur daemon (daemon_keys_lost_wire.go), for ur's
// own commands and for a desktop app. The core does all three, as it does for a phone (keys_recovery_unlock.go,
// identity_start_over.go, identity_start_over_back.go). A start over ends with a new enrollment: ur login's, or the app's
// next pair.
//
// Each is the person's confirmed act and names the member, whom the core holds to the lost device's own. The
// daemon's dispatch refuses a program of an agent's, as it does for every call that needs confirmation. A network whose
// keys are lost can't say which programs are its agents', so a harness's program is known by its name there: the person
// could never get back in if everybody were refused.
//
// A start over taken back closes the network's Sidecar, and the daemon opens another one in its place.
//
// The words and the pass are cleared with the request that carried them, and no error, reply or log line holds one.

package sidecar

import (
	"context"
	"errors"
	"time"
)

// keychain.recover, keychain.start_over and keychain.start_over.take_back for this daemon's networks. reopen hosts another
// Sidecar for a network in the place of one that closed.
func (self *Daemon) KeysLostMethods(reopen func(networkId Id) (*Sidecar, error)) []*DaemonMethod {
	takeBack := func(ctx context.Context, call *DaemonCall) (any, error) {
		return self.keychainTakeBack(ctx, call, reopen)
	}
	return []*DaemonMethod{
		{Name: DaemonMethodKeychainRecover, Network: true, Confirm: true, Handler: daemonKeychainRecover},
		{Name: DaemonMethodKeychainStartOver, Network: true, Confirm: true, Handler: daemonKeychainStartOver},
		{Name: DaemonMethodKeychainTakeBack, Network: true, Confirm: true, Handler: takeBack},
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
	if err := call.Sidecar.UnlockWithRecoveryCode(string(params.Words), memberId); err != nil {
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

// Brings this computer's old device back and opens the network again as that device.
func (self *Daemon) keychainTakeBack(ctx context.Context, call *DaemonCall, reopen func(networkId Id) (*Sidecar, error)) (any, error) {
	defer clear(call.Params)
	params := &DaemonKeychainTakeBackParams{}
	defer func() {
		clear(params.Words)
		clear(params.Pass)
	}()
	if err := harnessDaemonParams(call, params); err != nil || (len(params.Words) == 0) == (len(params.Pass) == 0) {
		// the decoder's error can quote what it read
		return nil, errors.New("keychain.start_over.take_back takes the code's 12 words or the pass, one of the two")
	}
	memberId, err := daemonKeysLostMember(call, &params.DaemonRecoveryScope)
	if err != nil {
		return nil, err
	}
	taken, err := call.Sidecar.TakeBackStartOver(ctx, &SidecarKeptDeviceSecret{RecoveryWords: string(params.Words), Passphrase: params.Pass},
		SidecarSignIn{MemberId: memberId}, SidecarActConfirmed, false)
	state := ""
	if call.Sidecar.Closed() {
		reopened, reopenErr := reopen(call.NetworkId)
		if reopenErr != nil {
			self.log.Warningf("[daemon]a network did not open again after a start over was taken back: %s", reopenErr)
		} else {
			state = string(reopened.Status().State)
		}
	}
	if err != nil {
		return nil, err
	}
	return &DaemonKeychainTakeBackReply{NetworkId: taken.NetworkId, SidecarId: taken.OldSidecarId, State: state}, nil
}

// What a status says of the network's kept devices, the newest first.
func (self *Sidecar) DaemonKeptDevices() []DaemonKeptDevice {
	var kept []DaemonKeptDevice
	for _, device := range self.KeptDevices() {
		kept = append(kept, DaemonKeptDevice{
			SidecarId: device.OldSidecarId, RetainedAtMillis: device.RetainedAtMillis, CodeOpens: device.CodeOpens, PassOpens: device.PassOpens,
		})
	}
	return kept
}

// How long a status waits to learn what a new device stored.
const daemonTakeBackStatusTimeout = 2 * time.Second

// What a status says of taking the start over back: DaemonTakeBackStored where the new device has stored things that would
// be lost, DaemonTakeBackUnchecked where that can't be told, and "" where nothing stands in the way or nothing is kept.
func (self *Sidecar) DaemonTakeBackState(ctx context.Context) string {
	if len(self.KeptDevices()) == 0 {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, daemonTakeBackStatusTimeout)
	defer cancel()
	stored, err := self.StartOverStored(ctx)
	switch {
	case errors.Is(err, ErrSidecarStartOverNothingKept):
		return ""
	case err != nil:
		return DaemonTakeBackUnchecked
	case stored:
		return DaemonTakeBackStored
	}
	return ""
}
