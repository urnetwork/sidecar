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
)

// keychain.recover, keychain.start_over with its admission, and keychain.start_over.take_back for this daemon's networks.
// reopen hosts another Sidecar for a network in the place of one that closed.
func (self *Daemon) KeysLostMethods(reopen func(networkId Id) (*Sidecar, error)) []*DaemonMethod {
	takeBack := func(ctx context.Context, call *DaemonCall) (any, error) {
		return self.keychainTakeBack(ctx, call, reopen)
	}
	return []*DaemonMethod{
		{Name: DaemonMethodKeychainRecover, Network: true, Confirm: true, Handler: daemonKeychainRecover},
		{Name: DaemonMethodKeychainStartOverAdmission, Network: true, Handler: daemonKeychainStartOverAdmission},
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
	if named := call.Sidecar.Enrollment().MemberId; named != "" && !ToolIdNames(named, memberId) {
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

// What is lost here, and who lets the new device in. It changes nothing. A Go string cannot be cleared, so the call's copy
// of the token stays until collected.
func daemonKeychainStartOverAdmission(ctx context.Context, call *DaemonCall) (any, error) {
	defer clear(call.Params)
	params := &DaemonKeychainStartOverAdmissionParams{}
	defer func() { clear(params.ByJwt) }()
	if err := harnessDaemonParams(call, params); err != nil {
		// the decoder's error can quote what it read
		return nil, errors.New("keychain.start_over.admission takes the token of the app's own device client")
	}
	memberId, err := daemonKeysLostMember(call, &params.DaemonRecoveryScope)
	if err != nil {
		return nil, err
	}
	lost, isLost := call.Sidecar.LostKeys()
	if !isLost {
		return nil, ErrSidecarStartOverNothingLost
	}
	reply := &DaemonKeychainStartOverAdmissionReply{Lost: DaemonLostKeys{
		SidecarId: lost.SidecarId, RecoveryCopy: lost.RecoveryCopy, PassOpens: lost.PassOpens,
		OtherNetworkCount: lost.OtherNetworkCount, OtherPass: lost.OtherPass, NextTryInMillis: lost.NextTryIn.Milliseconds(),
	}}
	if len(params.ByJwt) == 0 {
		return reply, nil
	}
	byJwt := string(params.ByJwt)
	networkId, _, ok := sidecarJwtClient(byJwt)
	if !ok {
		return nil, ErrSidecarOtherMember
	}
	admission, err := call.Sidecar.StartOverAdmission(ctx, networkId, byJwt, memberId)
	for _, refusal := range []error{ErrSidecarOtherMember, ErrSidecarClosed, ErrSidecarStoreFailed, ErrSidecarStartOverNothingLost} {
		if errors.Is(err, refusal) {
			return nil, refusal
		}
	}
	if err != nil {
		call.Sidecar.log.Infof("[identity]the server didn't say who lets a new device in: %s", err)
	}
	reply.Admission = newDaemonDeviceAdmission(admission)
	return reply, nil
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
	if err := harnessDaemonParams(call, params); err != nil || len(params.Words) != 0 && len(params.Pass) != 0 ||
		len(params.Words) == 0 && len(params.Pass) == 0 && params.OldSidecarId == nil {
		// the decoder's error can quote what it read
		return nil, errors.New("keychain.start_over.take_back takes the code's 12 words or the pass, one of the two, or the device that needs neither")
	}
	memberId, err := daemonKeysLostMember(call, &params.DaemonRecoveryScope)
	if err != nil {
		return nil, err
	}
	secret := &SidecarKeptDeviceSecret{RecoveryWords: string(params.Words), Passphrase: params.Pass}
	if params.OldSidecarId != nil {
		secret.OldSidecarId = *params.OldSidecarId
	}
	taken, err := call.Sidecar.TakeBackStartOver(ctx, secret, SidecarSignIn{MemberId: memberId}, SidecarActConfirmed, false)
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
			Opens: device.Opens, SetAside: device.SetAside,
		})
	}
	return kept
}

// Whether a start over in this network still waits for its new device, whatever is kept of the old one.
func (self *Sidecar) DaemonStartedOver() bool {
	return self.instance != nil && self.isStartingOver(self.enrolledNetworkId())
}

// Why none of the kept devices can come back now, by SidecarTakeBackRefusalReason's ids, "" where nothing stands in the way or
// nothing is kept.
func (self *Sidecar) DaemonTakeBackState() string {
	return SidecarTakeBackRefusalReason(self.TakeBackRefusal())
}
