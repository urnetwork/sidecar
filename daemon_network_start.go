//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// A network's start over ur daemon (START-1; owner decision 1148; identity_network_start.go), so a desktop app starts its
// network as a phone does. Base 1 takes a client of the account's own, which only the app's sign-in can make, and the
// daemon runs on a child the app paired. So:
//
//	app      network.start with no client. It is told that one is needed, or that the start is asked for already
//	app      makes the client and sends its token, once. The daemon binds it as its next generation, and its follower
//	         writes the network's first record
//	status   says return once the network is started, whoever started it. The app makes a child and calls pair, as it did
//	         at the first set-up. ur never goes back by itself, since only the app can make a child
//
// Whoever starts a network holds its keys, so the call is the person's alone: a control session, for the member whose
// computer it is, confirmed in the app. The daemon's dispatch refuses a program of an agent's before the request is read,
// as it does for every call that needs confirmation. The token is cleared with the request and is in no reply, error or
// log line.
//
// A confirmation is any program's to send, so the person unlocks this computer first, as a phone asks for its lock: once
// for a start, before the app makes a client. A start with a recovery code asks for the code's unlock, which is the
// graver one, and the binding of that very code takes it over in the same session, so nobody is asked twice. A computer
// that can't ask starts the network all the same, or it could never be set up, and binds the first code alone, in the same
// start (identity_recovery_first.go).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"time"
)

// The network's start asked for by an app, whose client is still to come.
var errNetworkStartNeedsClient = errors.New("the app makes the client that starts the network")

// network.start for this daemon's networks.
func (self *Daemon) NetworkStartMethod() *DaemonMethod {
	return &DaemonMethod{Name: DaemonMethodNetworkStart, Network: true, Confirm: true, Handler: self.networkStart}
}

// Starts the network for the expected member, asking for a client when it needs one and was given none.
func (self *Daemon) networkStart(ctx context.Context, call *DaemonCall) (any, error) {
	defer clear(call.Params)
	if call.Sidecar == nil {
		return nil, ErrSidecarNoIdentity
	}
	params := &DaemonNetworkStartParams{}
	if err := harnessDaemonParams(call, params); err != nil || len(params.RecoveryKeySha256) != 0 && len(params.RecoveryKeySha256) != sha256.Size {
		// the decoder's error can quote what it read
		return nil, errors.New("network.start takes {network, expected_member_id, recovery_key_sha256, client_jwt}")
	}
	if params.ExpectedMemberId == "" || !ToolIdSame(params.ExpectedMemberId, call.Sidecar.Enrollment().MemberId) {
		return nil, ErrSidecarOtherMember
	}
	var client *SidecarAuthClientResult
	if params.ClientJwt != "" {
		testHookSecret("by_client_jwt", []byte(params.ClientJwt))
		networkId, clientId, ok := sidecarJwtClient(params.ClientJwt)
		if !ok || networkId != call.NetworkId {
			return nil, ErrNetworkStartToken
		}
		client = sidecarMintedClientOf(params.ClientJwt, clientId)
		params.ClientJwt = ""
	}
	taken := false
	err := self.unlockNetworkStart(ctx, call, params)
	if err == nil {
		err = call.Sidecar.StartNetwork(ctx, SidecarActConfirmed, func(ctx context.Context) (*SidecarAuthClientResult, error) {
			if client == nil {
				return nil, errNetworkStartNeedsClient
			}
			// StartNetwork removes one it refuses
			taken = true
			return client, nil
		})
	}
	if client != nil && !taken {
		call.Sidecar.removeMintedClient(ctx, client)
	}
	if code := daemonRecoveryUnlockCode(err); code != "" {
		return &DaemonNetworkStartReply{RefusalCode: code}, nil
	}
	if errors.Is(err, errNetworkStartNeedsClient) {
		return &DaemonNetworkStartReply{NeedsClient: true}, nil
	}
	if err != nil {
		return nil, err
	}
	return &DaemonNetworkStartReply{NetworkStart: string(call.Sidecar.NetworkStart())}, nil
}

// How long an unlock for a start stands: for the app to make its client, and for the network's first record and its keys,
// which the binding of a code waits for.
const daemonStartUnlockBound = 5 * time.Minute

// One unlock for a network's first set-up.
type daemonStartUnlock struct {
	// whose calls it stands for, and until when
	session <-chan struct{}
	ends    time.Time
	// the code that the prompt was for, by its signing key's hash; nil for none, and once its binding took it
	keySha256 []byte
}

// Asks the person to unlock this computer for a start, unless they did for this app's start just now. A start that can't
// begin, and one that is under way, asks nobody.
func (self *Daemon) unlockNetworkStart(ctx context.Context, call *DaemonCall, params *DaemonNetworkStartParams) error {
	if _, _, err := call.Sidecar.networkStartOpen(); err != nil {
		return err
	}
	if call.Sidecar.NetworkStart() == SidecarNetworkStartAsked || self.holdsStartUnlock(call, params.RecoveryKeySha256) {
		return nil
	}
	prompt := &PersonUnlockPrompt{Purpose: PersonUnlockNetworkStart, Network: call.promptNetwork()}
	if len(params.RecoveryKeySha256) != 0 {
		prompt.Purpose = PersonUnlockRecoveryCode
	}
	err := call.askPerson(ctx, prompt)
	if refusal := (*PersonUnlockRefusal)(nil); errors.As(err, &refusal) && refusal.Reason.Unavailable() {
		self.log.Infof("[daemon]a network starts without an unlock, which this computer can't ask for: %s", refusal.Reason)
		return nil
	}
	if err != nil {
		return err
	}
	// the prompt can stand for minutes
	if !ToolIdSame(params.ExpectedMemberId, call.Sidecar.Enrollment().MemberId) {
		return ErrSidecarOtherMember
	}
	if call.SessionDone != nil {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.networkIdStartUnlocks == nil {
			self.networkIdStartUnlocks = map[Id]*daemonStartUnlock{}
		}
		self.networkIdStartUnlocks[call.NetworkId] = &daemonStartUnlock{
			session: call.SessionDone, ends: self.clock.Now().Add(daemonStartUnlockBound), keySha256: slices.Clone(params.RecoveryKeySha256),
		}
	}
	return nil
}

// The unlock that stands for call's session, nil for none.
func (self *Daemon) startUnlockWithLock(call *DaemonCall) *daemonStartUnlock {
	held := self.networkIdStartUnlocks[call.NetworkId]
	if held == nil || call.SessionDone == nil || held.session != call.SessionDone || !self.clock.Now().Before(held.ends) {
		return nil
	}
	return held
}

// Whether the person unlocked for this start: for the same code, or for none.
func (self *Daemon) holdsStartUnlock(call *DaemonCall, keySha256 []byte) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := self.startUnlockWithLock(call)
	return held != nil && (len(keySha256) == 0 || bytes.Equal(held.keySha256, keySha256))
}

// Whether the person unlocked for the code of keySha256 as they started the network in this session. True once: one unlock
// is one binding.
func (self *Daemon) takeStartUnlock(call *DaemonCall, keySha256 []byte) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := self.startUnlockWithLock(call)
	if held == nil || len(keySha256) == 0 || !bytes.Equal(held.keySha256, keySha256) {
		return false
	}
	held.keySha256 = nil
	return true
}

// The client whose token an app hands over, with the marks its token carries. The network's api signed them, and refuses
// a token at the binding that it did not sign.
func sidecarMintedClientOf(byJwt string, clientId Id) *SidecarAuthClientResult {
	claims := parseSidecarJwt(byJwt).claims
	marked := func(name string) bool {
		mark, _ := claims[name].(bool)
		return mark
	}
	return &SidecarAuthClientResult{
		ByClientJwt: byJwt, ClientId: clientId, AdminRefused: marked("admin_refused"), StrictExp: marked("strict_exp"),
		DeclaresNoEgress: marked("declares_no_egress"), ForwardOnly: marked("forward_only"),
	}
}

// Removes a client that an app gave up and nothing here runs on, so that none is left on the account.
func (self *Sidecar) removeMintedClient(ctx context.Context, client *SidecarAuthClientResult) {
	if self.sidecarApi == nil {
		return
	}
	if err := self.sidecarApi.withByJwt(client.ByClientJwt).RemoveClient(ctx, client.ClientId); err != nil {
		self.log.Warningf("[identity]an unused client was not removed: %s", err)
	}
}
