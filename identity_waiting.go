//go:build !ios_extension && !sidecar_http

// A device that is set up and isn't in its network yet (§5.6): whether it waits to be let in, and who can do that. Until
// the network's log names it, no file, key or grant reaches it, so an app says so in place of an empty page.
//
// The answer comes from the log and never from a missing answer: "waiting" is said once this device read the log to its
// end, judged every entry and isn't named in it (ConfigClient.UnconfirmedState). It holds no key to open the config's
// heads yet, so this only tells the person where the device stands. What the device may do is Admitted's to say.

package sidecar

import (
	"context"
	"slices"
	"strings"
	"time"
)

// Waiting's answer changed.
const SidecarEventWaiting SidecarEventKind = "waiting"

// Where a device stands with its network's log.
type SidecarWaitState string

const (
	// Not asked yet, no connection, or the log wasn't read to its end.
	SidecarWaitUnknown SidecarWaitState = ""
	// The network has no log: nobody set it up, and a device's person can (NetworkStart).
	SidecarWaitNoFirstDevice SidecarWaitState = "no_first_device"
	SidecarWaitWaiting       SidecarWaitState = "waiting"
	// The log names this device. Its keys may still be on their way.
	SidecarWaitAdmitted SidecarWaitState = "admitted"
	SidecarWaitRevoked  SidecarWaitState = "revoked"
)

// Who puts a recovery's request into effect once its window is over (§7.9), "" while the network's plan isn't known.
type SidecarWaitActivator string

const (
	SidecarWaitActivatorUnknown SidecarWaitActivator = ""
	// The network's log is hosted: the server does, whether or not any device is on.
	SidecarWaitActivatorServer SidecarWaitActivator = "server"
	// A device keeps the network's storage and its log: that device does, while its app is open.
	SidecarWaitActivatorHolder SidecarWaitActivator = "holder"
)

// Where this device stands on being let into its network.
type SidecarWaiting struct {
	State SidecarWaitState
	// Who can let it in, nil unless it waits.
	Admission *SidecarStartOverAdmission
	// Its way in by a recovery code, once one was entered (RecoverWithCode). An admitted device needs the code again until
	// that is anchored. A revoked one has it only where the code let it in and it was removed since (SidecarRecoveryRemoved).
	Recovery *SidecarRecovery
	// With a Recovery whose window runs: who ends it, and when the request runs out if nobody has.
	Activator   SidecarWaitActivator
	RequestEnds time.Time
	// With State waiting: the auth key that would have let it in lets no more devices in (noteAuthKeyRefused).
	KeyRefused bool
}

// Has every new authority entry tell whoever watches the waiting state.
func init() {
	registerSidecarEntryListener(func(sidecar *Sidecar, entry *SidecarAuthorityEntry) {
		sidecar.tellWaiting()
	})
	sidecarWaitsToBeLetIn = func(ctx context.Context, sidecar *Sidecar) bool {
		return sidecar.ReadNetworkLog(ctx) == nil && sidecar.logStanding().State == SidecarWaitWaiting
	}
}

// Where this device stands now. It reads memory and the keychain, and no network. SafetyNumber is the number its person
// compares.
func (self *Sidecar) Waiting() SidecarWaiting {
	waiting := self.logStanding()
	waiting.KeyRefused = waiting.State == SidecarWaitWaiting && self.authKeyRefused.Load()
	if waiting.State != SidecarWaitWaiting && waiting.State != SidecarWaitAdmitted && waiting.State != SidecarWaitRevoked {
		return waiting
	}
	recovery, err := self.Recovery()
	if err != nil || recovery == nil || recovery.Phase == SidecarRecoveryAnchored {
		return waiting
	}
	if waiting.State == SidecarWaitRevoked && recovery.Ended != SidecarRecoveryRemoved {
		return waiting
	}
	waiting.Recovery = recovery
	if !recovery.ActivatesAfter.IsZero() {
		waiting.Activator, waiting.RequestEnds = self.waitActivator(), self.recoveryRequestEnds()
	}
	return waiting
}

// Reads the network's log once more, to its end, for a person who asks where their device stands: Waiting answers by it
// from then. An error where it couldn't be read, and then Waiting still says what an earlier read showed.
func (self *Sidecar) ReadNetworkLog(ctx context.Context) error {
	client := (*ConfigClient)(nil)
	if follower := self.ConfigFollower(); follower != nil {
		client = follower.followingClient()
	}
	if client == nil {
		return errConfigClientUnread
	}
	_, err := client.ReadUnconfirmedState(ctx)
	if err != nil && self.Admitted() {
		// let in by this read: the whole log stands in place of the one that is only read
		return nil
	}
	return err
}

// Who ends a recovery's window, by where the network's storage is.
func (self *Sidecar) waitActivator() SidecarWaitActivator {
	switch mode, _, _ := self.knownStorageModeAndHolder(); mode {
	case "":
		return SidecarWaitActivatorUnknown
	case StorageModeHosted:
		return SidecarWaitActivatorServer
	}
	return SidecarWaitActivatorHolder
}

// When the request this device filed runs out, zero for none.
func (self *Sidecar) recoveryRequestEnds() time.Time {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return time.Time{}
	}
	record, err := loadSidecarRecoveryRecord(secrets)
	if err != nil || record == nil || record.NotAfterMs == 0 {
		return time.Time{}
	}
	return time.UnixMilli(record.NotAfterMs)
}

// The log's state as this device read it: the verified one, or, while it has no key to verify with, that of a log read to
// its end (ConfigClient.UnconfirmedState). Nil for neither.
func (self *Sidecar) readLogState() *ConfigState {
	if state, err := self.verifiedConfigState(); err == nil {
		return state
	}
	if follower := self.ConfigFollower(); follower != nil {
		if client := follower.followingClient(); client != nil {
			return client.UnconfirmedState()
		}
	}
	return nil
}

// Where this device stands, as far as its identity and the config log say.
func (self *Sidecar) logStanding() SidecarWaiting {
	identity := self.currentIdentity()
	if identity == nil {
		return SidecarWaiting{}
	}
	if self.lifecycleState() == SidecarStateRevoked {
		return SidecarWaiting{State: SidecarWaitRevoked}
	}
	if self.Admitted() {
		return SidecarWaiting{State: SidecarWaitAdmitted}
	}
	state := self.readLogState()
	if state == nil {
		if self.NetworkStart() == SidecarNetworkStartAbsent {
			return SidecarWaiting{State: SidecarWaitNoFirstDevice}
		}
		return SidecarWaiting{}
	}
	switch row := state.SidecarRow(identity.SidecarId); {
	case row == nil:
	case row.GetRevokedAt() != 0:
		return SidecarWaiting{State: SidecarWaitRevoked}
	default:
		return SidecarWaiting{State: SidecarWaitAdmitted}
	}
	memberId, ok := SidecarTokenMemberId(self.sidecarApi.currentByJwt())
	if !ok {
		return SidecarWaiting{State: SidecarWaitWaiting, Admission: &SidecarStartOverAdmission{By: SidecarAdmitterUnknown}}
	}
	return SidecarWaiting{State: SidecarWaitWaiting, Admission: newDeviceAdmissionAt(state, memberId, identity.SidecarId, self.statementTime())}
}

// Whether this device is set up and can't tell yet where it stands: it read nothing of its network's log since it started,
// and its keychain holds no key of the network's, which only a device that was let in is given. One that was let in stands
// as it did, whatever a restart without a network still has of the log. A keychain that doesn't read says nothing.
func (self *Sidecar) StandingUnread() bool {
	networkId := self.enrolledNetworkId()
	if networkId == nil || self.instance == nil || self.logStanding().State != SidecarWaitUnknown {
		return false
	}
	names, err := self.instance.secrets(*networkId, gkmUpkeepSecretsNamespace).List("")
	return err == nil && !slices.ContainsFunc(names, func(name string) bool { return strings.Contains(name, "/gen/") })
}

// Whether the network's log names a device, let in or removed. known is false until this device verified a state itself, so
// a device that isn't in yet tells nothing of another.
func (self *Sidecar) NamesDevice(sidecarId Id) (named bool, known bool) {
	state, err := self.verifiedConfigState()
	if err != nil {
		return false, false
	}
	return state.SidecarRow(sidecarId) != nil, true
}

// What tellWaiting told last.
type sidecarWaitingTold struct {
	state     SidecarWaitState
	admission SidecarStartOverAdmission
	recovery  sidecarRecoveryTold
	activator SidecarWaitActivator
	refused   bool
}

// The part of a recovery whose change is worth telling.
type sidecarRecoveryTold struct {
	phase          SidecarRecoveryPhase
	ended          SidecarRecoveryEnd
	activatesAfter int64
	alone          bool
	needsSignature bool
	// 0 for none
	again int64
}

// Tells the host once each time Waiting is another than it heard last.
func (self *Sidecar) tellWaiting() {
	waiting := self.Waiting()
	now := sidecarWaitingTold{state: waiting.State, activator: waiting.Activator, refused: waiting.KeyRefused}
	if waiting.Admission != nil {
		now.admission = *waiting.Admission
	}
	if waiting.Recovery != nil {
		now.recovery = sidecarRecoveryTold{
			phase: waiting.Recovery.Phase, ended: waiting.Recovery.Ended,
			alone: waiting.Recovery.Alone, needsSignature: waiting.Recovery.NeedsSignature,
		}
		if !waiting.Recovery.ActivatesAfter.IsZero() {
			now.recovery.activatesAfter = waiting.Recovery.ActivatesAfter.UnixMilli()
		}
		if !waiting.Recovery.Again.IsZero() {
			now.recovery.again = waiting.Recovery.Again.UnixMilli()
		}
	}
	if told, _ := self.waitingTold.Swap(now).(sidecarWaitingTold); told != now {
		self.emitEvent(SidecarEvent{Kind: SidecarEventWaiting})
	}
}
