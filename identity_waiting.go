//go:build !ios_extension && !sidecar_http

// A device that is set up and isn't in its network yet (§5.6): whether it waits to be let in, and who can do that. Until
// the network's log names it, no file, key or grant reaches it, so an app says so in place of an empty page.
//
// The answer comes from the log and never from a missing answer: "waiting" is said once this device read the log to its
// end, judged every entry and isn't named in it (ConfigClient.UnconfirmedState). It holds no key to open the config's
// heads yet, so this only tells the person where the device stands. What the device may do is Admitted's to say.

package sidecar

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

type SidecarWaiting struct {
	State SidecarWaitState
	// Who can let it in, nil unless it waits.
	Admission *SidecarStartOverAdmission
	// Its way in by a recovery code, once one was entered (RecoverWithCode). An admitted device needs the code again until
	// that is anchored.
	Recovery *SidecarRecovery
}

func init() {
	registerSidecarEntryListener(func(sidecar *Sidecar, entry *SidecarAuthorityEntry) {
		sidecar.tellWaiting()
	})
}

// Where this device stands now. It reads memory and the keychain, and no network. SafetyNumber is the number its person
// compares.
func (self *Sidecar) Waiting() SidecarWaiting {
	waiting := self.logStanding()
	if waiting.State == SidecarWaitWaiting || waiting.State == SidecarWaitAdmitted {
		if recovery, err := self.Recovery(); err == nil && recovery != nil && recovery.Phase != SidecarRecoveryAnchored {
			waiting.Recovery = recovery
		}
	}
	return waiting
}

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
	state, err := self.verifiedConfigState()
	if err != nil {
		state = nil
		if follower := self.ConfigFollower(); follower != nil {
			if client := follower.followingClient(); client != nil {
				state = client.UnconfirmedState()
			}
		}
	}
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
	return SidecarWaiting{State: SidecarWaitWaiting, Admission: newDeviceAdmissionAt(state, memberId, identity.SidecarId)}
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
}

type sidecarRecoveryTold struct {
	phase          SidecarRecoveryPhase
	ended          SidecarRecoveryEnd
	activatesAfter int64
}

// Tells the host once each time Waiting is another than it heard last.
func (self *Sidecar) tellWaiting() {
	waiting := self.Waiting()
	now := sidecarWaitingTold{state: waiting.State}
	if waiting.Admission != nil {
		now.admission = *waiting.Admission
	}
	if waiting.Recovery != nil {
		now.recovery = sidecarRecoveryTold{phase: waiting.Recovery.Phase, ended: waiting.Recovery.Ended}
		if !waiting.Recovery.ActivatesAfter.IsZero() {
			now.recovery.activatesAfter = waiting.Recovery.ActivatesAfter.UnixMilli()
		}
	}
	if told, _ := self.waitingTold.Swap(now).(sidecarWaitingTold); told != now {
		self.emitEvent(SidecarEvent{Kind: SidecarEventWaiting})
	}
}
