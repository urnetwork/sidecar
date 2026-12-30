// §5.4's state machine and §18.5's State block, as a pure function: which moves are legal, and what
// each does to the state, its reason and the client generation. Nothing else writes a Sidecar's
// state, and enqueueEvent orders each event for delivery. Neither names a connect type, so
// both build on every leg.
//
// Locked → Unenrolled ⇄ Offline ⇄ Online, or Locked → Offline after verifying a paused app's saved enrollment.
// A locked store leads to Locked (§5.9), and only a verified
// SidecarRevoke → Revoked (D-CORE-8). A move is between neighbors, so a client refused while Online
// reports Offline, as its connection drops, and then Unenrolled, as its refresh is refused. A
// generation whose subprotocol store failed as it started stays Offline with that store's reason
// (§5.9's Failed; owner decision 616).

package sidecar

// §18.5's GetState, as its strings.
type SidecarState string

const (
	// No key is open, so this sidecar reads and signs nothing (§5.9).
	SidecarStateLocked SidecarState = "locked"
	// The keychain is open and no client holds a working credential. Identity and admission stand
	// (D-CORE-8).
	SidecarStateUnenrolled SidecarState = "unenrolled"
	// A client generation exists and is not connected.
	SidecarStateOffline SidecarState = "offline"
	// That client is connected.
	SidecarStateOnline SidecarState = "online"
	// A SidecarRevoke verified against the config. Nothing leaves this state: a device enrolls
	// anew as a new sidecar_id (§5.5).
	SidecarStateRevoked SidecarState = "revoked"
)

// §18.5's GetStateReason, as its strings. Empty on every state but these.
type SidecarStateReason string

const (
	// Unenrolled: strict_exp passed unrefreshed.
	SidecarReasonExpired SidecarStateReason = "expired"
	// Unenrolled: a confirmed 401, or a revocation claim that did not verify (D-SDK-14).
	SidecarReasonRefused SidecarStateReason = "refused"
	// Unenrolled: the parent client was removed or reaped (§5.8).
	SidecarReasonParentLost SidecarStateReason = "parent_lost"
	// Unenrolled: a confirmed 401 whose cause is session_revoked (D-SDK-14).
	SidecarReasonSessionEnded SidecarStateReason = "session_ended"
	// Unenrolled: a confirmed 401 whose code is network_deleted: the account, and the network with it, was deleted. The
	// person may erase what this device still holds of it (identity_erase.go); nothing does by itself.
	SidecarReasonNetworkDeleted SidecarStateReason = "network_deleted"
	// Unenrolled: the key store's item or keychain.wrap is lost, and only the pass, a recovery code
	// or the person's confirmation goes on from here (D-CORE-15).
	SidecarReasonKeystoreLost SidecarStateReason = "keystore_lost"
	// Offline: a sealed file of the network's subprotocol store failed decoding as the generation
	// started, so no client runs until a later wake retries it (§5.9's Failed; owner decision 616).
	SidecarReasonSubprotocolStoreFailed SidecarStateReason = "subprotocol_store_failed"
	// Revoked: a SidecarRevoke verified.
	SidecarReasonSigned SidecarStateReason = "signed"
)

// Where a Sidecar stands in the machine. Comparable, and what Status reads.
type sidecarLifecycle struct {
	state      SidecarState
	reason     SidecarStateReason
	generation int64
}

// One input to the machine.
type sidecarTransition struct {
	to     SidecarState
	reason SidecarStateReason
	// The client generation this comes from. A lock or an unlock, which no client raised, names the
	// current one.
	generation int64
	// Set only by the code that verified a SidecarRevoke against the config (CORE-M2-07), and read
	// only for a move to Revoked, which it alone allows.
	verifiedRevocation bool
	// The sidecar a verified SidecarRevoke, or a refusal, is about, nil for an input that names none. The move is dropped
	// once it is not this one's identity, as after a logout: the generations of the next enrollment bear the same numbers.
	sidecarId *Id
	// Set when the stored credential and the committed network row match the restored identity of an app that is paused, or
	// whose client starts. Only this leaves Locked for Offline.
	verifiedPausedEnrollment bool
	// What a generation's client reports of itself while the generation runs. A refusal leaves the client up until the
	// run loop ends it, and what it reports in between must not undo the refusal and its reason.
	clientReport bool
	// A loss observed while reconciling this record may outlast a concurrent start-over.
	lostNetworkRecord *SidecarNetworkRecord
	// To Locked, by the idle time.
	idle bool
}

// What the machine did with an input.
type sidecarTransitionResult int

const (
	// The move is not in the machine: the lifecycle stands, and nothing may act as if it happened.
	sidecarTransitionRefused sidecarTransitionResult = iota
	// A stale input from an older client generation, ignored as D-SDK-14 says, or from a client whose
	// generation a refusal has ended. Not an error: it reports on a client that is gone.
	sidecarTransitionDropped
	// Already there.
	sidecarTransitionUnchanged
	// The lifecycle moved.
	sidecarTransitionApplied
)

// The machine. An older generation's input is dropped before anything else is read, so a stale
// callback cannot end a new pairing, whatever it claims. Revoked is left only by staying;
// the logout that wipes the identity ends Unenrolled outside the machine.
//
// A newer generation only ever begins at Offline: a re-enrollment or a pairing binds generation n+1
// and goes offline (§18.5), from wherever the old client was short of Locked. Anything else naming a
// generation this sidecar has not bound is refused.
func nextSidecarLifecycle(current sidecarLifecycle, transition sidecarTransition) (sidecarLifecycle, sidecarTransitionResult) {
	if transition.generation < current.generation {
		return current, sidecarTransitionDropped
	}
	if transition.clientReport && current.state == SidecarStateUnenrolled {
		return current, sidecarTransitionDropped
	}
	reasonFits := func() bool {
		switch transition.to {
		case SidecarStateUnenrolled:
			switch transition.reason {
			case "", SidecarReasonExpired, SidecarReasonRefused, SidecarReasonParentLost,
				SidecarReasonSessionEnded, SidecarReasonNetworkDeleted, SidecarReasonKeystoreLost:
				return true
			}
			return false
		case SidecarStateRevoked:
			return transition.reason == SidecarReasonSigned
		case SidecarStateOffline:
			return transition.reason == "" || transition.reason == SidecarReasonSubprotocolStoreFailed
		case SidecarStateLocked, SidecarStateOnline:
			return transition.reason == ""
		}
		return false
	}
	if !reasonFits() {
		return current, sidecarTransitionRefused
	}
	next := sidecarLifecycle{
		state:      transition.to,
		reason:     transition.reason,
		generation: transition.generation,
	}
	if next == current {
		return current, sidecarTransitionUnchanged
	}
	if transition.generation != current.generation && transition.to != SidecarStateOffline {
		return current, sidecarTransitionRefused
	}
	edgeFits := func() bool {
		switch current.state {
		case SidecarStateLocked:
			return transition.to == SidecarStateUnenrolled ||
				(transition.to == SidecarStateOffline && transition.verifiedPausedEnrollment)
		case SidecarStateUnenrolled:
			switch transition.to {
			case SidecarStateLocked, SidecarStateOffline, SidecarStateRevoked:
				return true
			case SidecarStateUnenrolled:
				// a later cause replaces the reason
				return true
			}
		case SidecarStateOffline:
			switch transition.to {
			case SidecarStateLocked, SidecarStateUnenrolled, SidecarStateOnline, SidecarStateRevoked:
				return true
			case SidecarStateOffline:
				// next != current: a new client while the old one was offline, its generation risen, or the
				// subprotocol store's reason set or cleared at the same generation
				return true
			}
		case SidecarStateOnline:
			switch transition.to {
			case SidecarStateLocked, SidecarStateOffline, SidecarStateRevoked:
				return true
			}
		}
		return false
	}
	if !edgeFits() {
		return current, sidecarTransitionRefused
	}
	if transition.to == SidecarStateRevoked && !transition.verifiedRevocation {
		return current, sidecarTransitionRefused
	}
	return next, sidecarTransitionApplied
}

// A Sidecar with its machine at Locked and nothing bound, which NewSidecar builds on. settings must
// have passed validate.
func newSidecarBase(host SidecarHost, settings *SidecarSettings) *Sidecar {
	hostStores := hostCredentialStoresAsking
	if scanner, ok := host.(SidecarHostCredentialScanner); ok {
		hostStores = func(bool) []SidecarHostCredentialStore { return scanner.HostCredentialStores() }
	}
	return &Sidecar{
		host:                    host,
		settings:                settings,
		log:                     loggerOrDefault(settings.Log),
		state:                   NewMonitorValue(SidecarStateLocked),
		eventCallbacks:          NewCallbackList[func(sidecarQueuedEvent)](),
		wakes:                   NewMonitorValue[uint64](0),
		connectionReturns:       NewMonitorValue[uint64](0),
		memberAsks:              NewMonitorValue[uint64](0),
		memberAskTurn:           make(chan struct{}, 1),
		passes:                  NewMonitorValue(sidecarPass{}),
		runningGenerationNumber: NewMonitorValue[int64](0),
		reconciledInstanceState: NewMonitorValue[SidecarInstanceState](""),
		clock:                   settings.ClockOrReal(),
		hostStores:              hostStores,
		lifecycle:               sidecarLifecycle{state: SidecarStateLocked},
	}
}

// Runs one input through the machine and, if it moved, raises the state event, outside stateLock.
// Reports whether it moved. A refused move is logged and changes nothing.
func (self *Sidecar) applyTransition(transition sidecarTransition) bool {
	var current sidecarLifecycle
	var next sidecarLifecycle
	var result sidecarTransitionResult
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if expected := transition.lostNetworkRecord; expected != nil {
			record, ok := self.networkRecordOf(expected.NetworkId)
			// the name, which the same pass may have written down since, says nothing of whose keys they are
			record.NetworkName = expected.NetworkName
			if !ok || record != *expected {
				result = sidecarTransitionDropped
				return
			}
		}
		if sidecarId := transition.sidecarId; sidecarId != nil && (self.identity == nil || self.identity.SidecarId != *sidecarId) {
			result = sidecarTransitionDropped
			return
		}
		current = self.lifecycle
		next, result = nextSidecarLifecycle(current, transition)
		self.lifecycle = next
		if result == sidecarTransitionApplied {
			if next.state == SidecarStateLocked && current.state != SidecarStateLocked {
				self.lockCount.Add(1)
			}
			self.idleLocked = transition.idle
			if transition.idle {
				self.resumes = current.state == SidecarStateOnline || current.state == SidecarStateOffline
			} else if next.state != SidecarStateOffline {
				self.resumes = false
			}
		}
		self.state.Set(next.state)
	}()
	switch result {
	case sidecarTransitionRefused:
		self.log.Infof("[sidecar]refused a move from %s to %s", current.state, transition.to)
		return false
	case sidecarTransitionApplied:
		self.emitEvent(SidecarEvent{
			Kind:       SidecarEventState,
			Generation: next.generation,
			State:      next.state,
			Reason:     next.reason,
			IdleLocked: transition.idle,
		})
		return true
	}
	return false
}

// The daemon's delivery metadata travels with the payload while it waits behind earlier callbacks.
type sidecarQueuedEvent struct {
	SidecarEvent
	networkId       *Id
	originSidecarId *Id
	loggedOut       bool
}

// Raises an event for the sidecar's current identity.
func (self *Sidecar) emitEvent(event SidecarEvent) {
	self.enqueueEvent(sidecarQueuedEvent{SidecarEvent: event})
}

// An event of an older client generation is dropped (D-SDK-14). One naming no generation takes the current one.
//
// Events reach the callbacks in the order they were raised, so no subscriber sees an older generation's
// event after a newer one's. One raised while another is being delivered, on any goroutine or from
// inside a callback, joins a queue that the delivering goroutine runs next, and this returns at once;
// otherwise this goroutine delivers it, and anything raised meanwhile. A callback runs with no lock
// held, and an event that a newer generation overtook while it waited is dropped at each subscriber it
// had not reached.
func (self *Sidecar) enqueueEvent(event sidecarQueuedEvent) {
	queued := false
	deliver := false
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if event.Generation == 0 {
			event.Generation = self.lifecycle.generation
		}
		if event.Generation < self.lifecycle.generation {
			return
		}
		if !event.loggedOut {
			event.networkId = self.networkId
			if self.identity != nil {
				event.originSidecarId = &self.identity.SidecarId
			}
		}
		queued = true
		self.eventQueue = append(self.eventQueue, event)
		if !self.eventDelivering {
			self.eventDelivering = true
			deliver = true
		}
	}()
	if !queued {
		self.logDroppedEvent(event.SidecarEvent)
		return
	}
	if deliver {
		self.deliverEvents()
	}
}

// Delivers the queue until it is empty. A callback that panics leaves the rest to the next event raised.
func (self *Sidecar) deliverEvents() {
	delivering := true
	defer func() {
		if delivering {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.eventDelivering = false
		}
	}()
	for {
		var event sidecarQueuedEvent
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if len(self.eventQueue) == 0 {
				self.eventQueue = nil
				self.eventDelivering = false
				delivering = false
				return
			}
			event = self.eventQueue[0]
			self.eventQueue = self.eventQueue[1:]
		}()
		if !delivering {
			return
		}
		if self.log.V(2).Enabled() {
			self.log.Infof("[sidecar]event %s generation %d", event.Kind, event.Generation)
		}
		for _, callback := range self.eventCallbacks.Get() {
			overtaken := func() bool {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				return event.Generation < self.lifecycle.generation
			}()
			if overtaken {
				self.logDroppedEvent(event.SidecarEvent)
				break
			}
			callback(event)
		}
	}
}

// Notes an event of an older generation, which goes nowhere.
func (self *Sidecar) logDroppedEvent(event SidecarEvent) {
	if self.log.V(2).Enabled() {
		self.log.Infof("[sidecar]dropped a %s event of generation %d", event.Kind, event.Generation)
	}
}
