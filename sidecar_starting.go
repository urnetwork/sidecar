//go:build !ios_extension && !sidecar_http

// After an unlock or a page's load a device reads its network's log again, checks it and opens its store, and until
// that ends most of what a person's screens read fails: no mail is bound, no vault is routed, no policy stands. Such a
// failure passes by itself in a moment, so a screen shows that it loads and reads again, and never that the connection
// is lost. A read takes StartOf before it begins, whose Failure then says what a failure comes of, as StorageFailure
// does for a storage that moves.
//
// Only a start that gets on is told so. One that something holds up, as no connection does, and one that takes longer
// than a start does, is a failure to show; the read is made again once the start is through
// (SidecarStartingError.Waits).
//
// The keys of what the person stores come last: another device hands them over once it sees this one, so a device that
// stands may read a repository before its key is here. That is told as the start is, for as long after it.

package sidecar

import (
	"errors"
	"time"

	"github.com/urnetwork/connect"
)

// How long a start may take with no progress to show: 30 s, as long as a page waited for its mail before. One that
// replays its network's log says how far it is, and takes as long as it has to.
const sidecarStartTimeout = 30 * time.Second

// How far a device is with its start.
type sidecarStartStage int

const (
	// nothing starts: the device has no network or is locked, revoked or closed
	sidecarStartNone sidecarStartStage = iota
	// everything stands, though a key may still be on its way
	sidecarStartStands
	sidecarStartRuns
	// it doesn't get on, or takes longer than one does
	sidecarStartWaits
)

// Where this device's start is, for a screen or a program: what DaemonRpcErrorData.Start and ComputeDisclosureList.Start
// say. A device without a daemon says it too, as a phone or a page.
const (
	DaemonStartRuns = "runs"
	// The start doesn't get on, or takes longer than one does.
	DaemonStartWaits = "waits"
)

// What a read failed with while this device still started. Its text is the failure's own.
type SidecarStartingError struct {
	// the start doesn't get on, so the failure is to be shown
	Waits bool
	cause error
}

// Says what the read's own error says.
func (self *SidecarStartingError) Error() string {
	return self.cause.Error()
}

// Gives the read's own error, by which it is told apart.
func (self *SidecarStartingError) Unwrap() error {
	return self.cause
}

// This device's start, as a read that is about to begin finds it. For one read.
type SidecarStart struct {
	sidecar *Sidecar
	stage   sidecarStartStage
	changed <-chan struct{}
}

// Takes where this device's start is, for the failure of a read that begins now. Called with no lock held; it waits for
// no network.
func (self *Sidecar) StartOf() *SidecarStart {
	// the signal first, so a change between the two is not missed
	_, changed := self.WatchMemberReplica()
	return &SidecarStart{sidecar: self, stage: self.startStage(), changed: changed}
}

// Closes once the start may be further than it was.
func (self *SidecarStart) Changed() <-chan struct{} {
	return self.changed
}

// err, saying too that this device was still starting as the read began, where it was: a *SidecarStartingError. One of
// a start that ended meanwhile doesn't wait, since the same read may answer now. An answer of the server, a refusal and
// a storage that moves are answered as they are. Of a device that stands, only a key that isn't here yet is told so.
// It is for reads: an act that failed may have been done all the same. Called with no lock held; it waits for no network.
func (self *SidecarStart) Failure(err error) error {
	if err == nil || self.stage == sidecarStartNone || actRefused(err) ||
		self.stage == sidecarStartStands && !errors.Is(err, ErrGkmKeyMissing) {
		return err
	}
	var switching *StorageSwitchingError
	var refusal *SidecarApiError
	var status *connect.HttpStatusError
	if errors.As(err, &switching) || errors.As(err, &refusal) || errors.As(err, &status) {
		return err
	}
	stage := self.sidecar.startStage()
	if self.stage == sidecarStartStands {
		// a vault that waits for its key is shown at once, by its own name
		waits := RecordVaultWaitingReason(err) != "" || stage == sidecarStartWaits || stage == sidecarStartStands && self.sidecar.keysAreLate()
		return &SidecarStartingError{Waits: waits, cause: err}
	}
	return &SidecarStartingError{Waits: stage == sidecarStartWaits, cause: err}
}

// Whether a key that isn't here yet takes longer than one does after a start.
func (self *Sidecar) keysAreLate() bool {
	watch := &self.startWatch
	watch.stateLock.Lock()
	defer watch.stateLock.Unlock()
	return !watch.stood.IsZero() && sidecarStartTimeout <= clockOrReal(self.clock).Now().Sub(watch.stood)
}

// Where the start is now, one that takes too long among those that wait.
func (self *Sidecar) startStage() sidecarStartStage {
	stage, progress := self.startStageNow()
	watch := &self.startWatch
	watch.stateLock.Lock()
	defer watch.stateLock.Unlock()
	now := clockOrReal(self.clock).Now()
	if stage != sidecarStartStands {
		watch.stood = time.Time{}
	} else if watch.stood.IsZero() {
		watch.stood = now
	}
	switch {
	case stage == sidecarStartNone, stage == sidecarStartStands:
		watch.since = time.Time{}
	case watch.since.IsZero(), progress != watch.progress:
		watch.since = now
	case sidecarStartTimeout <= now.Sub(watch.since):
		stage = sidecarStartWaits
	}
	watch.progress = progress
	return stage
}

// Where the start is by its parts alone, and how far it has come, 0 where it doesn't say.
func (self *Sidecar) startStageNow() (stage sidecarStartStage, progress uint64) {
	if self.isClosed() || self.instance == nil || self.currentIdentity() == nil ||
		self.lifecycleState() == SidecarStateRevoked {
		return sidecarStartNone, 0
	}
	if state, _ := self.instance.State(); state != SidecarInstanceOpen {
		return sidecarStartNone, 0
	}
	follower := self.ConfigFollower()
	if follower == nil {
		// its host is about to follow the log
		return sidecarStartRuns, 0
	}
	switch status := follower.Status(); status.State {
	case SidecarConfigFollowerWaiting, SidecarConfigFollowerAnchoring:
		// a network that is being set up serves no log yet, which a first read may find too
		return sidecarStartRuns, 0
	case SidecarConfigFollowerCatchingUp:
		if status.Checking != nil {
			return sidecarStartRuns, 1 + status.Checking.Done
		}
		if client := follower.followingClient(); client != nil && client.followFailed.Load() &&
			self.lifecycleState() != SidecarStateOnline {
			// with no connection the log can't be read
			return sidecarStartWaits, 0
		}
		return sidecarStartRuns, 0
	case SidecarConfigFollowerStanding:
		mail, _ := self.mail.Load().(*MailClient)
		leg, _ := self.leg.(*sidecarConnectLeg)
		if mail == nil || leg == nil || !leg.listed(mailComponentName) || self.EvsClient() == nil {
			// it runs no mail
			return sidecarStartStands, 0
		}
		if _, _, _, err := mail.state(); err != nil {
			// its next pass binds it
			return sidecarStartRuns, 0
		}
		return sidecarStartStands, 0
	}
	return sidecarStartNone, 0
}
