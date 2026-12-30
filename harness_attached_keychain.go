//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// A harness's open session and the keychain that everything it needs is read by (owner decision 1716). While this device
// offers such a session, the idle time doesn't lock the keychain (offeredHarness). What locks it all the same, `ur lock`
// or a key store that the computer locked, ends no session: the host keeps its row, offers nothing and takes no task, and
// with the keychain open again it takes the row's claim anew and writes the offer again. The row was bound by its
// session's start, and nothing else binds one. A claim that another device took meanwhile is that device's.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"time"
)

// What a host asks of the keychain under its vault.
type attachedKeychain struct {
	// Whether it is closed, and how often it has closed so far.
	closed func() (closed bool, count uint64)
	// Returns once it is open, and after that the device in its network again or wait over. An error where this device's
	// network ends first.
	awaitOpen func(wait time.Duration) error
}

// A session of the last offer that this host wrote.
type attachedOfferedSession struct {
	session string
	relay   *AttachedHarnessRelay
}

// Whether nothing can be read now that the keychain protects: the instance is locked, or this network is. count tells one
// lock from the next, for whoever comes only after the unlock.
func (self *Sidecar) keychainClosed() (closed bool, count uint64) {
	count = self.lockCount.Load()
	if self.instance != nil {
		count += self.instance.lockCount.Load()
		if state, _ := self.instance.State(); state == SidecarInstanceLocked || state == SidecarInstanceFailed {
			return true, count
		}
	}
	return self.lifecycleState() == SidecarStateLocked, count
}

// See attachedKeychain.awaitOpen.
func (self *Sidecar) awaitKeychainOpen(clock Clock, wait time.Duration) error {
	for {
		var instanceChanged chan struct{}
		if self.instance != nil {
			_, instanceChanged = self.instance.State()
		}
		_, changed := self.state.Get()
		if closed, _ := self.keychainClosed(); !closed {
			break
		}
		select {
		case <-self.ctx.Done():
			return ErrSidecarClosed
		case <-instanceChanged:
		case <-changed:
		}
	}
	ctx, cancel := context.WithCancel(self.ctx)
	defer cancel()
	stop := clock.AfterFunc(wait, cancel)
	defer stop()
	// a store that this device holds itself answers without a network too, so the wait's end is no failure
	self.awaitState(ctx, func(state SidecarState) bool { return state != SidecarStateOffline })
	return self.ctx.Err()
}

// Whether the keychain is closed now.
func (self *AttachedHarnessHost) keychainClosed() bool {
	if self.keychain == nil {
		return false
	}
	closed, _ := self.keychain.closed()
	return closed
}

// Whether the keychain is closed, or has closed since the row's claim was taken or last found standing: that the claim's
// lease has ended, or that something could not be read, says nothing of the session then.
func (self *AttachedHarnessHost) closedSince(row *attachedHostSession) bool {
	if self.keychain == nil {
		return false
	}
	closed, count := self.keychain.closed()
	return closed || row != nil && row.claim != nil && count != row.claim.lockCount
}

// The same for an adapter that holds no lock of the host's.
func (self *AttachedHarnessHost) closedUnder(row *attachedHostSession) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.closedSince(row)
}

// How often the keychain has closed so far.
func (self *AttachedHarnessHost) lockCount() uint64 {
	if self.keychain == nil {
		return 0
	}
	_, count := self.keychain.closed()
	return count
}

// Publishes once the keychain is open again. One wait at a time, which goes by the keychain and not by a timer, since a
// computer may stand locked for days.
func (self *AttachedHarnessHost) awaitKeychain() {
	self.asleep = true
	if self.awaiting || self.keychain == nil {
		return
	}
	self.awaiting = true
	wait := time.Duration(0)
	if self.settings != nil {
		wait = self.settings.WatchRetryWait
	}
	go func() {
		err := self.keychain.awaitOpen(wait)
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.awaiting = false
		if err == nil {
			self.publish(context.Background())
		}
	}()
}

// Takes the claim of a session again whose lease ended with the keychain, for the registration that the session's start
// made. over where the session went on on another device meanwhile, which keeps it even once that device has given it up.
// Neither where no answer came: the next publication asks again.
func (self *AttachedHarnessHost) claimAgain(ctx context.Context, vault *attachedVault, row *attachedHostSession) (held bool, over bool) {
	ended := row.claim
	// ended by the lock, so this only gives back what still stands in the store under it
	ended.lease.release()
	claim, err := self.takeClaim(ctx, vault, row.relay, ended.session, row.registration, sessionClaimStart{resumes: true})
	if err != nil || claim == nil {
		holder, isHeld := errors.AsType[*SessionClaimHeldError](err)
		return false, errors.Is(err, ErrSessionMoved) || isHeld && holder.Holder != ended.device
	}
	if prior := claim.lease.prior; prior != nil && prior.Holder != claim.device {
		claim.lease.release()
		return false, true
	}
	row.claim = claim
	for _, held := range row.tasks {
		// a thread that no longer verified as the keychain closed is judged anew
		held.staleAt = time.Time{}
	}
	self.watchClaim(claim)
	return true, false
}

// Whether cause says only that a policy could not be read now, not what it says.
func attachedPolicyUnread(cause error) bool {
	return cause != nil && StoreUnanswered(cause)
}

// The offer that stands names these sessions, whose tasks this device takes.
func (self *AttachedHarnessHost) noteOffered(offered []attachedOfferedSession) {
	self.offered.Store(&offered)
}

// The offer that stands may still name the session, which is over here.
func (self *AttachedHarnessHost) unoffer(session string) {
	if offered := self.offered.Load(); offered != nil {
		self.noteOffered(slices.DeleteFunc(slices.Clone(*offered), func(each attachedOfferedSession) bool { return each.session == session }))
	}
}

// The harness of an open session that this device offers, "" for none. One whose process has gone counts no more, whether
// or not its end was heard of. It waits for no lock and no network, since the idle time asks it.
func (self *AttachedHarnessHost) offeredHarness() string {
	offered := self.offered.Load()
	if offered == nil {
		return ""
	}
	for _, each := range *offered {
		if each.relay.Current != nil && each.relay.Current() {
			return each.relay.Binary
		}
	}
	return ""
}

// A run's turn ended while the network was locked, so nothing of what it answered was captured. The run ends without its
// result, as under a session that closed, and its thread says so once the keychain is open. An app server keeps its own
// turns' ends until it is asked.
func (self *AttachedHarnessHost) EndUncaptured(ctx context.Context, relay *AttachedHarnessRelay, name string, task AgentThreadId) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	session, held := self.running(relay, name, task)
	if held == nil || session.session.Path == "app-server" {
		return
	}
	text := ""
	self.endWithLock(ctx, session, held, &AgentAttachedRun{Text: &text, StopReason: attachedSessionClosed})
}
