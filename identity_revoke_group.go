//go:build !ios_extension

// What a landed revocation hands on in a running member (§7.10's commit and confirm rows, KF4; §6.4's revoker row):
// identity_revoke_device.go's SidecarRevokeEffects over the network's own group client, which the member's host installs
// with it (InstallGroupRevokeEffects).
//
//	commit   once this device's follower holds the revocation, each repo whose newest generation a revoked reader still
//	         holds gets its next one from here (GkmGroupClient.RunRemovals), so what anyone writes next is sealed past
//	         that reader and no write has to wait for it. The person who removed the device waits at most
//	         groupRevokeCommitWait for it; what is left goes on in the background, and gkm's pending hint, the resync and
//	         every writer's next write (EnsureWritable) cover what this device does not reach. A repo that this device
//	         does not write is left to its writers
//	confirm  nothing here: the Sidecar itself hands each position that lands to the installed §6.4 state
//	         (trackRevocation), which asks for a HeadCheck round until a peer holds it and alarms after an hour. A host that
//	         runs no HeadCheck at its store tracks nothing
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The longest a removal's answer waits for the new generations.
const groupRevokeCommitWait = 5 * time.Second

// The effects over one group client.
type groupRevokeEffects struct {
	sidecar *Sidecar
	group   *GkmGroupClient
	ctx     context.Context
	cancel  context.CancelFunc
	workers sync.WaitGroup
	// One run's work for the revocation at a log position: rotateKeys, or a test's.
	rotate func(position uint64) error

	stateLock sync.Mutex
	closed    bool
	// The newest run and the log position it was for. A member's removal asks once for each device of theirs, and one
	// run serves them all, unless it failed: the next one that asks has it tried again.
	run         *groupRevokeRun
	runPosition uint64
}

// One pass over this device's repos.
type groupRevokeRun struct {
	done chan struct{}
	err  error
}

// Whether the run ended without making every key it was for.
func (self *groupRevokeRun) failed() bool {
	select {
	case <-self.done:
		return self.err != nil
	default:
		return false
	}
}

// Installs what removals need of the network's group client, until the answer is called: a landed revocation's effects, and
// when the member's browsers last ran, by which an admission removes the closed ones (identity_act_stale.go). The answer
// waits for the work under way, which ends with it.
func (self *Sidecar) InstallGroupRevokeEffects(group *GkmGroupClient) func() {
	host := self.ctx
	if host == nil {
		// the clients can stand before this Sidecar runs
		host = context.Background()
	}
	ctx, cancel := context.WithCancel(host)
	effects := &groupRevokeEffects{sidecar: self, group: group, ctx: ctx, cancel: cancel}
	effects.rotate = effects.rotateKeys
	remove := self.InstallRevokeEffects(effects)
	removeUses := self.InstallWorkerUseView(group)
	return func() {
		removeUses()
		remove()
		effects.close()
	}
}

// Ends the work under way and waits for it.
func (self *groupRevokeEffects) close() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
	}()
	self.cancel()
	self.workers.Wait()
}

// The new generations for the revocation at entry. See the file header.
func (self *groupRevokeEffects) CommitRevocation(ctx context.Context, sidecarId Id, entry *bridge.AuthPin) error {
	run, err := self.startRun(entry.GetVersion())
	if err != nil {
		return err
	}
	select {
	case <-run.done:
		return run.err
	case <-self.sidecar.clock.After(groupRevokeCommitWait):
		self.sidecar.log.Infof("[identity]the new keys after the revocation at %d are still being made", entry.GetVersion())
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// The run for position: the newest one where that is for position or a later one and hasn't failed, else a new one.
func (self *groupRevokeEffects) startRun(position uint64) (*groupRevokeRun, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.ctx.Err() != nil {
		return nil, ErrSidecarClosed
	}
	if self.run != nil && position <= self.runPosition {
		if !self.run.failed() {
			return self.run, nil
		}
		// still for everything that the failed one was for
		position = self.runPosition
	}
	run := &groupRevokeRun{done: make(chan struct{})}
	self.run, self.runPosition = run, position
	// counted while the effects are open, so close never waits beside a count that starts after it
	self.workers.Add(1)
	go func() {
		defer self.workers.Done()
		defer close(run.done)
		run.err = self.rotate(position)
		if run.err != nil && self.ctx.Err() == nil {
			self.sidecar.log.Warningf("[identity]the new keys after the revocation at %d: %s", position, run.err)
		}
	}()
	return run, nil
}

// Rotates once this device's keys are judged by a state that holds the revocation.
func (self *groupRevokeEffects) rotateKeys(position uint64) error {
	authority, ok := self.sidecar.authority().(*ConfigAuthority)
	if !ok {
		return ErrGkmUnavailable
	}
	if _, err := authority.client.WaitFor(self.ctx, position); err != nil {
		return err
	}
	return self.group.RunRemovals(self.ctx)
}

// Nothing more for the revocation at position: the Sidecar itself hands each one that lands to the installed §6.4 state
// (trackRevocation), with or without effects.
func (self *groupRevokeEffects) TrackRevocation(position uint64) {}
