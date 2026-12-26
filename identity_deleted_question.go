//go:build !ios_extension

// A device that was away for longer than its token lives. The server refuses that token on the route the token is renewed
// on like any other, so the token manager ends the generation as expired without asking there. Whether the account was
// deleted meanwhile is another question, and the server still answers it for that token (askNetworkDeleted, as `ur erase`
// asks it): without it the device would keep the data of an account that is gone, and nothing would offer to erase it.
//
//	first    before the generation ends as expired, once, with the token that expired. Only the server's own network_deleted
//	         ends it as SidecarReasonNetworkDeleted; every other answer, and none, ends it as expired
//	again    where the server wasn't heard, the question stays open while the generation stands ended as expired: at each
//	         return of the connection, and by itself at each start, which begins with the token that is kept. An answer
//	         closes it. Nothing asks in between
//	after    a yes only changes the reason, which is what a host shows the erase for (identity_erase.go). It erases nothing

package sidecar

import (
	"context"
	"errors"
	"time"
)

const (
	// How often one return of the connection asks: a network that is just back often fails the first request.
	sidecarDeletionReturnTries = 3
	// The wait between those.
	sidecarDeletionReturnRetry = 5 * time.Second
)

// The host heard that this device's connection is back. A host that reports it to connect (connect.NetworkChanged) needs
// no call of this. The daemon, which hears of no network, says it for each app that begins to follow it (daemon_events.go).
func (self *Sidecar) ConnectionReturned() {
	self.connectionReturns.Update(func(count uint64) uint64 { return count + 1 })
}

// sidecarTokenManagerArgs.Deleted for generation, which leaves the question open where the server wasn't heard.
func (self *Sidecar) expiredQuestion(generation int64) func(ctx context.Context, byJwt string) bool {
	return func(ctx context.Context, byJwt string) bool {
		// from here on, so that a return while the server is being asked isn't missed
		stop := addNetworkChangeListener(self.ConnectionReturned)
		returnCount := self.connectionReturns.Value()
		err := self.askExpiredDeleted(ctx, byJwt)
		if !errors.Is(err, ErrSidecarDeletionUnheard) || ctx.Err() != nil {
			stop()
			return err == nil
		}
		go func() {
			defer stop()
			self.askExpiredAgain(generation, returnCount)
		}()
		return false
	}
}

// askNetworkDeleted, within its time.
func (self *Sidecar) askExpiredDeleted(ctx context.Context, byJwt string) error {
	ctx, cancel := context.WithTimeout(ctx, sidecarDeletionHeardTimeout)
	defer cancel()
	return self.askNetworkDeleted(ctx, byJwt)
}

// Asks at each return of the connection after returnCount, until the server answers, generation is no longer the one that
// stands ended as expired, or the Sidecar closes.
func (self *Sidecar) askExpiredAgain(generation int64, returnCount uint64) {
	// the token manager ends the generation right after the first question
	if err := self.awaitState(self.ctx, func(state SidecarState) bool {
		return state != SidecarStateOffline && state != SidecarStateOnline
	}); err != nil {
		return
	}
	for {
		count, returned := self.connectionReturns.Get()
		if count == returnCount {
			select {
			case <-self.ctx.Done():
				return
			case <-returned:
			}
			continue
		}
		returnCount = count
		for try := range sidecarDeletionReturnTries {
			if 0 < try {
				select {
				case <-self.ctx.Done():
					return
				case <-returned:
				case <-self.clock.After(sidecarDeletionReturnRetry):
				}
			}
			// a locked keychain gives no token to ask with
			if err := self.awaitState(self.ctx, func(state SidecarState) bool { return state != SidecarStateLocked }); err != nil {
				return
			}
			if !self.standsExpired(generation) {
				return
			}
			byJwt := self.ownByJwt()
			if byJwt == "" {
				break
			}
			err := self.askExpiredDeleted(self.ctx, byJwt)
			if errors.Is(err, ErrSidecarDeletionUnheard) {
				continue
			}
			if err == nil {
				self.expiredWasDeleted(generation)
			}
			return
		}
	}
}

// Whether generation is the newest here and stands ended because its token expired.
func (self *Sidecar) standsExpired(generation int64) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.standsExpiredWithLock(generation)
}

// See standsExpired.
func (self *Sidecar) standsExpiredWithLock(generation int64) bool {
	return !self.closed && self.lifecycle.generation == generation &&
		self.endedReason == (sidecarEndedReason{generation: generation, reason: SidecarReasonExpired})
}

// The server said that the account was deleted: the reason of the generation that stands expired changes, by the run loop,
// which alone knows whether the keychain is open.
func (self *Sidecar) expiredWasDeleted(generation int64) {
	changed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.standsExpiredWithLock(generation) {
			return false
		}
		self.endedReason.reason = SidecarReasonNetworkDeleted
		return true
	}()
	if !changed {
		return
	}
	self.log.Infof("[token]generation %d had expired, and its network was deleted", generation)
	self.wake()
}
