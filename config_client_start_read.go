// What a start owes the network before it writes (§7.9's restart row): a device that comes back stands on the log it
// kept, its first follows can fail while its link comes up, and one can end below the newest entry its page names, where
// a base's head waits for a key. The entries it has not applied may remove it, turn a key or turn on a feature its
// release lacks, so new content waits until one follow since the start has read the log to its end, and so does a
// person's yes to an approval (DecideApproval).
//
//	holder away  a store whose holder another device is and does not answer: the wait ends at once with the
//	             *EvsHolderOfflineError any call to that store answers, so what a person writes goes to the write queue
//	             (§11.11), which asks here again before it seals and delivers
//	otherwise    the wait ends at StartReadTimeout with ErrConfigStartUnread, an ErrGkmWait, which a queue tries again
//	             however often it takes
//	later        a write past StartReadTimeout since the start, of a device that has been out of reach for longer, waits
//	             for the one follow it asks for, which reads the log where the device is back

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// This device has not read its network's log to its end since it started, so it seals nothing new yet.
var ErrConfigStartUnread = errors.New("config: this device has not read the authorization log to its end since it started")

// Lets writes go on once a follow that ended well applied every entry a page named. Under followLock.
func (self *ConfigClient) noteStartRead() {
	if self.startRead == nil || self.configLog.Load() == nil {
		// no NewConfigClient started this client, or a joining device's log is not confirmed yet
		return
	}
	if self.namedPosition() <= self.appliedPosition() {
		self.startRead.Set(true)
	}
}

// The newest position any page read named.
func (self *ConfigClient) namedPosition() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.advertised
}

// Waits until a follow since this client's start has read the log to its end, for at most StartReadTimeout, which counts
// from the start until a page names an entry this device has not applied. It asks for a follow, and one that ends while it
// waits because the store's holder is away ends the wait too, as any that ends does past that bound (the file header's
// rows). A fork or a hold ends it with no error, since what asks next refuses for it.
func (self *ConfigClient) awaitStartRead(ctx context.Context) error {
	if self.startRead == nil {
		return nil
	}
	unread := func() error {
		return fmt.Errorf("%w: %w, only to %d", ErrGkmWait, ErrConfigStartUnread, self.appliedPosition())
	}
	var ended <-chan time.Time
	seen, late := uint64(0), false
	for {
		read, changed := self.startRead.Get()
		_, stopped := self.stopped.Get()
		follows, followed := self.followsEnded.Get()
		if read || self.Fork() != nil {
			return nil
		}
		if ended == nil {
			wait := self.settings.StartReadTimeout
			if self.namedPosition() <= self.appliedPosition() {
				if left := wait - self.clock.Now().Sub(self.startedAt); 0 < left {
					wait = left
				} else {
					late = true
				}
			}
			ended = self.clock.After(wait)
			seen = follows
			self.requestFollow()
		}
		if seen < follows {
			seen = follows
			if offline, away := EvsHolderOfflineOf(self.FollowError()); away {
				return offline
			}
			if late {
				return unread()
			}
		}
		select {
		case <-changed:
		case <-stopped:
		case <-followed:
		case <-ended:
			return unread()
		case <-ctx.Done():
			return ctx.Err()
		case <-self.ctx.Done():
			return ErrConfigClientClosed
		}
	}
}

// The same wait on the installed authority's client; nothing to wait for where it follows no log.
func (self *Sidecar) awaitStartRead(ctx context.Context) error {
	configAuthority, ok := self.authority().(*ConfigAuthority)
	if !ok || configAuthority == nil || configAuthority.client == nil {
		return nil
	}
	return configAuthority.client.awaitStartRead(ctx)
}
