// What a start owes the network before it writes (§7.9's restart row): a device that comes back stands on the log it
// kept, its first follows can fail while its link comes up, and one can end below the newest entry its page names, where
// a base's head waits for a key. The entries it has not applied may remove it, turn a key or turn on a feature its
// release lacks, so new content waits until one follow since the start has read the log to its end.

package sidecar

import (
	"context"
	"fmt"
	"time"
)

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
// from the start until a page names an entry this device has not applied. The bound's end answers ErrGkmWait, which a
// queue tries again. A fork or a hold ends the wait, since what asks next refuses for it.
func (self *ConfigClient) awaitStartRead(ctx context.Context) error {
	if self.startRead == nil {
		return nil
	}
	var ended <-chan time.Time
	for {
		read, changed := self.startRead.Get()
		_, stopped := self.stopped.Get()
		if read || self.Fork() != nil {
			return nil
		}
		if ended == nil {
			wait := self.settings.StartReadTimeout
			if self.namedPosition() <= self.appliedPosition() {
				wait -= self.clock.Now().Sub(self.startedAt)
			}
			ended = self.clock.After(max(wait, 0))
		}
		select {
		case <-changed:
		case <-stopped:
		case <-ended:
			return fmt.Errorf("%w: this device has not read the authorization log to its end since it started, only to %d", ErrGkmWait, self.appliedPosition())
		case <-ctx.Done():
			return ctx.Err()
		case <-self.ctx.Done():
			return ErrConfigClientClosed
		}
	}
}

// awaitStartRead of the installed authority; nothing to wait for where it follows no log.
func (self *Sidecar) awaitStartRead(ctx context.Context) error {
	configAuthority, ok := self.authority().(*ConfigAuthority)
	if !ok || configAuthority == nil || configAuthority.client == nil {
		return nil
	}
	return configAuthority.client.awaitStartRead(ctx)
}
