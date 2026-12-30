//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The end of a page's Google sign-in (cloud_gcp_signin.go's browser). Its token comes in the address that Google sends the
// person back to, and the browser writes that address into its own history before the page there can run anything, where
// it stays on disk for months. So the token is ended at Google itself, not in memory alone: once the setup is done, has
// failed, or is left, and at the latest after OauthBrowserTokenIdle without an act.
//
// Google ends more than the one token it is given: every token and consent that the same account gave any client of the
// same Google Cloud project. So an ended token waits while this adapter has another sign-in open, holds another setup, or
// has a call under way, and the clients of cloud setup need a project of their own. A sign-in that begins while Google is
// being asked stops that first, and the token waits again: the ask could reach Google after the new sign-in's token came,
// above all one that is tried again on a bad connection. A setup on another of the person's devices at that moment asks
// them to sign in again, and goes on from its record.
//
// What nothing here can end, since this program is gone or never had it, lapses by itself, within an hour: a tab closed
// during the setup, or an answer that no page waited for.

package sidecar

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/urnetwork/connect"
)

// How often Google is asked to end a token before its lapse is left to do it.
const cloudGcpRevokeTryCount = 3

// One token's end at Google while it is under way.
type cloudGcpRevocation struct {
	stop context.CancelFunc
	// closed once nothing more of it goes to Google
	done chan struct{}
}

// A copy of token for one act, refused once it lapsed or was ended. The answered function ends the act.
func (self *CloudGcpAdapter) useToken(token *cloudGcpSetupToken) ([]byte, func(), error) {
	self.countUse(1)
	copied, err := token.use(self.api.clock.Now())
	if err != nil {
		self.countUse(-1)
		return nil, nil, err
	}
	return copied, func() {
		clear(copied)
		token.used(self.api.clock.Now())
		self.countUse(-1)
		if self.args.Browser {
			self.api.clock.AfterFunc(self.settings.OauthBrowserTokenIdle, self.endIdleSetups)
			self.revokeEnded()
		}
	}, nil
}

// One more act under way with a setup's token, or with -1 one fewer. While there is any, no idle setup ends.
func (self *CloudGcpAdapter) countUse(count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.useCount += count
}

// Ends the setups that no act used for OauthBrowserTokenIdle. An act under way ends with another look.
func (self *CloudGcpAdapter) endIdleSetups() {
	before := self.api.clock.Now().Add(-self.settings.OauthBrowserTokenIdle)
	idle := func() map[Id]*cloudGcpSetup {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		idle := map[Id]*cloudGcpSetup{}
		for id, setup := range self.setups {
			if self.useCount == 0 && !setup.token.usedSince(before) {
				idle[id] = setup
			}
		}
		return idle
	}()
	for id, setup := range idle {
		self.endSetup(id, setup)
	}
}

// See CloudSetupLeaver. An app's sign-in stays for the next try.
func (self *CloudGcpAdapter) LeaveSetup(stackId Id) {
	if !self.args.Browser {
		return
	}
	setup, own := self.setupFor(stackId, true)
	if setup == nil {
		return
	}
	if !own {
		stackId = Id{}
	}
	self.endSetup(stackId, setup)
}

// Ends token: no act gets it from here on, and a page's ends at Google too.
func (self *CloudGcpAdapter) endToken(token *cloudGcpSetupToken) {
	if !self.args.Browser {
		token.erase()
		return
	}
	if token.end() {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.ended = append(self.ended, token)
		}()
	}
	self.revokeEnded()
}

// Has Google end the ended tokens, once nothing here needs another one of the account's.
func (self *CloudGcpAdapter) revokeEnded() {
	now := self.api.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.useCount != 0 || len(self.openSignIns) != 0 {
		return
	}
	for _, setup := range self.setups {
		if setup.token.live(now) {
			return
		}
	}
	for _, token := range self.ended {
		ctx, stop := context.WithCancel(context.Background())
		revocation := &cloudGcpRevocation{stop: stop, done: make(chan struct{})}
		self.revocations[revocation] = true
		go connect.HandleError(func() { self.revoke(ctx, revocation, token) })
	}
	self.ended = nil
}

// Has Google end token, which waits for the next revokeEnded where stopRevocations came first.
func (self *CloudGcpAdapter) revoke(ctx context.Context, revocation *cloudGcpRevocation, token *cloudGcpSetupToken) {
	stopped := false
	defer func() {
		revocation.stop()
		if !stopped {
			token.erase()
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			delete(self.revocations, revocation)
			if stopped {
				self.ended = append(self.ended, token)
			}
		}()
		close(revocation.done)
		if stopped {
			// what stopped it may be over already
			self.revokeEnded()
		}
	}()
	stopped = self.askToRevoke(ctx, token)
}

// Google's documented revocation of token, and whether ctx ended before its answer. A refusal is the end too: the token
// had lapsed, or went with another one.
func (self *CloudGcpAdapter) askToRevoke(ctx context.Context, token *cloudGcpSetupToken) bool {
	value := token.endedValue()
	defer clear(value)
	for range cloudGcpRevokeTryCount {
		if len(value) == 0 {
			return false
		}
		err := self.api.call(ctx, nil, http.MethodPost, CloudGcpServiceOauthToken, "/revoke", url.Values{"token": {string(value)}}, nil)
		if err != nil && ctx.Err() != nil {
			return true
		}
		if !errors.Is(err, errCloudGcpUnavailable) {
			return false
		}
		if self.api.pause(ctx) != nil {
			return true
		}
	}
	return false
}

// Stops every revocation that is under way and answers once none is, or with ctx's end. A sign-in that is open already
// keeps another from beginning.
func (self *CloudGcpAdapter) stopRevocations(ctx context.Context) error {
	revocations := func() []*cloudGcpRevocation {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Collect(maps.Keys(self.revocations))
	}()
	for _, revocation := range revocations {
		revocation.stop()
	}
	for _, revocation := range revocations {
		select {
		case <-revocation.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// Takes the token from every later act and answers whether it was still held. Its bytes stay for revoke, until its lapse
// at most.
func (self *cloudGcpSetupToken) end() bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	was := self.token != nil && !self.ended
	self.ended = true
	return was
}

// A copy of an ended token, nil once it lapsed.
func (self *cloudGcpSetupToken) endedValue() []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]byte(nil), self.token...)
}

// An act ended with the token at now, from which its idle time counts.
func (self *cloudGcpSetupToken) used(now time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.usedAt = now
}

// Whether an act ended with the token after before.
func (self *cloudGcpSetupToken) usedSince(before time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return before.Before(self.usedAt)
}
