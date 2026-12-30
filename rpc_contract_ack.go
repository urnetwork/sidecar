//go:build !sidecar_http

// The contract under a call or an open whose peer takes nothing of it (WEB-4).
//
// The platform forwards a pair's messages while its soft state shows an open contract between the two. When it loses
// that state, as with its Redis, it drops them both ways and without a word until a new contract of the pair is created
// (connect/CODESTYLE.md's contract-hole keys). A pair with open streams gets one from their keepalive
// (stream_keepalive.go). One without any learns nothing of the loss until the next call, Hello or open, which would run
// out unanswered, and so would each after it, until connect gives the pair's sequence up at 60 s: a dial then finds no
// listener, though both devices are there.
//
// So a frame of a call, a Hello or an open that the peer's client has not acknowledged for ContractAckTimeout has
// connect asked for a new contract with that peer, and again each ContractRenewTimeout until one of its frames is
// acknowledged or nobody waits for it any more. The frame goes again on connect's own schedule. The ack says that
// messages of the pair pass, and nothing more (R-PROTO-10). A peer that is away costs the same ask, so a peer gets one
// each ContractAckTimeout at most, however many calls wait for it.

package sidecar

import (
	"sync"
	"time"

	"github.com/urnetwork/connect"
)

// When each peer last had a new contract asked for by a contractWatch. The zero value is ready for use.
type contractAsks struct {
	stateLock sync.Mutex
	askTimes  map[connect.Id]time.Time
}

// Whether peerId may be asked for at now: no other ask for it within the interval before.
func (self *contractAsks) take(peerId connect.Id, now time.Time, interval time.Duration) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for askedPeerId, askTime := range self.askTimes {
		if interval <= now.Sub(askTime) {
			delete(self.askTimes, askedPeerId)
		}
	}
	if _, asked := self.askTimes[peerId]; asked {
		return false
	}
	if self.askTimes == nil {
		self.askTimes = map[connect.Id]time.Time{}
	}
	self.askTimes[peerId] = now
	return true
}

// One call's or open's watch on the acks of what it sent. Safe for concurrent use. The caller ends it.
type contractWatch struct {
	subprotocol *Subprotocol
	peerId      connect.Id

	stateLock sync.Mutex
	// a frame was acknowledged or refused, or the wait is over
	ended bool
	// stops the armed timer; nil until the first frame went
	stop func() bool
}

// A watch that waits for nothing before sent.
func (self *Subprotocol) watchContract(peerId connect.Id) *contractWatch {
	return &contractWatch{subprotocol: self, peerId: peerId}
}

// ack, with this watch ended by it first. An error ends it too: connect gave the sequence up, and the next one takes a
// contract of its own.
func (self *contractWatch) ack(ack connect.AckFunction) connect.AckFunction {
	return func(err error) {
		self.end()
		ack(err)
	}
}

// A frame went. The first one starts the wait: before it connect may still make its session with the peer, on a new
// contract.
func (self *contractWatch) sent() {
	timeout := self.subprotocol.settings.ContractAckTimeout
	if self.subprotocol.renewContract == nil || timeout <= 0 {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ended || self.stop != nil {
		return
	}
	self.stop = self.subprotocol.clock.AfterFunc(timeout, self.renew)
}

// Asks for the contract, and waits for the next time.
func (self *contractWatch) renew() {
	settings := self.subprotocol.settings
	due := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.ended || self.subprotocol.ctx.Err() != nil {
			return false
		}
		if 0 < settings.ContractRenewTimeout {
			self.stop = self.subprotocol.clock.AfterFunc(settings.ContractRenewTimeout, self.renew)
		}
		return true
	}()
	if due && self.subprotocol.contractAsks.take(self.peerId, self.subprotocol.clock.Now(), settings.ContractAckTimeout) &&
		self.subprotocol.renewContract(self.peerId) {
		self.subprotocol.streams.stats.contractRenewCount.Add(1)
	}
}

// Nobody waits for the ack any more. More than once is harmless.
func (self *contractWatch) end() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ended = true
	if self.stop != nil {
		self.stop()
	}
}
