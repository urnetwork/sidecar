//go:build !ios_extension && !sidecar_http

// "First pass ready" on the person's other devices (DESIGN-COMPUTE §35.7, §35.22). A run that delivered its first pass
// summons the member's other devices with POST /sidecar/wake, a wake with nothing of the run in it. Api pushes only to
// a device that holds a wake token, which phones alone hold. The result is in the person's vault before the summons
// goes, so the phone that wakes finds it there and writes its own words.
//
// Api wakes a device at most once an hour, whoever asks, and a HeadCheck that needs a witness (rpc_headcheck_wake.go)
// or another run's notice may have had that hour. A device refused for it is asked for once more as the hour ends, over
// client generations. Once is enough: a refusal then says the device was woken since, with the result already in the
// vault. One such summons is owed a device at a time, whatever the number of runs, since a wake tells of them all.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"
)

// Sends each run's notice. Its calls are best effort: a phone that heard nothing still finds the result when opened.
type harnessFirstPassNotice struct {
	// The member's other standing devices now.
	devices func() []Id
	// Puts what the device recorded so far into the person's vault.
	publish func(ctx context.Context) error
	// Bounds the publication and the summonses together, and each owed summons alone.
	timeout time.Duration
	// How long a refusal that names no time is waited out: api's own hour (SidecarProtocolSettings.WakeInterval).
	wakeInterval time.Duration
	clock        Clock
	log          Logger

	stateLock sync.Mutex
	// the client generation's own, nil before the first one
	ctx  context.Context
	wake func(ctx context.Context, sidecarId Id) error
	// the devices refused within their hour
	owed map[Id]*harnessOwedSummons
}

// A summons to ask for again once the device's hour is up.
type harnessOwedSummons struct {
	at   time.Time
	stop func() bool
}

// Takes the generation's client, whose end ends every notice under way. What an earlier generation still owed is asked
// for on this one.
func (self *harnessFirstPassNotice) attach(ctx context.Context, wake func(ctx context.Context, sidecarId Id) error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ctx, self.wake = ctx, wake
	for sidecarId, owed := range self.owed {
		owed.stop()
		self.oweWithLock(sidecarId, owed.at)
	}
}

// The running generation's client, nil where none runs.
func (self *harnessFirstPassNotice) clientWithLock() (context.Context, func(ctx context.Context, sidecarId Id) error) {
	if self.ctx == nil || self.wake == nil || self.ctx.Err() != nil {
		return nil, nil
	}
	return self.ctx, self.wake
}

// Called by the agent's loop once its first pass is delivered. Returns at once.
func (self *harnessFirstPassNotice) send() {
	self.stateLock.Lock()
	generation, wake := self.clientWithLock()
	self.stateLock.Unlock()
	if generation == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(generation, self.timeout)
		defer cancel()
		if err := self.publish(ctx); err != nil {
			self.log.Warningf("[harness]a first pass was not published, so no device was summoned")
			return
		}
		for _, sidecarId := range self.devices() {
			err := wake(ctx, sidecarId)
			self.settle(sidecarId, err)
			self.logRefusal(sidecarId, err)
		}
	}()
}

// Takes what a run's summons came to: a device woken now has nothing owed, and one refused within its hour is owed a
// summons as that hour ends. One owed already keeps the time it has.
func (self *harnessFirstPassNotice) settle(sidecarId Id, err error) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	owed := self.owed[sidecarId]
	if err == nil {
		if owed != nil {
			owed.stop()
			delete(self.owed, sidecarId)
		}
		return
	}
	var refusal *SidecarApiError
	if owed != nil || !errors.As(err, &refusal) || refusal.Status != http.StatusTooManyRequests {
		return
	}
	wait := time.Duration(refusal.RetryAfterMs) * time.Millisecond
	if wait == 0 {
		wait = self.wakeInterval
	}
	self.oweWithLock(sidecarId, now.Add(wait))
}

// Sets the wait for the summons owed at at.
func (self *harnessFirstPassNotice) oweWithLock(sidecarId Id, at time.Time) {
	if self.owed == nil {
		self.owed = map[Id]*harnessOwedSummons{}
	}
	owed := &harnessOwedSummons{at: at}
	self.owed[sidecarId] = owed
	// on its own goroutine: the wait may end on this one, and the summons is a call to api
	owed.stop = ClockAfterFuncAt(self.clock, at, func() { go self.pay(sidecarId, owed) })
}

// Asks once more for a device whose hour is up. Between two generations it stays owed for the next one's attach.
func (self *harnessFirstPassNotice) pay(sidecarId Id, owed *harnessOwedSummons) {
	generation, wake := func() (context.Context, func(ctx context.Context, sidecarId Id) error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		generation, wake := self.clientWithLock()
		if generation == nil || self.owed[sidecarId] != owed {
			return nil, nil
		}
		delete(self.owed, sidecarId)
		return generation, wake
	}()
	if generation == nil {
		return
	}
	ctx, cancel := context.WithTimeout(generation, self.timeout)
	defer cancel()
	self.logRefusal(sidecarId, wake(ctx, sidecarId))
}

// Says at V(1) why a summons did not go.
func (self *harnessFirstPassNotice) logRefusal(sidecarId Id, err error) {
	if err != nil && self.log.V(1).Enabled() {
		self.log.Infof("[harness]the summons of %s: %s", sidecarId, err)
	}
}

// The member's other devices that stand in the network's verified state, none where it is not known.
func (self *Sidecar) otherDevices() []Id {
	follower, identity := self.ConfigFollower(), self.Identity()
	if follower == nil || identity == nil || follower.Client() == nil {
		return nil
	}
	state := follower.Client().State()
	if state == nil || state.NetworkId() != identity.NetworkId {
		return nil
	}
	return state.otherMemberDevices(identity.SidecarId, self.settings.ClockOrReal().Now().UnixMilli())
}
