// What a charge bind reads from outside its call (§13.7; owner decisions 812 and 813): api's chg- keys and the
// {tcr_} marks of the grants bound here.
//
// Keys: TlsEdgeDeps.ChargeKeys, oauth-jwks-chg.json in the block's secret_files as warpctl writes it
// (tls-signin-plan-chg-keys-at-tlsedge), read at start and each ChargeKeysReloadInterval. A failed read keeps the
// last keys and is tried again after ChargeRetryDelay, backing off to the interval. With no function given, or
// before a read answers, every bind answers BAD_GRANT, the closed direction, and readiness waits on none of it.
//
// Revocations: api's revoke sets {tcr_<grant_id>} until the grant's expiry, and the host's shared key-event
// subscriber reports the SET to ChargeGrantRevoked (TlsChargeRevokedKeyPattern). A dedicated worker confirms live
// events without waiting for a sweep. The maintenance worker reloads keys and reads every bound grant's mark on a
// resubscription (ChargeRevocationsResync) or each ChargeRevokedRecheckInterval to catch lost events. Each worker
// retries its failed reads after ChargeRetryDelay. Each mark is a call of its own, since the marks hash to different
// slots. A confirmed mark ends live bindings as the grant says (charge_payer.go), within §13.6's 5 s for a live event,
// and refuses the commit of a pending binding (charge_rpc.go).
//
// Nothing here touches Postgres (I-12), and nothing logs a grant (I-7).

package tlsedgeservice

import (
	"time"

	"github.com/urnetwork/sidecar"
)

// Notes that a grant's {tcr_} mark changed, as the host's key-event subscriber reports a {tcr_*} event
// (sidecar.ParseTlsChargeRevokedKey), and returns at once: the event worker reads the mark. A grant bound nowhere
// here costs nothing more. Never blocks and does no I/O, so it may be called on the shared subscriber's goroutine.
func (self *TlsEdgeService) ChargeGrantRevoked(grantId sidecar.Id) {
	bound := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.ctx.Err() != nil || len(self.grantIdBindings[grantId]) == 0 {
			return false
		}
		self.chargePendingGrantIds[grantId] = true
		return true
	}()
	if bound {
		select {
		case self.chargeEventWake <- struct{}{}:
		default:
		}
	}
}

// Rereads the mark of every grant bound here now, as after the host's subscriber resubscribes: what was published in
// the gap is gone, so only a full read can see it. Never blocks.
func (self *TlsEdgeService) ChargeRevocationsResync() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.chargeResyncPending = true
	}()
	select {
	case self.chargeSweepWake <- struct{}{}:
	default:
	}
}

// The grants with a binding here, pending or live.
func (self *TlsEdgeService) boundGrantIds() map[sidecar.Id]bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	grantIds := make(map[sidecar.Id]bool, len(self.grantIdBindings))
	for grantId := range self.grantIdBindings {
		grantIds[grantId] = true
	}
	return grantIds
}

// Reads api's chg- keys once, keeping the last on a failure. Whether the read answered.
func (self *TlsEdgeService) loadChargeKeys() bool {
	keys, err := self.chargeKeysLoad()
	if err != nil || keys == nil {
		self.metrics.chargeKeyLoads.Add(1, tlsChargeKeyLoadResultFailed)
		return false
	}
	self.chargeKeys.Store(keys)
	self.metrics.chargeKeyLoads.Add(1, tlsChargeKeyLoadResultLoaded)
	return true
}

// Reads one grant's mark: whether it is set, and false for answered when Redis did not answer.
func (self *TlsEdgeService) readChargeMark(grantId sidecar.Id) (set bool, answered bool) {
	callCtx, cancel := self.callContext(self.settings.RedisTimeout)
	defer cancel()
	testHookBarrier("tlsedge.charge_mark_read.before", grantId.String())
	_, found, err := self.host.Redis.Get(callCtx, sidecar.TlsChargeRevokedKey(grantId))
	if err != nil {
		self.metrics.chargeMarkReads.Add(1, tlsChargeMarkReadResultFailed)
		return false, false
	}
	if found {
		self.metrics.chargeMarkReads.Add(1, tlsChargeMarkReadResultSet)
	} else {
		self.metrics.chargeMarkReads.Add(1, tlsChargeMarkReadResultAbsent)
	}
	return found, true
}

// Ends every binding of a grant whose mark is set: a live one as its grant says, a pending one by refusing its
// commit.
func (self *TlsEdgeService) revokeGrant(grantId sidecar.Id) {
	live := func() []*tlsChargeBinding {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		live := []*tlsChargeBinding{}
		for binding := range self.grantIdBindings[grantId] {
			switch binding.state {
			case tlsChargeBindingPending:
				binding.revoked = true
			case tlsChargeBindingLive:
				live = append(live, binding)
			}
		}
		return live
	}()
	for _, binding := range live {
		self.endBinding(binding, tlsChargeEndCauseRevoked)
	}
}

// Checks the requested marks and any retries that are due. A missing mark leaves bindings alone, and competing
// confirmations can end each binding only once. Each worker owns its retries, so a sweep's failed reads stay there.
func (self *TlsEdgeService) checkChargeMarks(grantIds map[sidecar.Id]bool, retries map[sidecar.Id]time.Time) time.Time {
	now := self.clock.Now()
	// Drop retries for grants that lost their last binding, even before their deadlines come due.
	// Each pass then holds at most the bound grants at this check plus the grants in its new batch.
	// An idle worker keeps its scheduled wake, which will prune any retries left by a closed binding.
	if len(retries) > 0 {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			for grantId := range retries {
				if len(self.grantIdBindings[grantId]) == 0 {
					delete(retries, grantId)
				}
			}
		}()
	}
	for grantId, retryAt := range retries {
		if !now.Before(retryAt) {
			grantIds[grantId] = true
		}
	}
	for grantId := range grantIds {
		if self.ctx.Err() != nil {
			return time.Time{}
		}
		delete(retries, grantId)
		bound := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return len(self.grantIdBindings[grantId]) > 0
		}()
		if !bound {
			continue
		}
		set, answered := self.readChargeMark(grantId)
		switch {
		case !answered:
			retryAt := self.clock.Now().Add(self.settings.ChargeRetryDelay)
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				if len(self.grantIdBindings[grantId]) > 0 {
					retries[grantId] = retryAt
				}
			}()
		case set:
			self.revokeGrant(grantId)
		}
	}
	var nextRetry time.Time
	for _, retryAt := range retries {
		if nextRetry.IsZero() || retryAt.Before(nextRetry) {
			nextRetry = retryAt
		}
	}
	return nextRetry
}

// Arms the next absolute wake before publishing a completed pass. Stop the timer on an earlier wake or shutdown.
func (self *TlsEdgeService) chargeTimer(at time.Time) (<-chan struct{}, func() bool) {
	if at.IsZero() {
		return nil, func() bool { return false }
	}
	ready := make(chan struct{})
	stop := sidecar.ClockAfterFuncAt(self.clock, at, func() { close(ready) })
	return ready, stop
}

// One worker coalesces live events by grant. An event arriving during a read goes into the next pass, including
// a new event for the grant being read. A pending retry never delays a new event for the same grant.
func (self *TlsEdgeService) runChargeEvents() {
	defer self.loopGroup.Done()
	retries := map[sidecar.Id]time.Time{}
	for self.ctx.Err() == nil {
		grantIds := func() map[sidecar.Id]bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			grantIds := self.chargePendingGrantIds
			self.chargePendingGrantIds = map[sidecar.Id]bool{}
			return grantIds
		}()

		nextRetry := self.checkChargeMarks(grantIds, retries)
		next, stop := self.chargeTimer(nextRetry)
		if len(grantIds) > 0 {
			self.chargeEventPassCount.Update(func(count uint64) uint64 { return count + 1 })
		}
		select {
		case <-self.ctx.Done():
		case <-self.chargeEventWake:
		case <-next:
		}
		stop()
	}
}

// Reads keys at start and each ChargeKeysReloadInterval, and every bound grant's mark at a resync and each
// ChargeRevokedRecheckInterval. Live events run independently of these reads.
func (self *TlsEdgeService) runChargeMaintenance() {
	defer self.loopGroup.Done()
	start := self.clock.Now()
	nextKeys := start
	failedKeyLoadCount := 0
	nextRecheck := start.Add(self.settings.ChargeRevokedRecheckInterval)
	retries := map[sidecar.Id]time.Time{}
	// select takes any of its ready cases at random: a wake or a timer taken as the engine ended reads as the end
	for self.ctx.Err() == nil {
		now := self.clock.Now()
		keysLoaded := false
		if self.chargeKeysLoad != nil && !now.Before(nextKeys) {
			wait := self.settings.ChargeKeysReloadInterval
			if self.loadChargeKeys() {
				failedKeyLoadCount = 0
			} else {
				wait = min(wait, self.settings.ChargeRetryDelay<<min(failedKeyLoadCount, 16))
				failedKeyLoadCount += 1
			}
			nextKeys = self.clock.Now().Add(wait)
			keysLoaded = true
		}

		resync := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			pending := self.chargeResyncPending
			self.chargeResyncPending = false
			return pending
		}()

		grantIds := map[sidecar.Id]bool{}
		if resync || !now.Before(nextRecheck) {
			grantIds = self.boundGrantIds()
			nextRecheck = self.clock.Now().Add(self.settings.ChargeRevokedRecheckInterval)
		}
		nextRetry := self.checkChargeMarks(grantIds, retries)

		// the earliest of the next key load, the next recheck and a failed read's retry: a wait for that time
		// itself (QD-1425)
		wakeAt := nextRecheck
		if self.chargeKeysLoad != nil && nextKeys.Before(wakeAt) {
			wakeAt = nextKeys
		}
		if !nextRetry.IsZero() && nextRetry.Before(wakeAt) {
			wakeAt = nextRetry
		}
		// armed before the pass is counted, as runNames does, so a wait that sees the count can move the clock past it
		next, stop := self.chargeTimer(wakeAt)
		if keysLoaded {
			self.chargeKeyLoadCount.Update(func(count uint64) uint64 { return count + 1 })
		}
		self.chargeSweepPassCount.Update(func(count uint64) uint64 { return count + 1 })
		select {
		case <-self.ctx.Done():
		case <-self.chargeSweepWake:
		case <-next:
		}
		stop()
	}
}
