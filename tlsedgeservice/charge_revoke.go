// What a charge bind reads from outside its call (§13.7; owner decisions 812 and 813), kept on one loop of the
// engine's: api's chg- keys and the {tcr_} marks of the grants bound here.
//
// Keys: TlsEdgeDeps.ChargeKeys, oauth-jwks-chg.json in the block's secret_files as warpctl writes it
// (tls-signin-plan-chg-keys-at-tlsedge), read at start and each ChargeKeysReloadInterval. A failed read keeps the
// last keys and is tried again after ChargeRetryDelay, backing off to the interval. With no function given, or
// before a read answers, every bind answers BAD_GRANT, the closed direction, and readiness waits on none of it.
//
// Revocations: api's revoke sets {tcr_<grant_id>} until the grant's expiry, and the host's shared key-event
// subscriber reports the SET to ChargeGrantRevoked (TlsChargeRevokedKeyPattern), as {tes_*}n reaches
// KillChanged. The loop reads the mark of each grant named that is bound here, and a set mark ends the grant's
// bindings as each grant says (charge_payer.go), within §13.6's 5 s: a read that fails is tried again after
// ChargeRetryDelay. A resubscription (ChargeRevocationsResync), and a recheck each ChargeRevokedRecheckInterval,
// read the mark of every grant bound here, so a lost event is caught within the interval, as the kills' reload
// catches one. Each mark is a call of its own, since the marks hash to different slots. A mark that is set
// reaches a pending binding too, whose commit then refuses (charge_rpc.go).
//
// Nothing here touches Postgres (I-12), and nothing logs a grant (I-7).

package tlsedgeservice

import (
	"github.com/urnetwork/sidecar"
)

// Notes that a grant's {tcr_} mark changed, as the host's key-event subscriber reports a {tcr_*} event
// (sidecar.ParseTlsChargeRevokedKey), and returns at once: the charge loop reads the mark. A grant bound nowhere
// here costs nothing more. Never blocks and does no I/O, so it may be called on the shared subscriber's goroutine.
func (self *TlsEdgeService) ChargeGrantRevoked(grantId sidecar.Id) {
	bound := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if _, ok := self.grantIdBindings[grantId]; !ok {
			return false
		}
		self.chargePendingGrantIds[grantId] = true
		return true
	}()
	if bound {
		self.wakeCharges()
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
	self.wakeCharges()
}

// Wakes the charge loop, or leaves the wake already pending. Never blocks.
func (self *TlsEdgeService) wakeCharges() {
	select {
	case self.chargeWake <- struct{}{}:
	default:
	}
}

// The grants with a binding here, pending or live.
func (self *TlsEdgeService) boundGrantIds() []sidecar.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	grantIds := make([]sidecar.Id, 0, len(self.grantIdBindings))
	for grantId := range self.grantIdBindings {
		grantIds = append(grantIds, grantId)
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

// The charge loop, until the engine ends: the keys at start and each ChargeKeysReloadInterval, the marks of the
// grants an event named as it comes, and every bound grant's mark at a resync and each
// ChargeRevokedRecheckInterval. No read starts once the engine has ended.
func (self *TlsEdgeService) runCharges() {
	defer self.loopGroup.Done()
	start := self.clock.Now()
	nextKeys := start
	failedKeyLoadCount := 0
	nextRecheck := start.Add(self.settings.ChargeRevokedRecheckInterval)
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

		resync, pendingGrantIds := func() (bool, map[sidecar.Id]bool) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			resync := self.chargeResyncPending
			self.chargeResyncPending = false
			pendingGrantIds := self.chargePendingGrantIds
			self.chargePendingGrantIds = map[sidecar.Id]bool{}
			return resync, pendingGrantIds
		}()
		if resync || !now.Before(nextRecheck) {
			for _, grantId := range self.boundGrantIds() {
				pendingGrantIds[grantId] = true
			}
			nextRecheck = self.clock.Now().Add(self.settings.ChargeRevokedRecheckInterval)
		}
		failedGrantIds := []sidecar.Id{}
		for grantId := range pendingGrantIds {
			if self.ctx.Err() != nil {
				return
			}
			set, answered := self.readChargeMark(grantId)
			switch {
			case !answered:
				failedGrantIds = append(failedGrantIds, grantId)
			case set:
				self.revokeGrant(grantId)
			}
		}

		// the earliest of the next key load, the next recheck and a failed read's retry: a wait for that time
		// itself (QD-1425)
		wakeAt := nextRecheck
		if self.chargeKeysLoad != nil && nextKeys.Before(wakeAt) {
			wakeAt = nextKeys
		}
		if 0 < len(failedGrantIds) {
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				for _, grantId := range failedGrantIds {
					// a grant whose bindings all ended meanwhile needs no read
					if _, ok := self.grantIdBindings[grantId]; ok {
						self.chargePendingGrantIds[grantId] = true
					}
				}
			}()
			if retryAt := self.clock.Now().Add(self.settings.ChargeRetryDelay); retryAt.Before(wakeAt) {
				wakeAt = retryAt
			}
		}
		// armed before the pass is counted, as runNames does, so a wait that sees the count can move the clock past it
		next := sidecar.ClockAfterAt(self.clock, wakeAt)
		if keysLoaded {
			self.chargeKeyLoadCount.Update(func(count uint64) uint64 { return count + 1 })
		}
		self.chargePassCount.Update(func(count uint64) uint64 { return count + 1 })
		select {
		case <-self.ctx.Done():
		case <-self.chargeWake:
		case <-next:
		}
	}
}
