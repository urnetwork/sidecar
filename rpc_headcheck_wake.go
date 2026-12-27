//go:build !sidecar_http

// §6.4's Bound from M8 (D-TRUST-10; owner decision 88; PROTO-M8-02): a scheduled HeadCheck that gets no reply
// within HeadCheckTimeout from one of this member's own app hosts summons it with POST /sidecar/wake, so a phone whose
// app the OS suspended wakes, checks and witnesses again before the 24 h alarm and before witness_bound_hours stops
// shared writes. A woken sidecar checks first, since its start runs a round (rpc_headcheck_rounds.go).
//
// Api wakes a device at most once an hour, whoever asks, and the notice that a first pass is ready goes by the same
// route (harness_first_pass_notice.go). So a round summons only for a witness this device needs, its last
// HeadCheckWakeAge (12 h) old or a revocation it signed seen by no peer, and the same device again only a
// HeadCheckWakeInterval (4 h) later (HeadStopState.takeSummons). A phone that sleeps beside a laptop with another
// witness, or for less than half a day, is never roused, and three of its four hours stay a notice's in any case.
//
// Never a desktop: only a pick the env names a possible app host (HeadCheckEnv.AppHost) is summoned, and api's wake
// reaches only a client holding a wake token, which only app hosts hold.
//
// A summons is best effort. It runs on one of the transport's workers, after the round's exchange that found the
// host silent, and a refusal or a failure is counted and may be asked again a WakeInterval (1 h) later, once api's
// limit has passed; the alarm is what tells a person no witness came.

package sidecar

import (
	"context"
	"errors"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// The route as errors name it.
const sidecarWakeRoute = "POST /sidecar/wake"

// POST /sidecar/wake's body.
type sidecarWakeArgs struct {
	SidecarId Id `json:"sidecar_id"`
}

// POST /sidecar/wake (§6.16): summons sidecarId, another admitted device of this sidecar's member, with a
// content-free wake. A refusal is a *SidecarApiError: 403 for a device that is not another admitted one of the
// member's, 429 within the hour since anyone summoned it, 503 while wakes are not enabled.
func (self *SidecarApi) WakeSidecar(ctx context.Context, sidecarId Id) error {
	return self.sendJson(ctx, &sidecarApiRequest{
		route:     sidecarWakeRoute,
		operation: "wake",
		method:    "POST",
		url:       self.settings.ApiUrl + "/sidecar/wake",
		bearer:    true,
	}, &sidecarWakeArgs{SidecarId: sidecarId}, nil)
}

// What the summonses have counted.
type HeadCheckWakeStats struct {
	// summonses api took, and those it refused or that failed
	WakeCount       uint64
	WakeFailedCount uint64
	// silent own app hosts left alone, a summons of them already sent within HeadCheckWakeInterval
	WakeHeldCount uint64
	// silent own app hosts left asleep, this device having the witness it needs
	WakeUnneededCount uint64
}

// The transport's summonses, counted. The stop state keeps which host may be summoned when.
type headCheckWakes struct {
	stateLock sync.Mutex
	stats     HeadCheckWakeStats
}

// Counts one more of what add picks.
func (self *headCheckWakes) count(add func(stats *HeadCheckWakeStats)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	add(&self.stats)
}

// Whether err says the peer never answered within its call's timeout: the summons' trigger.
func headCheckSilent(err error) bool {
	subprotocolError := &SubprotocolError{}
	return errors.As(err, &subprotocolError) && subprotocolError.Code == protocol.ErrorCode_ERR_DEADLINE_EXCEEDED
}

// Called with each round pick whose exchange failed with err: summons the pick when it is silent, an own app
// host, and due a summons (HeadStopState.takeSummons). Returns at once; the call to api runs on a worker.
func (self *headCheckTransport) wakeIfSilent(sidecarId Id, own bool, err error) {
	if !own || !headCheckSilent(err) || self.env.Wake == nil || self.env.AppHost == nil || !self.env.AppHost(sidecarId) {
		return
	}
	now := self.clock.Now()
	switch self.stop.takeSummons(sidecarId, now) {
	case headStopSummonsUnneeded:
		self.wakes.count(func(stats *HeadCheckWakeStats) { stats.WakeUnneededCount += 1 })
		return
	case headStopSummonsHeld:
		self.wakes.count(func(stats *HeadCheckWakeStats) { stats.WakeHeldCount += 1 })
		return
	}
	self.goWorker(func() {
		testHookBarrier("rpc.head_check_wake.before", sidecarId.String())
		err := self.env.Wake(self.ctx, sidecarId)
		testHookBarrier("rpc.head_check_wake.after", sidecarId.String())
		if err != nil {
			self.stop.summonsFailed(sidecarId, now)
			self.wakes.count(func(stats *HeadCheckWakeStats) { stats.WakeFailedCount += 1 })
			if self.subprotocol.log.V(1).Enabled() {
				self.subprotocol.log.Infof("[headcheck]the summons of %s: %s\n", sidecarId, err)
			}
		} else {
			self.wakes.count(func(stats *HeadCheckWakeStats) { stats.WakeCount += 1 })
		}
		self.wakeCount.Update(func(count uint64) uint64 {
			return count + 1
		})
	})
}

// What the transport's summonses have counted.
func (self *headCheckTransport) wakeStats() HeadCheckWakeStats {
	wakes := &self.wakes
	wakes.stateLock.Lock()
	defer wakes.stateLock.Unlock()
	return wakes.stats
}
