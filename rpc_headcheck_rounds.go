//go:build !sidecar_http

// HeadCheck's schedule (§6.4's round row; owner decision 129): when the transport (rpc_headcheck.go)
// runs an exchange, and with whom.
//
//   - The first RPC or stream per peer per HeadCheckInterval: a call this side makes, or a stream it
//     opens (PROTO-M5-02 calls the hook), starts an exchange with that peer in the background, unless
//     one ran within the interval, either way, the time this device slept counted. The side that starts the RPC or stream runs it: one
//     exchange reconciles and witnesses on both sides, so the side that serves the request does not
//     start a second. HeadCheck's own messages and Hello do not count. A restricted peer gets none, its
//     session carrying no HeadCheck (D-PROTO-25); a paired device of another island does, and compares
//     only generations and ref heads (D-PROTO-26).
//   - Each HeadCheckInterval, and at each start: a round of up to HeadCheckRoundPeerCount admitted
//     sidecars of this device's current store, those of another witnessing nothing here (D-PROTO-26),
//     at random, those sharing a repo with this device first, else any: up to
//     SidecarProtocolSettings.HeadCheckRoundOtherMemberCount of other members (their devices or the agents they sponsor), the
//     rest this member's own devices and agents. A round with fewer candidates picks fewer. Each pick's
//     client comes from its standing Hello or from api's binding, checked against its admission before
//     dialing; its Hello runs first, and a pick that fails it is skipped this round. Each call waits
//     HeadCheckTimeout, and an own app host that leaves it unanswered is summoned through POST
//     /sidecar/wake where this device needs its witness (rpc_headcheck_wake.go). The round first runs HeadStopState's
//     round step, which asks claimants api is past due for and retries the highest UNVERIFIED pin.
//   - A start's round that found no one to pick runs again, at once and once, when someone may be picked
//     (HeadCheckEnv.AwaitCandidates): the transport attaches with the dispatcher, often before the state
//     that names the peers has loaded, and the next round is an interval away. A start that picked
//     someone, or an earlier round that did since, owes none.
//   - A start that has no witness yet, though a pick answered it, refused it or could not be looked up, runs
//     its round again HeadCheckTimeout after the last, headCheckStartRoundCount rounds at most: a peer that has
//     not read this device's admission refuses it, and either side's log may still be on its way to the
//     other's pin. A round whose every pick stayed silent is not run again: those devices are off, and the
//     interval, a summons or their own start finds them.
//   - At once when HeadStopState asks (RequestRound: the revoker's retries, a seal's or a clock check's
//     where the device slept past the next round, and a seal's that is refused for want of a witness), but
//     never closer than HeadCheckTimeout after the last round, so a burst of asks is one round.
//
// The random source is injected (HeadCheckEnv.Random), so a schedule is deterministic in a test. The run
// loop takes the transport's ctx and waits on the dispatcher's clock.

package sidecar

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// One sidecar a round may pick, as this device's verified state holds it. TEAM-M2-10's ConfigClient and
// the repo sources it reads say which.
type HeadCheckCandidate struct {
	SidecarId Id
	// Its member is this device's, or it is an agent this device's member sponsors: an own device or
	// agent. Otherwise another member's.
	Own bool
	// It reads a repo this device reads.
	SharesRepo bool
}

// A uniform draw in [0, n) from crypto/rand, n positive.
func cryptoRandomInt(n int) int {
	var drawBytes [8]byte
	limit := ^uint64(0) - ^uint64(0)%uint64(n)
	for {
		if _, err := rand.Read(drawBytes[:]); err != nil {
			panic(err)
		}
		if draw := binary.BigEndian.Uint64(drawBytes[:]); draw < limit {
			return int(draw % uint64(n))
		}
	}
}

// Picks a round's peers from candidates: those not standing, suspended, or of another current store
// (D-PROTO-26), none of which is a witness, left out; up to count in all, at most otherCount of other
// members, the rest own; within each, those sharing a repo first, each group in a random order random
// draws. selfId is never picked.
func headCheckRoundPicks(candidates []HeadCheckCandidate, peers HeadCheckPeerState, selfId Id, count int, otherCount int, random func(n int) int) []Id {
	return headCheckRoundPicksWith(candidates, peers, selfId, count, otherCount, random, nil)
}

// headCheckRoundPicks, with firstOwn, an own candidate counted first among the own picks when it stands:
// an app host's first-choice own search indexer in the foreground (§6.4's round row, D-SDK-27;
// Subprotocol.SetSearchIndexer), the other picks staying random. One that is not an own candidate
// moves nothing.
func headCheckRoundPicksWith(candidates []HeadCheckCandidate, peers HeadCheckPeerState, selfId Id, count int, otherCount int, random func(n int) int, firstOwn *Id) []Id {
	shuffle := func(ids []Id) {
		for i := len(ids) - 1; 0 < i; i -= 1 {
			j := random(i + 1)
			ids[i], ids[j] = ids[j], ids[i]
		}
	}
	// sharing first, then the rest, each shuffled
	ordered := func(own bool) []Id {
		sharing := []Id{}
		rest := []Id{}
		for _, candidate := range candidates {
			if candidate.Own != own || candidate.SidecarId == selfId {
				continue
			}
			peer := peers.HeadCheckPeer(candidate.SidecarId)
			if !headCheckStanding(peer) || peer.Suspended || peer.OtherStore {
				continue
			}
			if candidate.SharesRepo {
				sharing = append(sharing, candidate.SidecarId)
			} else {
				rest = append(rest, candidate.SidecarId)
			}
		}
		shuffle(sharing)
		shuffle(rest)
		return append(sharing, rest...)
	}
	others := ordered(false)
	own := ordered(true)
	if firstOwn != nil {
		if index := slices.Index(own, *firstOwn); 0 <= index {
			own = append([]Id{*firstOwn}, slices.Delete(own, index, index+1)...)
		}
	}
	picks := []Id{}
	for _, sidecarId := range others {
		if otherCount <= len(picks) || count <= len(picks) {
			break
		}
		picks = append(picks, sidecarId)
	}
	for _, sidecarId := range own {
		if count <= len(picks) {
			break
		}
		picks = append(picks, sidecarId)
	}
	return picks
}

// The most rounds a start runs to find a witness, HeadCheckTimeout apart.
const headCheckStartRoundCount = 3

// Asks the run loop for a round now, coalescing with one already asked. Never blocks: HeadStopState
// calls it as RequestRound.
func (self *headCheckTransport) requestRound() {
	select {
	case self.roundRequests <- struct{}{}:
	default:
	}
}

// Rounds at each start, each HeadCheckInterval and at each request, until the transport ends. A
// request inside HeadCheckTimeout of the last round waits out the rest of it, so the loop never spins; the round a
// start still owes waits for nothing but someone to pick, and is owed once. No round
// starts once the transport has ended, a timer or a request taken as it ended included, so the stop state takes no
// round step and no act runs past the end, and an ended transport asks the clock for nothing. A start that heard from
// a peer and has no witness runs its round again, a bounded number of times.
func (self *headCheckTransport) run() {
	defer self.workers.Done()
	owedCtx, settleOwed := context.WithCancel(self.ctx)
	defer settleOwed()
	// closed once the round this start still owes would pick someone; nil while none is owed
	var owed <-chan struct{}
	lastRound := time.Time{}
	startTime := self.clock.Now()
	// how many rounds have looked for the start's witness
	startRoundCount := 0
	// select takes any of its ready cases at random: a case taken as the transport ended reads as the end
	for first := true; self.ctx.Err() == nil; first = false {
		if !lastRound.IsZero() {
			// the next round may start HeadCheckTimeout after the last, a wait for that time itself (QD-1425)
			if roundAt := lastRound.Add(self.settings.HeadCheckTimeout); self.clock.Now().Before(roundAt) {
				select {
				case <-ClockAfterAt(self.clock, roundAt):
				case <-owed:
					owed = nil
				case <-self.ctx.Done():
				}
				if self.ctx.Err() != nil {
					return
				}
			}
		}
		lastRound = self.clock.Now()
		picked, heard := self.round(self.ctx)
		if self.ctx.Err() != nil {
			// a transport that ended as the round ran asks the clock for nothing
			return
		}
		if picked {
			settleOwed()
			owed = nil
		} else if first {
			owed = self.pickable(owedCtx)
		}
		// armed before the round is counted, so whoever waits on roundCount finds the next round's timer set
		interval := self.clock.After(self.settings.HeadCheckInterval)
		var again <-chan time.Time
		if picked {
			startRoundCount += 1
			if heard && startRoundCount < headCheckStartRoundCount && self.stop.WitnessedAt().Before(startTime) {
				again = ClockAfterAt(self.clock, lastRound.Add(self.settings.HeadCheckTimeout))
			}
		}
		self.roundCount.Update(func(count uint64) uint64 {
			return count + 1
		})
		for waits := true; waits; {
			waits = false
			select {
			case <-interval:
			case <-self.roundRequests:
			case <-owed:
				owed = nil
				lastRound = time.Time{}
			case <-again:
				// an exchange the peer began may have made the witness meanwhile
				again = nil
				waits = !self.stop.WitnessedAt().Before(startTime)
			case <-self.ctx.Done():
			}
		}
	}
}

// Closed once a round would pick someone, unless ctx ends first. Nil where the env cannot tell.
func (self *headCheckTransport) pickable(ctx context.Context) <-chan struct{} {
	if self.env.AwaitCandidates == nil {
		return nil
	}
	// any draw tells whether there is someone, and the env's own is the run loop's alone
	first := func(n int) int { return 0 }
	stands := make(chan struct{})
	self.goWorker(func() {
		if self.env.AwaitCandidates(ctx, func() bool { return 0 < len(self.picks(first).sidecarIds) }) {
			close(stands)
		}
	})
	return stands
}

// Whom a round exchanges with, and which of the candidates are this member's own.
type headCheckPicks struct {
	sidecarIds []Id
	ownIds     map[Id]bool
}

// The picks of a round now, drawn by random.
func (self *headCheckTransport) picks(random func(n int) int) *headCheckPicks {
	// in the foreground, the first-choice own search indexer counts among the own picks (D-SDK-27)
	var firstOwn *Id
	if sidecarId, ok := self.subprotocol.foregroundSearchIndexer(); ok {
		firstOwn = &sidecarId
	}
	candidates := self.env.Candidates()
	ownIds := map[Id]bool{}
	for _, candidate := range candidates {
		if candidate.Own {
			ownIds[candidate.SidecarId] = true
		}
	}
	return &headCheckPicks{
		sidecarIds: headCheckRoundPicksWith(candidates, self.sources.Peers, self.stop.env.SidecarId, self.settings.HeadCheckRoundPeerCount, self.settings.HeadCheckRoundOtherMemberCount, random, firstOwn),
		ownIds:     ownIds,
	}
}

// One round: HeadStopState's round step and its acts, then an exchange with each pick, at once. Whether it picked anyone,
// and whether any pick did not stay silent.
func (self *headCheckTransport) round(ctx context.Context) (picked bool, heard bool) {
	testHookBarrier("rpc.head_check_round.before", self.stop.env.SidecarId.String())
	defer testHookBarrier("rpc.head_check_round.after", self.stop.env.SidecarId.String())
	step := self.stop.round()
	self.runActs(ctx, step.acts)
	self.prune()
	picks := self.picks(self.random)
	var wait sync.WaitGroup
	var heardCount atomic.Int64
	for _, sidecarId := range picks.sidecarIds {
		wait.Add(1)
		go func() {
			defer wait.Done()
			clientId, err := self.resolve(ctx, sidecarId)
			if err != nil {
				// api, not the peer, is what did not answer
				heardCount.Add(1)
				if self.subprotocol.log.V(1).Enabled() {
					self.subprotocol.log.Infof("[headcheck]round skips %s: %s\n", sidecarId, err)
				}
				return
			}
			_, err = self.exchange(ctx, clientId, true)
			if !headCheckSilent(err) {
				heardCount.Add(1)
			}
			if err != nil {
				if self.subprotocol.log.V(1).Enabled() {
					self.subprotocol.log.Infof("[headcheck]round with %s: %s\n", sidecarId, err)
				}
				// a silent own app host is summoned where this device needs a witness (M8)
				self.wakeIfSilent(sidecarId, picks.ownIds[sidecarId], err)
			}
		}()
	}
	wait.Wait()
	return 0 < len(picks.sidecarIds), 0 < heardCount.Load()
}

// Drops what is kept of peers past an interval: rotations and exchange times of peers no exchange has
// touched since, so the maps hold the peers this device talks to and no more.
func (self *headCheckTransport) prune() {
	cutoff := self.clock.Now().Add(-self.settings.HeadCheckInterval)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for sidecarId, exchangeTime := range self.peerExchangeTimes {
		if exchangeTime.Before(cutoff) {
			delete(self.peerExchangeTimes, sidecarId)
			delete(self.peerRotations, sidecarId)
			delete(self.peerAnswers, sidecarId)
		}
	}
}

// Whether a message type is one whose exchange starts the hourly HeadCheck: an application RPC, not §6's
// own Hello, Ping, Cancel and HeadCheck exchanges.
func headCheckCountsAsExchange(messageType protocol.MessageType) bool {
	switch messageType {
	case protocol.MessageType_HELLO, protocol.MessageType_HELLO_RESULT, protocol.MessageType_PING,
		protocol.MessageType_PONG, protocol.MessageType_CANCEL, protocol.MessageType_ERROR,
		protocol.MessageType_HEAD_CHECK, protocol.MessageType_HEAD_CHECK_RESULT,
		protocol.MessageType_HEAD_CHECK_PROOF_REQUEST, protocol.MessageType_HEAD_CHECK_PROOF:
		return false
	}
	return true
}

// The first-exchange hook: an RPC or stream this side starts with the peer behind clientId, of
// messageType, starts an exchange in the background if none ran with that peer within
// HeadCheckInterval. Returns at once and never blocks, so Call and PROTO-M5-02's stream opens call it
// on their own paths.
func (self *Subprotocol) headCheckOnExchange(clientId connect.Id, messageType protocol.MessageType) {
	transport := self.headCheck.Load()
	if transport == nil || !headCheckCountsAsExchange(messageType) {
		return
	}
	peer, ok := self.PeerIdentity(Id(clientId))
	if !ok || peer.Restricted {
		// a restricted peer is never a witness (D-PROTO-25)
		return
	}
	now := self.clock.Now()
	due := func() bool {
		transport.stateLock.Lock()
		defer transport.stateLock.Unlock()
		if transport.peerExchangesRunning[peer.SidecarId] {
			return false
		}
		// the time the device slept counts, as it does toward the bound a witness ends
		exchangeTime, exchanged := transport.peerExchangeTimes[peer.SidecarId]
		if exchanged && headStopElapsed(exchangeTime, now) < self.settings.HeadCheckInterval {
			return false
		}
		// counted now, so a burst of calls starts one exchange
		transport.peerExchangeTimes[peer.SidecarId] = now
		return true
	}()
	if !due {
		return
	}
	transport.goWorker(func() {
		if _, err := transport.exchange(transport.ctx, clientId, true); err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[headcheck]first exchange with %s: %s\n", peer.SidecarId, err)
		}
	})
}
