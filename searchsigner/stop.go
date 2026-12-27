// When the signer signs nothing (DESIGN-COMPUTE §21.5's payer key, Base read twice and Screening the payee, §14.5,
// D-CPHASE-9; SRCH-M13-03): every sign answers stopped while any of these holds, before anything is opened.
//
//	off        SearchSignerSettings.Enabled false: D-CPHASE-9 keeps signing off in production until the block's config
//	           turns it on, whatever else holds
//	policy     the newest verified compute policy carries no search line, or one whose payer
//	           is not this key's address or whose signer key is not this signer's: nothing it signs could pay
//	stop       compute_search_watch or compute_search_settle found a USDC transfer from the payer that settles no
//	           authorization the signer issued to its payee and value, or a used nonce it did not issue: the payer key
//	           is treated as leaked, signing and refills stop, and the stop is written to search_signer_cursor, so a
//	           restart keeps it until an operator clears it, with a new key or every payment explained (§14.10)
//	pause      Base's sources disagree on a finalized block's hash, or a block's logs, or a settlement's sender:
//	           signing and settlement pause and page, and resume on their own once a pass finds them agreeing
//
// One search engine closed alone is no stop: its signs answer engine_closed while the others are signed (sign.go). A
// stale screen (lists unfetched for 72 hours, SRCH-M13-05) answers lists_stale rather than stopped, through the
// screen hook (sign.go). Safe for concurrent use.

package searchsigner

import (
	"context"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Why the signer stopped, as search_signer_cursor.reason holds it. Identifiers.
type searchSignerStopReason int16

const (
	searchSignerStopNone searchSignerStopReason = 0
	// A USDC transfer from the payer that settles no authorization the signer issued to its payee and value.
	searchSignerStopForeignTransfer searchSignerStopReason = 1
	// A used nonce the signer did not issue.
	searchSignerStopUnknownNonce searchSignerStopReason = 2
)

// The alarm a stop raises, which the monitor's compute-search pages read (§14.7).
func (self searchSignerStopReason) alarmKind() string {
	switch self {
	case searchSignerStopForeignTransfer:
		return SearchSignerAlarmPayerTransfer
	case searchSignerStopUnknownNonce:
		return SearchSignerAlarmNonceUnknown
	}
	return ""
}

// The stop and the pause, in memory, the stop also durable.
type searchSignerHalt struct {
	stateLock sync.Mutex
	// the stop that stands, written to search_signer_cursor before it is set here
	stop searchSignerStopReason
	// a disagreement between Base's sources, which a pass that finds them agreeing clears
	paused bool
}

// Whether signing is stopped or paused.
func (self *searchSignerHalt) halted() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stop != searchSignerStopNone || self.paused
}

// The stop that stands, none where none does.
func (self *searchSignerHalt) stopReason() searchSignerStopReason {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stop
}

// Whether a disagreement pauses signing and settlement.
func (self *searchSignerHalt) isPaused() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.paused
}

// Sets the pause, answering whether it changed.
func (self *searchSignerHalt) setPaused(paused bool) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	changed := self.paused != paused
	self.paused = paused
	return changed
}

// Sets the stop where none stands.
func (self *searchSignerHalt) setStop(reason searchSignerStopReason) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stop == searchSignerStopNone {
		self.stop = reason
	}
}

// Clears the stop.
func (self *searchSignerHalt) clearStop() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stop = searchSignerStopNone
}

// Stops signing and refills for reason, found at position: written to search_signer_cursor first, so a restart keeps
// it, then held in memory, and alarmed. A stop whose write fails still holds in memory, and the next pass writes it.
func (self *SearchSigner) raiseStop(ctx context.Context, reason searchSignerStopReason, position *searchSignerPosition) {
	stop := *position
	stop.reason = reason
	if err := self.store.recordStop(ctx, &stop, self.clock.Now()); err != nil {
		self.alarm(SearchSignerAlarmStore, "a stop was not written; it holds in memory")
	}
	self.halt.setStop(reason)
	self.alarm(reason.alarmKind(), "signing and refills stopped")
}

// Whether signing and refills are stopped by a stop compute_search_watch or compute_search_settle raised: refills
// (SRCH-M13-06) read it.
func (self *SearchSigner) Stopped() bool {
	stopped, err := self.paymentStopped(self.ctx)
	return stopped || err != nil
}

// Whether a disagreement between Base's sources pauses signing and settlement.
func (self *SearchSigner) Paused() bool {
	return self.halt.isPaused()
}

// The operator's restart of a stopped signer (§21.5: "until an operator restarts it"), once the rota has rotated the
// payer key and the policy names the new payer, or has explained every payment out of the payer (§14.10): the durable
// stop is deleted, then the one in memory. ClearWatcherStop (operator.go) does it from outside the process. A signer
// whose policy still names a payer other than its key's signs nothing whatever this clears.
func (self *SearchSigner) Restart(ctx context.Context) error {
	if err := self.store.clearStop(ctx); err != nil {
		return err
	}
	self.halt.clearStop()
	if self.log.V(1).Enabled() {
		self.log.Infof("[searchsigner] restarted at %s", self.clock.Now().UTC().Format(time.RFC3339))
	}
	return nil
}

// Synchronize the operator decision across hosts from the isolated primary. An earlier response arriving late
// cannot replace a newer one in the process. Every new payment still reads the database.
func (self *SearchSigner) readOperatorRevision(ctx context.Context, revision *int64) (int64, bool, error) {
	current, automatic, err := self.store.operatorRevision(ctx, revision)
	if err != nil {
		return 0, false, err
	}
	for {
		observed := self.operatorRevision.Load()
		if current < observed {
			return 0, false, ErrSearchSignerRequest
		}
		if self.operatorRevision.CompareAndSwap(observed, current) {
			return current, automatic || self.halt.stopReason() != searchSignerStopNone, nil
		}
	}
}

// Both stops govern payments. An operator clear leaves the watcher's stop in full force.
func (self *SearchSigner) paymentStopped(ctx context.Context) (bool, error) {
	revision, automatic, err := self.readOperatorRevision(ctx, nil)
	return err != nil || revision%2 != 0 || automatic, err
}

// The authenticated broker supplies one platform revision. The signer returns what its own primary committed.
// A lost reply is safe to repeat. An independent stop asks the broker to stop the whole platform.
func (self *SearchSigner) OperatorStop(ctx context.Context, revision int64) (*protocol.SearchSignerOperatorAnswer, error) {
	if revision < 0 {
		return nil, ErrSearchSignerRequest
	}
	current, automatic, err := self.readOperatorRevision(ctx, &revision)
	if err != nil {
		return nil, err
	}
	return &protocol.SearchSignerOperatorAnswer{Revision: &current, AutomaticStop: automatic}, nil
}
