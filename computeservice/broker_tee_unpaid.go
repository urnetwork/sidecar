// How often one network may make a call that costs it nothing though it reached Chutes. Nobody is charged for a sealed
// call Chutes can't use, an answer without a count, an empty one or one Chutes broke off, and Chutes counts each against
// URnetwork's one account. An app of ours makes one only where Chutes itself fails, so a network that has made
// UnpaidCallMaxCount of them within UnpaidCallWindow waits until that window is over, at prepare and at invoke, as it
// would for a short account. Kept by each host alone, for its own calls.
//
// Safe for concurrent use.
package computeservice

import (
	"net/http"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// The calls that cost nothing of the networks that made any lately. Its zero value is ready to use.
type computeTeeUnpaid struct {
	stateLock sync.Mutex
	windows   map[sidecar.Id]*computeTeeUnpaidWindow
}

// One network's calls since its first of them.
type computeTeeUnpaidWindow struct {
	until time.Time
	count int
}

// Whether a provider's status says that the call's own body was at fault. An instance that is full or gone, a spent
// nonce and URnetwork's account are not the caller's doing.
func computeTeeBodyRefused(status int) bool {
	return status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge || status == http.StatusUnprocessableEntity
}

// Counts one such call of networkId's.
func (self *computeTeeUnpaid) note(networkId sidecar.Id, now time.Time, window time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for id, current := range self.windows {
		if !now.Before(current.until) {
			delete(self.windows, id)
		}
	}
	current := self.windows[networkId]
	if current == nil {
		if self.windows == nil {
			self.windows = map[sidecar.Id]*computeTeeUnpaidWindow{}
		}
		current = &computeTeeUnpaidWindow{until: now.Add(window)}
		self.windows[networkId] = current
	}
	current.count += 1
}

// How long networkId has to wait before its next call; 0 where it need not.
func (self *computeTeeUnpaid) wait(networkId sidecar.Id, now time.Time, maxCount int) time.Duration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	current := self.windows[networkId]
	if current == nil || current.count < maxCount {
		return 0
	}
	return max(0, current.until.Sub(now))
}
