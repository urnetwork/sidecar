// SearchScreen, the payee screen (DESIGN-COMPUTE §21.5's Screening the payee, D-SRCH-11, Q-SRCH-15, §14.7, §21.10;
// SRCH-M13-05), which SearchSigner.Sign runs on every payee before it signs, after the payee opens and before anything
// is issued. CO-29 accepts a payee of a member's own; it does not accept URnetwork's payer paying a sanctioned address,
// which EIP-3009 would let a modified client do by submitting an authorization to Base itself, past the facilitator's
// screening. So:
//
//	listed    a payee on any of the screen's lists (lists.go) answers SearchSignerScreenRefused: Sign answers
//	          payee_refused and signs nothing, returning the payee for the broker's sanctions record, and the screen
//	          pages (search_sanctions_record, which the monitor's compute-search-sanctions-record reads). A listed
//	          address that the policy itself names closes its search engine instead (sign.go)
//	fresh     once the engine's entry in the signed policy's search line sets payee_fresh, a payee with code, a
//	          transaction count above zero, or an ETH or USDC balance at Base's latest block, read from either source
//	          (SearchBaseReader.PayeeState), is refused the same way; a read that fails answers
//	          SearchSignerScreenStale, refusing too, so no payee passes unread
//	stale     a list never fetched, or one whose last good fetch is ListsStopAfter old, 72 hours, answers
//	          SearchSignerScreenStale for every payee: lists_stale until a fetch succeeds
//
// The addresses live in memory as one sorted set of 20-byte values, rebuilt from search_signer_screen at each of the
// leader's fetches and, on every host, at the first check once the copy is ListsReloadInterval old, so a check is one
// binary search and, with payee_fresh, one read of Base. Addresses are compared as their 20 bytes, never as hex of
// either case. A reload that fails keeps the copy it had, whose lists then age into lists_stale on their own.
//
// A refused payee goes into no log line and no metric: the alarm's line names none, and the payee leaves only in the
// refusal the broker keeps as its record. Safe for concurrent use.

package searchsigner

import (
	"bytes"
	"context"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// The alarm a refused payee raises: the monitor's compute-search-sanctions-record pages from it, as from the broker's
// record of the same refusal. An identifier.
const SearchSignerAlarmSanctionsRecord = "search_sanctions_record"

// The payee screen. See the file header.
type SearchScreen struct {
	signer *SearchSigner
	// the lists it screens by, the signer's own
	names []string

	ageGauge     sidecar.MetricsGauge
	fetchCounter sidecar.MetricsCounter
	addressGauge sidecar.MetricsGauge
	skipCounter  sidecar.MetricsCounter

	stateLock sync.Mutex
	// every listed address, sorted by its bytes, each once
	listed []sidecar.WebSearchAddress
	// each list's last good fetch, absent for a list never fetched
	fetchTimes map[string]time.Time
	// whether a reload has ever succeeded, and when the last was tried
	loaded  bool
	triedAt time.Time
	// a reload in flight, which no other check starts beside
	reloading bool
	// each reload's place in the order they began, and the latest applied, so a read that began before another
	// never lands after it
	reloadSequence  uint64
	appliedSequence uint64
}

// The screen over signer's lists, its metrics on metrics.
func newSearchScreen(signer *SearchSigner, metrics sidecar.Metrics) *SearchScreen {
	names := []string{}
	for _, source := range signer.lists {
		names = append(names, source.Name())
	}
	return &SearchScreen{
		signer:       signer,
		names:        names,
		ageGauge:     metrics.Gauge("urnetwork_compute_search_screen_age_seconds", "the search screen's oldest list's time since its last good fetch, in seconds"),
		fetchCounter: metrics.Counter("urnetwork_compute_signer_list_fetches_total", "the search screen's list fetches, by list and outcome", "list", "outcome"),
		addressGauge: metrics.Gauge("urnetwork_compute_signer_list_addresses", "the addresses a search screen list's last good fetch held, by list", "list"),
		skipCounter:  metrics.Counter("urnetwork_compute_signer_list_skipped_total", "a search screen list's entries skipped, by list and reason", "list", "reason"),
		fetchTimes:   map[string]time.Time{},
	}
}

// The order of addresses: their bytes.
func compareSearchScreenAddress(a sidecar.WebSearchAddress, b sidecar.WebSearchAddress) int {
	return bytes.Compare(a[:], b[:])
}

// Rebuilds the set from search_signer_screen: the screen's own lists' rows alone, each list's fetch time with them.
// The age gauge follows.
func (self *SearchScreen) reload(ctx context.Context) error {
	now := self.signer.clock.Now()
	sequence := func() uint64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.triedAt = now
		self.reloadSequence += 1
		return self.reloadSequence
	}()
	lists, err := self.signer.store.screenLists(ctx)
	if err != nil {
		return err
	}
	listed := []sidecar.WebSearchAddress{}
	fetchTimes := map[string]time.Time{}
	for _, list := range lists {
		if !slices.Contains(self.names, list.source) {
			continue
		}
		fetchTimes[list.source] = list.fetchTime
		listed = append(listed, list.addresses...)
	}
	slices.SortFunc(listed, compareSearchScreenAddress)
	listed = slices.Compact(listed)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if sequence < self.appliedSequence {
			// a later read landed first: it stands
			return
		}
		self.listed, self.fetchTimes, self.loaded, self.appliedSequence = listed, fetchTimes, true, sequence
	}()
	age, never := self.age(now)
	if never {
		self.ageGauge.Set(math.Inf(1))
	} else {
		self.ageGauge.Set(age.Seconds())
	}
	return nil
}

// Reloads where the last try is ListsReloadInterval old, or none was made, and no other check is reloading.
func (self *SearchScreen) reloadIfDue(ctx context.Context, now time.Time) {
	due := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.reloading || (!self.triedAt.IsZero() && now.Sub(self.triedAt) < self.signer.settings.ListsReloadInterval) {
			return false
		}
		self.reloading = true
		return true
	}()
	if !due {
		return
	}
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.reloading = false
	}()
	// a failure keeps the copy it had, which ages into lists_stale on its own
	_ = self.reload(ctx)
}

// The screen's age at now: its oldest list's time since a good fetch, and whether a list has never fetched (or the
// screen reads none), which no age measures.
func (self *SearchScreen) age(now time.Time) (time.Duration, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ageWithLock(now)
}

func (self *SearchScreen) ageWithLock(now time.Time) (time.Duration, bool) {
	if !self.loaded || len(self.names) == 0 {
		return 0, true
	}
	oldest := time.Duration(0)
	for _, name := range self.names {
		fetchTime, ok := self.fetchTimes[name]
		if !ok {
			return 0, true
		}
		oldest = max(oldest, now.Sub(fetchTime))
	}
	return oldest, false
}

// Whether every sign answers lists_stale at now: a list never fetched, or the screen's age at ListsStopAfter or more.
func (self *SearchScreen) stale(now time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	age, never := self.ageWithLock(now)
	return never || self.signer.settings.ListsStopAfter <= age
}

// See SearchSignerScreen and the file header. It answers no error: what it cannot say is SearchSignerScreenStale.
func (self *SearchScreen) Check(ctx context.Context, payee sidecar.WebSearchAddress, fresh bool) (SearchSignerScreenAnswer, error) {
	now := self.signer.clock.Now()
	self.reloadIfDue(ctx, now)
	listed, stale := func() (bool, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		age, never := self.ageWithLock(now)
		if never || self.signer.settings.ListsStopAfter <= age {
			return false, true
		}
		_, found := slices.BinarySearchFunc(self.listed, payee, compareSearchScreenAddress)
		return found, false
	}()
	if stale {
		return SearchSignerScreenStale, nil
	}
	if listed {
		if line := self.signer.policyLine(); line != nil && searchSignerNames(line, payee) {
			// a search engine's own address, which the policy names and no network chose: Sign closes that engine and
			// alarms, and no sanctions record is any network's
			return SearchSignerScreenRefused, nil
		}
		self.signer.alarm(SearchSignerAlarmSanctionsRecord, "the screen refused a payee its lists name")
		return SearchSignerScreenRefused, nil
	}
	if !fresh {
		return SearchSignerScreenPass, nil
	}
	// the USDC balance is the policy's asset's; with no line Sign answered stopped already
	line := self.signer.policyLine()
	if line == nil {
		return SearchSignerScreenStale, nil
	}
	state, err := self.signer.base.PayeeState(ctx, payee, line.Asset)
	if err != nil {
		return SearchSignerScreenStale, nil
	}
	if !state.Fresh() {
		self.signer.alarm(SearchSignerAlarmSanctionsRecord, "the screen refused a payee with a past on Base")
		return SearchSignerScreenRefused, nil
	}
	return SearchSignerScreenPass, nil
}

var _ SearchSignerScreen = (*SearchScreen)(nil)

// Whether one of the search engines in line is paid at payee, by the line's own word.
func searchSignerNames(line *sidecar.WebSearchPolicyLine, payee sidecar.WebSearchAddress) bool {
	return slices.ContainsFunc(line.Engines, func(entry *sidecar.WebSearchPolicyEngine) bool {
		return slices.Contains(entry.Payees, payee)
	})
}
