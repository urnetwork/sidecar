// The payer's float, compute_search_float and the signer's half of the day's reconciliation (DESIGN-COMPUTE §21.5's
// The payer key, §21.8's Paying Parallel and Reconciliation, §14.5, §14.7, D-SRCH-12, D-SRCH-13, R-GAMMA-3;
// SRCH-M13-06). The payer key could sign a transfer to anyone, so the payer address holds a float of at most two days
// of searches, and the loss from a leaked key is the float.
//
//	Refill    hourly, on the host that holds the jobs' lock: refills the payer with USDC on Base from the treasury
//	          at Coinbase (SearchFloatFunder), whose withdrawals the account whitelists to the payer address alone.
//	          A refill is at most what settlements of the signer's own authorizations explain: each refill window, a
//	          FloatInterval of the clock, explains the authorizations whose minutes fell in the window FloatSettleLag
//	          before it, the summed values of those that settled (through the facilitator or around it) as
//	          search_signer_nonce records them, so a settlement is explained by one window alone, and a window with an
//	          authorization not yet final waits. Each window's withdrawal goes under an idempotency key of its own (the
//	          UUIDv5 of the payer and the window's start), so a retried hour withdraws nothing twice: the funder's
//	          listing of its withdrawals since the oldest window a pass looks back to is read before anything is
//	          asked, and a window it shows a withdrawal for, its answer lost or not, is never asked again. A pass looks
//	          back FloatCatchUpCount windows for one no pass reached. The withdrawals are capped so the payer holds at
//	          most FloatReach of searches at the current daily rate, two days, counting the payer's USDC at Base's
//	          latest block (the most any source reports) and the withdrawals the funder shows still in flight; a
//	          window the cap trims leaves the rest unrefilled. While compute_search_watch's stop stands (a foreign
//	          transfer or nonce) nothing is asked at all
//	page      the payer's balance in days of searches at the current daily rate, published as
//	          urnetwork_compute_search_float_days, which the monitor's compute-search-float-low pages from below
//	          FloatPageReach, a day; +Inf while no search runs. A balance under FloatLowAmount alarms besides
//	          (search_float_low), before the first search and with no funder too
//	CheckDay  once a day from CheckDayTimeOfDay, 04:00 UTC, by the float's pass, for the day before: Base's settlements
//	          of the payer's authorizations, read from every source agreeing, against the day's settled count and
//	          value in search_signer_day, a difference paging (see CheckDay)
//
// The current daily rate is the value of the authorizations whose minutes fell in the last FloatRateWindow that
// settled or still may, scaled to a day. The funder sees an idempotency key, an amount, the payer address and the
// asset with its chain: no ticket, nonce, payee or network. A change of FloatInterval or FloatSettleLag moves the
// windows, so it is made only after FloatCatchUpCount windows with no refill, or a minute could be explained twice.

package searchsigner

import (
	"context"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/big"
	"sync"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
)

// The alarms the float raises: a withdrawal the funder refused or failed, and a day whose settlements on Base and
// whose settled totals differ. Identifiers.
const (
	SearchSignerAlarmFloatRefill = "search_float_refill"
	// The payer holds less than FloatLowAmount.
	SearchSignerAlarmFloatLow = "search_float_low"
	SearchSignerAlarmDayCheck = "search_signer_day_check"
)

// The outcomes urnetwork_compute_signer_refills_total counts: a closed set.
const (
	searchFloatRefillAsked  = "asked"
	searchFloatRefillFailed = "failed"
	searchFloatRefillError  = "error"
)

// The namespace a refill window's key is drawn in (RFC 9562 §5.5), and the name's domain word: constants of the format.
var searchFloatKeyNamespace = [16]byte{
	0x5c, 0x0e, 0x7a, 0x93, 0x2b, 0x41, 0x4d, 0x6f, 0x9e, 0x15, 0xc8, 0x2d, 0x70, 0xb4, 0x1a, 0x63,
}

const searchFloatKeyDomain = "search float"

// The treasury's USDC withdrawals to the payer address (§21.5, §21.8's Paying Parallel): Coinbase's in production
// (float_coinbase.go), a test's fake. Safe for concurrent use.
type SearchFloatFunder interface {
	// Asks for request's withdrawal. A withdrawal the funder already made under request's key answers that one, never
	// a second.
	Withdraw(ctx context.Context, request *SearchFloatWithdrawal) (*SearchFloatWithdrawalState, error)
	// The withdrawals asked since since, each with its key, amount and state.
	Withdrawals(ctx context.Context, since time.Time) ([]*SearchFloatWithdrawalState, error)
}

// One refill's withdrawal: all the funder sees.
type SearchFloatWithdrawal struct {
	// The refill window's idempotency key.
	Key string
	// In the asset's units (USDC's 6 decimals).
	Amount uint64
	// The payer address, the one address the treasury may send to.
	To sidecar.WebSearchAddress
	// The asset's contract and its CAIP-2 network.
	Asset   sidecar.WebSearchAddress
	Network string
}

// What became of a withdrawal.
type SearchFloatWithdrawalStatus int

const (
	// Asked and not yet on Base: its amount counts against the reach as if the payer held it.
	SearchFloatWithdrawalPending SearchFloatWithdrawalStatus = iota
	// On Base.
	SearchFloatWithdrawalDone
	// Refused, cancelled or failed at the funder: nothing reached the payer, and its window is not asked again.
	SearchFloatWithdrawalFailed
)

// A withdrawal as the funder answers it.
type SearchFloatWithdrawalState struct {
	Key string
	// In the asset's units.
	Amount uint64
	Status SearchFloatWithdrawalStatus
	// The funder's own id for it, where it gives one.
	Id string
}

var (
	// No funder to refill from: the host gives none, no egress, or no credentials.
	ErrSearchFloatNoFunder = errors.New("searchsigner: no funder to refill the float from")
	// A funder that did not answer as its API does. Never carries a credential or a byte of its answer.
	ErrSearchFloatFunder = errors.New("searchsigner: the float's funder did not answer")
	// A day the finality cursor has not passed yet: its check waits.
	ErrSearchCheckDayNotFinal = errors.New("searchsigner: the day is not final yet")
)

// The float's state on one host.
type searchSignerFloat struct {
	signer *SearchSigner
	funder SearchFloatFunder

	daysGauge     sidecar.MetricsGauge
	balanceGauge  sidecar.MetricsGauge
	refillCounter sidecar.MetricsCounter
	dayUnbalanced sidecar.MetricsGauge

	// one check at a time, the float's pass's, which holds it across the check's reads: never a state lock
	checkRunLock sync.Mutex

	stateLock sync.Mutex
	// the day the last check finished for
	checkedDay time.Time
	// the check in flight, which a pass that ends first leaves for the next; read and written under checkRunLock
	check *searchSignerDayCheck
}

// The float over signer, its funder the host's, else Coinbase's from the vault file over the host's egress, else none.
func newSearchSignerFloat(signer *SearchSigner, host *SearchSignerHost, metrics sidecar.Metrics) *searchSignerFloat {
	funder := host.FloatFunder
	if funder == nil && host.Egress != nil {
		coinbase, err := newCoinbaseSearchFloatFunder(host.SecretFile, host.Egress, signer.clock, signer.settings)
		if err != nil {
			// the error names the file and what it lacks, never a byte of it
			signer.log.Warningf("[searchsigner] no float funder, so no refill: %s", err)
		} else {
			funder = coinbase
		}
	}
	return &searchSignerFloat{
		signer:        signer,
		funder:        funder,
		daysGauge:     metrics.Gauge("urnetwork_compute_search_float_days", "the search payer's USDC in days of searches at the current daily rate"),
		balanceGauge:  metrics.Gauge("urnetwork_compute_search_float_nano_usd", "the search payer's USDC on Base, in nano-USD"),
		refillCounter: metrics.Counter("urnetwork_compute_signer_refills_total", "the search float's withdrawals asked, by outcome", "outcome"),
		dayUnbalanced: metrics.Gauge("urnetwork_compute_search_day_unbalanced", "whether the reconciled search day does not balance, 1 or 0"),
	}
}

// The idempotency key of the refill window starting at window: the UUIDv5 of the payer and the window's start.
func searchFloatKey(payer sidecar.WebSearchAddress, window time.Time) string {
	hash := sha1.New()
	hash.Write(searchFloatKeyNamespace[:])
	hash.Write([]byte(searchFloatKeyDomain))
	hash.Write([]byte{0})
	hash.Write(payer[:])
	hash.Write(binary.BigEndian.AppendUint64(nil, uint64(window.Unix())))
	sum := hash.Sum(nil)
	id := sum[:16]
	id[6] = (id[6] & 0x0f) | 0x50
	id[8] = (id[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16])
}

// a + b, at most the largest uint64.
func searchFloatAdd(a uint64, b uint64) uint64 {
	if math.MaxUint64-a < b {
		return math.MaxUint64
	}
	return a + b
}

// a - b, at least zero.
func searchFloatSub(a uint64, b uint64) uint64 {
	if a < b {
		return 0
	}
	return a - b
}

// value × part / whole for durations, in whole seconds, at most the largest uint64.
func searchFloatScale(value uint64, part time.Duration, whole time.Duration) uint64 {
	scaled := new(big.Int).SetUint64(value)
	scaled.Mul(scaled, big.NewInt(int64(part/time.Second)))
	scaled.Quo(scaled, big.NewInt(max(int64(whole/time.Second), 1)))
	if !scaled.IsUint64() {
		return math.MaxUint64
	}
	return scaled.Uint64()
}

// The authorizations of a span of minutes, in the asset's units.
type searchSignerMinuteTotals struct {
	// Those settled, through the facilitator or around it.
	settledValue uint64
	// Those still open, which may settle.
	openValue uint64
	openCount int64
}

// The payer's USDC at Base's latest block: the most any source reports, so no source behind ever makes room for a
// refill the payer does not need; the last error where no source answers.
func (self *SearchBaseReader) payerTokenBalance(ctx context.Context, token sidecar.WebSearchAddress, holder sidecar.WebSearchAddress) (*big.Int, error) {
	if len(self.sources) == 0 {
		return nil, ErrSearchBaseSources
	}
	var most *big.Int
	var lastErr error
	for _, source := range self.sources {
		balance, err := source.TokenBalance(ctx, token, holder, SearchBaseBlockRef{Tag: SearchBaseTagLatest})
		if err != nil {
			lastErr = err
			continue
		}
		if most == nil || most.Cmp(balance) < 0 {
			most = balance
		}
	}
	if most == nil {
		return nil, lastErr
	}
	return most, nil
}

// What one refill pass did, in the asset's units.
type SearchRefillResult struct {
	// The payer's USDC at Base's latest block, and the current daily rate.
	Balance   uint64
	DailyRate uint64
	// The balance in days at the daily rate: +Inf while no search runs.
	Days float64
	// The withdrawals the funder shows in flight, and what this pass asked.
	InFlight    uint64
	Withdrawn   uint64
	Withdrawals int
	// Windows that waited for an authorization not yet final.
	Waiting int
	// Whether the watcher's stop held every withdrawal back.
	Stopped bool
}

// One pass of the float (see the file header): the balance and the rate read and published, then each window from
// the oldest the pass looks back to refilled by what its settlements explain, under the reach. An error where a
// store, a source or the funder did not answer, the next pass finding by its key any withdrawal this one asked.
func (self *SearchSigner) Refill(ctx context.Context) (*SearchRefillResult, error) {
	float := self.float
	result := &SearchRefillResult{Stopped: self.Stopped()}
	line := self.settleLine()
	if line == nil {
		// no line ever held: nothing issued, so nothing to refill
		return result, nil
	}
	now := self.clock.Now()
	webSearch := self.settings.webSearch()
	rate, err := self.store.minuteTotals(ctx, now.Add(-self.settings.FloatRateWindow), now, webSearch.WindowAfter)
	if err != nil {
		return result, err
	}
	result.DailyRate = searchFloatScale(searchFloatAdd(rate.settledValue, rate.openValue), searchSignerUtcDay, self.settings.FloatRateWindow)
	balance, err := self.base.payerTokenBalance(ctx, line.Asset, self.payerAddress)
	if err != nil {
		return result, err
	}
	result.Balance = math.MaxUint64
	if balance.IsUint64() {
		result.Balance = balance.Uint64()
	}
	result.Days = math.Inf(1)
	if 0 < result.DailyRate {
		result.Days = float64(result.Balance) / float64(result.DailyRate)
	}
	float.daysGauge.Set(result.Days)
	float.balanceGauge.Set(float64(result.Balance) * float64(webSearch.AssetUnitNanoUsd))
	if err := self.store.recordFloat(ctx, self.payerAddress, result.Balance, now); err != nil {
		// the row only tells an operator what was read: neither the low mark nor the refill waits for it
		self.alarm(SearchSignerAlarmStore, "the payer's balance was not written for the operator's status")
	}
	if result.Balance < self.settings.FloatLowAmount {
		self.alarm(SearchSignerAlarmFloatLow, "the payer holds less USDC than its low mark: send it more, or searches stop when it is spent")
	}
	if float.funder == nil {
		return result, ErrSearchFloatNoFunder
	}

	interval := self.settings.FloatInterval
	current := now.UTC().Truncate(interval)
	oldest := current.Add(-time.Duration(self.settings.FloatCatchUpCount) * interval)
	asked, err := float.funder.Withdrawals(ctx, oldest)
	if err != nil {
		return result, err
	}
	askedKeys := map[string]bool{}
	for _, withdrawal := range asked {
		askedKeys[withdrawal.Key] = true
		if withdrawal.Status == SearchFloatWithdrawalPending {
			result.InFlight = searchFloatAdd(result.InFlight, withdrawal.Amount)
		}
	}
	reach := searchFloatScale(result.DailyRate, self.settings.FloatReach, searchSignerUtcDay)
	room := searchFloatSub(searchFloatSub(reach, result.Balance), result.InFlight)
	for window := oldest; !window.After(current); window = window.Add(interval) {
		key := searchFloatKey(self.payerAddress, window)
		if askedKeys[key] {
			continue
		}
		explained, err := self.store.minuteTotals(ctx, window.Add(-interval-self.settings.FloatSettleLag), window.Add(-self.settings.FloatSettleLag), webSearch.WindowAfter)
		if err != nil {
			return result, err
		}
		if 0 < explained.openCount {
			result.Waiting += 1
			continue
		}
		amount := min(explained.settledValue, room)
		if amount == 0 {
			continue
		}
		// read again before each withdrawal, so a stop compute_search_watch raises mid-pass holds back what is left
		if result.Stopped || self.Stopped() {
			result.Stopped = true
			continue
		}
		state, err := float.funder.Withdraw(ctx, &SearchFloatWithdrawal{
			Key:     key,
			Amount:  amount,
			To:      self.payerAddress,
			Asset:   line.Asset,
			Network: line.Network,
		})
		if err != nil {
			// the next pass finds it by its key where the funder made it, and asks again under the key where not
			float.refillCounter.Add(1, searchFloatRefillError)
			return result, err
		}
		if state.Status == SearchFloatWithdrawalFailed {
			float.refillCounter.Add(1, searchFloatRefillFailed)
			self.alarm(SearchSignerAlarmFloatRefill, "the funder refused or failed a refill's withdrawal; its window is not asked again")
			continue
		}
		float.refillCounter.Add(1, searchFloatRefillAsked)
		room -= amount
		result.Withdrawn += amount
		result.Withdrawals += 1
	}
	return result, nil
}

// The UTC day t falls in, its start.
func searchSignerDayStart(t time.Time) time.Time {
	year, month, day := t.UTC().Date()
	return time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
}

// What the day's check found, in the asset's units.
type SearchCheckDayResult struct {
	// The UTC day checked, its start.
	Day time.Time
	// Whether the check read the whole day: false where the pass ended first, the next pass reading on from there.
	Done bool
	// Base's settlements of the payer's authorizations whose minutes fell in the day: those certain to be the day's,
	// and those within the windows' reach of midnight whose nonces' rows a retention has deleted, which may be the
	// day's or a neighbor's.
	ChainCount     uint64
	ChainValue     uint64
	AmbiguousCount uint64
	AmbiguousValue uint64
	// The payer's transfers in the day's blocks that settle no authorization, which compute_search_watch stops on.
	ForeignCount uint64
	// search_signer_day's settled count and value for the day.
	SettledCount uint64
	SettledValue uint64
	// Whether they do not balance, which pages: the day's settled below Base's certain settlements, or above them with
	// every ambiguous one besides.
	Unbalanced bool
}

// A check in flight.
type searchSignerDayCheck struct {
	day time.Time
	// the first block of the day's reach, of its middle, of its late edge, and the first past its reach; nil until
	// found
	bounds []uint64
	// the next block to read
	next   uint64
	result *SearchCheckDayResult
}

// The check of day in flight, or a new one where another day's stands.
func (self *searchSignerFloat) dayCheck(day time.Time) *searchSignerDayCheck {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.check == nil || !self.check.day.Equal(day) {
		self.check = &searchSignerDayCheck{day: day, result: &SearchCheckDayResult{Day: day}}
	}
	return self.check
}

// The first block in [low, high] whose time passes, where passes holds from some block on; high + 1 where none does.
func (self *SearchSigner) firstBlockAt(ctx context.Context, low uint64, high uint64, passes func(timeS int64) bool) (uint64, error) {
	end := high + 1
	for steps := 0; low < end; steps += 1 {
		if self.settings.CheckDayBisectMaxCount <= steps {
			return 0, fmt.Errorf("%w: the day's bounds took past %d reads", ErrSearchBaseRpc, self.settings.CheckDayBisectMaxCount)
		}
		middle := low + (end-low)/2
		block, err := self.base.AgreedBlock(ctx, middle)
		if err != nil {
			return 0, err
		}
		if passes(block.TimeS) {
			end = middle
		} else {
			low = middle + 1
		}
	}
	return end, nil
}

// The signer's half of §21.8's Reconciliation for the UTC day day falls in, once every authorization of the day is
// final: Base's settlements of the payer's authorizations whose minutes fell in the day, read from every source
// agreeing, against search_signer_day's settled count and value. A settlement's minute is its nonce's, where
// search_signer_nonce still holds the row; else its block's time decides, since FiatToken takes an authorization only
// strictly inside its window (the minute less WindowBefore to the minute plus WindowAfter), so a block whose every
// possible minute falls in the day is the day's. The blocks within the windows' reach of midnight whose rows the
// retention deleted (the day's first minutes, when the check runs at 04:00 of the next) are ambiguous: the day
// balances where its settled count and value lie between Base's certain settlements and those plus the ambiguous,
// and pages otherwise (urnetwork_compute_search_day_unbalanced, the search_signer_day_check alarm). A pass that ends
// first keeps its place for the next; ErrSearchCheckDayNotFinal where the finality cursor has not passed the day.
func (self *SearchSigner) CheckDay(ctx context.Context, day time.Time) (*SearchCheckDayResult, error) {
	float := self.float
	float.checkRunLock.Lock()
	defer float.checkRunLock.Unlock()
	dayStart := searchSignerDayStart(day)
	check := float.dayCheck(dayStart)
	if check.result.Done {
		copied := *check.result
		return &copied, nil
	}
	webSearch := self.settings.webSearch()
	dayEnd := dayStart.Add(searchSignerUtcDay)
	reachStart := dayStart.Add(-webSearch.WindowBefore)
	middleStart := dayStart.Add(webSearch.WindowAfter - webSearch.AuthorizationGrain)
	middleEnd := dayEnd.Add(-webSearch.WindowBefore)
	reachEnd := dayEnd.Add(webSearch.WindowAfter - webSearch.AuthorizationGrain)
	cursor, err := self.store.position(ctx, searchSignerCursorFinalized)
	if err != nil {
		return nil, err
	}
	if cursor == nil || cursor.blockTime.Before(reachEnd) {
		return nil, ErrSearchCheckDayNotFinal
	}
	result := check.result
	line := self.settleLine()
	if line != nil && check.bounds == nil {
		high := cursor.blockNumber
		reachFirst, err := self.firstBlockAt(ctx, 0, high, func(timeS int64) bool { return reachStart.Unix() < timeS })
		if err != nil {
			return nil, err
		}
		middleFirst, err := self.firstBlockAt(ctx, reachFirst, high, func(timeS int64) bool { return middleStart.Unix() <= timeS })
		if err != nil {
			return nil, err
		}
		lateFirst, err := self.firstBlockAt(ctx, middleFirst, high, func(timeS int64) bool { return middleEnd.Unix() < timeS })
		if err != nil {
			return nil, err
		}
		pastFirst, err := self.firstBlockAt(ctx, lateFirst, high, func(timeS int64) bool { return reachEnd.Unix() <= timeS })
		if err != nil {
			return nil, err
		}
		check.bounds = []uint64{reachFirst, middleFirst, lateFirst, pastFirst}
		check.next = reachFirst
	}
	for line != nil && check.next < check.bounds[3] {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		to := min(check.bounds[3]-1, check.next+uint64(self.settings.CheckDayLogsBlockRangeMaxCount)-1)
		filter := self.payerFilter(line.Asset)
		filter.FromBlock, filter.ToBlock = check.next, to
		logs, err := self.base.AgreedLogs(ctx, filter)
		if err != nil {
			return nil, err
		}
		// a range counts whole or not at all, so one read again after a failure counts once
		counted := *result
		if err := self.checkDayLogs(ctx, check, logs, &counted); err != nil {
			return nil, err
		}
		*result = counted
		check.next = to + 1
	}
	totals, err := self.store.day(ctx, dayStart)
	if err != nil {
		return nil, err
	}
	result.SettledCount, result.SettledValue = totals.settledCount, totals.settledValue
	result.Unbalanced = totals.settledCount < result.ChainCount || totals.settledValue < result.ChainValue ||
		searchFloatAdd(result.ChainCount, result.AmbiguousCount) < totals.settledCount ||
		searchFloatAdd(result.ChainValue, result.AmbiguousValue) < totals.settledValue
	result.Done = true
	if result.Unbalanced {
		float.dayUnbalanced.Set(1)
		self.alarm(SearchSignerAlarmDayCheck, fmt.Sprintf("the payer's settlements on Base for %s are %d (%d units, %d more uncertain) and the day's settled totals %d (%d units)",
			searchSignerDayText(dayStart), result.ChainCount, result.ChainValue, result.AmbiguousCount, result.SettledCount, result.SettledValue))
	} else {
		float.dayUnbalanced.Set(0)
	}
	func() {
		float.stateLock.Lock()
		defer float.stateLock.Unlock()
		float.checkedDay = dayStart
	}()
	copied := *result
	return &copied, nil
}

// Counts one range's logs of check's day into result: each settlement of the payer's (an AuthorizationUsed and the
// Transfer after it in one transaction) by its block's band and, near midnight, by its nonce's row.
func (self *SearchSigner) checkDayLogs(ctx context.Context, check *searchSignerDayCheck, logs []*SearchBaseLog, result *SearchCheckDayResult) error {
	transactions, err := searchSignerPayerTransactions(logs, self.payerAddress)
	if err != nil {
		return err
	}
	blocks := map[[32]byte]uint64{}
	for _, log := range logs {
		blocks[log.TransactionHash] = log.BlockNumber
	}
	for _, transaction := range transactions {
		block := blocks[transaction.hash]
		// FiatToken emits AuthorizationUsed before the Transfer it authorizes, so the two lists pair in order
		paired := min(len(transaction.nonces), len(transaction.transfers))
		result.ForeignCount += uint64(len(transaction.transfers) - paired)
		for i := 0; i < paired; i += 1 {
			transfer := transaction.transfers[i]
			if !transfer.value.IsUint64() {
				// no authorization the signer issues is this large: a difference the day must show
				result.ChainCount = searchFloatAdd(result.ChainCount, 1)
				result.ChainValue = math.MaxUint64
				continue
			}
			value := transfer.value.Uint64()
			ours := check.bounds[1] <= block && block < check.bounds[2]
			ambiguous := false
			if !ours {
				row, err := self.store.nonce(ctx, transaction.nonces[i])
				if err != nil {
					return err
				}
				if row != nil {
					ours = searchSignerDayStart(row.minute).Equal(check.day)
				} else {
					ambiguous = true
				}
			}
			switch {
			case ours:
				result.ChainCount = searchFloatAdd(result.ChainCount, 1)
				result.ChainValue = searchFloatAdd(result.ChainValue, value)
			case ambiguous:
				result.AmbiguousCount = searchFloatAdd(result.AmbiguousCount, 1)
				result.AmbiguousValue = searchFloatAdd(result.AmbiguousValue, value)
			}
		}
	}
	return nil
}

// Runs the day's check where it is due: once a day from CheckDayTimeOfDay, for the day before, until it finishes. A
// day the cursor has not passed waits for a later pass.
func (self *SearchSigner) checkDayDue(ctx context.Context) error {
	now := self.clock.Now()
	due := searchSignerDayStart(now.Add(-self.settings.CheckDayTimeOfDay)).Add(-searchSignerUtcDay)
	checked := func() bool {
		self.float.stateLock.Lock()
		defer self.float.stateLock.Unlock()
		return self.float.checkedDay.Equal(due)
	}()
	if checked {
		return nil
	}
	_, err := self.CheckDay(ctx, due)
	if errors.Is(err, ErrSearchCheckDayNotFinal) {
		return nil
	}
	return err
}

// compute_search_float's pass, registered in the engine's runner: the refill, then the day's check where it is due,
// each run whatever the other answered, the refill's error first.
func init() {
	registerSearchSignerJob(SearchSignerJobFloat, func(ctx context.Context, signer *SearchSigner) error {
		_, refillErr := signer.Refill(ctx)
		checkErr := signer.checkDayDue(ctx)
		if refillErr != nil {
			return refillErr
		}
		return checkErr
	})
}

// See searchSignerStore: the authorizations whose minutes fall in [from, to), read by their windows' ends through
// search_signer_nonce_window, each window ending after its minute and within reach of it.
func (self *pgSearchSignerStore) minuteTotals(ctx context.Context, from time.Time, to time.Time, reach time.Duration) (*searchSignerMinuteTotals, error) {
	var settled, open, openCount int64
	err := self.db.Db(ctx, func(conn operator.DbConn) error {
		_, err := searchSignerQueryInts(ctx, conn, `
			SELECT
				COALESCE(SUM(value) FILTER (WHERE outcome IN ($4, $5)), 0)::bigint,
				COALESCE(SUM(value) FILTER (WHERE outcome = $6), 0)::bigint,
				COUNT(*) FILTER (WHERE outcome = $6)
			FROM search_signer_nonce
			WHERE valid_before > $1 AND valid_before <= $3 AND minute_time >= $1 AND minute_time < $2
		`, []any{from.UTC(), to.UTC(), to.Add(reach).UTC(), int16(searchSignerOutcomeSettled), int16(searchSignerOutcomeOutOfBand),
			int16(searchSignerOutcomeOpen)}, &settled, &open, &openCount)
		return err
	})
	if err != nil {
		return nil, err
	}
	totals := &searchSignerMinuteTotals{openCount: openCount}
	if totals.settledValue, err = searchSignerUint64(settled); err != nil {
		return nil, err
	}
	if totals.openValue, err = searchSignerUint64(open); err != nil {
		return nil, err
	}
	return totals, nil
}
