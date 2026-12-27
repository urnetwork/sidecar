package searchsigner

// MG-S1 in memory, standing in for the signer's own database in the sidecar repository's tests, which reach no
// PostgreSQL (pgx stays out of this module, DESIGN §4.5): each call does what pgSearchSignerStore's statements do, one
// lock standing for each transaction and the issue's advisory lock. A stand-in is only as true as its author made it,
// so the review phase runs pgSearchSignerStore on the private test stack (T3) beside it.

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// One test's MG-S1. Safe for concurrent use.
type memorySearchSignerStore struct {
	operator   int64
	stateLock  sync.Mutex
	nonces     map[string]*searchSignerNonce
	days       map[string]*searchSignerDayTotals
	engineDays map[string]uint64
	// what the payer held at the last refill pass
	floatBalance     uint64
	cursors          map[string]*searchSignerPosition
	facilitatorTimes map[sidecar.WebSearchAddress]time.Time
	// the screen's lists by name (SRCH-M13-05)
	screens map[string]*searchSignerScreenList
	// a fault every call answers while set
	failing error
	// one call by its name that fails while the others answer
	failingCall string
	// calls by name, for a test that holds a store to how often it is asked
	calls map[string]int
}

func newMemorySearchSignerStore() *memorySearchSignerStore {
	return &memorySearchSignerStore{
		nonces:           map[string]*searchSignerNonce{},
		days:             map[string]*searchSignerDayTotals{},
		engineDays:       map[string]uint64{},
		cursors:          map[string]*searchSignerPosition{},
		facilitatorTimes: map[sidecar.WebSearchAddress]time.Time{},
		screens:          map[string]*searchSignerScreenList{},
		calls:            map[string]int{},
	}
}

// Notes a call, answering the fault that stands.
func (self *memorySearchSignerStore) callWithLock(name string) error {
	self.calls[name] += 1
	if name == self.failingCall {
		return errors.New("the store refused " + name)
	}
	return self.failing
}

func copySearchSignerNonce(row *searchSignerNonce) *searchSignerNonce {
	copied := *row
	copied.nonce = bytes.Clone(row.nonce)
	return &copied
}

func (self *memorySearchSignerStore) nonce(ctx context.Context, nonce []byte) (*searchSignerNonce, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.callWithLock("nonce"); err != nil {
		return nil, err
	}
	row, ok := self.nonces[hex.EncodeToString(nonce)]
	if !ok {
		return nil, nil
	}
	return copySearchSignerNonce(row), nil
}

func (self *memorySearchSignerStore) dayWithLock(day time.Time) *searchSignerDayTotals {
	key := searchSignerDayText(day)
	totals, ok := self.days[key]
	if !ok {
		totals = &searchSignerDayTotals{}
		self.days[key] = totals
	}
	return totals
}

func (self *memorySearchSignerStore) openValueWithLock() uint64 {
	open := uint64(0)
	for _, row := range self.nonces {
		if row.outcome == searchSignerOutcomeOpen {
			open += row.value
		}
	}
	return open
}

func (self *memorySearchSignerStore) issue(ctx context.Context, issue *searchSignerIssue, caps *searchSignerCaps) (*searchSignerIssueAnswer, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.callWithLock("issue"); err != nil {
		return nil, err
	}
	if len(issue.nonce) != 32 || issue.value == 0 || issue.engine == "" || 32 < len(issue.engine) || !issue.validAfter.Before(issue.validBefore) {
		return nil, errors.New("memory store: a check refuses the row")
	}
	key := hex.EncodeToString(issue.nonce)
	if _, ok := self.nonces[key]; ok {
		return &searchSignerIssueAnswer{refusal: searchSignerIssueAlready}, nil
	}
	totals := self.days[searchSignerDayText(issue.minute)]
	if totals == nil {
		totals = &searchSignerDayTotals{}
	}
	if caps.dayMaxCount < int64(totals.issuedCount)+1 || caps.dayMaxValue < totals.issuedValue+issue.value {
		return &searchSignerIssueAnswer{refusal: searchSignerIssueDayCap}, nil
	}
	engineDay := searchSignerDayText(issue.minute) + " " + issue.engine
	if caps.engineDayMaxValue < self.engineDays[engineDay]+issue.value {
		return &searchSignerIssueAnswer{refusal: searchSignerIssueEngineDayCap}, nil
	}
	open := self.openValueWithLock()
	if caps.maxUnsettledValue < open+issue.value {
		return &searchSignerIssueAnswer{refusal: searchSignerIssueUnsettledCap, unsettledValue: open}, nil
	}
	self.nonces[key] = &searchSignerNonce{
		nonce:       bytes.Clone(issue.nonce),
		value:       issue.value,
		engine:      issue.engine,
		payeeNamed:  issue.payeeNamed,
		minute:      issue.minute.UTC(),
		validAfter:  issue.validAfter.UTC(),
		validBefore: issue.validBefore.UTC(),
	}
	day := self.dayWithLock(issue.minute)
	day.issuedCount += 1
	day.issuedValue += issue.value
	self.engineDays[engineDay] += issue.value
	return &searchSignerIssueAnswer{unsettledValue: open + issue.value}, nil
}

func (self *memorySearchSignerStore) unsettledValue(ctx context.Context) (uint64, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.callWithLock("unsettledValue"); err != nil {
		return 0, err
	}
	return self.openValueWithLock(), nil
}

func (self *memorySearchSignerStore) day(ctx context.Context, day time.Time) (*searchSignerDayTotals, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.callWithLock("day"); err != nil {
		return nil, err
	}
	totals, ok := self.days[searchSignerDayText(day)]
	if !ok {
		return &searchSignerDayTotals{}, nil
	}
	copied := *totals
	return &copied, nil
}

func (self *memorySearchSignerStore) position(ctx context.Context, name string) (*searchSignerPosition, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.callWithLock("position"); err != nil {
		return nil, err
	}
	position, ok := self.cursors[name]
	if !ok {
		return nil, nil
	}
	copied := *position
	return &copied, nil
}

func (self *memorySearchSignerStore) applyBlock(ctx context.Context, block *searchSignerBlockApply) (*searchSignerBlockApplied, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.callWithLock("applyBlock"); err != nil {
		return nil, err
	}
	cursor, stands := self.cursors[searchSignerCursorFinalized]
	if block.first {
		if stands {
			return &searchSignerBlockApplied{}, nil
		}
	} else if !stands || cursor.blockNumber+1 != block.number || cursor.blockHash != block.parentHash {
		return &searchSignerBlockApplied{}, nil
	}
	applied := &searchSignerBlockApplied{moved: true}
	for _, used := range block.used {
		row, ok := self.nonces[hex.EncodeToString(used.nonce)]
		if !ok || row.outcome != searchSignerOutcomeOpen {
			continue
		}
		row.outcome, row.finalBlock = used.outcome, block.number
		applied.used(row.engine, used.outcome)
	}
	for _, row := range self.nonces {
		if row.outcome == searchSignerOutcomeOpen && !block.time.Before(row.validBefore) {
			row.outcome, row.finalBlock = searchSignerOutcomeLapsed, block.number
			applied.lapsed(row.engine)
		}
	}
	self.cursors[searchSignerCursorFinalized] = &searchSignerPosition{blockNumber: block.number, blockHash: block.hash, blockTime: block.time.UTC()}
	return applied, nil
}

func (self *memorySearchSignerStore) recordStop(ctx context.Context, stop *searchSignerPosition, now time.Time) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.callWithLock("recordStop"); err != nil {
		return err
	}
	if stood, ok := self.cursors[searchSignerCursorStop]; !ok || stood.blockNumber < stop.blockNumber {
		copied := *stop
		self.cursors[searchSignerCursorStop] = &copied
	}
	return nil
}

func (self *memorySearchSignerStore) clearStop(ctx context.Context) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.callWithLock("clearStop"); err != nil {
		return err
	}
	delete(self.cursors, searchSignerCursorStop)
	return nil
}

func (self *memorySearchSignerStore) recordFloat(ctx context.Context, payer sidecar.WebSearchAddress, balance uint64, now time.Time) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.callWithLock("recordFloat"); err != nil {
		return err
	}
	self.floatBalance = balance
	return nil
}

func (self *memorySearchSignerStore) facilitators(ctx context.Context) ([]sidecar.WebSearchAddress, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.callWithLock("facilitators"); err != nil {
		return nil, err
	}
	addresses := []sidecar.WebSearchAddress{}
	for address := range self.facilitatorTimes {
		addresses = append(addresses, address)
	}
	sort.Slice(addresses, func(i int, j int) bool { return bytes.Compare(addresses[i][:], addresses[j][:]) < 0 })
	return addresses, nil
}

func (self *memorySearchSignerStore) addFacilitator(ctx context.Context, address sidecar.WebSearchAddress, now time.Time) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.callWithLock("addFacilitator"); err != nil {
		return err
	}
	if _, ok := self.facilitatorTimes[address]; !ok {
		self.facilitatorTimes[address] = now
	}
	return nil
}

func (self *memorySearchSignerStore) unanswered(ctx context.Context, limit int) ([]*searchSignerNonce, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.callWithLock("unanswered"); err != nil {
		return nil, err
	}
	rows := []*searchSignerNonce{}
	for _, row := range self.nonces {
		if row.outcome != searchSignerOutcomeOpen && row.answer == searchSignerAnswerNone {
			rows = append(rows, copySearchSignerNonce(row))
		}
	}
	slices.SortFunc(rows, func(a *searchSignerNonce, b *searchSignerNonce) int {
		if a.finalBlock != b.finalBlock {
			if a.finalBlock < b.finalBlock {
				return -1
			}
			return 1
		}
		return bytes.Compare(a.nonce, b.nonce)
	})
	if limit < len(rows) {
		rows = rows[:limit]
	}
	return rows, nil
}

func (self *memorySearchSignerStore) answer(ctx context.Context, nonce []byte, choose searchSignerAnswerChoice) (*searchSignerAnswered, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.callWithLock("answer"); err != nil {
		return nil, err
	}
	row, ok := self.nonces[hex.EncodeToString(nonce)]
	if !ok {
		return &searchSignerAnswered{}, nil
	}
	if row.outcome == searchSignerOutcomeOpen || row.answer != searchSignerAnswerNone {
		return &searchSignerAnswered{answer: row.answer, outcome: row.outcome, value: row.value, minute: row.minute}, nil
	}
	answer := choose(row.outcome)
	row.answer = answer
	attributed, unattributed := answer.dayCounts(row.outcome)
	if attributed || unattributed {
		day := self.dayWithLock(row.minute)
		day.settledCount += 1
		day.settledValue += row.value
		if attributed {
			day.attributedCount += 1
			day.attributedValue += row.value
		} else {
			day.unattributedCount += 1
			day.unattributedValue += row.value
		}
	}
	return &searchSignerAnswered{applied: true, answer: answer, outcome: row.outcome, value: row.value, minute: row.minute}, nil
}

func (self *memorySearchSignerStore) prune(ctx context.Context, nonceBefore time.Time, dayBefore time.Time, limit int) (int64, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.callWithLock("prune"); err != nil {
		return 0, err
	}
	deleted := int64(0)
	keys := []string{}
	for key, row := range self.nonces {
		if row.validBefore.Before(nonceBefore) && row.outcome != searchSignerOutcomeOpen && row.answer != searchSignerAnswerNone {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for i, key := range keys {
		if limit <= i {
			break
		}
		delete(self.nonces, key)
		deleted += 1
	}
	dayCutoff := searchSignerDayText(dayBefore)
	days := []string{}
	for day := range self.days {
		if day < dayCutoff {
			days = append(days, day)
		}
	}
	sort.Strings(days)
	for i, day := range days {
		if limit <= i {
			break
		}
		delete(self.days, day)
		deleted += 1
	}
	return deleted, nil
}

func (self *memorySearchSignerStore) screenLists(ctx context.Context) ([]*searchSignerScreenList, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.callWithLock("screenLists"); err != nil {
		return nil, err
	}
	sources := []string{}
	for source := range self.screens {
		sources = append(sources, source)
	}
	sort.Strings(sources)
	lists := []*searchSignerScreenList{}
	for _, source := range sources {
		list := self.screens[source]
		addresses := slices.Clone(list.addresses)
		slices.SortFunc(addresses, compareSearchScreenAddress)
		lists = append(lists, &searchSignerScreenList{source: source, fetchTime: list.fetchTime, addresses: addresses})
	}
	return lists, nil
}

func (self *memorySearchSignerStore) replaceScreen(ctx context.Context, source string, addresses []sidecar.WebSearchAddress, fetchTime time.Time) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.callWithLock("replaceScreen"); err != nil {
		return err
	}
	unique := slices.Clone(addresses)
	slices.SortFunc(unique, compareSearchScreenAddress)
	self.screens[source] = &searchSignerScreenList{source: source, fetchTime: fetchTime.UTC(), addresses: slices.Compact(unique)}
	return nil
}

func (self *memorySearchSignerStore) keepScreenSources(ctx context.Context, sources []string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.callWithLock("keepScreenSources"); err != nil {
		return err
	}
	for source := range self.screens {
		if !slices.Contains(sources, source) {
			delete(self.screens, source)
		}
	}
	return nil
}

func (self *memorySearchSignerStore) minuteTotals(ctx context.Context, from time.Time, to time.Time, reach time.Duration) (*searchSignerMinuteTotals, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.callWithLock("minuteTotals"); err != nil {
		return nil, err
	}
	totals := &searchSignerMinuteTotals{}
	for _, row := range self.nonces {
		// the statement's bounds: the window's end after from and within reach of to, the minute in [from, to)
		if !row.validBefore.After(from) || row.validBefore.After(to.Add(reach)) || row.minute.Before(from) || !row.minute.Before(to) {
			continue
		}
		switch row.outcome {
		case searchSignerOutcomeSettled, searchSignerOutcomeOutOfBand:
			totals.settledValue += row.value
		case searchSignerOutcomeOpen:
			totals.openValue += row.value
			totals.openCount += 1
		}
	}
	return totals, nil
}

// The rows a list holds as the screen's table keeps them, false where it holds none (SRCH-M13-05).
func (self *memorySearchSignerStore) screenRows(source string) ([]sidecar.WebSearchAddress, time.Time, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	list, ok := self.screens[source]
	if !ok {
		return nil, time.Time{}, false
	}
	return slices.Clone(list.addresses), list.fetchTime, true
}

// The same ordering as the shared signer database, with fault injection at the durable boundary.
func (self *memorySearchSignerStore) operatorRevision(ctx context.Context, revision *int64) (int64, bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.callWithLock("operatorRevision"); err != nil {
		return 0, false, err
	}
	if revision != nil && self.operator < *revision {
		self.operator = *revision
	}
	return self.operator, self.cursors[searchSignerCursorStop] != nil, nil
}
