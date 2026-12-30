//go:build !ios_extension && !sidecar_http

// BudgetLedger (DESIGN-COMPUTE §16.4; D-CACL-6, IC-6, IC-11; CACL-M12-05): the daemon's own tallies of the budgets it can
// see, its agents', its grants' and its runs' and its own calls', by budget and UTC day, UTC month or run, from each
// call's hold and settlement, kept in the sidecar's store so a restart resets nothing.
//
//	check    a budget's room, its cap less what settled and what is held in its current period, below the call's
//	         worst case refuses before the broker is asked: ErrBudgetExceeded, naming the budget and its period, for
//	         the router's insufficient_quota reason budget and §7.4's offer of kind 21
//	hold     the check, then the worst case held in each budget the device counts, under the call's id, atomically
//	settle   the charge the broker answered settled in each budget the hold counted, in the period it was held in, the
//	         hold dropped; a call that failed releases its hold
//	charge   what a model call was charged, counted as it ends in each budget it spends, in the period it began in
//	window   a UTC day (d:YYYYMMDD), a UTC month (m:YYYYMM) or a run (r:<run id>), at the ledger clock's time
//
// A member's budget across devices and the network's are the broker's alone: the ledger counts none (ComputeBudget's
// DeviceCounts). The check is advisory and never skips the broker, which enforces every budget (IC-6). A search and a
// reviewer's call hold and settle their own worst case. Any other model call holds nothing here, the broker's holds
// alone standing for the calls in flight (§9.7), and counts its charge, whole, where it ran past the budget too (§44.4):
// so the check sees what this device was charged and no more. A run's budget is the device's alone, and the Harness
// holds and settles each of its priced calls against the run's tally and its capped ancestors' (harness_run_budget.go).
//
// The ledger is one document in the sidecar's network store (state_document.go): its file, and beside it, in a store with
// a log, the holds and settlements since, so each appends the rows it changes and not the whole (DESIGN-COMPUTE §53.2).
// Its tallies are pruned past BudgetSettings.LedgerRetention. A hold older than that is a call's whose daemon ended
// before it settled: it is settled at its worst case, as a charge no one learned, so holds left by crashes never fill the
// ledger and refuse every priced call for good. A hold or settlement counts in memory from its append on,
// for the next check to see, and its caller hears of it once it is durable, by a sync that others' share; one a failed
// sync took back is read out of memory again. The private formats past the first (budget_ledger_run_reservation.go)
// write their one file whole.
//
// In a browser the file is in the person's own database, which only the tab that holds their Web Lock opens (DESIGN
// §18.8), and a write there answers once it is on the disk: so every tab spends from this one ledger, and a hold taken
// before a payment is still counted after the tab was killed.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

// The ledger's file in its store.
const budgetLedgerFileName = "ledger.json"

// The ledger file's version.
const budgetLedgerVersion = 1

// The budgets component's name, and its store's.
const budgetComponentName = "budgets"

var (
	// The ledger holds as many holds or tallies as its settings allow.
	ErrBudgetLedgerFull = errors.New("compute budget ledger full")
	// A hold under the call's id stands already.
	ErrBudgetHoldExists = errors.New("compute budget hold exists")
	// The ledger's file does not read.
	ErrBudgetLedgerUnreadable = errors.New("compute budget ledger unreadable")
)

// A refusal naming the budget and its period, never an amount another subject holds.
type ComputeBudgetExceededError struct {
	Budget string
	Period ComputeBudgetPeriod
	// What is left of it, which is below the call's worst case.
	RoomNanoUsd uint64
}

// The budget, its period and its room.
func (self *ComputeBudgetExceededError) Error() string {
	return fmt.Sprintf("%s: the %s budget for the %s has %s left", ErrBudgetExceeded, self.Budget, self.Period, computeBudgetMoneyText(self.RoomNanoUsd))
}

// ErrBudgetExceeded.
func (self *ComputeBudgetExceededError) Unwrap() error {
	return ErrBudgetExceeded
}

// One budget's tally in one window.
type budgetLedgerTally struct {
	Budget         string `json:"budget"`
	Window         string `json:"window"`
	HeldNanoUsd    uint64 `json:"held_nano_usd"`
	SettledNanoUsd uint64 `json:"settled_nano_usd"`
	// When the window ends, ms since the epoch, which pruning reads; 0 for a run's, kept until its run's budget is
	// gone from every hold for LedgerRetention.
	EndsMs int64 `json:"ends_ms"`
	// The newest change, ms since the epoch.
	ChangedMs int64 `json:"changed_ms"`
}

// One call's hold: the tallies it counts in, and the amount held in each.
type budgetLedgerHold struct {
	Call          string   `json:"call"`
	Tallies       []string `json:"tallies"`
	AmountNanoUsd uint64   `json:"amount_nano_usd"`
	HeldMs        int64    `json:"held_ms"`
}

// The ledger's file.
type budgetLedgerState struct {
	Version int                  `json:"version"`
	Tallies []*budgetLedgerTally `json:"tallies"`
	Holds   []*budgetLedgerHold  `json:"holds"`

	runBudget *budgetLedgerRunState
}

// What one hold or settlement changes: rows set, and rows taken out by their keys.
type budgetLedgerChange struct {
	Tallies        []*budgetLedgerTally `json:"tallies,omitempty"`
	RemovedTallies []string             `json:"removed_tallies,omitempty"`
	Holds          []*budgetLedgerHold  `json:"holds,omitempty"`
	RemovedHolds   []string             `json:"removed_holds,omitempty"`
}

// What takes the ledger from held to state.
func budgetLedgerChangeOf(held *budgetLedgerState, state *budgetLedgerState) *budgetLedgerChange {
	change := &budgetLedgerChange{}
	keyTallies := map[string]*budgetLedgerTally{}
	for _, tally := range held.Tallies {
		keyTallies[budgetLedgerTallyKey(tally.Budget, tally.Window)] = tally
	}
	for _, tally := range state.Tallies {
		key := budgetLedgerTallyKey(tally.Budget, tally.Window)
		if before := keyTallies[key]; before == nil || *before != *tally {
			change.Tallies = append(change.Tallies, tally)
		}
		delete(keyTallies, key)
	}
	change.RemovedTallies = slices.Sorted(maps.Keys(keyTallies))
	calls := map[string]bool{}
	for _, hold := range held.Holds {
		calls[hold.Call] = true
	}
	for _, hold := range state.Holds {
		if !calls[hold.Call] {
			// a hold never changes
			change.Holds = append(change.Holds, hold)
		}
		delete(calls, hold.Call)
	}
	change.RemovedHolds = slices.Sorted(maps.Keys(calls))
	return change
}

// Makes a change, its rows in the order they were first set.
func (self *budgetLedgerState) apply(change *budgetLedgerChange) {
	for _, tally := range change.Tallies {
		if held := self.tally(budgetLedgerTallyKey(tally.Budget, tally.Window)); held != nil {
			*held = *tally
		} else {
			self.Tallies = append(self.Tallies, tally)
		}
	}
	self.Tallies = slices.DeleteFunc(self.Tallies, func(tally *budgetLedgerTally) bool {
		return slices.Contains(change.RemovedTallies, budgetLedgerTallyKey(tally.Budget, tally.Window))
	})
	self.Holds = append(self.Holds, change.Holds...)
	self.Holds = slices.DeleteFunc(self.Holds, func(hold *budgetLedgerHold) bool {
		return slices.Contains(change.RemovedHolds, hold.Call)
	})
}

// A tally's key: its budget's and its window.
func budgetLedgerTallyKey(budget string, window string) string {
	return budget + "@" + window
}

// What a ledger is built on.
type BudgetLedgerArgs struct {
	// The sidecar's network store's directory for budgets.
	Store    SidecarStore
	Settings *BudgetSettings
	Clock    Clock
}

// The daemon's tallies. See the file header.
type BudgetLedger struct {
	store    SidecarStore
	settings *BudgetSettings
	clock    Clock

	stateLock sync.Mutex
	state     *budgetLedgerState
	// The ledger's files, nil for the private formats, and SidecarStoreEpoch as they were read: once it moves, some of
	// state may be taken back.
	document *storeDocument
	epoch    uint64
	// The newest append, nil before the first.
	lastAppend *SidecarStoreCommit
	// Set only by the private owner of a V2 ledger. The floor comes from outside the ledger file.
	runBudgetOwner       *budgetLedgerRunOwner
	runBudgetNeedsCommit bool
	// Set on an explicit private handoff. Every old alias shares this lock and fence.
	runBudgetRetired bool
}

// The ledger its store holds, empty where it holds none; ErrBudgetLedgerUnreadable for a file that does not read,
// which a caller refuses on rather than start from nothing, so no restart resets a tally.
func NewBudgetLedger(args *BudgetLedgerArgs) (*BudgetLedger, error) {
	ledger, err := newBudgetLedgerForStore(args)
	if err != nil {
		return nil, err
	}
	if err := ledger.loadWithLock(); err != nil {
		return nil, err
	}
	return ledger, nil
}

// Sets up the common sealed file owner before choosing the format it may read.
func newBudgetLedgerForStore(args *BudgetLedgerArgs) (*BudgetLedger, error) {
	if args == nil || args.Store == nil || args.Clock == nil {
		return nil, errors.New("budget ledger: no store or clock")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultBudgetSettings()
	}
	return &BudgetLedger{store: args.Store, settings: settings, clock: args.Clock}, nil
}

// Reads the ledger's files, an empty ledger where there is none. Under stateLock, or before anything has the ledger.
func (self *BudgetLedger) loadWithLock() error {
	epoch := SidecarStoreEpoch(self.store)
	entries, err := self.store.List(budgetLedgerFileName)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBudgetLedgerUnreadable, err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name)
	}
	state := &budgetLedgerState{Version: budgetLedgerVersion, Tallies: []*budgetLedgerTally{}, Holds: []*budgetLedgerHold{}}
	document, err := openStoreDocument(self.store, budgetLedgerFileName, names, int64(self.settings.LedgerMaxByteCount), func(content []byte, isChange bool) error {
		if !isChange {
			var err error
			state, err = decodeBudgetLedgerLegacy(content)
			return err
		}
		change := &budgetLedgerChange{}
		if err := json.Unmarshal(content, change); err != nil {
			return err
		}
		state.apply(change)
		return nil
	})
	if err != nil {
		if !errors.Is(err, ErrBudgetLedgerUnreadable) {
			err = fmt.Errorf("%w: %w", ErrBudgetLedgerUnreadable, err)
		}
		return err
	}
	self.state, self.document, self.epoch, self.lastAppend = state, document, epoch, nil
	return nil
}

// Reads the ledger's files again where a failed sync may have taken back what memory holds. Under stateLock.
func (self *BudgetLedger) refreshWithLock() error {
	if self.document == nil || self.epoch == SidecarStoreEpoch(self.store) {
		return nil
	}
	return self.loadWithLock()
}

// Decodes the legacy format with its existing rules.
func decodeBudgetLedgerLegacy(data []byte) (*budgetLedgerState, error) {
	state := &budgetLedgerState{}
	if err := json.Unmarshal(data, state); err != nil || state.Version != budgetLedgerVersion {
		return nil, fmt.Errorf("%w: the file is not version %d's", ErrBudgetLedgerUnreadable, budgetLedgerVersion)
	}
	if state.Tallies == nil {
		state.Tallies = []*budgetLedgerTally{}
	}
	if state.Holds == nil {
		state.Holds = []*budgetLedgerHold{}
	}
	return state, nil
}

// Reads the complete sealed file before any format-specific parsing.
func (self *BudgetLedger) readState() ([]byte, error) {
	return readBudgetLedgerState(self.store, self.settings)
}

// Reads the sealed budget file within the existing component bound. A ledger with changes beside it does not read here:
// the private formats take the first format's file only as the whole of it.
func readBudgetLedgerState(store SidecarStore, settings *BudgetSettings) ([]byte, error) {
	entries, err := store.List(budgetLedgerFileName + ".")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBudgetLedgerUnreadable, err)
	}
	if len(entries) != 0 {
		return nil, fmt.Errorf("%w: the file has changes beside it", ErrBudgetLedgerUnreadable)
	}
	reader, err := store.Open(budgetLedgerFileName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBudgetLedgerUnreadable, err)
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, int64(settings.LedgerMaxByteCount)+1))
	if err != nil || settings.LedgerMaxByteCount < len(data) {
		return nil, fmt.Errorf("%w: the file does not read whole within its bound", ErrBudgetLedgerUnreadable)
	}
	return data, nil
}

// Appends what state changes, or state whole where it is time for that, installs it, and answers the append to wait for
// once stateLock is let go. ErrSidecarStoreBatchStale where a failed sync has moved the epoch since batch began. isEnd
// says the change ends a hold, which no bound on the whole refuses: it goes as a change then. Under stateLock.
func (self *BudgetLedger) appendWithLock(batch *SidecarStoreBatch, state *budgetLedgerState, isEnd bool) (*SidecarStoreCommit, error) {
	change, err := json.Marshal(budgetLedgerChangeOf(self.state, state))
	if err != nil {
		return nil, err
	}
	document, err := self.document.put(batch, self.store, change, func() ([]byte, error) { return self.encodeWhole(state) })
	if isEnd && errors.Is(err, ErrBudgetLedgerFull) && SidecarStoreIsAtomic(self.store) {
		document, err = self.document.putChange(batch, self.store, change), nil
	}
	if err != nil {
		return nil, err
	}
	commit, err := batch.Append()
	if err != nil {
		return nil, err
	}
	self.state, self.document, self.lastAppend = state, document, commit
	keepStoreDocumentFold(self.store, document, self.fold)
	return commit, nil
}

// The first format's file.
func (self *BudgetLedger) encodeWhole(state *budgetLedgerState) ([]byte, error) {
	data, err := json.Marshal(state)
	if err != nil {
		return nil, err
	}
	if self.settings.LedgerMaxByteCount < len(data) {
		return nil, fmt.Errorf("%w: the file would pass its bound", ErrBudgetLedgerFull)
	}
	return data, nil
}

// Writes the ledger's file whole, as an older version reads it, where it has changes (state_document.go).
func (self *BudgetLedger) fold() error {
	return self.change(func(batch *SidecarStoreBatch) (*SidecarStoreCommit, error) {
		if !self.document.hasChanges() {
			return nil, nil
		}
		data, err := self.encodeWhole(self.state)
		if err != nil {
			return nil, err
		}
		document := self.document.putWhole(batch, self.store, data)
		commit, err := batch.Append()
		if err != nil {
			return nil, err
		}
		self.document = document
		return commit, nil
	})
}

// Runs edit under stateLock on the state as it stands, and waits for what it appended with the lock let go: again
// where a failed sync took back what it stood on. edit answers no append where it changed nothing.
func (self *BudgetLedger) change(edit func(batch *SidecarStoreBatch) (*SidecarStoreCommit, error)) error {
	return retryStaleSidecarStore(context.Background(), self.store, func() error {
		commit, err := func() (*SidecarStoreCommit, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if err := self.confirmRunBudgetState(); err != nil {
				return nil, err
			}
			batch := NewSidecarStoreBatch(self.store)
			if err := self.refreshWithLock(); err != nil {
				return nil, err
			}
			return edit(batch)
		}()
		if err != nil || commit == nil {
			return err
		}
		return commit.Wait()
	})
}

// Installs state, durable or on its way to it: whole at once in the private formats, else by appendWithLock. Under
// stateLock.
func (self *BudgetLedger) installWithLock(batch *SidecarStoreBatch, state *budgetLedgerState, isEnd bool) (*SidecarStoreCommit, error) {
	if self.runBudgetOwner != nil {
		return nil, self.save(state)
	}
	return self.appendWithLock(batch, state, isEnd)
}

// Writes a private format's state whole, then installs it. Under stateLock.
func (self *BudgetLedger) save(state *budgetLedgerState) error {
	if err := self.validateRunBudgetState(state); err != nil {
		return err
	}
	data, err := json.Marshal(budgetLedgerRunFile{budgetLedgerState: state, RunBudget: state.runBudget})
	if err != nil {
		return err
	}
	committing, err := writeBudgetLedgerState(self.store, self.settings, data)
	if err != nil {
		if committing {
			// Directory sync can fail after rename. No later write may replace that file from this snapshot.
			self.runBudgetNeedsCommit = true
		}
		return err
	}
	self.state = state
	self.runBudgetNeedsCommit = false
	return nil
}

// Replaces the one sealed file of a private format. The result reports whether a commit was attempted, including an
// uncertain rename followed by failed directory sync.
func writeBudgetLedgerState(store SidecarStore, settings *BudgetSettings, data []byte) (bool, error) {
	if settings.LedgerMaxByteCount < len(data) {
		return false, fmt.Errorf("%w: the file would pass its bound", ErrBudgetLedgerFull)
	}
	writer, err := store.Create(budgetLedgerFileName)
	if err != nil {
		return false, err
	}
	defer writer.Close()
	written, err := writer.Write(data)
	if err != nil {
		return false, err
	}
	if written != len(data) {
		return false, io.ErrShortWrite
	}
	return true, writer.Commit()
}

// A deep copy of the state, which a change edits before it saves. Under stateLock.
func (self *BudgetLedger) copyState() *budgetLedgerState {
	state := &budgetLedgerState{Version: self.state.Version, Tallies: []*budgetLedgerTally{}, Holds: []*budgetLedgerHold{}}
	if self.state.runBudget != nil {
		runBudget := *self.state.runBudget
		runBudget.Tallies = slices.Clone(runBudget.Tallies)
		// Receipt paths are immutable and copied on return to the caller.
		runBudget.Receipts = slices.Clone(runBudget.Receipts)
		state.runBudget = &runBudget
	}
	for _, tally := range self.state.Tallies {
		copied := *tally
		state.Tallies = append(state.Tallies, &copied)
	}
	for _, hold := range self.state.Holds {
		copied := *hold
		copied.Tallies = slices.Clone(hold.Tallies)
		state.Holds = append(state.Holds, &copied)
	}
	return state
}

// A budget's window at now, and when it ends in ms since the epoch, 0 for a run's.
func budgetLedgerWindow(budget *ComputeBudget, now time.Time) (string, int64) {
	now = now.UTC()
	switch budget.Period {
	case ComputeBudgetPeriodDay:
		start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		return "d:" + now.Format("20060102"), start.AddDate(0, 0, 1).UnixMilli()
	case ComputeBudgetPeriodMonth:
		start := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
		return "m:" + now.Format("200601"), start.AddDate(0, 1, 0).UnixMilli()
	}
	endsMs := int64(0)
	if !budget.Ends.IsZero() {
		endsMs = budget.Ends.UnixMilli()
	}
	return "r:" + hex.EncodeToString(budget.SubjectId.Bytes()), endsMs
}

// The tally keyed key in state, nil for none.
func (self *budgetLedgerState) tally(key string) *budgetLedgerTally {
	index := slices.IndexFunc(self.Tallies, func(tally *budgetLedgerTally) bool {
		return budgetLedgerTallyKey(tally.Budget, tally.Window) == key
	})
	if index < 0 {
		return nil
	}
	return self.Tallies[index]
}

// What is left of budget in its current window at now: its cap less what settled and what is held there.
func (self *budgetLedgerState) room(budget *ComputeBudget, now time.Time) uint64 {
	window, _ := budgetLedgerWindow(budget, now)
	tally := self.tally(budgetLedgerTallyKey(budget.Key(), window))
	if tally == nil {
		return budget.CapNanoUsd
	}
	used := tally.HeldNanoUsd + tally.SettledNanoUsd
	if used < tally.HeldNanoUsd || budget.CapNanoUsd <= used {
		return 0
	}
	return budget.CapNanoUsd - used
}

// The first budget the device counts whose room is below worstCase, as a ComputeBudgetExceededError; nil where every one
// has room.
func (self *budgetLedgerState) check(budgets []*ComputeBudget, worstCase uint64, now time.Time) error {
	for _, budget := range budgets {
		if !budget.DeviceCounts {
			continue
		}
		if room := self.room(budget, now); room < worstCase {
			return &ComputeBudgetExceededError{Budget: budget.Name, Period: budget.Period, RoomNanoUsd: room}
		}
	}
	return nil
}

// Nil where every budget the device counts has room for worstCase now, else ErrBudgetExceeded naming the budget and
// its period. Reads only.
func (self *BudgetLedger) Check(budgets []*ComputeBudget, worstCase uint64) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.runBudgetRetired || self.runBudgetNeedsCommit {
		return ErrBudgetLedgerUnreadable
	}
	if err := self.refreshWithLock(); err != nil {
		return err
	}
	return self.state.check(budgets, worstCase, self.clock.Now())
}

// What is left of budget now, its cap where the device does not count it.
func (self *BudgetLedger) Room(budget *ComputeBudget) uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.runBudgetRetired || self.runBudgetNeedsCommit || self.refreshWithLock() != nil {
		return 0
	}
	if !budget.DeviceCounts {
		return budget.CapNanoUsd
	}
	return self.state.room(budget, self.clock.Now())
}

// Checks, then holds worstCase in each budget the device counts under callId, durably, so a restart keeps it.
// ErrBudgetExceeded where one has no room, ErrBudgetHoldExists for a call held already, ErrBudgetLedgerFull past the
// settings' bounds; nothing is held then.
func (self *BudgetLedger) Hold(callId Id, budgets []*ComputeBudget, worstCase uint64) error {
	return self.change(func(batch *SidecarStoreBatch) (*SidecarStoreCommit, error) {
		return self.holdWithLock(batch, callId, budgets, worstCase)
	})
}

// Hold, up to its wait.
func (self *BudgetLedger) holdWithLock(batch *SidecarStoreBatch, callId Id, budgets []*ComputeBudget, worstCase uint64) (*SidecarStoreCommit, error) {
	now := self.clock.Now()
	if err := self.state.check(budgets, worstCase, now); err != nil {
		return nil, err
	}
	call := hex.EncodeToString(callId.Bytes())
	if slices.ContainsFunc(self.state.Holds, func(hold *budgetLedgerHold) bool { return hold.Call == call }) {
		return nil, ErrBudgetHoldExists
	}
	state := self.copyState()
	// first, or a ledger filled by holds no call will end would never take another
	self.prune(state, now)
	if self.settings.LedgerHoldMaxCount <= len(state.Holds) {
		return nil, fmt.Errorf("%w: %d holds open", ErrBudgetLedgerFull, len(state.Holds))
	}
	hold := &budgetLedgerHold{Call: call, Tallies: []string{}, AmountNanoUsd: worstCase, HeldMs: now.UnixMilli()}
	for _, budget := range budgets {
		if !budget.DeviceCounts {
			continue
		}
		key, tally, err := self.tallyFor(state, budget, now)
		if err != nil {
			return nil, err
		}
		tally.HeldNanoUsd += worstCase
		tally.ChangedMs = now.UnixMilli()
		hold.Tallies = append(hold.Tallies, key)
	}
	state.Holds = append(state.Holds, hold)
	return self.installWithLock(batch, state, false)
}

// The tally of budget's window at at in state, made where it has none yet, and its key.
func (self *BudgetLedger) tallyFor(state *budgetLedgerState, budget *ComputeBudget, at time.Time) (string, *budgetLedgerTally, error) {
	window, endsMs := budgetLedgerWindow(budget, at)
	key := budgetLedgerTallyKey(budget.Key(), window)
	tally := state.tally(key)
	if tally == nil {
		if self.settings.LedgerTallyMaxCount <= len(state.Tallies) {
			return "", nil, fmt.Errorf("%w: %d tallies kept", ErrBudgetLedgerFull, len(state.Tallies))
		}
		tally = &budgetLedgerTally{Budget: budget.Key(), Window: window, EndsMs: endsMs}
		state.Tallies = append(state.Tallies, tally)
	}
	return key, tally, nil
}

// Counts chargeNanoUsd, which the broker charged a call that held nothing here, in each day's and month's budget the
// device counts, in the period of at. It is counted whole though a budget has less room: it was spent.
func (self *BudgetLedger) Charge(budgets []*ComputeBudget, chargeNanoUsd uint64, at time.Time) error {
	return self.change(func(batch *SidecarStoreBatch) (*SidecarStoreCommit, error) {
		now := self.clock.Now()
		state := self.copyState()
		for _, budget := range budgets {
			if !budget.DeviceCounts || budget.Period == ComputeBudgetPeriodRun {
				continue
			}
			_, tally, err := self.tallyFor(state, budget, at)
			if err != nil {
				return nil, err
			}
			tally.SettledNanoUsd += chargeNanoUsd
			tally.ChangedMs = now.UnixMilli()
		}
		self.prune(state, now)
		return self.installWithLock(batch, state, false)
	})
}

// Settles callId's hold at chargeNanoUsd, the broker's charge, in each tally it counted in, the hold dropped; a charge
// past the hold is settled whole, since it was spent. A call with no hold here settles nothing and answers nil, as a
// settlement repeated after a restart does.
func (self *BudgetLedger) Settle(callId Id, chargeNanoUsd uint64) error {
	return self.end(callId, &chargeNanoUsd)
}

// Drops callId's hold with nothing settled: a call that failed before any charge.
func (self *BudgetLedger) Release(callId Id) error {
	return self.end(callId, nil)
}

// Ends callId's hold, settling charge where one is given.
func (self *BudgetLedger) end(callId Id, chargeNanoUsd *uint64) error {
	return self.change(func(batch *SidecarStoreBatch) (*SidecarStoreCommit, error) {
		return self.endWithLock(batch, callId, chargeNanoUsd)
	})
}

// end, up to its wait.
func (self *BudgetLedger) endWithLock(batch *SidecarStoreBatch, callId Id, chargeNanoUsd *uint64) (*SidecarStoreCommit, error) {
	call := hex.EncodeToString(callId.Bytes())
	index := slices.IndexFunc(self.state.Holds, func(hold *budgetLedgerHold) bool { return hold.Call == call })
	if index < 0 {
		// ended by an append that may still wait for its sync, or never held: the last append says when that is durable
		return self.lastAppend, nil
	}
	now := self.clock.Now()
	state := self.copyState()
	hold := state.Holds[index]
	for _, key := range hold.Tallies {
		tally := state.tally(key)
		if tally == nil {
			continue
		}
		tally.HeldNanoUsd -= min(tally.HeldNanoUsd, hold.AmountNanoUsd)
		if chargeNanoUsd != nil {
			tally.SettledNanoUsd += *chargeNanoUsd
		}
		tally.ChangedMs = now.UnixMilli()
	}
	state.Holds = slices.Delete(state.Holds, index, index+1)
	self.prune(state, now)
	return self.installWithLock(batch, state, true)
}

// The agents with a tally in a window open at now, by id: those that spent or hold something here in its day or month.
func (self *BudgetLedger) agents(now time.Time) ([]Id, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.runBudgetRetired || self.runBudgetNeedsCommit {
		return nil, ErrBudgetLedgerUnreadable
	}
	if err := self.refreshWithLock(); err != nil {
		return nil, err
	}
	agentIds := []Id{}
	for _, tally := range self.state.Tallies {
		parts := strings.Split(tally.Budget, ":")
		if len(parts) != 3 || parts[0] != ComputeBudgetNameAgent || tally.EndsMs <= now.UnixMilli() {
			continue
		}
		raw, err := hex.DecodeString(parts[1])
		if err != nil {
			return nil, ErrBudgetLedgerUnreadable
		}
		agentId, err := IdFromBytes(raw)
		if err != nil {
			return nil, ErrBudgetLedgerUnreadable
		}
		if !slices.Contains(agentIds, agentId) {
			agentIds = append(agentIds, agentId)
		}
	}
	slices.SortFunc(agentIds, func(a Id, b Id) int { return a.Cmp(b) })
	return agentIds, nil
}

// Settles holds older than LedgerRetention at their worst case, then drops tallies whose window ended that long before
// now and that no hold counts in; a run's when it last changed that long ago.
func (self *BudgetLedger) prune(state *budgetLedgerState, now time.Time) {
	cutoff := now.Add(-self.settings.LedgerRetention).UnixMilli()
	state.Holds = slices.DeleteFunc(state.Holds, func(hold *budgetLedgerHold) bool {
		if cutoff <= hold.HeldMs {
			return false
		}
		for _, key := range hold.Tallies {
			if tally := state.tally(key); tally != nil {
				tally.HeldNanoUsd -= min(tally.HeldNanoUsd, hold.AmountNanoUsd)
				tally.SettledNanoUsd += hold.AmountNanoUsd
				tally.ChangedMs = now.UnixMilli()
			}
		}
		return true
	})
	held := map[string]bool{}
	for _, hold := range state.Holds {
		for _, key := range hold.Tallies {
			held[key] = true
		}
	}
	state.Tallies = slices.DeleteFunc(state.Tallies, func(tally *budgetLedgerTally) bool {
		ended := tally.EndsMs
		if ended == 0 {
			ended = tally.ChangedMs
		}
		return !held[budgetLedgerTallyKey(tally.Budget, tally.Window)] && ended < cutoff
	})
}

// A gateway grant's or a Harness agent's budget for period, as asked, held to the default for its agent unless a kind-21
// raise in force lifts it (§8.6, IC-11): the default day's for a day or a run, the month's for a month.
func (self *BudgetLedger) ClampGrant(requestedNanoUsd uint64, period ComputeBudgetPeriod, raise *ComputeBudgetRaise) uint64 {
	return ComputeBudgetClampGrant(self.settings, requestedNanoUsd, period, raise, self.clock.Now())
}

// ClampGrant's rule, apart from a ledger.
func ComputeBudgetClampGrant(settings *BudgetSettings, requestedNanoUsd uint64, period ComputeBudgetPeriod, raise *ComputeBudgetRaise, now time.Time) uint64 {
	if settings == nil {
		settings = DefaultBudgetSettings()
	}
	capNanoUsd := settings.AgentDayNanoUsd
	if period == ComputeBudgetPeriodMonth {
		capNanoUsd = settings.AgentMonthNanoUsd
	}
	if raise != nil && raise.Period == period && now.Before(raise.NotAfter) && capNanoUsd < raise.CapNanoUsd {
		capNanoUsd = raise.CapNanoUsd
	}
	return min(requestedNanoUsd, capNanoUsd)
}

// The budgets component on a Sidecar: one ledger a network, built at its first use over the network's store.
type sidecarBudgets struct {
	sidecar *Sidecar

	stateLock sync.Mutex
	ledgers   map[Id]*BudgetLedger
	// the approved raises by network (budget_raises.go)
	raises map[Id]*sidecarBudgetRaises
}

// The ledger of networkId, built from its store at its first use.
func (self *sidecarBudgets) ledger(networkId Id) (*BudgetLedger, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ledger := self.ledgers[networkId]; ledger != nil {
		return ledger, nil
	}
	store, err := self.sidecar.instance.Store(&networkId).Directory(budgetComponentName, budgetComponentName)
	if err != nil {
		return nil, err
	}
	ledger, err := NewBudgetLedger(&BudgetLedgerArgs{Store: store, Settings: self.sidecar.settings.Budget, Clock: self.sidecar.clock})
	if err != nil {
		return nil, err
	}
	self.ledgers[networkId] = ledger
	return ledger, nil
}

// This sidecar's ledger in its current network.
func (self *Sidecar) BudgetLedger() (*BudgetLedger, error) {
	budgets, err := sidecarComputeComponent[sidecarBudgets](self, budgetComponentName)
	if err != nil {
		return nil, err
	}
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	return budgets.ledger(identity.NetworkId)
}

// What a call from this sidecar is, for its budgets at now: its identity, its admission's tags and member, the
// compute block's budgets that bind it, the raises its person approved, and the agent the call names.
// ErrComputePolicyUnread where the device has read no head, so no call passes a budget it has not read.
func (self *Sidecar) computeBudgetCall(agentId *Id, now time.Time) (*ComputeBudgetCall, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	follower := self.ConfigFollower()
	if follower == nil {
		return nil, ErrComputePolicyUnread
	}
	configState := follower.VerifiedState()
	engine := follower.AclEngine()
	if configState == nil || engine == nil {
		return nil, ErrComputePolicyUnread
	}
	aclState := engine.State()
	if aclState == nil {
		return nil, ErrComputePolicyUnread
	}
	call := &ComputeBudgetCall{SidecarId: identity.SidecarId, AgentId: agentId}
	if row := configState.SidecarRow(identity.SidecarId); row != nil {
		call.Tagged = 0 < len(row.GetTagIds())
		if memberId, err := IdFromBytes(row.GetMemberId()); err == nil && !call.Tagged {
			call.MemberId = memberId
		}
	}
	call.Policy = ComputePolicyBudgetsBinding(aclState, AclSidecarSubject(identity.SidecarId), now)
	if budgets, err := sidecarComputeComponent[sidecarBudgets](self, budgetComponentName); err == nil {
		call.Raises = budgets.raisesOf(identity)
	}
	return call, nil
}

// The device's budget check for INFER's router (InferBudgetGate): the budgets a call from this sidecar spends, defaults
// and the policy's, and its gateway grant's, checked against the ledger at the call's worst case. A call's run budget is
// its Harness's, which checks it against its own. Every refusal is insufficient_quota, reason budget.
type sidecarBudgetGate struct {
	sidecar *Sidecar
}

// See InferBudgetGate.
func (self *sidecarBudgetGate) Admit(ctx context.Context, call *InferCall) error {
	refuse := func(message string) error {
		return &InferError{Code: InferErrorInsufficientQuota, Model: call.Name, Reason: InferQuotaReasonBudget, Message: message}
	}
	if call.Entry != nil && call.Entry.Kind == InferCatalogKindLocal {
		// a local model's call touches no budget (CO-9)
		return nil
	}
	worstCase, priced := computeBudgetWorstCase(call.Entry)
	if !priced {
		return refuse("the model's worst case does not read, so no budget admits it")
	}
	now := self.sidecar.clock.Now()
	budgetCall, err := self.sidecar.computeBudgetCall(call.Request.agentForBilling(), now)
	if err != nil {
		return refuse(fmt.Sprintf("the device's budgets do not read: %s", err))
	}
	if budgetCall.Grant, err = self.sidecar.computeBudgetGrantOf(call.Request.Budget); err != nil {
		return refuse(fmt.Sprintf("the gateway grant's budget does not read: %s", err))
	}
	ledger, err := self.sidecar.BudgetLedger()
	if err != nil {
		return refuse(fmt.Sprintf("the device's budget ledger does not read: %s", err))
	}
	budgets := ComputeBudgetsFor(budgetCall, self.sidecar.settings.Budget, now)
	if invocation, ok := ctx.Value(reviewBudgetInvocationKey{}).(*reviewBudgetInvocation); ok {
		if err := invocation.verify(ctx, call, self.sidecar.currentIdentity(), ledger, budgets, false); err != nil {
			return refuse(err.Error())
		}
		call.recheckRemoteAdmission = &inferRemoteAdmission{check: func(ctx context.Context) *InferError {
			current, readErr := self.sidecar.reviewBudgetLimits(invocation.scope.billing)
			ledger, ledgerErr := self.sidecar.BudgetLedger()
			if readErr != nil || ledgerErr != nil || invocation.verify(ctx, call, self.sidecar.currentIdentity(), ledger, current, true) != nil {
				return &InferError{Code: InferErrorInsufficientQuota, Model: call.Name, Reason: InferQuotaReasonBudget, Message: ErrBudgetExceeded.Error()}
			}
			return nil
		}}
		return nil
	}
	if err := ledger.Check(budgets, worstCase); err != nil {
		return computeBudgetRefusal(call.Name, err)
	}
	return nil
}

// See inferBudgetCounter. A reviewer's call settles its own hold in the same tallies, and a local model's or a plan's
// spends no compute balance.
func (self *sidecarBudgetGate) charging(ctx context.Context, call *InferCall) func(chargeNanoUsd uint64) {
	if call == nil || call.Request == nil || !harnessRunBudgetBinds(call.Entry) {
		return nil
	}
	if _, ok := ctx.Value(reviewBudgetInvocationKey{}).(*reviewBudgetInvocation); ok {
		return nil
	}
	uncounted := func(err error) {
		self.sidecar.log.Warningf("[infer]a call's charge is not counted in the device's budgets, which the broker still holds: %v", err)
	}
	now := self.sidecar.clock.Now()
	budgetCall, err := self.sidecar.computeBudgetCall(call.Request.agentForBilling(), now)
	if err != nil {
		uncounted(err)
		return nil
	}
	if budgetCall.Grant, err = self.sidecar.computeBudgetGrantOf(call.Request.Budget); err != nil {
		// revoked since it was admitted: the call still counts in its agent's budgets and the device's
		uncounted(err)
	}
	budgets := ComputeBudgetsFor(budgetCall, self.sidecar.settings.Budget, now)
	return func(chargeNanoUsd uint64) {
		ledger, err := self.sidecar.BudgetLedger()
		if err == nil {
			err = ledger.Charge(budgets, chargeNanoUsd, now)
		}
		if err != nil {
			uncounted(err)
		}
	}
}

// The router's refusal of a call to model by err, a budget check's. It names the budget and the period that ran out,
// which raising the budget asks about (§7.4).
func computeBudgetRefusal(model string, err error) *InferError {
	refusal := &InferError{Code: InferErrorInsufficientQuota, Model: model, Reason: InferQuotaReasonBudget, Message: err.Error()}
	var exceeded *ComputeBudgetExceededError
	if errors.As(err, &exceeded) {
		refusal.Budget, refusal.Period, refusal.exceeded = exceeded.Budget, exceeded.Period.String(), exceeded
		// in the broker's own words, since a person reads either
		refusal.Message = inferBudgetRanOut(refusal.Budget, refusal.Period)
	}
	return refusal
}

// What is left of an agent's day and month budgets on this device, for compute_balance (BAL's ComputeBudgetLeftSource):
// the budgets a call naming the agent spends, the tightest in each period; the run's is its Harness's, unknown here.
func sidecarComputeBudgetLeft(ctx context.Context, sidecar *Sidecar, agentId Id) (*ComputeBudgetLeft, error) {
	now := sidecar.clock.Now()
	call, err := sidecar.computeBudgetCall(&agentId, now)
	if err != nil {
		return nil, err
	}
	ledger, err := sidecar.BudgetLedger()
	if err != nil {
		return nil, err
	}
	left := &ComputeBudgetLeft{}
	for _, budget := range ComputeBudgetsFor(call, sidecar.settings.Budget, now) {
		if !budget.DeviceCounts {
			continue
		}
		capNanoUsd, room := int64(budget.CapNanoUsd), int64(ledger.Room(budget))
		period := &left.Day
		if budget.Period == ComputeBudgetPeriodMonth {
			period = &left.Month
		} else if budget.Period != ComputeBudgetPeriodDay {
			continue
		}
		if *period == nil || room < *(*period).LeftNanoUsd {
			*period = &ComputeBudgetPeriodLeft{CapNanoUsd: &capNanoUsd, LeftNanoUsd: &room}
		}
	}
	return left, nil
}

// The Harness's run budgets on a Sidecar (harness_run_budget.go): this sidecar's ledger in its current network, read
// at each call, and §9.7's worst case.
type sidecarRunBudgets struct {
	sidecar *Sidecar
}

var (
	_ HarnessRunBudgets        = (*sidecarRunBudgets)(nil)
	_ harnessAgentBudgetRaises = (*sidecarRunBudgets)(nil)
)

// See HarnessRunBudgets.
func (self *sidecarRunBudgets) Ledger() (HarnessRunBudgetLedger, error) {
	ledger, err := self.sidecar.BudgetLedger()
	if err != nil {
		return nil, err
	}
	return ledger, nil
}

// See HarnessRunBudgets.
func (self *sidecarRunBudgets) WorstCase(entry *InferCatalogEntry) (uint64, bool) {
	if entry != nil && entry.Kind == InferCatalogKindKey {
		if entry.Key == nil || entry.Key.Price == nil {
			return 0, false
		}
		return uint64(entry.Key.Price.worst(entry.ContextWindow, entry.MaxOutput)), true
	}
	return computeBudgetWorstCase(entry)
}

// See harnessAgentBudgetRaises.
func (self *sidecarRunBudgets) raisedAgentBudget(agentId Id, period ComputeBudgetPeriod) uint64 {
	budgets, err := sidecarComputeComponent[sidecarBudgets](self.sidecar, budgetComponentName)
	identity := self.sidecar.currentIdentity()
	if err != nil || identity == nil {
		return 0
	}
	now, raised := self.sidecar.clock.Now(), uint64(0)
	for _, raise := range budgets.raisesOf(identity) {
		if raise.Name == ComputeBudgetNameAgent && raise.SubjectId == agentId && raise.Period == period && now.Before(raise.NotAfter) {
			raised = max(raised, raise.CapNanoUsd)
		}
	}
	return raised
}

// Wires the budgets: the component, the router's device-side check (§6.4's step 3), compute_balance's view and the
// Harness's run budgets.
func init() {
	registerComputeComponent(budgetComponentName, func(sidecar *Sidecar) (*sidecarBudgets, error) {
		return &sidecarBudgets{sidecar: sidecar, ledgers: map[Id]*BudgetLedger{}, raises: map[Id]*sidecarBudgetRaises{}}, nil
	}, nil)
	registerInferCheckSources("cacl-budgets", func(sidecar *Sidecar, sources *InferCheckSources) error {
		sources.Budgets = &sidecarBudgetGate{sidecar: sidecar}
		return nil
	})
	RegisterComputeBudgetLeftSource(sidecarComputeBudgetLeft)
	RegisterHarnessSources(budgetComponentName, func(sidecar *Sidecar, sources *HarnessSources) error {
		sources.RunBudgets = &sidecarRunBudgets{sidecar: sidecar}
		return nil
	})
}
