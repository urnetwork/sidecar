//go:build !ios_extension && !sidecar_http

package tuning

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// The local store's directory for tunings and the class its files are sealed under.
const (
	storeName  = "tuning"
	storeClass = "tuning"
)

var (
	// No tuning of that id is on this computer.
	ErrUnknown = errors.New("no such tuning on this computer")
	// The person's limit admits no further call or run.
	ErrLimit = errors.New("the tuning reached its limit")
)

// The most a tuning may use, set by the person.
type Limit struct {
	// Where calls are charged one by one.
	NanoUsd uint64 `json:"nano_usd,omitempty"`
	// Where they aren't: a plan, or a local model.
	Runs int `json:"runs,omitempty"`
}

// A tuning's state.
type State string

const (
	StateRunning State = "running"
	StatePaused  State = "paused"
	// It has its result.
	StateDone State = "done"
	// It can't go on: what it measured has changed.
	StateEnded State = "ended"
)

// Why a tuning paused or ended.
type Pause string

const (
	// The person stopped it.
	PauseStopped Pause = "stopped"
	// ur, or the app that runs it, ended while it ran.
	PauseRestarted Pause = "restarted"
	// The app that runs it was left, on a device whose system stops an app nobody looks at. No try was lost that may have
	// been paid.
	PauseAway      Pause = "away"
	PauseLimit     Pause = "limit"
	PausePlanLimit Pause = "plan_limit"
	PauseBalance   Pause = "balance"
	// The person's own key reached the monthly limit they set, or its account's at the provider.
	PauseKeyLimit Pause = "key_limit"
	// The provider or a check refused the credential or the model.
	PauseRefused Pause = "refused"
	// The model gave no answer, however often it was asked, or it can't be used now.
	PauseOutage Pause = "outage"
	// A try has no verdict that was paid or may have been, whether its model or the app was lost, so nobody but the person
	// has it played again (decisions 1246 and 1282).
	PauseLost Pause = "lost"
	// It would go on by itself, and another tuning runs. It does once that one stands.
	PauseTurn Pause = "turn"
	// This computer couldn't go on, such as with a full disk or a locked store.
	PauseComputer Pause = "computer"
	// The model, the Harness, its settings or the tasks are other ones now.
	PauseChanged Pause = "changed"
)

// One tuning as it is kept.
type Record struct {
	Id      sidecar.Id `json:"id"`
	Subject *Subject   `json:"subject"`
	// The task set and the Harness it is measured with.
	TasksDate   string `json:"tasks_date"`
	TasksSha256 string `json:"tasks_sha256"`
	TaskCount   int    `json:"task_count"`
	Version     string `json:"version"`
	// The versions that played its first runs, where the person went on with it after an update.
	Earlier []string `json:"earlier,omitempty"`
	Limit   Limit    `json:"limit"`
	State   State    `json:"state"`
	Pause   Pause    `json:"pause,omitempty"`
	// When a plan serves again, in unix milliseconds, 0 for unknown.
	UntilMs int64 `json:"until_ms,omitempty"`
	// The first and the newest day it played, without a time.
	FirstDay string  `json:"first_day"`
	LastDay  string  `json:"last_day"`
	Result   *Result `json:"result,omitempty"`
	// The person sent it, and when.
	SentDay string `json:"sent_day,omitempty"`
}

// One paid try at a run. It is written before the first call and after each, so a crash loses neither a result nor
// what was spent.
type attempt struct {
	Number int `json:"number"`
	Key    Key `json:"key"`
	// What calls admitted and not yet settled can cost, and what the settled ones did.
	OpenNanoUsd    uint64 `json:"open,omitempty"`
	ChargedNanoUsd uint64 `json:"charged,omitempty"`
	// The judged run, nil for a try that was cut off or got no answer.
	Run *Run `json:"run,omitempty"`
}

// A tuning's ledger: its record and its attempts, each a file of its own that is swapped in whole.
type ledger struct {
	store sidecar.SidecarStore

	stateLock sync.Mutex
	record    *Record
	attempts  []*attempt
	// closed and replaced whenever money or a run came back
	changed chan struct{}
	// the calls admitted and not settled
	calls int
}

// The tunings' directory of a Sidecar's own store.
func openStore(local sidecar.SidecarStore) (sidecar.SidecarStore, error) {
	return local.Directory(storeName, storeClass)
}

// The ids of the tunings kept in store, newest first.
func listLedgers(store sidecar.SidecarStore) ([]sidecar.Id, error) {
	entries, err := store.List("")
	if err != nil {
		return nil, err
	}
	ids := []sidecar.Id{}
	for _, entry := range entries {
		name, ok := strings.CutSuffix(entry.Name, "/record.json")
		if !ok {
			continue
		}
		if id, err := sidecar.ParseId(name); err == nil {
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, func(a sidecar.Id, b sidecar.Id) int { return strings.Compare(b.String(), a.String()) })
	return ids, nil
}

// Starts a ledger with record.
func newLedger(store sidecar.SidecarStore, record *Record) (*ledger, error) {
	directory, err := store.Directory(record.Id.String(), "")
	if err != nil {
		return nil, err
	}
	self := &ledger{store: directory, record: record, changed: make(chan struct{})}
	return self, writeJson(directory, "record.json", record)
}

// Reads a ledger back. A tuning that was running when ur ended is paused, and what its open calls could have cost
// counts as spent, since nobody knows what they did.
func openLedger(store sidecar.SidecarStore, id sidecar.Id) (*ledger, error) {
	directory, err := store.Directory(id.String(), "")
	if err != nil {
		return nil, err
	}
	self := &ledger{store: directory, record: &Record{}, changed: make(chan struct{})}
	if err := readJson(directory, "record.json", self.record); err != nil {
		if errors.Is(err, sidecar.ErrSidecarStoreAbsent) {
			return nil, ErrUnknown
		}
		return nil, err
	}
	if self.record.Id != id || self.record.Subject == nil {
		return nil, fmt.Errorf("%w: its record is damaged", ErrUnknown)
	}
	names, err := directory.List("runs/")
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		read := &attempt{}
		if err := readJson(directory, name.Name, read); err != nil {
			return nil, err
		}
		if read.Number != len(self.attempts)+1 || name.Name != attemptName(read.Number) {
			return nil, fmt.Errorf("%w: a run is missing from its ledger", ErrUnknown)
		}
		self.attempts = append(self.attempts, read)
	}
	if self.record.State == StateRunning || self.record.State == StatePaused && (self.record.Pause == PausePlanLimit || self.record.Pause == PauseTurn) {
		// nothing waits for the plan or its turn any more
		self.record.State, self.record.Pause = StatePaused, PauseRestarted
		self.record.UntilMs = 0
	}
	return self, nil
}

// An attempt's file. Its number is as wide as the store's order needs.
func attemptName(number int) string {
	return fmt.Sprintf("runs/%06d.json", number)
}

// Removes the tuning whole, its record last, so a kill leaves something to remove again.
func (self *ledger) remove() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entries, err := self.store.List("runs/")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := self.store.Remove(entry.Name); err != nil {
			return err
		}
	}
	return self.store.Remove("record.json")
}

// Changes the record and writes it.
func (self *ledger) update(change func(record *Record)) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	next := *self.record
	change(&next)
	if err := writeJson(self.store, "record.json", &next); err != nil {
		return err
	}
	self.record = &next
	return nil
}

// Changes the record of a tuning that came to a stand. It stands even where that can't be written: the next start then
// reads it as interrupted, which it was.
func (self *ledger) halt(change func(record *Record)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	next := *self.record
	change(&next)
	_ = writeJson(self.store, "record.json", &next)
	self.record = &next
}

// A copy of the record.
func (self *ledger) read() Record {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return *self.record
}

// The judged runs by their place.
func (self *ledger) runs() map[Key]*Run {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	runs := map[Key]*Run{}
	for _, tried := range self.attempts {
		if tried.Run != nil {
			runs[tried.Key] = tried.Run
		}
	}
	return runs
}

// What was spent, open calls at their worst, and the tries made.
func (self *ledger) spent() (uint64, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.spentLocked(), len(self.attempts)
}

func (self *ledger) spentLocked() uint64 {
	spent := uint64(0)
	for _, tried := range self.attempts {
		spent = addCapped(spent, addCapped(tried.ChargedNanoUsd, tried.OpenNanoUsd))
	}
	return spent
}

// Whether a try used anything that is paid, or may have.
func (self *ledger) paid(tried *attempt) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return tried.paid()
}

func (self *attempt) paid() bool {
	return self.ChargedNanoUsd != 0 || self.OpenNanoUsd != 0
}

// Whether a try after the first count of them has no verdict although it may have been paid.
func (self *ledger) lostAfter(count int) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.attempts[count:], func(tried *attempt) bool { return tried.Run == nil && tried.paid() })
}

// A sum that stays at the top instead of starting over.
func addCapped(a uint64, b uint64) uint64 {
	if math.MaxUint64-a < b {
		return math.MaxUint64
	}
	return a + b
}

// Starts a try at key, on day, unless the limit on runs is reached.
func (self *ledger) begin(key Key, day string) (*attempt, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 0 < self.record.Limit.Runs && self.record.Limit.Runs <= len(self.attempts) {
		return nil, ErrLimit
	}
	tried := &attempt{Number: len(self.attempts) + 1, Key: key}
	if err := writeJson(self.store, attemptName(tried.Number), tried); err != nil {
		return nil, err
	}
	self.attempts = append(self.attempts, tried)
	if self.record.LastDay != day {
		next := *self.record
		next.LastDay = day
		if next.FirstDay == "" {
			next.FirstDay = day
		}
		if err := writeJson(self.store, "record.json", &next); err != nil {
			return nil, err
		}
		self.record = &next
	}
	return tried, nil
}

// Keeps a judged run.
func (self *ledger) finish(tried *attempt, run *Run) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	next := *tried
	next.Run = run
	if err := writeJson(self.store, attemptName(tried.Number), &next); err != nil {
		return err
	}
	*tried = next
	return nil
}

// Admits a call that can cost at most worst, and answers how it is settled. A call for which there is no room now waits
// until the calls under way have ended, and is refused with ErrLimit if there still is none. The reservation is
// on the disk before the call is made.
func (self *ledger) admit(done <-chan struct{}, tried *attempt, worst uint64, price func(usage *sidecar.InferUsage) uint64) (func(usage *sidecar.InferUsage), error) {
	for {
		self.stateLock.Lock()
		limit := self.record.Limit.NanoUsd
		if worst == 0 {
			// nothing is charged
			self.stateLock.Unlock()
			return func(*sidecar.InferUsage) {}, nil
		}
		if addCapped(self.spentLocked(), worst) <= limit {
			err := self.hold(tried, worst, 0)
			if err == nil {
				self.calls++
			}
			self.stateLock.Unlock()
			if err != nil {
				return nil, err
			}
			return func(usage *sidecar.InferUsage) { self.settle(tried, worst, usage, price) }, nil
		}
		changed, alone := self.changed, self.calls == 0
		self.stateLock.Unlock()
		if alone {
			return nil, ErrLimit
		}
		select {
		case <-changed:
		case <-done:
			return nil, ErrLimit
		}
	}
}

// Writes an attempt with open more held and charged more spent.
func (self *ledger) hold(tried *attempt, open uint64, charged uint64) error {
	next := *tried
	next.OpenNanoUsd, next.ChargedNanoUsd = addCapped(next.OpenNanoUsd, open), addCapped(next.ChargedNanoUsd, charged)
	if err := writeJson(self.store, attemptName(tried.Number), &next); err != nil {
		return err
	}
	*tried = next
	return nil
}

// Puts what a call cost in the place of its reservation. A call whose cost never came keeps its worst case, and so does
// one whose line can't be written.
func (self *ledger) settle(tried *attempt, worst uint64, usage *sidecar.InferUsage, price func(usage *sidecar.InferUsage) uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	next := *tried
	next.OpenNanoUsd -= min(worst, next.OpenNanoUsd)
	if usage == nil {
		next.ChargedNanoUsd = addCapped(next.ChargedNanoUsd, worst)
	} else {
		next.ChargedNanoUsd = addCapped(next.ChargedNanoUsd, price(usage))
	}
	if writeJson(self.store, attemptName(tried.Number), &next) == nil {
		*tried = next
	}
	self.calls--
	close(self.changed)
	self.changed = make(chan struct{})
}

// Swaps in a file holding value.
func writeJson(store sidecar.SidecarStore, name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	writer, err := store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// Reads a file into value.
func readJson(store sidecar.SidecarStore, name string, value any) error {
	reader, err := store.Open(name)
	if err != nil {
		return err
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, value)
}

// A day without a time, which is all a result says of when it was made.
func dayOf(now time.Time) string {
	return now.UTC().Format(time.DateOnly)
}
