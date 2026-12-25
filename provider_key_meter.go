//go:build !ios_extension && !sidecar_http

// What a person's own keys cost this month, on this device (DESIGN-THIRD-PASS §56.6): the limit's side of every call.
//
//	hold     before a call is sent: its most is held against the key's limit, with what this device settled and holds and
//	         what the person's other devices said they spent. One that doesn't fit is a ProviderKeyLimitError, and
//	         nothing is sent
//	settle   after it: the hold goes and what the call cost stays, in the month it was held in
//	release  a call that never left the device costs nothing
//	unsettled a call that ended while the file couldn't be written stands at its most, and is shown so, until the next
//	         write settles it at its cost
//	restart  a hold found at the start is a call this device lost sight of, so it settles at its most
//
// The counts are this device's own, in its sealed store, written before the caller goes on, so a restart resets nothing.
// Nothing here is on a network: what is shared between devices is provider_key_share.go's, which tells the meter what
// the others said. A device's total only grows within a month, so a smaller one it says later changes nothing.
//
// Amounts are billionths of a dollar and months are UTC's. Safe for concurrent use.

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"sync"
	"time"
)

const (
	providerKeyMeterFileName = "months.json"
	providerKeyMeterVersion  = 1
	providerKeyMonthLayout   = "2006-01"
)

// The meter's file doesn't read. No call goes out on it, since a limit nobody can count holds nothing.
var ErrProviderKeyMeterUnreadable = errors.New("key_meter_unreadable: this device can't read what your keys have cost")

// The key's own limit is reached: the call's most doesn't fit what is left of the month.
type ProviderKeyLimitError struct {
	LimitNanoUsd int64
	// What the month has cost on every device this one heard of, and what this device's running calls hold.
	SpentNanoUsd int64
	HeldNanoUsd  int64
	// The most the refused call could have cost.
	WorstNanoUsd int64
	// When the next month begins, ms since the epoch.
	EndsMs int64
}

// The reason alone: the amounts are the person's, for the screens to show and not for an agent or a log.
func (self *ProviderKeyLimitError) Error() string {
	return string(ProviderKeyFaultLimit) + ": the key's monthly limit is reached"
}

// One call's hold.
type providerKeyMeterHold struct {
	Call          Id    `json:"call"`
	AmountNanoUsd int64 `json:"amount_nano_usd"`
}

// What one of the person's other devices said it spent.
type providerKeyMeterOther struct {
	SidecarId Id    `json:"sidecar_id"`
	NanoUsd   int64 `json:"nano_usd"`
}

// One key's month.
type providerKeyMeterMonth struct {
	RepoId Id     `json:"repo_id"`
	Month  string `json:"month"`
	// what this device's calls cost
	OwnNanoUsd int64                    `json:"own_nano_usd"`
	Holds      []*providerKeyMeterHold  `json:"holds,omitempty"`
	Others     []*providerKeyMeterOther `json:"others,omitempty"`
}

// The meter's file.
type providerKeyMeterState struct {
	Version int                      `json:"version"`
	Months  []*providerKeyMeterMonth `json:"months"`
}

// a + b of two amounts that aren't negative, stopping at the type's top.
func providerKeyAmountSum(a int64, b int64) int64 {
	if math.MaxInt64-b < a {
		return math.MaxInt64
	}
	return a + b
}

// What the month has cost on every device, and what is held here.
func (self *providerKeyMeterMonth) spent() (int64, int64) {
	spent, held := self.OwnNanoUsd, int64(0)
	for _, other := range self.Others {
		spent = providerKeyAmountSum(spent, other.NanoUsd)
	}
	for _, hold := range self.Holds {
		held = providerKeyAmountSum(held, hold.AmountNanoUsd)
	}
	return spent, held
}

// The month at now, and when the next begins.
func providerKeyMonth(now time.Time) (string, int64) {
	now = now.UTC()
	return now.Format(providerKeyMonthLayout), time.Date(now.Year(), now.Month()+1, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
}

// What a meter is built on.
type providerKeyMeterArgs struct {
	// The network's store's directory for it.
	Store    SidecarStore
	Settings *ProviderKeySettings
	Clock    Clock
}

// Keeps what this device's calls on provider keys cost, and holds the most a call under way may cost.
type providerKeyMeter struct {
	store    SidecarStore
	settings *ProviderKeySettings
	clock    Clock

	stateLock sync.Mutex
	state     *providerKeyMeterState
	// the calls that ended while the file couldn't be written, with what each cost: they stand at their most until the
	// next write, or the next start
	unsettled map[Id]int64
}

// The meter its store holds, empty where it holds none, every hold in it settled at its most.
func newProviderKeyMeter(args *providerKeyMeterArgs) (*providerKeyMeter, error) {
	meter := &providerKeyMeter{store: args.Store, settings: args.Settings, clock: clockOrReal(args.Clock), unsettled: map[Id]int64{}}
	state, err := meter.load()
	if err != nil {
		return nil, err
	}
	meter.state = state
	lost := false
	for _, month := range state.Months {
		lost = lost || 0 < len(month.Holds)
	}
	if !lost {
		return meter, nil
	}
	return meter, meter.change(func(state *providerKeyMeterState) (bool, error) {
		for _, month := range state.Months {
			for _, hold := range month.Holds {
				month.OwnNanoUsd = providerKeyAmountSum(month.OwnNanoUsd, hold.AmountNanoUsd)
			}
			month.Holds = nil
		}
		return true, nil
	})
}

// Reads the file.
func (self *providerKeyMeter) load() (*providerKeyMeterState, error) {
	reader, err := self.store.Open(providerKeyMeterFileName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return &providerKeyMeterState{Version: providerKeyMeterVersion, Months: []*providerKeyMeterMonth{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProviderKeyMeterUnreadable, err)
	}
	defer reader.Close()
	content, err := io.ReadAll(io.LimitReader(reader, int64(self.settings.MeterMaxByteCount)+1))
	if err != nil || self.settings.MeterMaxByteCount < len(content) {
		return nil, fmt.Errorf("%w: the file does not read whole within its bound", ErrProviderKeyMeterUnreadable)
	}
	state := &providerKeyMeterState{}
	if json.Unmarshal(content, state) != nil || state.Version != providerKeyMeterVersion {
		return nil, fmt.Errorf("%w: the file is not version %d's", ErrProviderKeyMeterUnreadable, providerKeyMeterVersion)
	}
	for _, month := range state.Months {
		if month == nil || month.OwnNanoUsd < 0 || slices.ContainsFunc(month.Holds, func(hold *providerKeyMeterHold) bool { return hold == nil || hold.AmountNanoUsd < 0 }) ||
			slices.ContainsFunc(month.Others, func(other *providerKeyMeterOther) bool { return other == nil || other.NanoUsd < 0 }) {
			return nil, fmt.Errorf("%w: the file holds no amounts", ErrProviderKeyMeterUnreadable)
		}
	}
	return state, nil
}

// Runs edit on a copy of the state, writes it where edit says it changed, and only then lets it count. What ended before
// and couldn't be written goes with it.
func (self *providerKeyMeter) change(edit func(state *providerKeyMeterState) (bool, error)) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	content, err := json.Marshal(self.state)
	if err != nil {
		return err
	}
	state := &providerKeyMeterState{}
	if err := json.Unmarshal(content, state); err != nil {
		return err
	}
	for call, cost := range self.unsettled {
		state.settle(call, cost)
	}
	changed, err := edit(state)
	if err != nil || !changed && len(self.unsettled) == 0 {
		return err
	}
	// a month long over says nothing about a limit; what a key cost in all is read from the record
	now := self.clock.Now().UTC()
	oldest := time.Date(now.Year(), now.Month()-1, 1, 0, 0, 0, 0, time.UTC).Format(providerKeyMonthLayout)
	state.Months = slices.DeleteFunc(state.Months, func(month *providerKeyMeterMonth) bool {
		return month.Month < oldest && len(month.Holds) == 0
	})
	if content, err = json.Marshal(state); err != nil {
		return err
	}
	if self.settings.MeterMaxByteCount < len(content) {
		return fmt.Errorf("%w: the file would pass its bound", ErrProviderKeyMeterUnreadable)
	}
	writer, err := self.store.Create(providerKeyMeterFileName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return err
	}
	if err := writer.Commit(); err != nil {
		return err
	}
	self.state = state
	clear(self.unsettled)
	return nil
}

// The key's month in state, made where there is none.
func (self *providerKeyMeterState) month(repoId Id, name string) *providerKeyMeterMonth {
	index := slices.IndexFunc(self.Months, func(month *providerKeyMeterMonth) bool { return month.RepoId == repoId && month.Month == name })
	if index < 0 {
		self.Months = append(self.Months, &providerKeyMeterMonth{RepoId: repoId, Month: name})
		index = len(self.Months) - 1
	}
	return self.Months[index]
}

// What refuses a call of at most worstNanoUsd in month against limitNanoUsd, nil for no limit; nil where it fits.
func (self *providerKeyMeterMonth) refusal(limitNanoUsd *int64, worstNanoUsd int64, endsMs int64) error {
	spent, held := self.spent()
	if limitNanoUsd == nil || providerKeyAmountSum(providerKeyAmountSum(spent, held), worstNanoUsd) <= *limitNanoUsd {
		return nil
	}
	return &ProviderKeyLimitError{LimitNanoUsd: *limitNanoUsd, SpentNanoUsd: spent, HeldNanoUsd: held, WorstNanoUsd: worstNanoUsd, EndsMs: endsMs}
}

// A ProviderKeyLimitError where a call of at most worstNanoUsd doesn't fit the key's month now. Nothing is held.
func (self *providerKeyMeter) fits(repoId Id, limitNanoUsd *int64, worstNanoUsd int64) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	name, endsMs := providerKeyMonth(self.clock.Now())
	for _, month := range self.state.Months {
		if month.RepoId == repoId && month.Month == name {
			return month.refusal(limitNanoUsd, worstNanoUsd, endsMs)
		}
	}
	return (&providerKeyMeterMonth{}).refusal(limitNanoUsd, worstNanoUsd, endsMs)
}

// Holds a call's most against limitNanoUsd, nil for no limit, and answers what names the hold.
func (self *providerKeyMeter) hold(repoId Id, limitNanoUsd *int64, worstNanoUsd int64) (Id, error) {
	call := NewId()
	err := self.change(func(state *providerKeyMeterState) (bool, error) {
		name, endsMs := providerKeyMonth(self.clock.Now())
		month := state.month(repoId, name)
		if refusal := month.refusal(limitNanoUsd, worstNanoUsd, endsMs); refusal != nil {
			return false, refusal
		}
		month.Holds = append(month.Holds, &providerKeyMeterHold{Call: call, AmountNanoUsd: max(0, worstNanoUsd)})
		return true, nil
	})
	if err != nil {
		return Id{}, err
	}
	return call, nil
}

// Ends call's hold in state with what the call cost, false where there is none.
func (self *providerKeyMeterState) settle(call Id, costNanoUsd int64) bool {
	for _, month := range self.Months {
		index := slices.IndexFunc(month.Holds, func(hold *providerKeyMeterHold) bool { return hold.Call == call })
		if index < 0 {
			continue
		}
		month.Holds = slices.Delete(month.Holds, index, index+1)
		month.OwnNanoUsd = providerKeyAmountSum(month.OwnNanoUsd, max(0, costNanoUsd))
		return true
	}
	return false
}

// Ends a hold with what its call cost, 0 for one that never left. One that isn't there was settled already. Where it can't
// be written the hold stands, and is tried again with the next write.
func (self *providerKeyMeter) settle(call Id, costNanoUsd int64) error {
	err := self.change(func(state *providerKeyMeterState) (bool, error) {
		return state.settle(call, costNanoUsd), nil
	})
	if err != nil {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.unsettled[call] = max(0, costNanoUsd)
	}
	return err
}

// What the calls on the key that ended this month and couldn't be written count as now, each at the most it could cost.
func (self *providerKeyMeter) unsettledOf(repoId Id) int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	name, _ := providerKeyMonth(self.clock.Now())
	unsettled := int64(0)
	for _, month := range self.state.Months {
		if month.RepoId != repoId || month.Month != name {
			continue
		}
		for _, hold := range month.Holds {
			if _, found := self.unsettled[hold.Call]; found {
				unsettled = providerKeyAmountSum(unsettled, hold.AmountNanoUsd)
			}
		}
	}
	return unsettled
}

// Keeps what another device said it spent on the key in the month, the most it ever said.
func (self *providerKeyMeter) heard(repoId Id, name string, sidecarId Id, nanoUsd int64) error {
	return self.change(func(state *providerKeyMeterState) (bool, error) {
		if nanoUsd <= 0 {
			return false, nil
		}
		month := state.month(repoId, name)
		for _, other := range month.Others {
			if other.SidecarId == sidecarId {
				grown := other.NanoUsd < nanoUsd
				other.NanoUsd = max(other.NanoUsd, nanoUsd)
				return grown, nil
			}
		}
		month.Others = append(month.Others, &providerKeyMeterOther{SidecarId: sidecarId, NanoUsd: nanoUsd})
		return true, nil
	})
}

// This month's name, what this device's own calls cost in it, and what every device's did.
func (self *providerKeyMeter) now(repoId Id) (string, int64, int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	name, _ := providerKeyMonth(self.clock.Now())
	for _, month := range self.state.Months {
		if month.RepoId == repoId && month.Month == name {
			spent, _ := month.spent()
			return name, month.OwnNanoUsd, spent
		}
	}
	return name, 0, 0
}

// The keys this device spent on this month.
func (self *providerKeyMeter) spending() []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	name, _ := providerKeyMonth(self.clock.Now())
	repoIds := []Id{}
	for _, month := range self.state.Months {
		if month.Month == name && 0 < month.OwnNanoUsd {
			repoIds = append(repoIds, month.RepoId)
		}
	}
	return repoIds
}
