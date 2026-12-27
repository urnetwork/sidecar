//go:build !ios_extension && !sidecar_http

// How a person's devices know what the others spent on a key (DESIGN-THIRD-PASS §56.6): each writes the total of its own
// calls this month, and which other programs on it may spend from the key, to a small file of its own in the key's repo.
//
//	provider-key-spend/<sidecar id>.json   {"format":1,"month":"2026-12","nano_usd":1234,"harnesses":["claude"]}
//
// The key's own record is never written for it: a write a minute would seal the key anew each time and grow its
// versions. The file has no history, the next month's total takes the place of the last one's, and evs seals it to the
// person's devices as it does the key, so URnetwork sees its size and its times.
//
// A device writes it at most once in the settings' interval while it spends, and before a call reads the others' as
// often. Two devices that work at the same moment can pass the limit by what they spend in between, which the screen
// says beside the limit. A total counts only where evs proves that the device it names wrote it, the most it ever said
// counts, and a removed device's still does, since what it spent is spent. The programs are for the screens and allow
// nothing (gateway_key.go); they are written as soon as one is turned on or off.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
)

const (
	providerKeySpendDirectory  = "provider-key-spend"
	providerKeySpendFileSuffix = ".json"
	providerKeySpendFormat     = 1
)

// One device's file.
type providerKeySpendFile struct {
	Format  int    `json:"format"`
	Month   string `json:"month"`
	NanoUsd int64  `json:"nano_usd"`
	// The programs on the device that may spend from the key (gateway_key.go).
	Harnesses []string `json:"harnesses,omitempty"`
}

// What one device said it spent.
type providerKeySpend struct {
	sidecarId Id
	month     string
	nanoUsd   int64
	harnesses []string
}

// Writes this device's total for the month, and its programs, to the key's repo.
func (self *ProviderKeyStore) shareSpend(ctx context.Context, repoId Id, month string, nanoUsd int64, harnesses []string) error {
	if _, err := self.member(true); err != nil {
		return err
	}
	me, err := self.sealer.host.self()
	if err != nil {
		return err
	}
	name := providerKeySpendDirectory + "/" + me.SidecarId.String() + providerKeySpendFileSuffix
	file, err := self.readFile(ctx, repoId, name, self.settings.ShareMaxByteCount)
	if err != nil && !errors.Is(err, ErrProviderKeyInvalid) {
		return err
	}
	version := uint64(0)
	if file != nil {
		version = file.Version
	}
	return self.write(ctx, repoId, []*providerKeyWrite{{
		name: name, value: &providerKeySpendFile{Format: providerKeySpendFormat, Month: month, NanoUsd: nanoUsd, Harnesses: harnesses}, ifVersion: version, maxByteCount: self.settings.ShareMaxByteCount,
	}})
}

// What the person's other devices said they spent on the key. A file that doesn't read, or that another device than the
// one it names wrote, says nothing.
func (self *ProviderKeyStore) readSpends(ctx context.Context, repoId Id) ([]*providerKeySpend, error) {
	me, err := self.sealer.host.self()
	if err != nil {
		return nil, err
	}
	names, err := self.repos.listFiles(ctx, repoId, providerKeySpendDirectory)
	if err != nil {
		return nil, err
	}
	spends := []*providerKeySpend{}
	for _, name := range names {
		if self.settings.ShareMaxCount <= len(spends) {
			break
		}
		base, found := strings.CutSuffix(name[strings.LastIndex(name, "/")+1:], providerKeySpendFileSuffix)
		sidecarId, err := ParseId(base)
		if !found || err != nil || sidecarId == me.SidecarId {
			continue
		}
		file, err := self.readFile(ctx, repoId, providerKeySpendDirectory+"/"+base+providerKeySpendFileSuffix, self.settings.ShareMaxByteCount)
		if errors.Is(err, ErrProviderKeyInvalid) {
			continue
		}
		if err != nil {
			return nil, err
		}
		said := &providerKeySpendFile{}
		if file == nil || file.SignerSidecarId != sidecarId || json.Unmarshal(file.Content, said) != nil || said.Format != providerKeySpendFormat || said.NanoUsd < 0 {
			continue
		}
		if _, err := time.Parse(providerKeyMonthLayout, said.Month); err != nil {
			continue
		}
		spends = append(spends, &providerKeySpend{sidecarId: sidecarId, month: said.Month, nanoUsd: said.NanoUsd, harnesses: providerKeyHarnessesKnown(said.Harnesses)})
	}
	return spends, nil
}

// The limit of each key as calls meet it: this device's meter, and the totals it tells and hears.
type providerKeySpending struct {
	ctx    context.Context
	cancel context.CancelFunc

	keys     *ProviderKeyStore
	meter    *providerKeyMeter
	settings *ProviderKeySettings
	clock    Clock
	log      Logger
	// Which programs on this device may spend from a key; nil for a device that has no gateway.
	harnesses func(ctx context.Context, repoId Id) ([]string, error)

	stateLock sync.Mutex
	// when the others' totals of a key were last read, and this device's last written
	heardAt  map[Id]time.Time
	sharedAt map[Id]time.Time
	// the keys whose total waits to be written, each with what stops its timer
	waiting map[Id]func() bool
	// what the others said of a key when it was last read, and the keys whose programs here changed since they were told
	others     map[Id][]*providerKeySpend
	appsUntold map[Id]bool
	running    sync.WaitGroup
}

// Shares what an earlier run of the daemon spent and may not have told.
// harnesses is nil for a device that has no gateway.
func newProviderKeySpending(ctx context.Context, keys *ProviderKeyStore, meter *providerKeyMeter, harnesses func(ctx context.Context, repoId Id) ([]string, error)) *providerKeySpending {
	bounded, cancel := context.WithCancel(ctx)
	spending := &providerKeySpending{
		ctx: bounded, cancel: cancel, keys: keys, meter: meter, settings: keys.settings, clock: keys.clock, log: keys.log, harnesses: harnesses,
		heardAt: map[Id]time.Time{}, sharedAt: map[Id]time.Time{}, waiting: map[Id]func() bool{},
		others: map[Id][]*providerKeySpend{}, appsUntold: map[Id]bool{},
	}
	for _, repoId := range meter.spending() {
		spending.shareSoon(repoId)
	}
	return spending
}

// Stops what waits, and waits for what runs.
func (self *providerKeySpending) close() {
	self.cancel()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for repoId, stop := range self.waiting {
			if stop() {
				self.running.Done()
			}
			delete(self.waiting, repoId)
		}
	}()
	self.running.Wait()
}

// Holds a call's most against entry's limit, with what the person's other devices said by now. Where their totals can't
// be read in time, the last ones heard count.
func (self *providerKeySpending) hold(ctx context.Context, entry *ProviderKeyEntry, worstNanoUsd int64) (Id, error) {
	if err := self.hear(ctx, entry.RepoId); err != nil {
		return Id{}, err
	}
	return self.meter.hold(entry.RepoId, entry.Choices.limit(), worstNanoUsd)
}

// A ProviderKeyLimitError where a call of at most worstNanoUsd doesn't fit entry's month by what this device knows now.
// Nothing is held and nobody is asked.
func (self *providerKeySpending) fits(entry *ProviderKeyEntry, worstNanoUsd int64) error {
	return self.meter.fits(entry.RepoId, entry.Choices.limit(), worstNanoUsd)
}

// Reads the others' totals where they are due. Only the meter's own failure and the end of ctx are errors.
func (self *providerKeySpending) hear(ctx context.Context, repoId Id) error {
	if !self.due(repoId) {
		return nil
	}
	bounded, cancel := context.WithCancel(ctx)
	defer cancel()
	defer self.clock.AfterFunc(self.settings.ShareTimeout, cancel)()
	spends, err := self.keys.readSpends(bounded, repoId)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		self.log.Warningf("[provider-key]the other devices' totals of %s were not read: %s", repoId, err)
		return nil
	}
	for _, spend := range spends {
		if err := self.meter.heard(repoId, spend.month, spend.sidecarId, spend.nanoUsd); err != nil {
			return err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.others[repoId] = spends
	return nil
}

// What the person's other devices said of a key when they were last read.
func (self *providerKeySpending) othersOf(repoId Id) []*providerKeySpend {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.others[repoId]
}

// Tells the others that a program here was turned on or off for a key.
func (self *providerKeySpending) appsChanged(repoId Id) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.appsUntold[repoId] = true
		// the person looks at another device next, so this one doesn't wait for the interval
		delete(self.sharedAt, repoId)
	}()
	self.shareSoon(repoId)
}

// Whether the others' totals are older than the interval, marking them read now.
func (self *providerKeySpending) due(repoId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.clock.Now()
	if at, found := self.heardAt[repoId]; found && now.Sub(at) < self.settings.ShareInterval && !now.Before(at) {
		return false
	}
	self.heardAt[repoId] = now
	return true
}

// Ends a call's hold with what it cost, and tells the others soon.
func (self *providerKeySpending) settle(repoId Id, call Id, costNanoUsd int64) error {
	if err := self.meter.settle(call, costNanoUsd); err != nil {
		return err
	}
	if 0 < costNanoUsd {
		self.shareSoon(repoId)
	}
	return nil
}

// Writes this device's total once the interval since the last write is over, one write waiting at a time.
func (self *providerKeySpending) shareSoon(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.waiting[repoId] != nil || self.ctx.Err() != nil {
		return
	}
	wait := time.Duration(0)
	if at, found := self.sharedAt[repoId]; found {
		wait = max(0, min(self.settings.ShareInterval, at.Add(self.settings.ShareInterval).Sub(self.clock.Now())))
	}
	self.running.Add(1)
	self.waiting[repoId] = self.clock.AfterFunc(wait, func() {
		defer self.running.Done()
		self.share(repoId)
	})
}

// Writes the total now, with the programs as they are. What fails is written with the next call's.
func (self *providerKeySpending) share(repoId Id) {
	untold := false
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.waiting, repoId)
		self.sharedAt[repoId] = self.clock.Now()
		untold = self.appsUntold[repoId]
		delete(self.appsUntold, repoId)
	}()
	month, own, _ := self.meter.now(repoId)
	if own <= 0 && !untold || self.ctx.Err() != nil {
		return
	}
	harnesses := []string{}
	err := error(nil)
	if self.harnesses != nil {
		harnesses, err = self.harnesses(self.ctx, repoId)
	}
	if err == nil {
		err = self.keys.shareSpend(self.ctx, repoId, month, own, harnesses)
	}
	if err == nil {
		return
	}
	if untold {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.appsUntold[repoId] = true
	}
	if self.ctx.Err() == nil {
		self.log.Warningf("[provider-key]this device's total of %s was not shared: %s", repoId, err)
	}
}

// This month's name and what the key cost in it on every device this one heard of, for the screens, and how much of that
// is calls here that ended and couldn't be written, at the most they could cost.
func (self *providerKeySpending) month(ctx context.Context, repoId Id) (name string, spentNanoUsd int64, unsettledNanoUsd int64, err error) {
	if err := self.hear(ctx, repoId); err != nil {
		return "", 0, 0, err
	}
	name, _, spent := self.meter.now(repoId)
	unsettled := self.meter.unsettledOf(repoId)
	return name, providerKeyAmountSum(spent, unsettled), unsettled, nil
}
