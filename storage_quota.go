//go:build !sidecar_http && !ios_extension

// A held store's ServiceHost.Quota (§11.13.1's memory and reading rows, D-QUOTA-16, D-QUOTA-15; §20.7's local stores
// row): the holder's storage service judges its own store, so nothing here reaches api but the limits api already
// gave the device.
//
//	Limits       the network's QuotaLimits as api last answered GET /sidecar/limits, read from a StorageLimitsSource
//	             (storage-daemon-core's cached SidecarApi.Limits) with no I/O, while that answer is enforced. While it is
//	             not, or api has answered nothing yet (a reading, STORAGE-814.md section 7), nothing is refused
//	             (§11.13.1's memory row, §20.5): every limit of the answer, and each an engine reads by name
//	             (EngineLimitKeys), is none, where a key left out would read 0, not included, and refuse every
//	             subscription to a store whose device has not reached api
//	CountRate    in memory, by ParseQuotaRateKey, for the keys D-QUOTA-16 keeps: every key evs counts but those that
//	             ration the clusters' shared drives among networks, the drop rates (evs_drops, evs_drop_previews), the
//	             closure allowance, floor and pacing (evs_closure_uploads, evs_closure_bytes) and the erasure-push
//	             class (evs_erasure_pushes), which pass uncounted, since a holder's disk is its own and an erasure at
//	             its cap takes no allowance or turn; storage and store_weight are no rate key and bind nothing here
//	             either. A kept key refuses only while the limits are known and enforced, as every local pre-check does
//	             (§20.5; owner decision 520): with no answer yet nothing is enforced, and while nothing is a dark rule
//	             neither counts nor refuses (owner decision 522). Read receipts (evs_read_receipts) are such a rule. A
//	             drop's own uploads at the cap or within the reserve (evs_drop_upload_bytes) are the other kept family,
//	             counted whatever api answered, against the holder's own DropUploadMaxByteCount a UTC day, since they
//	             spend this disk's room
//	OverLimit    the store's cap or its disk's reserve, the StorageCapSource's refusal, under the store's network in
//	             StorageNetworkIdRefusals, upgrade false (QD-1534), so evs refuses payload-adding writes as at the
//	             storage limit (§20.7's limit row) and passes maintenance, deletes, erasures and config; a nil source
//	             is never over; never spent, since a local store's reads debit nothing (§20.6), and in no grace,
//	             which is the hosted store's
//	ReportUsage  sends nothing and keeps nothing: a local store sends no usage batch (D-QUOTA-15)
//	Lease        refuses: an edge lease spends a hosted meter, which no holder runs
//
// One StorageQuota serves one store and answers for its one network: a call naming another, or a zero id, is the
// caller's bug and an error. Counts live in memory on the injected Clock's windows and are lost at a restart, as
// Redis's soft state may be (§11.13.1's memory row). As the hosted Quota's, a debit id that passed answers pass again
// and counts nothing for DebitIdLifetime, and one that was refused recorded nothing and is judged afresh.
//
// The barriers storage_quota.count.before and .after sit around a kept count's all-or-none commit, keyed by its debit
// id. Safe for concurrent use. No method does I/O.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/connect"
)

// Where a held store reads its network's limits: api's last answer to GET /sidecar/limits, which the device keeps
// (storage-daemon-core).
type StorageLimitsSource interface {
	// The limits api last answered, with no I/O, and false while it has answered nothing. The caller does not change
	// them.
	StorageLimits() (*QuotaLimits, bool)
}

// What a held store's cap and its disk's reserve refuse now (storage-caps' count of the store's bytes, §11.13.1's cap
// row).
type StorageCapSource interface {
	// The refusal payload-adding writes take now, with no I/O: limit_key QuotaLimitKeyStoreCap at the cap or
	// QuotaLimitKeyStoreDisk while the disk's free space is under the reserve, with the limit and what is used; nil
	// while the store is under its cap and its disk holds more than the reserve.
	CapRefusal() *QuotaRefusal
}

// A held store leases nothing: an edge lease spends a hosted meter.
var ErrStorageQuotaLease = errors.New("storage quota: a held store leases nothing")

// The store quota's tunables.
type StorageQuotaSettings struct {
	// How long a debit id that passed answers pass again and counts nothing: §20.7's 48 h keys. Positive.
	DebitIdLifetime time.Duration
	// The most passed debit ids kept: 16,384 on a daemon host, about 3 MiB; the storage service sets fewer on an app
	// host, within its Storage.MemoryByteCount (§5.4). Past it the one counted longest ago is forgotten, so a retry that
	// late may count again, which only ever refuses sooner. Non-positive keeps none.
	DebitIdMaxCount int
	// The most rate counters kept, one per key and window: 16,384 on a daemon host, about 3 MiB, past the repos one
	// store's devices read in a day; fewer on an app host, as DebitIdMaxCount. A key past it, once every counter of a
	// window already turned is dropped, is the call's error, counted nothing, which an engine answers unavailable.
	// Positive.
	RateCounterMaxCount int
	// The most a day's drops write past the store's cap or within its disk's reserve, the newest versions they keep:
	// 256 MiB, a quarter of the reserve's 1 GiB. It reads at least QuotaDropUploadMinByteCount.
	DropUploadMaxByteCount int64
	// The limits evs reads from Limits by name, each none while nothing is enforced: §11.10's subscription caps,
	// evs_subscribers_per_repo, config_admissions (the listeners repo's) and evs_repos_per_client. The hosted evs's other
	// two, its write budget's weight and a spent network's read rate, are none of a held store's (§11.13.1's work row,
	// D-QUOTA-15).
	EngineLimitKeys []string
	// The grammar's floors, which every Quota resolves keys under.
	RateKeys *QuotaRateKeySettings
}

// The defaults.
func DefaultStorageQuotaSettings() *StorageQuotaSettings {
	return &StorageQuotaSettings{
		DebitIdLifetime:        48 * time.Hour,
		DebitIdMaxCount:        16 * 1024,
		RateCounterMaxCount:    16 * 1024,
		DropUploadMaxByteCount: 256 * 1024 * 1024,
		EngineLimitKeys:        []string{"evs_subscribers_per_repo", "config_admissions", "evs_repos_per_client"},
		RateKeys:               DefaultQuotaRateKeySettings(),
	}
}

// Whether a rule rations the clusters' shared drives among networks, which D-QUOTA-16 leaves to the hosted store:
// the drop rates, the closure allowance, floor and pacing, and the erasure-push class. A rule's limit key says which.
func storageQuotaUnmetered(rule *QuotaRateRule) bool {
	switch rule.LimitKey {
	case quotaLimitKeyDropsPerDay, quotaLimitKeyDropPreviewsPerDay,
		quotaLimitKeyClosureUploadsPerMin, quotaLimitKeyClosureUploadsPerS,
		quotaLimitKeyClosureBytesPerDay, quotaLimitKeyClosureBytesFloor,
		quotaLimitKeyErasurePushesPerMin:
		return true
	}
	return rule.Paced
}

// One key's count in one window.
type storageQuotaCounter struct {
	window      QuotaRateWindow
	windowIndex int64
	used        int64
}

// One debit id that passed, with when it counted.
type storageQuotaDebit struct {
	debitId   connect.Id
	countTime time.Time
}

// See the file header.
type StorageQuota struct {
	networkId Id
	clock     Clock
	limits    StorageLimitsSource
	caps      StorageCapSource
	settings  *StorageQuotaSettings

	stateLock sync.Mutex
	counters  map[string]*storageQuotaCounter
	// each debit id that passed, with when it counted, and the same in the order they counted, where an id counted
	// again after its life has its older place too, which counts for nothing
	debitIdCountTimes map[connect.Id]time.Time
	debits            []storageQuotaDebit
}

var _ Quota = (*StorageQuota)(nil)

// The quota of the store of networkId, reading time on clock (nil: real time), limits from limits and the cap's
// refusal from caps, either nil for none. settings may be nil for the defaults.
func NewStorageQuota(networkId Id, clock Clock, limits StorageLimitsSource, caps StorageCapSource, settings *StorageQuotaSettings) *StorageQuota {
	if settings == nil {
		settings = DefaultStorageQuotaSettings()
	}
	return &StorageQuota{
		networkId:         networkId,
		clock:             clockOrReal(clock),
		limits:            limits,
		caps:              caps,
		settings:          settings,
		counters:          map[string]*storageQuotaCounter{},
		debitIdCountTimes: map[connect.Id]time.Time{},
	}
}

// Whether networkId is the store's own: a zero id or another network's is the caller's bug.
func (self *StorageQuota) checkNetwork(networkId connect.Id) error {
	if networkId == (connect.Id{}) {
		return errors.New("storage quota: a zero network id")
	}
	if Id(networkId) != self.networkId {
		return errors.New("storage quota: another network than the store's")
	}
	return nil
}

// The limits api last answered, false while it has answered none.
func (self *StorageQuota) knownLimits() (*QuotaLimits, bool) {
	if self.limits == nil {
		return nil, false
	}
	limits, ok := self.limits.StorageLimits()
	if !ok || limits == nil {
		return nil, false
	}
	return limits, true
}

// See the file header: a copy the caller may change. Its tier is empty while api has answered none.
func (self *StorageQuota) Limits(ctx context.Context, networkId connect.Id) (*QuotaLimits, error) {
	if err := self.checkNetwork(networkId); err != nil {
		return nil, err
	}
	limits, known := self.knownLimits()
	if known && limits.Enforced {
		return &QuotaLimits{Tier: limits.Tier, Limits: maps.Clone(limits.Limits), Enforced: true, StorageHosted: limits.StorageHosted, StorageRule: limits.StorageRule, StorageIncluded: limits.StorageIncluded, Move: limits.Move}, nil
	}
	answer := &QuotaLimits{Limits: map[string]int64{}}
	if known {
		answer.Tier = limits.Tier
		answer.StorageHosted, answer.StorageRule = limits.StorageHosted, limits.StorageRule
		answer.StorageIncluded, answer.Move = limits.StorageIncluded, limits.Move
		for key := range limits.Limits {
			answer.Limits[key] = quotaLimitNone
		}
	}
	for _, key := range self.settings.EngineLimitKeys {
		answer.Limits[key] = quotaLimitNone
	}
	return answer, nil
}

// See the file header. An unknown key, a negative amount, or a paced key counted other than once, or two in one
// call, is the caller's bug: an error, with nothing counted, whatever the limits say, as every Quota answers it.
func (self *StorageQuota) CountRate(ctx context.Context, networkId connect.Id, keyAmounts map[string]int64, debitId connect.Id) (*QuotaRefusal, error) {
	if err := self.checkNetwork(networkId); err != nil {
		return nil, err
	}
	if debitId == (connect.Id{}) {
		return nil, errors.New("storage quota: a zero debit id")
	}
	keys := slices.Sorted(maps.Keys(keyAmounts))
	keyRules := map[string]*QuotaRateRule{}
	pacedCount := 0
	for _, key := range keys {
		rule, err := ParseQuotaRateKeyWithSettings(key, self.settings.RateKeys)
		if err != nil {
			return nil, err
		}
		amount := keyAmounts[key]
		if amount < 0 {
			return nil, fmt.Errorf("storage quota: a negative count %d of %s", amount, key)
		}
		if rule.Paced {
			if amount != 1 {
				return nil, fmt.Errorf("storage quota: %s counts one upload, not %d", key, amount)
			}
			pacedCount += 1
		}
		keyRules[key] = rule
	}
	if 1 < pacedCount {
		return nil, fmt.Errorf("storage quota: %d paced keys in one call", pacedCount)
	}
	limits, known := self.knownLimits()
	enforced := known && limits.Enforced
	keptKeys := slices.DeleteFunc(keys, func(key string) bool {
		rule := keyRules[key]
		// a dark rule neither counts nor refuses while nothing is enforced (owner decision 522)
		return storageQuotaUnmetered(rule) || (!enforced && rule.Dark())
	})
	if len(keptKeys) == 0 {
		return nil, nil
	}
	barrierKey := debitId.String()
	testHookBarrier("storage_quota.count.before", barrierKey)
	refusal, err := self.countKept(keptKeys, keyRules, keyAmounts, debitId, limits, enforced)
	testHookBarrier("storage_quota.count.after", barrierKey)
	return refusal, err
}

// CountRate's all-or-none count of the kept keys, which takes the lock.
func (self *StorageQuota) countKept(keptKeys []string, keyRules map[string]*QuotaRateRule, keyAmounts map[string]int64, debitId connect.Id, limits *QuotaLimits, enforced bool) (*QuotaRefusal, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.clock.Now()
	if countTime, ok := self.debitIdCountTimes[debitId]; ok && now.Sub(countTime) < self.settings.DebitIdLifetime {
		// a debit that passed answers pass again and counts nothing
		return nil, nil
	}
	counters := make([]*storageQuotaCounter, len(keptKeys))
	for i, key := range keptKeys {
		counter, err := self.counterWithLock(key, keyRules[key].Window, now)
		if err != nil {
			return nil, err
		}
		counters[i] = counter
	}
	// judge every counter before counting any: a refusal counts nothing and records nothing
	for i, key := range keptKeys {
		rule := keyRules[key]
		limit := quotaLimitNone
		switch {
		case rule.LimitKey == quotaLimitKeyDropUploadBytesPerDay:
			limit = max(self.settings.DropUploadMaxByteCount, rule.MinLimit)
		case enforced:
			limit = rule.Limit(limits)
		}
		if limit != quotaLimitNone && limit < counters[i].used+keyAmounts[key] {
			refusal := rule.Refusal(limits, counters[i].used, now)
			refusal.Limit = limit
			return refusal, nil
		}
	}
	for i, key := range keptKeys {
		counters[i].used += keyAmounts[key]
	}
	self.recordDebitIdWithLock(debitId, now)
	return nil, nil
}

// key's counter in the window holding now, emptied when its window turned, made when the store holds none. An error
// past RateCounterMaxCount once the counters of turned windows are dropped.
func (self *StorageQuota) counterWithLock(key string, window QuotaRateWindow, now time.Time) (*storageQuotaCounter, error) {
	windowIndex := window.Index(now)
	counter, ok := self.counters[key]
	if !ok {
		if self.settings.RateCounterMaxCount <= len(self.counters) {
			maps.DeleteFunc(self.counters, func(key string, counter *storageQuotaCounter) bool {
				return counter.windowIndex < counter.window.Index(now)
			})
		}
		if self.settings.RateCounterMaxCount <= len(self.counters) {
			return nil, fmt.Errorf("storage quota: %d rate counters in this window", len(self.counters))
		}
		counter = &storageQuotaCounter{window: window, windowIndex: windowIndex}
		self.counters[key] = counter
	}
	if counter.windowIndex != windowIndex {
		counter.windowIndex = windowIndex
		counter.used = 0
	}
	return counter, nil
}

// Keeps debitId as passed at now, forgetting lapsed ids, and the oldest past DebitIdMaxCount.
func (self *StorageQuota) recordDebitIdWithLock(debitId connect.Id, now time.Time) {
	if self.settings.DebitIdMaxCount <= 0 {
		return
	}
	for 0 < len(self.debits) {
		oldest := self.debits[0]
		if len(self.debitIdCountTimes) < self.settings.DebitIdMaxCount && now.Sub(oldest.countTime) < self.settings.DebitIdLifetime {
			break
		}
		self.debits = self.debits[1:]
		if countTime, ok := self.debitIdCountTimes[oldest.debitId]; ok && countTime.Equal(oldest.countTime) {
			delete(self.debitIdCountTimes, oldest.debitId)
		}
	}
	self.debits = append(self.debits, storageQuotaDebit{debitId: debitId, countTime: now})
	self.debitIdCountTimes[debitId] = now
}

// See the file header.
func (self *StorageQuota) Lease(ctx context.Context, networkId connect.Id, meter string) (QuotaLease, *QuotaRefusal, error) {
	return nil, nil, ErrStorageQuotaLease
}

// See the file header: nothing is sent. A nil batch is the caller's bug.
func (self *StorageQuota) ReportUsage(ctx context.Context, batch *UsageBatch) error {
	if batch == nil {
		return errors.New("storage quota: no batch")
	}
	return nil
}

// See the file header.
func (self *StorageQuota) OverLimit(ctx context.Context) (*QuotaOverLimit, error) {
	overLimit := &QuotaOverLimit{
		StorageNetworkIdRefusals: map[connect.Id]*QuotaRefusal{},
		SpentNetworkIdRefusals:   map[connect.Id]*QuotaRefusal{},
	}
	if self.caps == nil {
		return overLimit, nil
	}
	if refusal := self.caps.CapRefusal(); refusal != nil {
		copied := *refusal
		// no purchase or window lifts a holder's cap or its disk (QD-1534)
		copied.Upgrade = false
		copied.RetryAfterMs = 0
		overLimit.StorageNetworkIdRefusals[connect.Id(self.networkId)] = &copied
	}
	return overLimit, nil
}
