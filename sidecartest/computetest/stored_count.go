// computetest.FakeStoredCount (INTEGRATION.md 10.8 item 17; TIER-19, TIER-23 to TIER-29): the hosted store's hourly
// stored count, controller.ComputeStorageSampler, in either of two uses, every sample logged.
//
//	NewFakeStoredCount     scripts the count: SetStoredBytes names each network's logical bytes, live and retained, and
//	                       the hourly charge reads them, for a case about the ledger alone, with no evs
//	RecordStoredCount      passes another sampler's through, server's over network_quota_state in a world with a real
//	                       evs, and logs what it answered
//
// Samples reads what the hourly charge was told of a network, hour by hour, beside which a case holds the charge's row
// and the reserve's move. A scripted count asked before any network is set answers ErrFakeStoredCountUnscripted: an
// empty sample releases every reserve, so it is never a default.
//
//	FakeStoredCountFaultDown       the page fails, as a store that is down does
//	FakeStoredCountFaultReordered  the page answers out of network order, which the charge must stop at
//
// Safe for concurrent use.

package computetest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
)

var (
	// A scripted count was asked before any network was set.
	ErrFakeStoredCountUnscripted = errors.New("computetest: the stored count was asked before a test set one")
	// The armed outage's answer.
	ErrFakeStoredCountDown = errors.New("computetest: the stored count is down")
	// Bytes or a fault the count cannot take.
	ErrFakeStoredCountArgs = errors.New("computetest: the stored count cannot take that")
)

// How a page fails. Identifiers.
type FakeStoredCountFault string

const (
	FakeStoredCountFaultDown      FakeStoredCountFault = "down"
	FakeStoredCountFaultReordered FakeStoredCountFault = "reordered"
)

// One network's count as a page answered it.
type FakeStoredSample struct {
	Time            time.Time
	NetworkId       operator.Id
	StoredByteCount int64
}

// See the file header.
type FakeStoredCount struct {
	clock  sidecar.Clock
	source controller.ComputeStorageSampler

	stateLock      sync.Mutex
	scripted       bool
	networkBytes   map[operator.Id]int64
	samples        []*FakeStoredSample
	pageCount      int
	faultRemaining map[FakeStoredCountFault]int
	faultActed     map[FakeStoredCountFault]int
}

var _ controller.ComputeStorageSampler = (*FakeStoredCount)(nil)

// A scripted count, its samples timed by clock.
func NewFakeStoredCount(clock sidecar.Clock) *FakeStoredCount {
	return RecordStoredCount(nil, clock)
}

// source's count, recorded.
func RecordStoredCount(source controller.ComputeStorageSampler, clock sidecar.Clock) *FakeStoredCount {
	return &FakeStoredCount{clock: clock, source: source, networkBytes: map[operator.Id]int64{},
		faultRemaining: map[FakeStoredCountFault]int{}, faultActed: map[FakeStoredCountFault]int{}}
}

// Sets networkId's logical stored bytes from the next sample on; 0 leaves it out of the sample, as a network whose
// bytes all went.
func (self *FakeStoredCount) SetStoredBytes(networkId operator.Id, byteCount int64) error {
	if self.source != nil || byteCount < 0 || networkId == (operator.Id{}) {
		return fmt.Errorf("%w: %d bytes of %s", ErrFakeStoredCountArgs, byteCount, networkId)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.scripted = true
	self.networkBytes[networkId] = byteCount
	return nil
}

// Arms fault on the next count pages.
func (self *FakeStoredCount) Arm(fault FakeStoredCountFault, count int) error {
	if fault != FakeStoredCountFaultDown && fault != FakeStoredCountFaultReordered || count < 0 {
		return fmt.Errorf("%w: the fault %q for %d pages", ErrFakeStoredCountArgs, fault, count)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.faultRemaining[fault] = count
	return nil
}

// How many pages fault acted on. A page of fewer than two networks cannot be reordered, and does not spend one.
func (self *FakeStoredCount) Acted(fault FakeStoredCountFault) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.faultActed[fault]
}

// Every sample answered of networkId, oldest first, copies; the zero id reads every network's.
func (self *FakeStoredCount) Samples(networkId operator.Id) []*FakeStoredSample {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	samples := []*FakeStoredSample{}
	for _, sample := range self.samples {
		if networkId == (operator.Id{}) || sample.NetworkId == networkId {
			copied := *sample
			samples = append(samples, &copied)
		}
	}
	return samples
}

// How many pages were asked, the failed ones among them.
func (self *FakeStoredCount) PageCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.pageCount
}

func (self *FakeStoredCount) actWithLock(fault FakeStoredCountFault) bool {
	if self.faultRemaining[fault] == 0 {
		return false
	}
	self.faultRemaining[fault] -= 1
	self.faultActed[fault] += 1
	return true
}

// The hourly charge's read (controller.ComputeStorageSampler).
func (self *FakeStoredCount) StorageSample(ctx context.Context, after *operator.Id, limit int) ([]*controller.ComputeStorageSample, error) {
	down := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.pageCount += 1
		return self.actWithLock(FakeStoredCountFaultDown)
	}()
	if down {
		return nil, ErrFakeStoredCountDown
	}
	page, err := self.page(ctx, after, limit)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 1 < len(page) && self.actWithLock(FakeStoredCountFaultReordered) {
		page = slices.Clone(page)
		slices.Reverse(page)
	}
	now := self.clock.Now()
	for _, sample := range page {
		self.samples = append(self.samples, &FakeStoredSample{Time: now, NetworkId: sample.NetworkId, StoredByteCount: sample.StoredByteCount})
	}
	return page, nil
}

func (self *FakeStoredCount) page(ctx context.Context, after *operator.Id, limit int) ([]*controller.ComputeStorageSample, error) {
	if self.source != nil {
		return self.source.StorageSample(ctx, after, limit)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.scripted {
		return nil, ErrFakeStoredCountUnscripted
	}
	page := []*controller.ComputeStorageSample{}
	for networkId, byteCount := range self.networkBytes {
		if 0 < byteCount && (after == nil || 0 < networkId.Cmp(*after)) {
			page = append(page, &controller.ComputeStorageSample{NetworkId: networkId, StoredByteCount: byteCount})
		}
	}
	slices.SortFunc(page, func(a *controller.ComputeStorageSample, b *controller.ComputeStorageSample) int {
		return a.NetworkId.Cmp(b.NetworkId)
	})
	return page[:min(limit, len(page))], nil
}
