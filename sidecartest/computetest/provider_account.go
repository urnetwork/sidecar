// computetest.FakeProviderAccount (CTEST-M15-01; TEEP-6; DESIGN-COMPUTE §4.6, §9.7, §10.4, D-TEEP-2): URnetwork's prepaid
// US-dollar account at a TEE provider paid directly. It stands behind the two seams computeservice reads such a provider
// through: ComputeProvider's Balance, which the hourly top-up job reads (Provider), and ComputeDirectUsdUsageSource, which
// the daily reconciliation reads.
//
//	balance    what the account opened with, plus each transfer once it lands, less the charge of every usage record. It
//	           may not fall below nothing: a provider refuses calls before that, so a test sizes its calls
//	transfers  Send records a transfer the operator made; it lands TopUpDelay later on the clock, two days by default, or
//	           when Delay says; Withhold keeps one from ever landing
//	records    FakeUsageRecords, the TEE half's own (FakeTeeService.Records) or one of this account's: Drop a record for a
//	           charge the provider knows nothing of, Add one for a request URnetwork never charged. A record not yet named
//	           by URnetwork's request id (FakeUsageRecords.Name) bills but answers no lookup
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
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/model"
)

var (
	// The account's API is failing (SetFailing).
	ErrFakeAccountFailing = errors.New("computetest: the provider account is failing")
	// A transfer the account does not know, or one sent twice.
	ErrFakeAccountTransfer = errors.New("computetest: no such transfer to the provider account")
	// A bill past the count asked for.
	ErrFakeAccountBill = errors.New("computetest: the provider's bill holds more records than asked for")
)

// The settings (QD-702).
type FakeProviderAccountSettings struct {
	// How long a transfer takes to land: two days, TEEP-6's rail.
	TopUpDelay time.Duration
}

// The defaults, the only place one is set.
func DefaultFakeProviderAccountSettings() *FakeProviderAccountSettings {
	return &FakeProviderAccountSettings{TopUpDelay: 48 * time.Hour}
}

// What NewFakeProviderAccount builds on.
type FakeProviderAccountArgs struct {
	// Nil takes DefaultFakeProviderAccountSettings.
	Settings *FakeProviderAccountSettings
	// Required.
	Clock sidecar.Clock
	// The provider's slug, which Provider answers as.
	ProviderId computeservice.ComputeProviderId
	// What it opens with.
	BalanceNanoUsd int64
	// Nil takes records of its own.
	Records *FakeUsageRecords
}

// One transfer to the account.
type FakeProviderTransfer struct {
	Id            string
	AmountNanoUsd int64
	Sent          time.Time
	// When it is credited; zero for never.
	Lands time.Time
}

// See the file header.
type FakeProviderAccount struct {
	settings   *FakeProviderAccountSettings
	clock      sidecar.Clock
	providerId computeservice.ComputeProviderId
	records    *FakeUsageRecords

	stateLock      sync.Mutex
	openingNanoUsd int64
	transfers      []*FakeProviderTransfer
	failing        bool
	balanceReads   []time.Time
	billReads      []time.Time
	usageReads     []time.Time
}

var _ computeservice.ComputeDirectUsdUsageSource = (*FakeProviderAccount)(nil)

func NewFakeProviderAccount(args *FakeProviderAccountArgs) (*FakeProviderAccount, error) {
	if args == nil || args.Clock == nil || args.ProviderId == "" || args.BalanceNanoUsd < 0 {
		return nil, fmt.Errorf("%w: an account needs a clock, a provider and a balance not below nothing", ErrFakeProviderInvalid)
	}
	settings, records := args.Settings, args.Records
	if settings == nil {
		settings = DefaultFakeProviderAccountSettings()
	}
	if records == nil {
		records = NewFakeUsageRecords()
	}
	return &FakeProviderAccount{
		settings: settings, clock: args.Clock, providerId: args.ProviderId, records: records, openingNanoUsd: args.BalanceNanoUsd,
	}, nil
}

// The usage records it bills by.
func (self *FakeProviderAccount) Records() *FakeUsageRecords {
	return self.records
}

// Records a transfer of amountNanoUsd sent now under id, to land after the settings' delay.
func (self *FakeProviderAccount) Send(id string, amountNanoUsd int64) (*FakeProviderTransfer, error) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if id == "" || amountNanoUsd <= 0 || self.transferWithLock(id) != nil {
		return nil, fmt.Errorf("%w: %q of %d", ErrFakeAccountTransfer, id, amountNanoUsd)
	}
	transfer := &FakeProviderTransfer{Id: id, AmountNanoUsd: amountNanoUsd, Sent: now, Lands: now.Add(self.settings.TopUpDelay)}
	self.transfers = append(self.transfers, transfer)
	copied := *transfer
	return &copied, nil
}

func (self *FakeProviderAccount) transferWithLock(id string) *FakeProviderTransfer {
	for _, transfer := range self.transfers {
		if transfer.Id == id {
			return transfer
		}
	}
	return nil
}

// Makes the transfer of id land by later than it would have.
func (self *FakeProviderAccount) Delay(id string, by time.Duration) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	transfer := self.transferWithLock(id)
	if transfer == nil || transfer.Lands.IsZero() {
		return fmt.Errorf("%w: %q", ErrFakeAccountTransfer, id)
	}
	transfer.Lands = transfer.Lands.Add(by)
	return nil
}

// Keeps the transfer of id from ever landing.
func (self *FakeProviderAccount) Withhold(id string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	transfer := self.transferWithLock(id)
	if transfer == nil {
		return fmt.Errorf("%w: %q", ErrFakeAccountTransfer, id)
	}
	transfer.Lands = time.Time{}
	return nil
}

// Every transfer, oldest first, copies.
func (self *FakeProviderAccount) Transfers() []*FakeProviderTransfer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	transfers := []*FakeProviderTransfer{}
	for _, transfer := range self.transfers {
		copied := *transfer
		transfers = append(transfers, &copied)
	}
	return transfers
}

// Whether the transfer of id has been credited by now, and how much of it.
func (self *FakeProviderAccount) Credited(id string) (int64, error) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	transfer := self.transferWithLock(id)
	if transfer == nil {
		return 0, fmt.Errorf("%w: %q", ErrFakeAccountTransfer, id)
	}
	if transfer.Lands.IsZero() || now.Before(transfer.Lands) {
		return 0, nil
	}
	return transfer.AmountNanoUsd, nil
}

// Makes every read of the account fail, or answer again.
func (self *FakeProviderAccount) SetFailing(failing bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.failing = failing
}

// When the balance, the daily bill, and a single request's record were read, oldest first.
func (self *FakeProviderAccount) BalanceReads() []time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.balanceReads)
}

func (self *FakeProviderAccount) BillReads() []time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.billReads)
}

func (self *FakeProviderAccount) UsageReads() []time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.usageReads)
}

// The balance now, in nano-USD, as the provider's API answers it.
func (self *FakeProviderAccount) Balance(ctx context.Context) (operator.NanoCents, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	now := self.clock.Now()
	spent := int64(0)
	for _, record := range self.records.All() {
		spent += record.ChargeMicroUsd * 1000
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.balanceReads = append(self.balanceReads, now)
	if self.failing {
		return 0, ErrFakeAccountFailing
	}
	balance := self.openingNanoUsd - spent
	for _, transfer := range self.transfers {
		if !transfer.Lands.IsZero() && !now.Before(transfer.Lands) {
			balance += transfer.AmountNanoUsd
		}
	}
	return operator.NanoCents(balance), nil
}

// record as computeservice reads a provider's; only a named one can be asked for.
func fakeDirectUsdUsage(record *FakeUsageRecord) *computeservice.ComputeDirectUsdUsage {
	usage := &computeservice.ComputeDirectUsdUsage{
		ProviderRequestId: record.ProviderRequestId, State: computeservice.ComputeUsageFinished, ChargeNanoUsd: record.ChargeMicroUsd * 1000,
	}
	copy(usage.RequestId[:], record.RequestId)
	if record.Usage != nil {
		usage.Units = model.ComputeUnits{
			InputTokens: int64(record.Usage.InputTokens), OutputTokens: int64(record.Usage.OutputTokens),
			CachedTokens:         int64(record.Usage.CachedInputTokens),
			CacheWriteTokens:     int64(record.Usage.CacheWriteTokens + record.Usage.CacheLongWriteTokens),
			CacheWriteLongTokens: int64(record.Usage.CacheLongWriteTokens),
		}
	}
	return usage
}

// See computeservice.ComputeDirectUsdUsageSource: nil where the provider has no record.
func (self *FakeProviderAccount) RequestUsage(ctx context.Context, requestId operator.Id) (*computeservice.ComputeDirectUsdUsage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	self.usageReads = append(self.usageReads, self.clock.Now())
	failing := self.failing
	self.stateLock.Unlock()
	if failing {
		return nil, ErrFakeAccountFailing
	}
	record, err := self.records.ByRequestId(requestId[:])
	switch {
	case errors.Is(err, ErrFakeUsageRecordUnknown):
		return nil, nil
	case err != nil:
		return nil, err
	}
	return fakeDirectUsdUsage(record), nil
}

// See computeservice.ComputeDirectUsdUsageSource: every record started in the UTC day.
func (self *FakeProviderAccount) BilledDay(ctx context.Context, dayStart time.Time, maxCount int) ([]*computeservice.ComputeDirectUsdUsage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	self.billReads = append(self.billReads, self.clock.Now())
	failing := self.failing
	self.stateLock.Unlock()
	if failing {
		return nil, ErrFakeAccountFailing
	}
	billed := []*computeservice.ComputeDirectUsdUsage{}
	for _, record := range self.records.All() {
		if !record.Started.Before(dayStart) && record.Started.Before(dayStart.Add(24*time.Hour)) {
			billed = append(billed, fakeDirectUsdUsage(record))
		}
	}
	if maxCount < len(billed) {
		return nil, fmt.Errorf("%w: %d, past %d", ErrFakeAccountBill, len(billed), maxCount)
	}
	return billed, nil
}

// The provider's adapter as the top-up job reads it: its id and this account's balance; every other call not offered.
func (self *FakeProviderAccount) Provider() computeservice.ComputeProvider {
	return &fakeAccountProvider{ComputeProviderBase: computeservice.ComputeProviderBase{ProviderId: self.providerId}, account: self}
}

type fakeAccountProvider struct {
	computeservice.ComputeProviderBase
	account *FakeProviderAccount
}

// See computeservice.ComputeProvider.
func (self *fakeAccountProvider) Balance(ctx context.Context) (operator.NanoCents, error) {
	return self.account.Balance(ctx)
}
