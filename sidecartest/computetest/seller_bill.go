// FakeSellerBill: a TEE seller's monthly bill (DESIGN-SECOND-PASS.md entry 25 §50.11, D-CACHE-25; INTEGRATION-SECOND-
// PASS.md §4's "a fake seller bill", new for CACHE-20), the export computeservice's cached-price check reads
// (computeservice.ComputeSellerBill). A test bills each model's cached input tokens for a month at the price a million
// it chooses, a tenth of input for one model and half for another, say, closes a month the seller billed no cached
// token in, fails a month's export, or makes the seller one that sends no such bill. Every read is recorded, so a test
// holds that the check read the closed month's bill and asked the seller nothing else: the fake answers nothing but the
// bill.
//
// Safe for concurrent use.

package computetest

import (
	"context"
	"errors"
	"math/big"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/model"
)

var (
	// A month the test neither billed nor closed: the seller's export has not closed it, so the check reads it again
	// later.
	ErrFakeSellerBillUnscripted = errors.New("computetest: the fake seller's bill has no such month")
	// A month whose export the test fails.
	ErrFakeSellerBillFailing = errors.New("computetest: the fake seller's bill export failed")
	// A bill line the fake cannot price: a negative count or price, or an amount past int64.
	ErrFakeSellerBillLine = errors.New("computetest: the fake seller's bill line does not price")
)

// A million tokens, the unit a price a million is per: a unit, not a limit.
const fakeSellerBillTokensPerMillion int64 = 1_000_000

// One month of the fake's bill.
type fakeSellerBillMonth struct {
	lines   []*computeservice.ComputeSellerBillLine
	failing bool
}

// A TEE seller's monthly bill. See the file header.
type FakeSellerBill struct {
	stateLock  sync.Mutex
	months     map[time.Time]*fakeSellerBillMonth
	notOffered bool
	reads      []time.Time
}

var _ computeservice.ComputeSellerBill = (*FakeSellerBill)(nil)

// A bill with no month closed.
func NewFakeSellerBill() *FakeSellerBill {
	return &FakeSellerBill{months: map[time.Time]*fakeSellerBillMonth{}}
}

// The month's entry, made closed and empty where none is. The caller holds stateLock.
func (self *FakeSellerBill) monthWithLock(month time.Time) *fakeSellerBillMonth {
	month = model.ComputeUtcMonth(month)
	entry := self.months[month]
	if entry == nil {
		entry = &fakeSellerBillMonth{lines: []*computeservice.ComputeSellerBillLine{}}
		self.months[month] = entry
	}
	return entry
}

// Closes month's bill with no cached token billed, but what Bill adds to it.
func (self *FakeSellerBill) Close(month time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.monthWithLock(month)
}

// Bills cachedTokens of modelId's cached input in month at nanoUsdPerMillion a million, the amount rounded up to the
// nano-USD, as a line of its own, closing the month. ErrFakeSellerBillLine where it cannot price.
func (self *FakeSellerBill) Bill(month time.Time, modelId string, cachedTokens int64, nanoUsdPerMillion int64) error {
	if cachedTokens < 0 || nanoUsdPerMillion < 0 {
		return ErrFakeSellerBillLine
	}
	amount := new(big.Int).Mul(big.NewInt(cachedTokens), big.NewInt(nanoUsdPerMillion))
	amount.Add(amount, big.NewInt(fakeSellerBillTokensPerMillion-1))
	amount.Quo(amount, big.NewInt(fakeSellerBillTokensPerMillion))
	if !amount.IsInt64() {
		return ErrFakeSellerBillLine
	}
	return self.BillLine(month, &computeservice.ComputeSellerBillLine{ModelId: modelId, CachedTokens: cachedTokens, CachedNanoUsd: amount.Int64()})
}

// Adds line to month's bill as given, closing the month: a test's way to write a line no price makes, a bill that
// does not read among them.
func (self *FakeSellerBill) BillLine(month time.Time, line *computeservice.ComputeSellerBillLine) error {
	if line == nil {
		return ErrFakeSellerBillLine
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entry := self.monthWithLock(month)
	copied := *line
	entry.lines = append(entry.lines, &copied)
	return nil
}

// Fails month's export while failing is set, closing the month.
func (self *FakeSellerBill) SetFailing(month time.Time, failing bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.monthWithLock(month).failing = failing
}

// Makes the seller one that sends no such bill, every read answering computeservice.ErrComputeNotOffered.
func (self *FakeSellerBill) SetNotOffered(notOffered bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.notOffered = notOffered
}

// The bill for month, as the seller's export gives it. See computeservice.ComputeSellerBill.
func (self *FakeSellerBill) CachedBill(ctx context.Context, month time.Time) ([]*computeservice.ComputeSellerBillLine, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.reads = append(self.reads, month)
	if self.notOffered {
		return nil, computeservice.ErrComputeNotOffered
	}
	entry := self.months[model.ComputeUtcMonth(month)]
	switch {
	case entry == nil:
		return nil, ErrFakeSellerBillUnscripted
	case entry.failing:
		return nil, ErrFakeSellerBillFailing
	}
	lines := make([]*computeservice.ComputeSellerBillLine, len(entry.lines))
	for i, line := range entry.lines {
		copied := *line
		lines[i] = &copied
	}
	return lines, nil
}

// Every month the bill was read for, in order.
func (self *FakeSellerBill) Reads() []time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.reads)
}
