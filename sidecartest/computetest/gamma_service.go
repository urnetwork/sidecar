// FakeGammaService: a provider's side of FakeGammaChain (gamma_chain.go), its registered service on its subnet and the
// account it keeps for each hotkey that spends there. A finalized spend credits its hotkey a nano-USD a unit; Charge
// takes what the provider bills a call; and BilledUsage is the usage export §10.7's reconciler reads, one UTC day at a
// time (computeservice.ComputeProviderBilling), which a test plants a mismatch in with AdjustBill.
//
// Mirror joins a FakeInferenceProvider's accounts to the service's: a spend credits both, so the calls its server
// takes, its balance endpoint and its 402 follow what the chain spent there, and each call it debits is a charge here,
// in the day's bill the reconciler reads.
//
// A provider that stops crediting is FakeGammaFaultUncredited: its spends stay on chain, in Missed, and in no balance.
//
// Safe for concurrent use.

package computetest

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/model"
)

var (
	// The hotkey's account does not cover the charge, as the provider's 402.
	ErrFakeGammaBalance = errors.New("computetest: the fake gamma service's account does not cover the charge")
	// The day has not ended, so its bill is not closed.
	ErrFakeGammaBillOpen = errors.New("computetest: the fake gamma service's bill for that day is not closed")
	// A bill export the test fails.
	ErrFakeGammaBillFailing = errors.New("computetest: the fake gamma service's bill export failed")
)

// Nano-USD in a micro-USD, what a provider's balance counts in: a unit, not a limit.
const fakeGammaNanoUsdPerMicro int64 = 1_000

// One finalized spend as the service reads it.
type FakeGammaCredit struct {
	Hotkey computeservice.GammaAccountId
	// Gamma in units, which is nano-USD.
	Units uint64
	// The finalized block and extrinsic that spent it.
	Block uint64
	Hash  computeservice.GammaHash
	Time  time.Time
}

// One charge to a hotkey's account.
type FakeGammaCharge struct {
	Hotkey  computeservice.GammaAccountId
	NanoUsd int64
	Time    time.Time
}

// A provider's service on its subnet. See the file header.
type FakeGammaService struct {
	chain  *FakeGammaChain
	netuid uint32
	hotkey computeservice.GammaAccountId

	stateLock      sync.Mutex
	hotkeyNanoUsd  map[computeservice.GammaAccountId]int64
	credits        []*FakeGammaCredit
	missed         []*FakeGammaCredit
	charges        []*FakeGammaCharge
	dayNanoUsd     map[time.Time]int64
	billDays       []time.Time
	billFailing    bool
	billNotOffered bool
	listeners      []func(credit *FakeGammaCredit)
}

var _ computeservice.ComputeProviderBilling = (*FakeGammaService)(nil)

func newFakeGammaService(chain *FakeGammaChain, netuid uint32, hotkey computeservice.GammaAccountId) *FakeGammaService {
	return &FakeGammaService{
		chain:         chain,
		netuid:        netuid,
		hotkey:        hotkey,
		hotkeyNanoUsd: map[computeservice.GammaAccountId]int64{},
		dayNanoUsd:    map[time.Time]int64{},
	}
}

// Its subnet.
func (self *FakeGammaService) Netuid() uint32 {
	return self.netuid
}

// Its registered service hotkey, S_P.
func (self *FakeGammaService) Hotkey() computeservice.GammaAccountId {
	return self.hotkey
}

// hotkey's balance, in nano-USD.
func (self *FakeGammaService) Balance(hotkey computeservice.GammaAccountId) int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.hotkeyNanoUsd[hotkey]
}

// Every spend credited, in order, copies.
func (self *FakeGammaService) Credits() []*FakeGammaCredit {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return copyFakeGammaCredits(self.credits)
}

// Every finalized spend the service did not credit, in order, copies.
func (self *FakeGammaService) Missed() []*FakeGammaCredit {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return copyFakeGammaCredits(self.missed)
}

func copyFakeGammaCredits(credits []*FakeGammaCredit) []*FakeGammaCredit {
	copies := make([]*FakeGammaCredit, len(credits))
	for i, credit := range credits {
		copied := *credit
		copies[i] = &copied
	}
	return copies
}

// Every charge, in order, copies.
func (self *FakeGammaService) Charges() []*FakeGammaCharge {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copies := make([]*FakeGammaCharge, len(self.charges))
	for i, charge := range self.charges {
		copied := *charge
		copies[i] = &copied
	}
	return copies
}

// Calls listener with each spend credited from now on, on the goroutine that finalized it and with no lock held.
func (self *FakeGammaService) OnCredited(listener func(credit *FakeGammaCredit)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.listeners = append(self.listeners, listener)
}

// From now on, credits provider's account of the same hotkey with each spend, in whole micro-USD, what the provider's
// balance counts in, a remainder under a micro-USD staying at the service alone; and charges each call provider debits
// to the hotkey's account here, into the UTC day's bill. The provider decided the call on its own balance, so the charge
// stands whatever is left here: a balance a test gave the provider beside the chain's takes the service's below zero.
func (self *FakeGammaService) Mirror(provider *FakeInferenceProvider) {
	self.OnCredited(func(credit *FakeGammaCredit) {
		provider.AddBalance(credit.Hotkey.Ss58(), int64(min(credit.Units, math.MaxInt64))/fakeGammaNanoUsdPerMicro)
	})
	provider.OnCharged(func(hotkey string, chargeMicro int64) {
		// every hotkey a provider trusts is an SS58 address
		accountId, err := computeservice.ParseGammaAccountId(hotkey)
		if err != nil {
			panic(fmt.Errorf("%w: a charge to %q: %w", ErrFakeGammaInvalid, hotkey, err))
		}
		self.charge(accountId, chargeMicro*fakeGammaNanoUsdPerMicro)
	})
}

func (self *FakeGammaService) charge(hotkey computeservice.GammaAccountId, nanoUsd int64) {
	now := self.chain.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.chargeWithLock(hotkey, nanoUsd, now)
}

func (self *FakeGammaService) chargeWithLock(hotkey computeservice.GammaAccountId, nanoUsd int64, now time.Time) {
	self.hotkeyNanoUsd[hotkey] -= nanoUsd
	self.charges = append(self.charges, &FakeGammaCharge{Hotkey: hotkey, NanoUsd: nanoUsd, Time: now})
	self.dayNanoUsd[model.ComputeUtcDay(now)] += nanoUsd
}

func (self *FakeGammaService) credit(credit *FakeGammaCredit) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.credits = append(self.credits, credit)
	self.hotkeyNanoUsd[credit.Hotkey] += int64(min(credit.Units, math.MaxInt64))
}

func (self *FakeGammaService) miss(credit *FakeGammaCredit) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.missed = append(self.missed, credit)
}

func (self *FakeGammaService) tell(credit *FakeGammaCredit) {
	listeners := func() []func(credit *FakeGammaCredit) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return append([]func(credit *FakeGammaCredit){}, self.listeners...)
	}()
	for _, listener := range listeners {
		copied := *credit
		listener(&copied)
	}
}

// Charges nanoUsd to hotkey's account now, into the UTC day's bill, or refuses where the balance is short of it.
func (self *FakeGammaService) Charge(hotkey computeservice.GammaAccountId, nanoUsd int64) error {
	if nanoUsd <= 0 {
		return fmt.Errorf("%w: a charge is positive", ErrFakeGammaInvalid)
	}
	now := self.chain.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.hotkeyNanoUsd[hotkey] < nanoUsd {
		return fmt.Errorf("%w: %d of %d nano-USD", ErrFakeGammaBalance, self.hotkeyNanoUsd[hotkey], nanoUsd)
	}
	self.chargeWithLock(hotkey, nanoUsd, now)
	return nil
}

// Moves day's bill by nanoUsd without a charge: a mismatch the reconciler must page on.
func (self *FakeGammaService) AdjustBill(day time.Time, nanoUsd int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.dayNanoUsd[model.ComputeUtcDay(day)] += nanoUsd
}

// Fails each read of the bill while failing is set.
func (self *FakeGammaService) SetBillFailing(failing bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.billFailing = failing
}

// Makes the provider one that exports no usage: a read answers computeservice.ErrComputeNotOffered.
func (self *FakeGammaService) SetBillNotOffered(notOffered bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.billNotOffered = notOffered
}

// The days whose bill was read, in order.
func (self *FakeGammaService) BillReads() []time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]time.Time{}, self.billDays...)
}

// What the provider billed on a closed UTC day, in nano-USD: 0 for a day with no charge. See
// computeservice.ComputeProviderBilling.
func (self *FakeGammaService) BilledUsage(ctx context.Context, day time.Time) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	day = model.ComputeUtcDay(day)
	now := self.chain.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.billDays = append(self.billDays, day)
	switch {
	case self.billNotOffered:
		return 0, computeservice.ErrComputeNotOffered
	case self.billFailing:
		return 0, ErrFakeGammaBillFailing
	case now.Before(day.AddDate(0, 0, 1)):
		return 0, fmt.Errorf("%w: %s", ErrFakeGammaBillOpen, day.Format(time.DateOnly))
	}
	return self.dayNanoUsd[day], nil
}
