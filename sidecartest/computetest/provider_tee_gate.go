//go:build !js

// computetest.FakeTeeAuthority (CTEST-M15-01; TEEP-5, TEEP-6, TEEP-11; DESIGN-COMPUTE §4.7's G-PROV-chutes, §9.7): what a
// deployment supplies for a TEE provider before its models sell, as computeservice.ComputeTeeAuthority: the account's and
// the technical checks of its gate, the provider's quote, and its billing records read by the operation the broker bound
// before the send.
//
//	gate     SetAccountPassed and SetTechnicalPassed: a check not passed refuses with ErrFakeTeeGate, so no call is
//	         admitted. The technical check also holds the signed line to the routes the provider serves
//	quote    one stable contract a model: its worst case in the account's units, a micro-USD each, or a nano-USD where the
//	         account is one of gamma (computeservice.ComputeChutesGammaUnit)
//	billing  the TEE half's usage records, found by the nonce the operation bound. A call the provider refused is vouched
//	         unserved; one it holds no record of is an error, which leaves the operation open for recovery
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

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
)

var (
	// A gate check the test has not passed.
	ErrFakeTeeGate = errors.New("computetest: the provider's gate has not passed")
	// An operation the authority was never bound to, or one the provider holds no record of.
	ErrFakeTeeOperation = errors.New("computetest: no billing record of this operation")
)

// A micro-USD, which every charge is counted in, in nano-USD.
const fakeTeeMicroNanoUsd = 1000

// The settings (QD-702).
type FakeTeeAuthoritySettings struct {
	// How long a check stands from the moment it passed, and a quote from the authority's making. The broker compares a
	// call's terms at each step, so neither moves with the clock.
	CheckLifetime time.Duration
	QuoteLifetime time.Duration
}

// The defaults, the only place one is set.
func DefaultFakeTeeAuthoritySettings() *FakeTeeAuthoritySettings {
	return &FakeTeeAuthoritySettings{CheckLifetime: 30 * 24 * time.Hour, QuoteLifetime: 30 * 24 * time.Hour}
}

// What NewFakeTeeAuthority builds on.
type FakeTeeAuthorityArgs struct {
	// Nil takes DefaultFakeTeeAuthoritySettings.
	Settings *FakeTeeAuthoritySettings
	// Required: the provider whose records it reads.
	Service *FakeTeeService
	// The account the deployment configured, as ComputeChutesUsdcSettings names it.
	AccountId string
	UnitId    string
}

// See the file header.
type FakeTeeAuthority struct {
	settings *FakeTeeAuthoritySettings
	service  *FakeTeeService
	account  computeservice.ComputeTeeEligibility
	until    time.Time
	// the account's unit, in nano-USD, a divisor of a micro-USD
	unitNanoUsd int64

	stateLock sync.Mutex
	// until when each check stands, zero where it has not passed
	accountUntil   time.Time
	technicalUntil time.Time
	bound          map[sidecar.Id]computeservice.ComputeTeeLookup
	// the keys of bound, the first bound first
	boundKeys []sidecar.Id
	calls     []string
}

var _ computeservice.ComputeTeeAuthority = (*FakeTeeAuthority)(nil)

// An authority over args, both of its gate's checks passed.
func NewFakeTeeAuthority(args *FakeTeeAuthorityArgs) (*FakeTeeAuthority, error) {
	if args == nil || args.Service == nil || args.AccountId == "" || args.UnitId == "" {
		return nil, fmt.Errorf("%w: an authority needs its provider and account", ErrFakeProviderInvalid)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultFakeTeeAuthoritySettings()
	}
	authority := &FakeTeeAuthority{
		settings: settings, service: args.Service,
		account: computeservice.ComputeTeeEligibility{AccountId: args.AccountId, UnitId: args.UnitId},
		until:   args.Service.clock.Now().Add(settings.QuoteLifetime).UTC().Truncate(time.Millisecond),
		bound:   map[sidecar.Id]computeservice.ComputeTeeLookup{},

		unitNanoUsd: fakeTeeMicroNanoUsd,
	}
	if args.UnitId == computeservice.ComputeChutesGammaUnit {
		authority.unitNanoUsd = 1
	}
	authority.SetAccountPassed(true)
	authority.SetTechnicalPassed(true)
	return authority, nil
}

// Whether the gate's check of the account (E5: that a payment credited it) stands passed, from now for CheckLifetime.
func (self *FakeTeeAuthority) SetAccountPassed(passed bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.accountUntil = self.checkUntil(passed)
}

// Whether its technical checks (E1 to E4, E6, E7) do.
func (self *FakeTeeAuthority) SetTechnicalPassed(passed bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.technicalUntil = self.checkUntil(passed)
}

// Every method the broker called, in order, by name.
func (self *FakeTeeAuthority) Calls() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.calls)
}

// The operations bound before their sends, in the order they were bound.
func (self *FakeTeeAuthority) Bound() []computeservice.ComputeTeeLookup {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	bound := []computeservice.ComputeTeeLookup{}
	for _, opKey := range self.boundKeys {
		bound = append(bound, self.bound[opKey])
	}
	return bound
}

func (self *FakeTeeAuthority) call(name string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.calls = append(self.calls, name)
}

func (self *FakeTeeAuthority) checkUntil(passed bool) time.Time {
	if !passed {
		return time.Time{}
	}
	return self.service.clock.Now().Add(self.settings.CheckLifetime).UTC().Truncate(time.Millisecond)
}

// A lapsed check answers its past expiry, which the gate refuses.
func (self *FakeTeeAuthority) eligible(until time.Time, check string) (computeservice.ComputeTeeEligibility, error) {
	if until.IsZero() {
		return computeservice.ComputeTeeEligibility{}, fmt.Errorf("%w: %s", ErrFakeTeeGate, check)
	}
	eligibility := self.account
	eligibility.Until = until
	return eligibility, nil
}

// See computeservice.ComputeTeeAuthority.
func (self *FakeTeeAuthority) CheckAccount(ctx context.Context, now time.Time) (computeservice.ComputeTeeEligibility, error) {
	self.call("CheckAccount")
	self.stateLock.Lock()
	until := self.accountUntil
	self.stateLock.Unlock()
	return self.eligible(until, "the account's check")
}

// See computeservice.ComputeTeeAuthority: the signed line must name the routes the provider serves.
func (self *FakeTeeAuthority) CheckTechnical(ctx context.Context, line *sidecar.ComputePolicyProvider, now time.Time) (computeservice.ComputeTeeEligibility, error) {
	self.call("CheckTechnical")
	served := self.service.PolicyProvider()
	if line == nil || line.Id != served.Id || line.Transport == nil || line.Transport.Evidence != served.Transport.Evidence ||
		line.Transport.InstanceList != served.Transport.InstanceList || line.Transport.Invoke != served.Transport.Invoke {
		return computeservice.ComputeTeeEligibility{}, fmt.Errorf("%w: the signed line names other routes than the provider's", ErrFakeTeeGate)
	}
	self.stateLock.Lock()
	until := self.technicalUntil
	self.stateLock.Unlock()
	return self.eligible(until, "the technical checks")
}

func (self *FakeTeeAuthority) model(modelId string) (*FakeInferenceModel, error) {
	self.service.stateLock.Lock()
	defer self.service.stateLock.Unlock()
	served := self.service.modelWithLock(modelId)
	if served == nil {
		return nil, fmt.Errorf("%w: model %q", ErrFakeTeeUnserved, modelId)
	}
	return served.Model, nil
}

// A charge in the account's units.
func (self *FakeTeeAuthority) units(microUsd int64) int64 {
	return microUsd * fakeTeeMicroNanoUsd / self.unitNanoUsd
}

func (self *FakeTeeAuthority) contract(modelId string) string {
	return self.service.slug + " contract " + modelId
}

// See computeservice.ComputeTeeAuthority: the model's whole window in and its longest answer out.
func (self *FakeTeeAuthority) Quote(ctx context.Context, modelId string, catalogVersion uint64) (computeservice.ComputeTeeQuote, error) {
	self.call("Quote")
	served, err := self.model(modelId)
	if err != nil {
		return computeservice.ComputeTeeQuote{}, err
	}
	worst := &FakeInferenceUsage{InputTokens: uint64(served.ContextWindow), OutputTokens: uint64(served.MaxOutput)}
	return computeservice.ComputeTeeQuote{
		ContractId: self.contract(modelId), BillingScope: self.service.slug + " " + modelId, Until: self.until,
		ReserveUnits: self.units(served.chargeMicro(worst)), NanoUsdPerUnit: self.unitNanoUsd,
	}, nil
}

// See computeservice.ComputeTeeAuthority.
func (self *FakeTeeAuthority) Bind(ctx context.Context, lookup computeservice.ComputeTeeLookup) (computeservice.ComputeTeeLookup, error) {
	self.call("Bind")
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	bound, ok := self.bound[lookup.OpKey]
	if ok && bound != lookup {
		return computeservice.ComputeTeeLookup{}, fmt.Errorf("%w: operation %s bound twice", ErrFakeTeeOperation, lookup.OpKey)
	}
	if !ok {
		self.bound[lookup.OpKey] = lookup
		self.boundKeys = append(self.boundKeys, lookup.OpKey)
	}
	return lookup, nil
}

// record as the broker reads a provider's usage.
func fakeTeeComputeUsage(record *FakeUsageRecord) computeservice.ComputeUsage {
	usage := computeservice.ComputeUsage{State: computeservice.ComputeUsageFinished, ModelId: record.ModelId, RequestId: record.ProviderRequestId}
	if record.Usage != nil {
		usage.InputTokens, usage.OutputTokens = record.Usage.InputTokens, record.Usage.OutputTokens
		usage.CachedInputTokens, usage.ReasoningTokens = record.Usage.CachedInputTokens, record.Usage.ReasoningTokens
	}
	return usage
}

// See computeservice.ComputeTeeAuthority: the record under the operation's nonce, which it names by the operation's key
// for the daily reconciliation.
func (self *FakeTeeAuthority) Lookup(ctx context.Context, lookup computeservice.ComputeTeeLookup) (computeservice.ComputeTeeBill, error) {
	self.call("Lookup")
	self.stateLock.Lock()
	bound, ok := self.bound[lookup.OpKey]
	self.stateLock.Unlock()
	if !ok || bound != lookup {
		return computeservice.ComputeTeeBill{}, fmt.Errorf("%w: %s was not bound", ErrFakeTeeOperation, lookup.OpKey)
	}
	records := self.service.records
	record, err := records.ByNonceDigest(lookup.NonceDigest[:])
	if errors.Is(err, ErrFakeUsageRecordUnknown) && records.Unserved(lookup.NonceDigest[:]) {
		return computeservice.ComputeTeeBill{Lookup: lookup, Unserved: true}, nil
	}
	if err != nil {
		return computeservice.ComputeTeeBill{}, fmt.Errorf("%w: %w", ErrFakeTeeOperation, err)
	}
	if record.ModelId != lookup.ModelId || record.InstanceId != lookup.InstanceId {
		return computeservice.ComputeTeeBill{}, fmt.Errorf("%w: the record is of another model or instance", ErrFakeTeeOperation)
	}
	if err := records.Name(record.ProviderRequestId, lookup.OpKey[:]); err != nil {
		return computeservice.ComputeTeeBill{}, err
	}
	return computeservice.ComputeTeeBill{Lookup: lookup, Usage: fakeTeeComputeUsage(record), Units: self.units(record.ChargeMicroUsd)}, nil
}

// See computeservice.ComputeTeeAuthority: the contract's price of usage, worked out apart from the record's charge.
func (self *FakeTeeAuthority) Price(ctx context.Context, contractId string, usage computeservice.ComputeUsage) (int64, error) {
	self.call("Price")
	served, err := self.model(usage.ModelId)
	if err != nil {
		return 0, err
	}
	if contractId != self.contract(usage.ModelId) {
		return 0, fmt.Errorf("%w: contract %q", ErrFakeTeeOperation, contractId)
	}
	return self.units(served.chargeMicro(&FakeInferenceUsage{
		InputTokens: usage.InputTokens, OutputTokens: usage.OutputTokens, CachedInputTokens: usage.CachedInputTokens, ReasoningTokens: usage.ReasoningTokens,
	})), nil
}

// See computeservice.ComputeTeeAuthority: the record of the provider's own id.
func (self *FakeTeeAuthority) Usage(ctx context.Context, providerRequestId string) (*computeservice.ComputeUsage, error) {
	self.call("Usage")
	record, err := self.service.records.ByProviderRequestId(providerRequestId)
	if err != nil {
		return nil, err
	}
	usage := fakeTeeComputeUsage(record)
	return &usage, nil
}
