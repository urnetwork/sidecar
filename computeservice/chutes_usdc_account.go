// Chutes' prepaid account holds under CO-97 and QD-2020. Gamma and the explicit K-112 USDC
// fallback use different accounts and units. Each call uses the provider's contracted unit.
// Neither funding source can cover the other's reservations.
//
// A new call is admitted only while both hold, each checked again for every call:
//
//  1. the selected payment gate (chutes_usdc_gate.go): the account authority and the technical gate each verify current evidence
//     bound to the configured account, under the newest verified policy, current and carrying Chutes' TEE line.
//     Otherwise capacity, reason provider, as the direct path refuses a provider it does not serve;
//  2. the account's room (§10.4): its newest balance, at most BalanceMaxAge old, less its open reservations and the
//     served cost no balance reflects yet, covers the call's reservation, which the store records under the broker's
//     request id in the same transaction. Too little room is capacity, reason account ("A provider whose account cannot
//     cover the hold is capacity, with a retry time", §6.6); a balance missing or too old is capacity, reason
//     account_stale. An account whose row other calls keep past the lock's wait is capacity too, reason account_busy:
//     nothing was reserved, and the call may come again. Each carries CapacityRetryAfter.
//
// The gate is asked before the store, so a provider that does not qualify reserves nothing. Settlement asks neither: a
// call admitted settles whatever the gate says now, as the registry's Reachable lets work under way settle. The
// provider's usage record, which the billing authority linked to the broker's request and put in the account's unit,
// must match the call's expected cost exactly (computeUsdcReconcileRequest); only then does the store, in one
// transaction, claim the provider's billing id for the request and move its reservation to served cost. Pending,
// missing and mismatched usage, and a billing id another request claimed, leave the reservation standing. A call the
// provider never served is released with no served cost.
//
// What production lacks (G-PROV-chutes or K-112): the approved account and technical authorities, the account
// and its unit, the funding rail and rules, the price and billing contract that puts a call's worst case and its usage
// in the account's unit. ComputeEngine.chutesUsdcAccount binds the primary store to an explicit installation.
// Without it no Chutes line passes the catalog boundary or reserves any account balance.
//
// An account is safe for concurrent use: it holds nothing that changes, and its sources, verifiers and store must be
// safe.

package computeservice

import (
	"context"
	"errors"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// The account's settings (QD-702), each default set only by DefaultComputeChutesUsdcSettings. An account reads its
// settings and never changes them.
type ComputeChutesUsdcSettings struct {
	// The account URnetwork pays Chutes from, as the deployment names it to the account authority: a non-secret id
	// that differs between environments. Empty by default, so no account is configured and the gate qualifies nothing.
	AccountId string
	// The id of the account's unit, as the account authority defines one unit; a new meaning takes a new id. Empty by
	// default, which configures no account either.
	UnitId string
	// The oldest balance a reservation relies on: 2 hours, two of the hourly balance reads, so one missed read stops no
	// call and a second does. Served cost stays in the exposure until a balance reflects it, so an older balance never
	// reads as more room than the account has. It must be positive.
	BalanceMaxAge time.Duration
	// The retry time a capacity refusal carries: 30 seconds, as the direct path's provider refusals carry
	// (ComputeBrokerSettings.DirectCapacityRetryAfter). It must be positive.
	CapacityRetryAfter time.Duration
	// The most one network's open calls may hold at their worst case, in the account's unit; one call is always let
	// through (owner decision 1266). 0, the default, sets no share: compute_gamma.yml's day_max_usd and
	// network_open_percent give gamma's.
	NetworkOpenUnits int64
	// The retry time that refusal carries: 10 seconds, about a short answer's length. It must be positive.
	NetworkRetryAfter time.Duration
}

// The defaults, a new value each call: no account configured.
func DefaultComputeChutesUsdcSettings() *ComputeChutesUsdcSettings {
	return &ComputeChutesUsdcSettings{
		BalanceMaxAge:      2 * time.Hour,
		CapacityRetryAfter: 30 * time.Second,
		NetworkRetryAfter:  10 * time.Second,
	}
}

// An error for settings no account may run under. An account left unconfigured is not one: it refuses every call.
func (self *ComputeChutesUsdcSettings) Validate() error {
	if self.BalanceMaxAge <= 0 {
		return fmt.Errorf("chutes usdc: the balance's longest age %s is not positive", self.BalanceMaxAge)
	}
	if self.CapacityRetryAfter <= 0 {
		return fmt.Errorf("chutes usdc: the capacity retry time %s is not positive", self.CapacityRetryAfter)
	}
	if self.NetworkOpenUnits < 0 || self.NetworkRetryAfter <= 0 {
		return fmt.Errorf("chutes usdc: a network's share %d is negative or its retry time %s is not positive", self.NetworkOpenUnits, self.NetworkRetryAfter)
	}
	return nil
}

// The reasons the account's refusals carry: identifiers.
const (
	// capacity: the payment gate does not qualify Chutes for new work: no account configured, an account or technical
	// check missing, failed, expired or bound to another account, or no current policy carrying Chutes' TEE line.
	ComputeChutesUsdcCapacityProvider = "provider"
	// capacity: the account's balance, less what is reserved and served, cannot cover the call's reservation.
	ComputeChutesUsdcCapacityAccount = "account"
	// capacity: no balance of the account is newer than BalanceMaxAge.
	ComputeChutesUsdcCapacityAccountStale = "account_stale"
	// held: the network's own open calls hold its share of the account, so another of them has to end first.
	ComputeChutesUsdcHeldNetwork = sidecar.InferHeldNetworkCalls
	// capacity: other calls kept the account's row past the wait a transaction has for a lock.
	ComputeChutesUsdcCapacityAccountBusy = "account_busy"
	// invalid: the call names no request id.
	ComputeChutesUsdcInvalidRequest = "request"
	// invalid: the request id was reserved before, whether or not it was settled or released since.
	ComputeChutesUsdcInvalidRequestReused = "request_reused"
)

var (
	// The store holds a reservation or a settlement for the request already: a call is reserved once.
	errComputeUsdcRequestReserved = errors.New("compute usdc: the request is reserved already")
	// No open reservation stands for the request.
	errComputeUsdcRequestNotReserved = errors.New("compute usdc: no reservation stands for the request")
	// The network's open reservations leave no room for the call in its share.
	errComputeUsdcNetworkShare = errors.New("compute usdc: the network's open reservations fill its share")
	// No store is installed: no durable records exist for the account.
	errComputeChutesUsdcNoStore = errors.New("chutes usdc: no account store is installed")
)

// The account's durable records: its newest balance, its open reservations and the served cost no balance reflects
// yet, each by broker request id, and the provider billing ids claimed. Each method is one transaction, so a check and
// the write it admits see the same records. Safe for concurrent use.
type computeChutesUsdcStore interface {
	// Reads account's newest balance and its exposure, asks check, and where check answers nil records units reserved
	// under requestId. errComputeUsdcRequestReserved where requestId was reserved before, settled, released or open;
	// check's error; or errComputeUsdcNetworkShare where the open reservations of share's network leave no room in it,
	// nil for no share. An error writes nothing.
	reserve(ctx context.Context, account computeUsdcAccountRef, requestId operator.Id, units computeUsdcUnits,
		share *model.ComputeUsdcNetworkShare, check func(balance *computeUsdcBalance, exposure computeUsdcExposure) error) error
	// Whether share leaves no room for units more now. Reserves nothing.
	networkFull(ctx context.Context, account computeUsdcAccountRef, share *model.ComputeUsdcNetworkShare, units computeUsdcUnits) (bool, error)
	// Asks reconcile, with the store's own lookup of the request each billing id was claimed for, and where it answers
	// matched claims the charge's billing key for its request and moves the request's reservation to served cost at the
	// charge's units. A charge above the reservation answers mismatch. A request settled before answers matched again
	// for the same charge and mismatch for any other. Only a fresh match writes. errComputeUsdcRequestNotReserved where
	// an unsettled request has no reservation.
	settle(ctx context.Context, charge computeUsdcRequestCharge,
		reconcile func(billingRequest func(computeUsdcBillingKey) (operator.Id, error)) computeUsdcReconcileResult) (computeUsdcReconcileResult, error)
	// Drops requestId's open reservation with no served cost. errComputeUsdcRequestNotReserved where none stands.
	release(ctx context.Context, account computeUsdcAccountRef, requestId operator.Id) error
	// Keeps balance as its account's newest where it is newer than the one standing, and takes the served cost of
	// reflectedRequestIds, which the account authority says balance includes, out of the exposure, once each.
	observeBalance(ctx context.Context, balance computeUsdcBalance, reflectedRequestIds []operator.Id) error
}

// What an account is built from. Anything left nil but settings leaves the account refusing every call.
type computeChutesUsdcAccountArgs struct {
	// nil: DefaultComputeChutesUsdcSettings.
	settings *ComputeChutesUsdcSettings
	// An advancing clock: the engine's.
	now func() time.Time
	// The newest verified policy the broker holds, nil where it holds none: the engine's ComputeEngineDeps.Policy.
	policy func() *sidecar.ComputePolicy
	// The approved authorities (G-PROV-chutes or K-112), each authenticating its own evidence and answering its binding and verified
	// expiry (chutes_usdc_gate.go). Both are asked for every call, so each answers from evidence it holds verified.
	verifyAccount       func(context.Context, computeUsdcAccountRef, time.Time) (computeChutesUsdcEvidence, error)
	verifyTechnicalGate func(context.Context, computeUsdcAccountRef, *sidecar.ComputePolicyProvider, time.Time) (computeChutesUsdcEvidence, error)
	// The durable records.
	store computeChutesUsdcStore
}

// One deployment's Chutes account: its settings, the gate over the account they configure, its policy source and its
// store. See the file header.
type computeChutesUsdcAccount struct {
	pageGamma func()
	settings  *ComputeChutesUsdcSettings
	gate      computeChutesUsdcGate
	policy    func() *sidecar.ComputePolicy
	store     computeChutesUsdcStore
}

// An account over args, nil holding nothing. Settings that do not validate refuse it.
func newComputeChutesUsdcAccount(args *computeChutesUsdcAccountArgs) (*computeChutesUsdcAccount, error) {
	if args == nil {
		args = &computeChutesUsdcAccountArgs{}
	}
	settings := args.settings
	if settings == nil {
		settings = DefaultComputeChutesUsdcSettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	return &computeChutesUsdcAccount{
		settings: settings,
		gate: computeChutesUsdcGate{
			account: computeUsdcAccountRef{
				provider:  ComputeProviderIdChutes,
				accountId: settings.AccountId,
				unitId:    settings.UnitId,
			},
			now:                 args.now,
			verifyAccount:       args.verifyAccount,
			verifyTechnicalGate: args.verifyTechnicalGate,
		},
		policy: args.policy,
		store:  args.store,
	}, nil
}

// The account the settings configure, which every reservation, charge and balance must name.
func (self *computeChutesUsdcAccount) account() computeUsdcAccountRef {
	return self.gate.account
}

// Whether the gate qualifies Chutes for one new call under policy: refused where policy is nil, past its not_after or
// without Chutes' TEE line, and where either check does not pass on the clock it reads now.
func (self computeChutesUsdcGate) qualifiedUnder(ctx context.Context, policy *sidecar.ComputePolicy) bool {
	if self.now == nil || policy == nil {
		return false
	}
	return self.qualifiedAt(ctx, policy.Provider(string(ComputeProviderIdChutes)), self.now(), policy.NotAfter())
}

// networkId's share of the account, nil where the settings set none.
func (self *computeChutesUsdcAccount) networkShare(networkId operator.Id) *model.ComputeUsdcNetworkShare {
	if self.settings.NetworkOpenUnits <= 0 {
		return nil
	}
	return &model.ComputeUsdcNetworkShare{NetworkId: networkId, OpenUnits: self.settings.NetworkOpenUnits}
}

// The refusal of a call that waits for another of its network's to end.
func (self *computeChutesUsdcAccount) networkHeld() *ComputeRefusal {
	return &ComputeRefusal{Code: ComputeRefusalHeld, Reason: ComputeChutesUsdcHeldNetwork, RetryAfter: self.settings.NetworkRetryAfter}
}

// The refusal of a call of units that has to wait for another of networkId's to end, asked before a device seals
// anything: nil where it need not or the store does not tell, since admit decides.
func (self *computeChutesUsdcAccount) waits(ctx context.Context, networkId operator.Id, units computeUsdcUnits) *ComputeRefusal {
	share := self.networkShare(networkId)
	if share == nil || self.store == nil {
		return nil
	}
	if full, err := self.store.networkFull(ctx, self.account(), share, units); err != nil || !full {
		return nil
	}
	return self.networkHeld()
}

// Admits one new Chutes call of networkId under requestId, reserving units, the call's worst case in the account's unit under its
// price contract: nil once the store holds the reservation, else the refusal, having reserved nothing.
func (self *computeChutesUsdcAccount) admit(ctx context.Context, networkId operator.Id, requestId operator.Id, units computeUsdcUnits) *ComputeRefusal {
	capacity := func(reason string) *ComputeRefusal {
		return &ComputeRefusal{Code: ComputeRefusalCapacity, Reason: reason, RetryAfter: self.settings.CapacityRetryAfter}
	}
	if requestId == (operator.Id{}) {
		return &ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeChutesUsdcInvalidRequest}
	}
	if units <= 0 {
		// a worst case the price contract does not give: the broker's fault, not the call's
		return NewComputeRefusal(ComputeRefusalUnavailable)
	}
	var policy *sidecar.ComputePolicy
	if self.policy != nil {
		policy = self.policy()
	}
	if !self.gate.qualifiedUnder(ctx, policy) {
		return capacity(ComputeChutesUsdcCapacityProvider)
	}
	if self.store == nil {
		return NewComputeRefusal(ComputeRefusalUnavailable)
	}
	account := self.account()
	err := self.store.reserve(ctx, account, requestId, units, self.networkShare(networkId), func(balance *computeUsdcBalance, exposure computeUsdcExposure) error {
		// the clock read inside the transaction, so the balance's age is judged when the reservation is written
		return computeUsdcCheckCapacity(self.gate.now(), self.settings.BalanceMaxAge, account, balance, exposure, units)
	})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errComputeUsdcCapacity):
		if self.pageGamma != nil {
			self.pageGamma()
		}
		return capacity(ComputeChutesUsdcCapacityAccount)
	case errors.Is(err, errComputeUsdcBalanceUnavailable):
		if self.pageGamma != nil {
			self.pageGamma()
		}
		return capacity(ComputeChutesUsdcCapacityAccountStale)
	case errors.Is(err, operator.ErrDbLockTimeout):
		// every call of the provider's locks this one row in turn; the transaction rolled back, so nothing is reserved
		return capacity(ComputeChutesUsdcCapacityAccountBusy)
	case errors.Is(err, errComputeUsdcRequestReserved):
		return &ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeChutesUsdcInvalidRequestReused}
	case errors.Is(err, errComputeUsdcNetworkShare):
		return self.networkHeld()
	default:
		// a balance or exposure the store answered for another account (errComputeUsdcInput), or a store that did not
		// answer: the broker cannot tell what the account holds, so it admits nothing
		return NewComputeRefusal(ComputeRefusalUnavailable)
	}
}

// Settles one admitted call. charge is its expected cost in the account's unit, keyed by its broker request, the
// billing scope and the provider's own request id; usage is the provider's record of it, linked and put in the
// account's unit by the billing authority, nil where it has none. Answers what the comparison established; only
// matched moved the reservation to served cost. An error is a store that did not answer or holds no reservation for
// the request, the records left as they stood.
func (self *computeChutesUsdcAccount) settle(ctx context.Context, charge computeUsdcRequestCharge,
	usage *computeUsdcRequestUsage) (computeUsdcReconcileResult, error) {
	if charge.key.account != self.account() {
		return computeUsdcReconcileMismatch, nil
	}
	if self.store == nil {
		return computeUsdcReconcileUnavailable, errComputeChutesUsdcNoStore
	}
	return self.store.settle(ctx, charge, func(billingRequest func(computeUsdcBillingKey) (operator.Id, error)) computeUsdcReconcileResult {
		return computeUsdcReconcileRequest(charge, usage, billingRequest)
	})
}

// Releases an admitted call the provider never served, its reservation dropped with no served cost. The caller decides
// it was never served, as §6.6 releases a hold whose usage reads unknown past the call's window.
func (self *computeChutesUsdcAccount) release(ctx context.Context, requestId operator.Id) error {
	if self.store == nil {
		return errComputeChutesUsdcNoStore
	}
	return self.store.release(ctx, self.account(), requestId)
}

// Keeps a balance the account authority read for the configured account, with the served requests the authority says
// it includes. A balance for another account or unit, below zero, with no time or one ahead of the clock is refused.
func (self *computeChutesUsdcAccount) observeBalance(ctx context.Context, balance computeUsdcBalance,
	reflectedRequestIds []operator.Id) error {
	if !self.account().valid() || balance.account != self.account() || balance.units < 0 ||
		balance.observedAt.IsZero() || self.gate.now == nil || self.gate.now().Before(balance.observedAt) {
		return errComputeUsdcInput
	}
	if self.store == nil {
		return errComputeChutesUsdcNoStore
	}
	return self.store.observeBalance(ctx, balance, reflectedRequestIds)
}

// Bind the selected gamma or K-112 account and both independent checks, or leave the gate closed.
func (self *ComputeEngine) chutesUsdcAccount() (*computeChutesUsdcAccount, error) {
	args := &computeChutesUsdcAccountArgs{now: self.clock.Now, policy: self.deps.Policy}
	if installation := self.deps.Tee; installation != nil && installation.Authority != nil && installation.Account != nil && self.deps.Env != nil {
		args.settings = installation.Account
		args.store = &computeChutesUsdcPostgresStore{env: self.deps.Env, now: self.clock.Now}
		args.verifyAccount = func(ctx context.Context, account computeUsdcAccountRef, at time.Time) (computeChutesUsdcEvidence, error) {
			if self.providers == nil {
				return computeChutesUsdcEvidence{}, errComputeTeeRefused
			}
			provider, ok := self.providers.adapters[ComputeProviderIdChutes].(*chutesProvider)
			if !ok || provider.checkAccount(ctx, account) != nil {
				return computeChutesUsdcEvidence{}, errComputeTeeRefused
			}
			result, err := installation.Authority.CheckAccount(ctx, at)
			return result.evidence(), err
		}
		args.verifyTechnicalGate = func(ctx context.Context, _ computeUsdcAccountRef, line *sidecar.ComputePolicyProvider, at time.Time) (computeChutesUsdcEvidence, error) {
			result, err := installation.Authority.CheckTechnical(ctx, line, at)
			return result.evidence(), err
		}
	}
	account, err := newComputeChutesUsdcAccount(args)
	if err == nil && account.account().unitId == ComputeChutesGammaUnit {
		account.pageGamma = self.pageChutesBalance
	}
	return account, err
}

// Until when Chutes' selected payment gate passes for the line policy pins, for the compute host to install where a
// catalog boundary asks it of each TEE provider a production policy pins (teep-m12b-catalog's per-provider
// eligibility): the engine's account's gate answering (computeChutesUsdcGate.eligibleUntil), the earlier of the two
// verified results' expiries within the policy's not_after. The zero time for any line but policy's own Chutes one,
// and for every line while no deployment installs the independent authorities and an account, as none does yet. Safe for
// concurrent use.
func (self *ComputeEngine) ChutesUsdcGateUntil(ctx context.Context, policy *sidecar.ComputePolicy,
	provider *sidecar.ComputePolicyProvider) time.Time {
	account, err := self.chutesUsdcAccount()
	if err != nil {
		return time.Time{}
	}
	return account.gate.eligibleUntil(ctx, policy, provider)
}
