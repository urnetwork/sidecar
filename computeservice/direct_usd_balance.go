// The broker's account at the provider paid directly in US dollars (E5d, §10.10 as DESIGN-SECOND-PASS entry 10
// amends it; TEE-LAUNCH-M12B's teep-m12b-direct-usd): what admitting and settling one of the provider's calls asks of
// URnetwork's prepaid account there, in nano-USD, kept apart from the Chutes account's own USDC unit
// (prepaid_usdc.go). direct_usd_funding.go keeps the account funded and holds the settings.
//
// A new call is admitted only while each holds, checked again for every call, in this order:
//
//  1. the provider and account: the settings name a provider this build knows and an account, and the deployment's
//     payment setup for it is the direct form, the API-key method naming no subnet (§4.6). Otherwise capacity, reason
//     provider, as the direct path refuses a provider it does not serve;
//  2. the payment stop (CO-53, C-55): while it stands, or while it cannot be read, the provider's calls answer paused,
//     as every paid model's do (§10.10's "The stop"). The build has no `paused` refusal code yet (GAMMA-M12-17's) and
//     no reader of compute_chain_stop (GAMMA-M12-15's), so this answers capacity, reason paused, with PausedRetryAfter,
//     and no stop reader reads as stopped;
//  3. the transfers: while compute_direct_topup holds the provider paused for a transfer uncredited past its time,
//     capacity, reason paused, with PausedRetryAfter;
//  4. the account's room (§10.4): its newest balance, at most BalanceMaxAge old, less its open holds and the served
//     cost no balance reflects yet, covers the call's hold, which the store records under the broker's request id in
//     the same transaction. Too little room is capacity, reason account ("The broker refuses a new call whose hold the
//     account, as last read less what it has served since, cannot cover: `capacity`, with a retry time"); a balance
//     missing or too old is capacity, reason account_stale. Both carry CapacityRetryAfter.
//
// Running calls are never stopped: a call admitted settles whatever the stop, the pause or the balance say now. The
// broker settles it at its cost, the provider's price for its clear usage, which moves its hold to served cost; a call
// the provider never served is released. A balance read takes out of the exposure the served cost of calls that
// settled ServedReflectedAfter before it. The provider's own usage record of each call is matched a day later, request
// by request (direct_usd_reconcile.go).
//
// What production lacks (K-108, and the provider's written commitment): the provider, its adapter and the TEE path's
// relay that would admit and settle through this account, and a durable store. No engine installs any of them yet
// (ComputeEngine.directUsdAccount), so every call is refused capacity, reason provider, and nothing is held.
//
// An account is safe for concurrent use: it holds nothing that changes, and its seams and store must be safe.

package computeservice

import (
	"context"
	"errors"
	"strings"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// The reasons the account's refusals carry: identifiers.
const (
	// capacity: no provider or account is configured, or the provider's payment is not the direct form.
	ComputeDirectUsdCapacityProvider = "provider"
	// capacity: the account's balance, less what is held and served since, cannot cover the call's hold.
	ComputeDirectUsdCapacityAccount = "account"
	// capacity: no balance of the account is newer than BalanceMaxAge.
	ComputeDirectUsdCapacityAccountStale = "account_stale"
	// capacity until GAMMA-M12-17 builds the code: the payment stop stands or cannot be read, or a transfer stands
	// uncredited past its time. It names no balance.
	ComputeDirectUsdCapacityPaused = "paused"
	// invalid: the call names no request id.
	ComputeDirectUsdInvalidRequest = "request"
	// invalid: the request id was held before, whether or not it was settled or released since.
	ComputeDirectUsdInvalidRequestReused = "request_reused"
)

var (
	errComputeDirectUsdInput              = errors.New("compute direct usd: invalid account or capacity input")
	errComputeDirectUsdBalanceUnavailable = errors.New("compute direct usd: no current account balance")
	errComputeDirectUsdCapacity           = errors.New("compute direct usd: insufficient account balance")
	errComputeDirectUsdPaused             = errors.New("compute direct usd: the provider's calls are paused")
	// The store holds a hold or a settlement for the request already: a call is held once.
	errComputeDirectUsdRequestHeld = errors.New("compute direct usd: the request is held already")
	// No open hold stands for the request.
	errComputeDirectUsdRequestNotHeld = errors.New("compute direct usd: no hold stands for the request")
	// The request settled before at another cost.
	errComputeDirectUsdRequestSettled = errors.New("compute direct usd: the request settled at another cost")
	// No store is installed: no durable records exist for the account.
	errComputeDirectUsdNoStore = errors.New("compute direct usd: no account store is installed")
)

// URnetwork's account at the provider, as the settings name it.
type computeDirectUsdAccountRef struct {
	provider  ComputeProviderId
	accountId string
}

// Whether the account is named, at a provider this build knows.
func (self computeDirectUsdAccountRef) valid() bool {
	_, known := ComputeProviderCodeOf(self.provider)
	return known && strings.TrimSpace(self.accountId) != ""
}

// A balance read of exactly one account, in nano-USD.
type computeDirectUsdBalance struct {
	account    computeDirectUsdAccountRef
	nanoUsd    int64
	observedAt time.Time
}

// What the account's newest balance does not show yet: its open holds, and the served cost of calls settled since the
// read that last reflected them. Moving a call from held to served replaces its hold.
type computeDirectUsdExposure struct {
	account            computeDirectUsdAccountRef
	heldNanoUsd        int64
	unreflectedNanoUsd int64
}

// compute_direct_topup's pause of the provider's calls: the transfer uncredited past its time, or the zero id where a
// read of the transfers could not rule one out.
type computeDirectUsdPause struct {
	paymentId operator.Id
	since     time.Time
}

// What a hold reads in its transaction.
type computeDirectUsdAccountState struct {
	// The newest balance; nil where none was read.
	balance  *computeDirectUsdBalance
	exposure computeDirectUsdExposure
	// nil where the calls are not paused.
	pause *computeDirectUsdPause
}

// The account's durable records: its newest balance, its pause, its open holds and the served cost no balance
// reflects, each call by broker request id. Each method is one transaction, so a check and the write it admits see the
// same records. Safe for concurrent use.
type computeDirectUsdStore interface {
	// Reads account's state, asks check, and where check answers nil records holdNanoUsd held under requestId.
	// errComputeDirectUsdRequestHeld where requestId was held before, settled, released or open; else check's error,
	// writing nothing.
	hold(ctx context.Context, account computeDirectUsdAccountRef, requestId operator.Id, holdNanoUsd int64,
		check func(state computeDirectUsdAccountState) error) error
	// Moves requestId's open hold to served cost at servedNanoUsd, settled at settledAt. A request settled before at
	// the same cost answers nil again, at another errComputeDirectUsdRequestSettled; errComputeDirectUsdRequestNotHeld
	// where no hold stands.
	settle(ctx context.Context, account computeDirectUsdAccountRef, requestId operator.Id, servedNanoUsd int64, settledAt time.Time) error
	// Drops requestId's open hold with no served cost. errComputeDirectUsdRequestNotHeld where none stands.
	release(ctx context.Context, account computeDirectUsdAccountRef, requestId operator.Id) error
	// Keeps balance as its account's newest where it is newer than the one standing, and takes the served cost of
	// calls settled before reflectedBefore out of the exposure, once each.
	observeBalance(ctx context.Context, balance computeDirectUsdBalance, reflectedBefore time.Time) error
	// Sets account's pause, nil lifting it.
	setPause(ctx context.Context, account computeDirectUsdAccountRef, pause *computeDirectUsdPause) error
}

// Checks a hold against the account's state as one transaction read it: paused, stale, short or room enough. The
// subtractions are made apart, so no exposure, however large, wraps into room.
func computeDirectUsdCheckCapacity(now time.Time, maxBalanceAge time.Duration, account computeDirectUsdAccountRef,
	state computeDirectUsdAccountState, holdNanoUsd int64) error {
	exposure := state.exposure
	if !account.valid() || exposure.account != account || holdNanoUsd < 0 || exposure.heldNanoUsd < 0 ||
		exposure.unreflectedNanoUsd < 0 || now.IsZero() || maxBalanceAge <= 0 {
		return errComputeDirectUsdInput
	}
	if state.pause != nil {
		return errComputeDirectUsdPaused
	}
	balance := state.balance
	if balance == nil {
		return errComputeDirectUsdBalanceUnavailable
	}
	if balance.account != account || balance.nanoUsd < 0 || balance.observedAt.IsZero() || balance.observedAt.After(now) {
		return errComputeDirectUsdInput
	}
	if maxBalanceAge <= now.Sub(balance.observedAt) {
		return errComputeDirectUsdBalanceUnavailable
	}
	room := max(0, balance.nanoUsd-exposure.heldNanoUsd)
	room = max(0, room-exposure.unreflectedNanoUsd)
	if room < holdNanoUsd {
		return errComputeDirectUsdCapacity
	}
	return nil
}

// What an account is built from. Anything left nil but settings leaves the account refusing every call.
type computeDirectUsdAccountArgs struct {
	// nil: DefaultComputeDirectUsdSettings, which configure no account.
	settings *ComputeDirectUsdSettings
	// The deployment's payment setup for the settings' provider (ComputeProviderSettings.Payment).
	payment ComputeProviderPayment
	// An advancing clock: the engine's.
	now func() time.Time
	// Whether the payment stop stands (C-55's ComputeChainStop.Standing, GAMMA-M12-15). nil: no reader, which reads as
	// stopped; an error reads as stopped too.
	paymentStopped func(ctx context.Context) (bool, error)
	// The durable records.
	store computeDirectUsdStore
}

// One deployment's account at the provider. See the file header.
type computeDirectUsdAccount struct {
	settings       *ComputeDirectUsdSettings
	payment        ComputeProviderPayment
	now            func() time.Time
	paymentStopped func(ctx context.Context) (bool, error)
	store          computeDirectUsdStore
}

// An account over args, nil holding nothing. Settings that do not validate refuse it.
func newComputeDirectUsdAccount(args *computeDirectUsdAccountArgs) (*computeDirectUsdAccount, error) {
	if args == nil {
		args = &computeDirectUsdAccountArgs{}
	}
	settings := args.settings
	if settings == nil {
		settings = DefaultComputeDirectUsdSettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	return &computeDirectUsdAccount{
		settings:       settings,
		payment:        args.payment,
		now:            args.now,
		paymentStopped: args.paymentStopped,
		store:          args.store,
	}, nil
}

// The account the settings configure, which every hold, settlement and balance must name.
func (self *computeDirectUsdAccount) account() computeDirectUsdAccountRef {
	return self.settings.account()
}

// Whether the account serves calls at all: a provider and account named, paid in the direct form, on a clock.
func (self *computeDirectUsdAccount) configured() bool {
	return self.account().valid() && computeDirectUsdPaymentForm(self.payment) == nil && self.now != nil
}

// Whether the payment stop stands, or cannot be read.
func (self *computeDirectUsdAccount) stopped(ctx context.Context) bool {
	if self.paymentStopped == nil {
		return true
	}
	stopped, err := self.paymentStopped(ctx)
	return stopped || err != nil
}

// Admits one new call under requestId, holding holdNanoUsd, the call's worst case at the provider's price: nil once
// the store holds it, else the refusal, having held nothing.
func (self *computeDirectUsdAccount) admit(ctx context.Context, requestId operator.Id, holdNanoUsd int64) *ComputeRefusal {
	capacity := func(reason string, retryAfter time.Duration) *ComputeRefusal {
		return &ComputeRefusal{Code: ComputeRefusalCapacity, Reason: reason, RetryAfter: retryAfter}
	}
	if requestId == (operator.Id{}) {
		return &ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeDirectUsdInvalidRequest}
	}
	if holdNanoUsd <= 0 {
		// a worst case the price does not give: the broker's fault, not the call's
		return NewComputeRefusal(ComputeRefusalUnavailable)
	}
	if !self.configured() {
		return capacity(ComputeDirectUsdCapacityProvider, self.settings.CapacityRetryAfter)
	}
	if self.stopped(ctx) {
		return capacity(ComputeDirectUsdCapacityPaused, self.settings.PausedRetryAfter)
	}
	if self.store == nil {
		return NewComputeRefusal(ComputeRefusalUnavailable)
	}
	account := self.account()
	err := self.store.hold(ctx, account, requestId, holdNanoUsd, func(state computeDirectUsdAccountState) error {
		// the clock read inside the transaction, so the balance's age is judged when the hold is written
		return computeDirectUsdCheckCapacity(self.now(), self.settings.BalanceMaxAge, account, state, holdNanoUsd)
	})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errComputeDirectUsdPaused):
		return capacity(ComputeDirectUsdCapacityPaused, self.settings.PausedRetryAfter)
	case errors.Is(err, errComputeDirectUsdCapacity):
		return capacity(ComputeDirectUsdCapacityAccount, self.settings.CapacityRetryAfter)
	case errors.Is(err, errComputeDirectUsdBalanceUnavailable):
		return capacity(ComputeDirectUsdCapacityAccountStale, self.settings.CapacityRetryAfter)
	case errors.Is(err, errComputeDirectUsdRequestHeld):
		return &ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeDirectUsdInvalidRequestReused}
	default:
		// a state the store answered for another account, or a store that did not answer: the broker cannot tell
		// what the account holds, so it admits nothing
		return NewComputeRefusal(ComputeRefusalUnavailable)
	}
}

// Settles one admitted call at servedNanoUsd, its cost to URnetwork as the broker charged it, whatever the stop, the
// pause or the balance say now. An error is a cost below nothing, a store that did not answer, or one that holds no
// hold for the request, the records left as they stood.
func (self *computeDirectUsdAccount) settle(ctx context.Context, requestId operator.Id, servedNanoUsd int64) error {
	if requestId == (operator.Id{}) || servedNanoUsd < 0 || self.now == nil {
		return errComputeDirectUsdInput
	}
	if self.store == nil {
		return errComputeDirectUsdNoStore
	}
	return self.store.settle(ctx, self.account(), requestId, servedNanoUsd, self.now())
}

// Releases an admitted call the provider never served, its hold dropped with no served cost. The caller decides it
// was never served, as §6.6 releases a hold whose usage reads unknown past the call's window.
func (self *computeDirectUsdAccount) release(ctx context.Context, requestId operator.Id) error {
	if self.store == nil {
		return errComputeDirectUsdNoStore
	}
	return self.store.release(ctx, self.account(), requestId)
}

// The engine's account at the provider paid directly, which the TEE path's admission and settlement of the provider's
// calls ask: the engine's clock, and nothing else. No deployment names the provider, its payment, a stop reader or a
// durable store yet, and ComputeEngineDeps carries none, so the account refuses every call, capacity, reason provider
// (see the file header). An error is settings that do not validate, which the defaults always do.
func (self *ComputeEngine) directUsdAccount() (*computeDirectUsdAccount, error) {
	return newComputeDirectUsdAccount(&computeDirectUsdAccountArgs{
		now: self.clock.Now,
	})
}
