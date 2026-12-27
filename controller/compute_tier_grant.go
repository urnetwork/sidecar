// A compute tier's month's grant (DESIGN-COMPUTE §48.5; D-TIER-12; Q-TIER-1, Q-TIER-2, Q-TIER-7; entry 23 of
// DESIGN-SECOND-PASS.md until its fold): what each renewal of Compute Mini, Compute Pro or Compute Ultra credits, one
// subscription lot (kind 2), whichever market renewed it.
//
//	the enclave's part  the mail enclave's month: the cheapest verified seller's retail price of an hour of cpu-1, read
//	                    from the newest catalog at each renewal (entry 21's rule, §6.6.1), times the ledger's
//	                    TierEnclaveMonthTime, 730 hours, an average month; $0.006 × 730 = $4.38 at Cathedral's
//	                    sealed-1x2 today
//	the compute part    the tier's compute credits, 5, 15 or 70: the ledger's TierPlans (QD-702)
//
// So a grant follows the cheapest price: a pricier seller, a longer month or a bigger shape is paid from the allowance.
// The renewal reserves the mail enclave's month from the grant first (§48.13; compute_tier_reserve.go), and without a mail enclave the whole grant is credit to spend (Q-TIER-2). A grant is a subscription lot, drawn as §9.4
// orders lots; it carries over and, like every credit since CO-140, lasts until the balance expires, a year after the
// last credit added, each grant restarting that year (D-TIER-15 as amended 2026-12-16, D-TIER-39; the expiry is
// tier-credit-expiry's).
//
// InstallComputeAutoRenew registers the current catalog in the API and worker
// processes with RegisterComputeTierEnclavePrice. Where there is no source or
// no verified seller offers cpu-1, the lookup fails closed: the grant is the compute credits alone, and the answer says
// so (EnclavePriced false). A source that errs fails the renewal's credit, which its store or Stripe sends again, rather
// than credit a grant short.

package controller

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/big"
	"sync"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// What a tier's grant reads beside the ledger's settings, whose TierPlans and TierEnclaveMonthTime set its figures
// (QD-702).
type ComputeTierGrantSettings struct {
	// The shape the mail enclave's month is priced on: cpu-1, the smallest enclave (D-TIER-7). An identifier of the
	// catalog's, kept here so the grant and the source agree on it.
	EnclaveShapeId string
}

// The defaults, the only place one is set.
func DefaultComputeTierGrantSettings() *ComputeTierGrantSettings {
	return &ComputeTierGrantSettings{
		EnclaveShapeId: "cpu-1",
	}
}

// The newest catalog's price of an enclave shape at its cheapest verified seller.
type ComputeTierEnclavePrice interface {
	// The retail price of an hour of shapeId, the markup in (§9.6), at the cheapest seller that has passed its gate;
	// ok false where no verified seller offers the shape. Safe for concurrent use.
	EnclaveHourNanoUsd(env operator.Env, ctx context.Context, shapeId string) (hourNanoUsd int64, ok bool, err error)
}

var (
	computeTierEnclavePriceLock sync.Mutex
	computeTierEnclavePrice     ComputeTierEnclavePrice
)

// Registers the catalog's enclave price, once a process, from its own file at init. A second registration, or a nil
// one, is a build error, which panics.
func RegisterComputeTierEnclavePrice(price ComputeTierEnclavePrice) {
	if price == nil {
		panic("compute tier grant: nil enclave price")
	}
	computeTierEnclavePriceLock.Lock()
	defer computeTierEnclavePriceLock.Unlock()
	if computeTierEnclavePrice != nil {
		panic("compute tier grant: the enclave price is registered once")
	}
	computeTierEnclavePrice = price
}

// The registered enclave price, nil until registered: what the renewal paths hand ComputeTierGrant.
func ComputeRegisteredTierEnclavePrice() ComputeTierEnclavePrice {
	computeTierEnclavePriceLock.Lock()
	defer computeTierEnclavePriceLock.Unlock()
	return computeTierEnclavePrice
}

// A grant ComputeTierGrant cannot make: no product, a tier the ledger's settings do not sell, settings without a shape
// or month, a negative or overflowing price.
var ErrComputeTierGrant = errors.New("compute tier grant")

// One month's grant of a tier.
type ComputeTierGrantAnswer struct {
	// The whole grant: the enclave's part plus the compute part, the one subscription lot a renewal credits.
	GrantNanoUsd int64
	// The mail enclave's month at the cheapest verified cpu-1; 0 where it was not priced.
	EnclaveMonthNanoUsd int64
	// The tier's compute credits.
	ComputeNanoUsd int64
	// Whether the enclave's part was priced: false where no source is registered or no verified seller offers the
	// shape, the grant then the compute credits alone (fails closed).
	EnclavePriced bool
}

// The month's grant of product's tier at this renewal (see the file header): its compute credits and month as ledger
// sets them, nil taking the ledger's defaults, the enclave priced by price, nil taking the registered one.
func ComputeTierGrant(env operator.Env, ctx context.Context, ledger *model.ComputeLedgerSettings, settings *ComputeTierGrantSettings, price ComputeTierEnclavePrice, product *sidecar.ComputeStoreProduct) (*ComputeTierGrantAnswer, error) {
	if ledger == nil {
		ledger = model.DefaultComputeLedgerSettings()
	}
	if settings == nil {
		settings = DefaultComputeTierGrantSettings()
	}
	if product == nil {
		return nil, fmt.Errorf("%w: no product", ErrComputeTierGrant)
	}
	plan := ledger.TierPlan(ComputeTierLevelOf(product.Tier))
	if plan == nil || plan.ComputeCredits < 0 || math.MaxInt64/model.ComputeCreditNanoUsd < plan.ComputeCredits {
		return nil, fmt.Errorf("%w: %s is no tier the settings sell, or its credits are past their bound", ErrComputeTierGrant, product.Tier.Name())
	}
	monthTime := ledger.TierEnclaveMonthTime
	if settings.EnclaveShapeId == "" || monthTime <= 0 {
		return nil, fmt.Errorf("%w: the settings name no shape or month", ErrComputeTierGrant)
	}
	answer := &ComputeTierGrantAnswer{ComputeNanoUsd: plan.ComputeCredits * model.ComputeCreditNanoUsd}
	if price == nil {
		price = ComputeRegisteredTierEnclavePrice()
	}
	if price != nil {
		hour, ok, err := price.EnclaveHourNanoUsd(env, ctx, settings.EnclaveShapeId)
		if err != nil {
			return nil, fmt.Errorf("%w: the catalog's %s: %w", ErrComputeTierGrant, settings.EnclaveShapeId, err)
		}
		if ok {
			if hour < 0 {
				return nil, fmt.Errorf("%w: a negative price of %s", ErrComputeTierGrant, settings.EnclaveShapeId)
			}
			// the hour's price over the month's time, exact to the nano-USD: hour × month ÷ 1 h, in 128 bits
			month := new(big.Int).Mul(big.NewInt(hour), big.NewInt(int64(monthTime)))
			month.Quo(month, big.NewInt(int64(time.Hour)))
			if !month.IsInt64() {
				return nil, fmt.Errorf("%w: the enclave's month past int64", ErrComputeTierGrant)
			}
			answer.EnclaveMonthNanoUsd = month.Int64()
			answer.EnclavePriced = true
		}
	}
	if math.MaxInt64-answer.ComputeNanoUsd < answer.EnclaveMonthNanoUsd {
		return nil, fmt.Errorf("%w: the grant past int64", ErrComputeTierGrant)
	}
	answer.GrantNanoUsd = answer.EnclaveMonthNanoUsd + answer.ComputeNanoUsd
	return answer, nil
}

// What an immediate move from oldGrant's tier to newGrant's credits (§9.5, D-BAL-8; TIER-2): the new tier's month's
// grant less the old tier's for the part of its period the store or Stripe gives back, unused of period; nothing below
// zero. An unused part outside (0, period] gives nothing back, and the new grant is credited whole. Exact: the product
// is taken in 128 bits.
func ComputeTierPlanChange(newGrantNanoUsd int64, oldGrantNanoUsd int64, period int64, unused int64) int64 {
	if period <= 0 || unused <= 0 || oldGrantNanoUsd <= 0 {
		return max(newGrantNanoUsd, 0)
	}
	unused = min(unused, period)
	deduction := new(big.Int).Mul(big.NewInt(oldGrantNanoUsd), big.NewInt(unused))
	deduction.Quo(deduction, big.NewInt(period))
	return max(newGrantNanoUsd-deduction.Int64(), 0)
}

// What a move from oldGrant's tier up to newGrant's within a month that keeps its end credits, as Stripe makes one
// (§48.6): the difference of the two tiers' grants for the rest of the period, unused of period, which is the part of
// their prices' difference the move charges. A new period paid at once, as the App Store's, is
// ComputeTierPlanChange's: there the new tier's whole month is charged and credited. Nothing below zero, and nothing
// for a move outside the period. Exact: the product is taken in 128 bits.
func ComputeTierRestOfMonth(newGrantNanoUsd int64, oldGrantNanoUsd int64, period int64, unused int64) int64 {
	if period <= 0 || unused <= 0 || newGrantNanoUsd <= oldGrantNanoUsd {
		return 0
	}
	credit := new(big.Int).Sub(big.NewInt(newGrantNanoUsd), big.NewInt(oldGrantNanoUsd))
	credit.Mul(credit, big.NewInt(min(unused, period)))
	return credit.Quo(credit, big.NewInt(period)).Int64()
}
