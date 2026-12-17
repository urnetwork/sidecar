// A compute tier's month's grant (DESIGN-COMPUTE §48.5; D-TIER-12; Q-TIER-1, Q-TIER-2, Q-TIER-7; entry 23 of
// DESIGN-SECOND-PASS.md until its fold): what each renewal of Compute Mini, Compute Pro or Compute Ultra credits, one
// subscription lot (kind 2), whichever market renewed it.
//
//	the enclave's part  the mail enclave's month: the cheapest verified seller's retail price of an hour of cpu-1, read
//	                    from the newest catalog at each renewal (entry 21's rule, §6.6.1), times 730 hours, an average
//	                    month; $0.006 × 730 = $4.38 at Cathedral's sealed-1x2 today
//	the compute part    the tier's compute credits, 5, 15 or 70 (compute_products.go)
//
// So a grant follows the cheapest price: a pricier seller, a longer month or a bigger shape is paid from the allowance.
// The renewal reserves the mail enclave's month from the grant first (§48.13, at M14, tier-month-reserve-shapes), and
// without a mail enclave the whole grant is credit to spend (Q-TIER-2). A grant never expires (Q-TIER-7): it is a
// subscription lot, drawn as §9.4 orders lots.
//
// The catalog's price of cpu-1 comes from a source registered once a process (RegisterComputeTierEnclavePrice), which
// the enclave shapes' catalog read registers once cpu-1 is in it (tier-month-reserve-shapes, M14). Until then, or when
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

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// What a tier's grant reads (QD-702).
type ComputeTierGrantSettings struct {
	// The shape the mail enclave's month is priced on: cpu-1, the smallest enclave (D-TIER-7). An identifier of the
	// catalog's, kept here so the grant and the source agree on it.
	EnclaveShapeId string
	// The hours of the mail enclave's month: 730, an average month (§48.5).
	EnclaveMonthHours int64
}

// The defaults, the only place one is set.
func DefaultComputeTierGrantSettings() *ComputeTierGrantSettings {
	return &ComputeTierGrantSettings{
		EnclaveShapeId:    "cpu-1",
		EnclaveMonthHours: 730,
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

// A grant ComputeTierGrant cannot make: no product, settings without a shape or month, a negative or overflowing price.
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

// The month's grant of product at this renewal (see the file header), the enclave priced by price, nil taking the
// registered one.
func ComputeTierGrant(env operator.Env, ctx context.Context, settings *ComputeTierGrantSettings, price ComputeTierEnclavePrice, product *sidecar.ComputeStoreProduct) (*ComputeTierGrantAnswer, error) {
	if settings == nil {
		settings = DefaultComputeTierGrantSettings()
	}
	if product == nil || product.ComputeCredits < 0 || math.MaxInt64/model.ComputeCreditNanoUsd < product.ComputeCredits {
		return nil, fmt.Errorf("%w: no product, or credits past their bound", ErrComputeTierGrant)
	}
	if settings.EnclaveShapeId == "" || settings.EnclaveMonthHours <= 0 {
		return nil, fmt.Errorf("%w: the settings name no shape or month", ErrComputeTierGrant)
	}
	answer := &ComputeTierGrantAnswer{ComputeNanoUsd: product.ComputeCredits * model.ComputeCreditNanoUsd}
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
			month := new(big.Int).Mul(big.NewInt(hour), big.NewInt(settings.EnclaveMonthHours))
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
