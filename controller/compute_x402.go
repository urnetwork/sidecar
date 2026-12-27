// x402's compute credit in the ledger (DESIGN-COMPUTE §48.7, §48.8, as DESIGN-MCP.md §51.8 widens who buys it; D-AG-10;
// Q-AG-8, Q-AG-14; AGENTS-HANDOFF.md item 8). The server's x402 controller sells the credit and verifies and settles its
// payment, then hands the settlement here; the hosted MCP and the MCP enclave's endpoint ask here what to offer a call
// the balance can't cover.
//
//	ComputeX402Check     before payment: whether credit is sold by x402 at all now (ComputeX402SalesRefusal), then the
//	                     daily load ($1,500 a UTC day) and the balance cap ($10,000), which bound
//	                     every purchase (§9.11), and never the new-account limits, which bound stolen cards: a payment
//	                     that settled has no chargeback (§48.8's Limits). It names no payer, so it counts to its network
//	                     alone.
//	ComputeX402Credit    a settled payment's lot: kind purchase, market x402, market_ref the settlement's transaction,
//	                     in §48.7's $5 steps from $5 to x402's $100 a payment. UNIQUE (market, market_ref) makes it one
//	                     lot a settlement: a retried delivery, or a facilitator that settles the same payment twice,
//	                     answers the lot that stands and credits nothing, so the balance moves once.
//	ComputeX402OfferOf   the inline 402's offer for a call that needs more than the balance holds (§51.8, §9.9): none
//	                     for a call the balance covers; under the chains stop (D-GAMMA-6), nothing and paused; else the
//	                     smallest number of $5 steps that covers the shortfall, or, where that passes the key's payment
//	                     cap or x402's $100, nothing and the cap named. Pure.
//	ComputeX402OfferFor  ComputeX402OfferOf for a network and a call's need, against the available balance admission
//	                     reads (ComputeBalanceOf); nothing, and the refusal's code, while x402 sells no credit.
//
// Which key bought the credit is the server's record of the settlement, keyed by the same transaction (server main's
// x402_purchase.api_key_id), so a lot reaches its key through its market_ref and holds no key column of its own. The
// lot names no payer, and no row here joins a payer to a network (§9.11, compute-2).

package controller

import (
	"context"
	"fmt"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// §48.7's step: credit is sold in $5.
const ComputeX402StepNanoUsd = 5 * model.ComputeCreditNanoUsd

// x402's largest payment, $100 (DESIGN-MCP.md §51.5: a key's payment cap replaces the client's $1 default up to it), so
// at most 20 steps a payment.
const ComputeX402PaymentMaxNanoUsd = 100 * model.ComputeCreditNanoUsd

// The longest settlement reference the ledger takes: an EVM transaction hash is 66 characters and a Solana signature
// at most 88; the server's records hold 256.
const ComputeX402SettlementMaxLength = 256

// What the inline 402's offer, or its absence, says.
const (
	// The chains stop pauses paid work: nothing can be bought.
	ComputeX402ReasonPaused = "paused"
	// The smallest covering offer passes the key's payment cap, or x402's $100: nothing is offered.
	ComputeX402ReasonPaymentCap = "key_payment_cap"
	// An offer of credit. While none is sold, the reason is ComputeX402SalesRefusal's code.
	ComputeX402ReasonCredit = "compute_credit_required"
)

// Checks that amount is whole $5 steps within one x402 payment.
func computeX402StepsOf(amountNanoUsd int64) (int64, error) {
	if amountNanoUsd < ComputeX402StepNanoUsd || ComputeX402PaymentMaxNanoUsd < amountNanoUsd || amountNanoUsd%ComputeX402StepNanoUsd != 0 {
		return 0, fmt.Errorf("%w: x402 credit is $5 steps from $5 to $100 a payment", ErrComputeLedgerArgs)
	}
	return amountNanoUsd / ComputeX402StepNanoUsd, nil
}

// Checks a purchase of amountNanoUsd of credit by x402 for networkId before payment (see the file header): allowed
// unless x402 sells it none now, or it would pass the network's daily load or its balance cap.
func ComputeX402Check(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id, amountNanoUsd int64) (*ComputePurchaseAnswer, error) {
	var zero operator.Id
	if networkId == zero {
		return nil, fmt.Errorf("%w: a purchase names its network", ErrComputeLedgerArgs)
	}
	if _, err := computeX402StepsOf(amountNanoUsd); err != nil {
		return nil, err
	}
	if refusal := ComputeX402SalesRefusal(env, ctx, networkId, ComputeSalesPay); refusal != "" {
		return &ComputePurchaseAnswer{Refusal: refusal}, nil
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var breaches []*ComputeLimitBreach
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		// no payer, and not a purchase in the new-account limits' sense: no chargeback reverses it
		breaches, err = computeLoadBreachesInTx(env, ctx, tx, settings, &computeLoad{
			networkId: networkId, amount: amountNanoUsd,
		}, clock.Now())
		return err
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	return &ComputePurchaseAnswer{Allowed: len(breaches) == 0, Breaches: breaches}, nil
}

// One settled x402 purchase of credit.
type ComputeX402CreditRequest struct {
	NetworkId operator.Id
	// The settlement's transaction, as the facilitator's settle answer names it: the lot's market_ref.
	SettlementId string
	// Whole $5 steps, $5 to $100.
	AmountNanoUsd int64
}

// Credits a settled x402 payment's lot (see the file header). A settlement credited before answers its lot, credited
// false. A network deleted since its payment credits nothing: ErrComputeAccountClosed, and the server records the
// settlement for support.
func ComputeX402Credit(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, request *ComputeX402CreditRequest) (*ComputeCreditAnswer, error) {
	if request.SettlementId == "" || ComputeX402SettlementMaxLength < len(request.SettlementId) {
		return nil, fmt.Errorf("%w: an x402 credit names its settlement", ErrComputeLedgerArgs)
	}
	if _, err := computeX402StepsOf(request.AmountNanoUsd); err != nil {
		return nil, err
	}
	return ComputeCreditLot(env, ctx, settings, &ComputeCreditRequest{
		NetworkId:     request.NetworkId,
		Kind:          model.ComputeLotKindPurchase,
		Market:        model.ComputeMarketX402,
		MarketRef:     request.SettlementId,
		AmountNanoUsd: request.AmountNanoUsd,
	})
}

// What the inline 402 offers a call, or why it offers nothing.
type ComputeX402Offer struct {
	// The balance covers the call: no 402.
	Covered bool
	// The chains stop pauses paid work: a 402 that names paused and offers nothing.
	Paused bool
	// The smallest covering offer passes CapNanoUsd: a 402 that names the cap and offers nothing.
	CapExceeded bool
	CapNanoUsd  int64
	// What the call needs beyond the balance.
	ShortNanoUsd int64
	// The offer: whole $5 steps and their amount, which the server's compute_credit_<Steps> sku sells.
	Steps         int64
	AmountNanoUsd int64
	// ComputeX402Reason*, or ComputeX402SalesRefusal's code while no credit is sold; "" for a covered call.
	Reason string
}

// The inline 402's offer for a call that needs needNanoUsd against availableNanoUsd (see the file header).
// paymentCapNanoUsd is the key's payment cap, nil for none: x402's $100 bounds it either way.
func ComputeX402OfferOf(needNanoUsd int64, availableNanoUsd int64, paymentCapNanoUsd *int64, paused bool) *ComputeX402Offer {
	// a balance below zero is an overrun, which the next lot pays first (ComputeCreditLot), so it adds to the need
	short := needNanoUsd - availableNanoUsd
	if short <= 0 {
		return &ComputeX402Offer{Covered: true}
	}
	if paused {
		return &ComputeX402Offer{Paused: true, ShortNanoUsd: short, Reason: ComputeX402ReasonPaused}
	}
	capNanoUsd := ComputeX402PaymentMaxNanoUsd
	if paymentCapNanoUsd != nil && *paymentCapNanoUsd < capNanoUsd {
		capNanoUsd = max(*paymentCapNanoUsd, 0)
	}
	steps := (short + ComputeX402StepNanoUsd - 1) / ComputeX402StepNanoUsd
	amount := steps * ComputeX402StepNanoUsd
	if capNanoUsd < amount {
		return &ComputeX402Offer{CapExceeded: true, CapNanoUsd: capNanoUsd, ShortNanoUsd: short, Reason: ComputeX402ReasonPaymentCap}
	}
	return &ComputeX402Offer{CapNanoUsd: capNanoUsd, ShortNanoUsd: short, Steps: steps, AmountNanoUsd: amount, Reason: ComputeX402ReasonCredit}
}

// One call's need, for ComputeX402OfferFor.
type ComputeX402OfferRequest struct {
	NetworkId operator.Id
	// What the call holds before it runs: an inference's worst case, a start's first interval or the month §9.9's low
	// state asks it to cover.
	NeedNanoUsd int64
	// The calling key's x402 payment cap; nil for none.
	PaymentCapNanoUsd *int64
	// Whether the chains stop stands, as the caller's admission reads it.
	Paused bool
}

// ComputeX402OfferOf for request's network against its available balance now (ComputeBalanceOf).
func ComputeX402OfferFor(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, request *ComputeX402OfferRequest) (*ComputeX402Offer, error) {
	var zero operator.Id
	if request.NetworkId == zero || request.NeedNanoUsd < 0 {
		return nil, fmt.Errorf("%w: an offer names its network and a need", ErrComputeLedgerArgs)
	}
	balance, err := ComputeBalanceOf(env, ctx, settings, request.NetworkId)
	if err != nil {
		return nil, err
	}
	offer := ComputeX402OfferOf(request.NeedNanoUsd, balance.AvailableNanoUsd, request.PaymentCapNanoUsd, request.Paused)
	if 0 < offer.Steps {
		if refusal := ComputeX402SalesRefusal(env, ctx, request.NetworkId, ComputeSalesPay); refusal != "" {
			return &ComputeX402Offer{ShortNanoUsd: offer.ShortNanoUsd, Reason: string(refusal)}, nil
		}
	}
	return offer, nil
}
