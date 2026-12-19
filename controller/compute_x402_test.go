package controller

// x402's compute credit (AGENT-5 as the ledger holds it; DESIGN-MCP.md §51.8): the inline 402's offer is the smallest
// covering number of $5 steps within the key's cap and x402's $100, none for a call the balance covers, and nothing
// but paused under the chains stop; a credit that is no whole $5 steps, or names no settlement, is refused before the
// database is asked. The lot once a settlement, on the database, is server/computet3's compute_x402_t3_test.go.

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/model"
)

func testX402Usd(dollars int64) int64 {
	return dollars * model.ComputeCreditNanoUsd
}

func TestComputeX402OfferSmallestCoveringSteps(t *testing.T) {
	cap20 := testX402Usd(20)
	for label, test := range map[string]struct {
		need      int64
		available int64
		cap       *int64
		paused    bool
		want      ComputeX402Offer
	}{
		// a model call that the balance covers runs, with no 402
		"covered": {need: testX402Usd(1), available: testX402Usd(2), cap: &cap20,
			want: ComputeX402Offer{Covered: true}},
		// under the chains stop a covered call still runs
		"covered while paused": {need: testX402Usd(1), available: testX402Usd(2), paused: true,
			want: ComputeX402Offer{Covered: true}},
		// a $7 start against $2 is $5 short: one step covers it
		"one step": {need: testX402Usd(7), available: testX402Usd(2), cap: &cap20,
			want: ComputeX402Offer{CapNanoUsd: cap20, ShortNanoUsd: testX402Usd(5), Steps: 1, AmountNanoUsd: testX402Usd(5), Reason: ComputeX402ReasonCredit}},
		// a cent short is a whole step
		"rounds up": {need: testX402Usd(7) + 1, available: testX402Usd(2), cap: &cap20,
			want: ComputeX402Offer{CapNanoUsd: cap20, ShortNanoUsd: testX402Usd(5) + 1, Steps: 2, AmountNanoUsd: testX402Usd(10), Reason: ComputeX402ReasonCredit}},
		// a balance below zero is an overrun the next lot pays first: it adds to the need
		"overrun": {need: testX402Usd(3), available: -testX402Usd(4), cap: &cap20,
			want: ComputeX402Offer{CapNanoUsd: cap20, ShortNanoUsd: testX402Usd(7), Steps: 2, AmountNanoUsd: testX402Usd(10), Reason: ComputeX402ReasonCredit}},
		// past the key's cap: no offer, the cap named
		"past the key's cap": {need: testX402Usd(30), cap: &cap20,
			want: ComputeX402Offer{CapExceeded: true, CapNanoUsd: cap20, ShortNanoUsd: testX402Usd(30), Reason: ComputeX402ReasonPaymentCap}},
		// no key cap: x402's $100 bounds it
		"x402's largest": {need: testX402Usd(100),
			want: ComputeX402Offer{CapNanoUsd: ComputeX402PaymentMaxNanoUsd, ShortNanoUsd: testX402Usd(100), Steps: 20, AmountNanoUsd: testX402Usd(100), Reason: ComputeX402ReasonCredit}},
		"past x402's largest": {need: testX402Usd(100) + 1,
			want: ComputeX402Offer{CapExceeded: true, CapNanoUsd: ComputeX402PaymentMaxNanoUsd, ShortNanoUsd: testX402Usd(100) + 1, Reason: ComputeX402ReasonPaymentCap}},
		// the chains stop: paused, and nothing offered
		"paused": {need: testX402Usd(7), available: testX402Usd(2), cap: &cap20, paused: true,
			want: ComputeX402Offer{Paused: true, ShortNanoUsd: testX402Usd(5), Reason: ComputeX402ReasonPaused}},
	} {
		got := ComputeX402OfferOf(test.need, test.available, test.cap, test.paused)
		if *got != test.want {
			t.Errorf("%s: %+v, want %+v", label, *got, test.want)
		}
	}
}

// A credit that is no whole $5 steps within one x402 payment, or names no settlement, is refused before the database
// is asked; so is a check of such an amount.
func TestComputeX402CreditRefusesBeforeTheDatabase(t *testing.T) {
	env := newTestLedgerEnv()
	settings := model.DefaultComputeLedgerSettings()
	long := make([]byte, ComputeX402SettlementMaxLength+1)
	for i := range long {
		long[i] = 'a'
	}
	for label, request := range map[string]*ComputeX402CreditRequest{
		"no settlement":      {NetworkId: testComputeLotNetworkId, AmountNanoUsd: testX402Usd(5)},
		"a long settlement":  {NetworkId: testComputeLotNetworkId, SettlementId: string(long), AmountNanoUsd: testX402Usd(5)},
		"nothing":            {NetworkId: testComputeLotNetworkId, SettlementId: "0xsettled", AmountNanoUsd: 0},
		"no whole step":      {NetworkId: testComputeLotNetworkId, SettlementId: "0xsettled", AmountNanoUsd: testX402Usd(7)},
		"past one payment":   {NetworkId: testComputeLotNetworkId, SettlementId: "0xsettled", AmountNanoUsd: testX402Usd(105)},
		"a cent off a step":  {NetworkId: testComputeLotNetworkId, SettlementId: "0xsettled", AmountNanoUsd: testX402Usd(5) + 1},
		"no network to name": {SettlementId: "0xsettled", AmountNanoUsd: testX402Usd(5)},
	} {
		if _, err := ComputeX402Credit(env, t.Context(), settings, request); !errors.Is(err, ErrComputeLedgerArgs) {
			t.Errorf("%s: %v", label, err)
		}
	}
	for label, amount := range map[string]int64{"nothing": 0, "no whole step": testX402Usd(12), "past one payment": testX402Usd(200)} {
		if _, err := ComputeX402Check(env, t.Context(), settings, testComputeLotNetworkId, amount); !errors.Is(err, ErrComputeLedgerArgs) {
			t.Errorf("check %s: %v", label, err)
		}
	}
	if _, err := ComputeX402OfferFor(env, t.Context(), settings, &ComputeX402OfferRequest{NeedNanoUsd: testX402Usd(1)}); !errors.Is(err, ErrComputeLedgerArgs) {
		t.Errorf("an offer for no network: %v", err)
	}
	if env.db.callCount != 0 {
		t.Fatalf("a refused credit asked the database %d times", env.db.callCount)
	}
}
