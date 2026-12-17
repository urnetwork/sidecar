//go:build !ios_extension && !sidecar_http && !js

package model

// The ledger and the device's compute client read the same numbers (BAL-M12-01 beside BAL-M12-17): §9.6's charge
// kinds, §9.4's lot kinds and markets, §9.9's states by their words, the units' JSON and the format values both sides'
// settings carry. The client's files build only on the legs that run compute, so this file does too.

import (
	"encoding/json"
	"slices"
	"strconv"
	"testing"

	"github.com/urnetwork/sidecar"
)

// What entry 23 and 25 of DESIGN-SECOND-PASS.md add to the ledger (tier-ledger-schema-1216) ahead of the device's
// compute client, which another lane's track teaches them (tier-sdk-cli-upsell, which owns compute_client_api.go):
// charge kind 7, storage; markets 6 and 7, crypto and x402. Until then the device names each by its number, which the
// test holds it to, so a kind the device comes to name fails here until it leaves this list and is held to one word.
var (
	testComputeChargeKindsAwaitingTheDevice = []ComputeChargeKind{ComputeChargeKindStorage}
	testComputeMarketsAwaitingTheDevice     = []ComputeMarket{ComputeMarketCrypto, ComputeMarketX402}
)

// Each identifier means one thing on both sides.
func TestComputeKindsMatchTheClient(t *testing.T) {
	for _, kind := range ComputeChargeKinds() {
		device := sidecar.ComputeChargeKind(kind).String()
		if slices.Contains(testComputeChargeKindsAwaitingTheDevice, kind) {
			if device != "kind"+strconv.Itoa(int(kind)) {
				t.Errorf("the device names charge kind %d %s now: take it off the awaiting list", kind, device)
			}
			continue
		}
		if kind.String() != device {
			t.Errorf("charge kind %d is %s here and %s on the device", kind, kind, device)
		}
	}
	for market := ComputeMarketStripe; market.Valid(); market += 1 {
		device := sidecar.ComputeMarket(market).String()
		if slices.Contains(testComputeMarketsAwaitingTheDevice, market) {
			if device != "market"+strconv.Itoa(int(market)) {
				t.Errorf("the device names market %d %s now: take it off the awaiting list", market, device)
			}
			continue
		}
		if market.String() != device {
			t.Errorf("market %d is %s here and %s on the device", market, market, device)
		}
	}
	// lot kind 5, a pay-as-you-go block, awaits the device's constant as the kinds above do
	for _, pair := range [][2]int16{
		{int16(ComputeLotKindPurchase), int16(sidecar.ComputeLotKindPurchase)},
		{int16(ComputeLotKindSubscription), int16(sidecar.ComputeLotKindSubscription)},
		{int16(ComputeLotKindPromotion), int16(sidecar.ComputeLotKindPromotion)},
		{int16(ComputeLotKindAdjustment), int16(sidecar.ComputeLotKindAdjustment)},
	} {
		if pair[0] != pair[1] {
			t.Errorf("a lot kind is %d here and %d on the device", pair[0], pair[1])
		}
	}
	// the account's state by its number here and its word on the wire (the balance route, compute_low)
	for state := ComputeAccountStateActive; state <= ComputeAccountStateClosed; state += 1 {
		word := sidecar.ComputeAccountState(state.String())
		if !word.Valid() {
			t.Errorf("state %d's word %s is none the device takes", state, state)
		}
		if word.CanPay() != state.CanPay() {
			t.Errorf("state %s pays here %v and on the device %v", state, state.CanPay(), word.CanPay())
		}
		if parsed, err := ParseComputeAccountState(string(word)); err != nil || parsed != state {
			t.Errorf("the word %s reads as %d, %v", word, parsed, err)
		}
	}

	// the units' JSON reads on the device, every count it names; the cache writes (§50.11) it skips as an unknown field
	// until tier-sdk-cli-upsell gives it their line, so they never break its read
	units := ComputeUnits{InputTokens: 1, OutputTokens: 2, CachedTokens: 3, CacheWriteTokens: 9, CacheWriteLongTokens: 4,
		Seconds: 4, EgressBytes: 5, Searches: 6}
	data, err := units.Json()
	if err != nil {
		t.Fatal(err)
	}
	read := sidecar.ComputeUnits{}
	if err := json.Unmarshal(data, &read); err != nil {
		t.Fatal(err)
	}
	if read != (sidecar.ComputeUnits{InputTokens: 1, OutputTokens: 2, CachedTokens: 3, Seconds: 4, EgressBytes: 5, Searches: 6}) {
		t.Errorf("the device reads %+v", read)
	}
}

// The format values the routes and the device share keep one default on both sides.
func TestComputeLedgerSettingsMatchTheClient(t *testing.T) {
	ledger := DefaultComputeLedgerSettings()
	client := sidecar.DefaultComputeClientSettings()
	if !slices.Equal(ledger.StripePackCredits, client.StripePackCredits) {
		t.Errorf("the Stripe packs are %v here and %v on the device", ledger.StripePackCredits, client.StripePackCredits)
	}
	if !slices.Equal(ledger.MonthlyPlanCredits, client.MonthlyPlanCredits) {
		t.Errorf("the monthly plans are %v here and %v on the device", ledger.MonthlyPlanCredits, client.MonthlyPlanCredits)
	}
	for _, pair := range [][3]any{
		{"PromoCodeMinCharacterCount", ledger.PromoCodeMinCharacterCount, client.PromoCodeMinCharacterCount},
		{"PromoCodeMaxCharacterCount", ledger.PromoCodeMaxCharacterCount, client.PromoCodeMaxCharacterCount},
		{"SpendDayCount", ledger.SpendDayCount, client.SpendDayCount},
		{"ChargesPageRowCount", ledger.ChargesPageRowCount, client.ChargesPageRowCount},
		{"AnswerMaxRowCount", ledger.AnswerMaxRowCount, client.AnswerMaxRowCount},
	} {
		if pair[1] != pair[2] {
			t.Errorf("%s is %v here and %v on the device", pair[0], pair[1], pair[2])
		}
	}
}
