//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	testComputeRenewalEnd   = int64(1798934400000) // Jan 3, 2027
	testComputeRenewalAfter = int64(1801612800000) // Feb 3, 2027
)

// What api answers a person whose card pays for Pro until Jan 3, with period's fields added to the period.
func testComputeRenewalTiers(t *testing.T, networkId Id, period string, edit func(tiers *ComputeTiers)) (*ComputeTiers, string) {
	t.Helper()
	body := `{"plans":[{"plan":"community"},{"plan":"network_pro"},{"plan":"mini","tier":"mini","month_nano_usd":14990000000},{"plan":"pro","tier":"pro","month_nano_usd":29990000000},` +
		`{"plan":"ultra","tier":"ultra","month_nano_usd":99990000000},{"plan":"team"}],"network_plan":"network_pro","paygo":{"state":"off"},"price_list":{},"may_buy":true,"sales_open":true,` +
		`"period":{"tier":"pro","state":"active","market":"stripe","start_ms":1796256000000,"end_ms":1798934400000` + period + `}}`
	tiers := &ComputeTiers{}
	if err := json.Unmarshal([]byte(body), tiers); err != nil {
		t.Fatal(err)
	}
	tiers.NetworkId = &networkId
	if edit != nil {
		edit(tiers)
	}
	return tiers, body
}

const testComputeRenewalMini = `,"next_tier":"mini","next_start_ms":1798934400000`

// The person is told the old plan and until when, the new one, its price and from when, and that nothing is charged;
// afterwards the same, with the renewal that api read.
func TestComputeRenewalSaysOldNewAndDate(t *testing.T) {
	networkId := NewId()
	for _, test := range []struct {
		name   string
		period string
		tier   ComputeTier
		start  int64
		asks   string
		done   string
	}{
		{name: "a smaller plan", tier: ComputeTierMini, start: testComputeRenewalEnd,
			asks: "Compute Pro stays until Jan 3, 2027. From then on it is Compute Mini at $14.99 a month. Nothing is charged now.",
			done: "Compute Mini starts on Jan 3, 2027. Nothing was charged."},
		{name: "a larger plan", tier: ComputeTierUltra, start: testComputeRenewalEnd,
			asks: "Compute Pro stays until Jan 3, 2027. From then on it is Compute Ultra at $99.99 a month. Nothing is charged now.",
			done: "Compute Ultra starts on Jan 3, 2027. Nothing was charged."},
		{name: "a renewal under way", tier: ComputeTierMini, start: testComputeRenewalAfter,
			asks: "Compute Pro stays until Jan 3, 2027. From then on it is Compute Mini at $14.99 a month. Nothing is charged now.",
			done: "Compute Mini starts on Feb 3, 2027. Nothing was charged. A renewal was already under way, so this holds from the one after it."},
		{name: "taken back", period: testComputeRenewalMini, tier: ComputeTierPro, start: testComputeRenewalEnd,
			asks: "Compute Pro stays, at $29.99 a month, and renews on Jan 3, 2027. The change to Compute Mini is taken back. Nothing is charged now.",
			done: "Compute Pro stays and renews on Jan 3, 2027. Nothing was charged."},
	} {
		tiers, _ := testComputeRenewalTiers(t, networkId, test.period, nil)
		review := tiers.ReviewAtRenewal(test.tier)
		if review == nil {
			t.Fatalf("%s: no review", test.name)
		}
		if asks := review.AtRenewalLine(); asks != test.asks {
			t.Errorf("%s: asks %q", test.name, asks)
		}
		if done := review.AtRenewalDoneLine(time.UnixMilli(test.start)); done != test.done {
			t.Errorf("%s: says %q", test.name, done)
		}
	}
	ending, _ := testComputeRenewalTiers(t, networkId, "", func(tiers *ComputeTiers) { tiers.Period.State = "ending" })
	if review := ending.ReviewAtRenewal(ComputeTierPro); review == nil || review.CheckoutArgs().RenewsTier != 0 ||
		review.AtRenewalLine() != "Compute Pro doesn't end on Jan 3, 2027: it renews then, at $29.99 a month. Nothing is charged now." {
		t.Errorf("a plan that ends, renewed: %+v", review)
	}
	waits, _ := testComputeRenewalTiers(t, networkId, testComputeRenewalMini, nil)
	if line := waits.Period.NextLine(); line != "Compute Mini starts on Jan 3, 2027" || waits.Period.RenewsTier() != "mini" {
		t.Errorf("the change that waits: %q", line)
	}
	if none := (*ComputePeriod)(nil); none.NextLine() != "" || none.RenewsTier() != "" || ending.Period.RenewsTier() != "" {
		t.Error("a plan that doesn't renew has a next one")
	}
}

// Which changes there are to make: none to the plan that renews anyway, none of a store's plan or after the end, and a
// larger one only while plans are sold and to one who may buy. The plan in force can always be gone back to.
func TestComputeRenewalReviews(t *testing.T) {
	networkId := NewId()
	closed := func(tiers *ComputeTiers) { tiers.SalesOpen = false }
	for _, test := range []struct {
		name   string
		period string
		edit   func(tiers *ComputeTiers)
		want   []ComputeTier
	}{
		{name: "in force", want: []ComputeTier{ComputeTierMini, ComputeTierUltra}},
		{name: "a change waits", period: testComputeRenewalMini, want: []ComputeTier{ComputeTierPro, ComputeTierUltra}},
		{name: "plans closed", edit: closed, want: []ComputeTier{ComputeTierMini}},
		{name: "plans closed and a change waits", period: testComputeRenewalMini, edit: closed, want: []ComputeTier{ComputeTierPro}},
		{name: "ending", edit: func(tiers *ComputeTiers) { tiers.Period.State = "ending" }, want: []ComputeTier{ComputeTierMini, ComputeTierPro, ComputeTierUltra}},
		{name: "ended", edit: func(tiers *ComputeTiers) { tiers.Period.State = "ended" }},
		{name: "no plan", edit: func(tiers *ComputeTiers) { tiers.Period = nil }},
		{name: "the App Store's", edit: func(tiers *ComputeTiers) { tiers.Period.Market = "app_store" }},
		{name: "Google Play's", edit: func(tiers *ComputeTiers) { tiers.Period.Market = "google_play" }},
		{name: "a member", edit: func(tiers *ComputeTiers) { tiers.MayBuy = false }},
	} {
		tiers, _ := testComputeRenewalTiers(t, networkId, test.period, test.edit)
		got := []ComputeTier{}
		for _, tier := range []ComputeTier{ComputeTierMini, ComputeTierPro, ComputeTierUltra} {
			if tiers.ReviewAtRenewal(tier) != nil {
				got = append(got, tier)
			}
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: %v, want %v", test.name, got, test.want)
		}
	}
}

// A change sends the plan, that it holds from the renewal and what the person saw renew, once; an answer without the
// renewal's time is none.
func TestComputeRenewalIsSentAsAgreed(t *testing.T) {
	networkId := NewId()
	tiers, body := testComputeRenewalTiers(t, networkId, testComputeRenewalMini, nil)
	review := tiers.ReviewAtRenewal(ComputeTierUltra)
	api := &testComputePersonApi{answers: map[string]string{"GET /compute/tiers": body, "POST /compute/checkout": `{"changed":true,"start_ms":1798934400000}`}}
	client := NewComputePersonClient(networkId, nil, api.send)
	checkout, sent, err := client.Checkout(t.Context(), review.CheckoutArgs(), review)
	if err != nil || !sent || !checkout.Changed || checkout.Url != "" || checkout.StartMs != testComputeRenewalEnd {
		t.Fatalf("the change: %+v, %v, %v", checkout, sent, err)
	}
	if want := []string{"GET /compute/tiers", `POST /compute/checkout {"tier":3,"at_renewal":true,"renews_tier":1}`}; !slices.Equal(api.sent, want) {
		t.Fatalf("sent %q", api.sent)
	}
	for _, answer := range []string{`{"changed":true}`, `{"start_ms":1798934400000}`, testComputePersonCheckout, `{"changed":true,"start_ms":1798934400000,"url":"https://checkout.stripe.com/c/1"}`} {
		api.answers["POST /compute/checkout"] = answer
		if checkout, _, err := client.Checkout(t.Context(), review.CheckoutArgs(), review); err == nil {
			t.Errorf("%s was taken for %+v", answer, checkout)
		}
	}
}

// Nothing is sent where the plan moved since it was shown, for a review of a change today, or for another change than
// the one that was agreed to; api's refusal keeps its code.
func TestComputeRenewalSendsNothingElse(t *testing.T) {
	networkId := NewId()
	tiers, body := testComputeRenewalTiers(t, networkId, "", nil)
	_, moved := testComputeRenewalTiers(t, networkId, testComputeRenewalMini, nil)
	review := tiers.ReviewAtRenewal(ComputeTierMini)
	today := *review
	today.AtRenewal = false
	for _, test := range []struct {
		name   string
		tiers  string
		args   *ComputeCheckoutArgs
		review *ComputeTierReview
		moved  bool
	}{
		{name: "changed meanwhile", tiers: moved, args: review.CheckoutArgs(), review: review, moved: true},
		{name: "a renewal since", tiers: strings.ReplaceAll(body, "1798934400000", "1801612800000"), args: review.CheckoutArgs(), review: review, moved: true},
		{name: "agreed to today's change", tiers: body, args: review.CheckoutArgs(), review: &today, moved: true},
		{name: "today, agreed to at the renewal", tiers: body, args: &ComputeCheckoutArgs{Tier: ComputeTierMini}, review: review, moved: true},
		{name: "another plan seen", tiers: body, args: &ComputeCheckoutArgs{Tier: ComputeTierMini, AtRenewal: true, RenewsTier: ComputeTierUltra}, review: review, moved: true},
		{name: "no review", tiers: body, args: review.CheckoutArgs()},
		{name: "to itself", tiers: body, args: &ComputeCheckoutArgs{Tier: ComputeTierPro, AtRenewal: true, RenewsTier: ComputeTierPro}, review: review},
		{name: "credit from a renewal", tiers: body, args: &ComputeCheckoutArgs{Credits: 25, AtRenewal: true}},
		{name: "what renews without the renewal", tiers: body, args: &ComputeCheckoutArgs{Tier: ComputeTierMini, RenewsTier: ComputeTierPro}, review: review},
	} {
		api := &testComputePersonApi{answers: map[string]string{"GET /compute/tiers": test.tiers, "POST /compute/checkout": `{"changed":true,"start_ms":1798934400000}`}}
		checkout, sent, err := NewComputePersonClient(networkId, nil, api.send).Checkout(t.Context(), test.args, test.review)
		if err == nil || sent || checkout != nil || errors.Is(err, ErrComputeReviewMoved) != test.moved ||
			slices.ContainsFunc(api.sent, func(call string) bool { return strings.HasPrefix(call, "POST") }) {
			t.Errorf("%s: %+v, sent %v, %v after %q", test.name, checkout, sent, err, api.sent)
		}
	}
	for _, code := range []string{ComputeRefusalPlanMoved, ComputeRefusalPlanInStore, ComputeRefusalPlanPayer} {
		api := &testComputePersonApi{answers: map[string]string{"GET /compute/tiers": body, "POST /compute/checkout": `{"code":"` + code + `"}`}, status: map[string]int{"POST /compute/checkout": 409}}
		_, _, err := NewComputePersonClient(networkId, nil, api.send).Checkout(t.Context(), review.CheckoutArgs(), review)
		var refused *SidecarApiError
		if !errors.As(err, &refused) || refused.Code != code {
			t.Errorf("%s: %v", code, err)
		}
	}
}

// The daemon takes a change from the renewal by a person's confirmation alone, and asks api for none that it can't see.
func TestDaemonComputeRenewalNeedsThePlanInForce(t *testing.T) {
	world := newTestComputeDaemonWorld(t)
	tiers, _ := testComputeRenewalTiers(t, world.networkId, "", nil)
	review := tiers.ReviewAtRenewal(ComputeTierMini)
	params := &DaemonComputeCheckoutParams{Network: world.networkId.String(), Review: review, ComputeCheckoutArgs: *review.CheckoutArgs()}
	for _, confirmed := range []bool{false, true} {
		// this network has no plan
		if reply := world.call(t, DaemonModeControl, DaemonMethodComputeCheckout, params, confirmed); reply.Error == nil || world.checkouts.Load() != 0 {
			t.Fatalf("confirmed %v: %s", confirmed, reply.Result)
		}
	}
}
