//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// What a fake api answers a person, by route, and what it was sent.
type testComputePersonApi struct {
	answers map[string]string
	status  map[string]int
	err     error
	sent    []string
}

func (self *testComputePersonApi) send(ctx context.Context, method string, path string, body []byte) (int, []byte, error) {
	route := method + " " + path
	self.sent = append(self.sent, strings.TrimSpace(route+" "+string(body)))
	if self.err != nil {
		return 0, nil, self.err
	}
	status := self.status[route]
	if status == 0 {
		status = 200
	}
	return status, []byte(self.answers[route]), nil
}

func testComputePersonTiers(mayBuy bool, salesOpen bool, notForSale string, monthNanoUsd int64) string {
	return fmt.Sprintf(`{"plans":[{"plan":"community"},{"plan":"network_pro"},{"plan":"mini","tier":"mini","month_nano_usd":%d},{"plan":"pro","tier":"pro","month_nano_usd":20},`+
		`{"plan":"ultra","tier":"ultra","month_nano_usd":30},{"plan":"team"}],"network_plan":"community","paygo":{"state":"off"},"price_list":{},"may_buy":%v,"sales_open":%v,"not_for_sale":%q}`,
		monthNanoUsd, mayBuy, salesOpen, notForSale)
}

const testComputePersonCheckout = `{"url":"https://checkout.stripe.com/c/pay/synthetic","expire_time_ms":1797600000000}`

// The person's own sign-in buys credit, a plan at the price they agreed to and an invoice in a coin, each sent once and
// checked as a device's is.
func TestComputePersonBuys(t *testing.T) {
	networkId := NewId()
	api := &testComputePersonApi{answers: map[string]string{
		"GET /compute/tiers":     testComputePersonTiers(true, true, "", 10),
		"POST /compute/checkout": testComputePersonCheckout,
		"POST /compute/credits/crypto": `{"intent_id":"synthetic","asset":"btc","quantity":5,"network":"Bitcoin","network_warning":"Bitcoin only",` +
			`"amount":"0.01","address":"synthetic address","expires_at":"2027-01-02T00:00:00Z"}`,
	}}
	client := NewComputePersonClient(networkId, nil, api.send)
	tiers, err := client.Tiers(t.Context())
	if err != nil || tiers.NetworkId == nil || *tiers.NetworkId != networkId || !tiers.MayBuy {
		t.Fatalf("plans %+v, %v", tiers, err)
	}
	if checkout, sent, err := client.Checkout(t.Context(), &ComputeCheckoutArgs{Credits: 25}, nil); err != nil || !sent || checkout.Url == "" || checkout.ExpireTime.IsZero() {
		t.Fatalf("credit %+v, %v, %v", checkout, sent, err)
	}
	if checkout, sent, err := client.Checkout(t.Context(), &ComputeCheckoutArgs{Tier: ComputeTierMini}, tiers.Review(ComputeTierMini)); err != nil || !sent || checkout.Url == "" {
		t.Fatalf("a plan %+v, %v, %v", checkout, sent, err)
	}
	if invoice, err := client.Invoice(t.Context(), 25, "btc"); err != nil || invoice.Quantity != 5 {
		t.Fatalf("an invoice %+v, %v", invoice, err)
	}
	if expected := []string{
		"GET /compute/tiers", `POST /compute/checkout {"credits":25}`, "GET /compute/tiers", `POST /compute/checkout {"tier":1}`,
		`POST /compute/credits/crypto {"asset":"btc","quantity":5}`,
	}; !slices.Equal(api.sent, expected) {
		t.Fatalf("sent %q", api.sent)
	}
	// an in-place change of the plan has no page
	api.answers["POST /compute/checkout"] = `{"changed":true}`
	if checkout, _, err := client.Checkout(t.Context(), &ComputeCheckoutArgs{Tier: ComputeTierMini}, tiers.Review(ComputeTierMini)); err != nil || !checkout.Changed {
		t.Fatalf("a changed plan %+v, %v", checkout, err)
	}
}

// Nothing is bought that isn't for sale, isn't what was agreed to or isn't an amount on sale, and an answer that isn't
// a payment page opens none.
func TestComputePersonBuysNothingElse(t *testing.T) {
	networkId := NewId()
	agreed := &ComputeTierReview{}
	{
		tiers := &ComputeTiers{}
		if err := json.Unmarshal([]byte(testComputePersonTiers(true, true, "", 10)), tiers); err != nil {
			t.Fatal(err)
		}
		tiers.NetworkId = &networkId
		agreed = tiers.Review(ComputeTierMini)
	}
	plan := &ComputeCheckoutArgs{Tier: ComputeTierMini}
	for _, test := range []struct {
		name     string
		tiers    string
		args     *ComputeCheckoutArgs
		reviewed *ComputeTierReview
		code     string
	}{
		{name: "a person who may not", tiers: testComputePersonTiers(false, true, "", 10), args: plan, reviewed: agreed, code: ComputeRefusalMayNotBuy},
		{name: "no plan before enclaves run", tiers: testComputePersonTiers(true, false, "", 10), args: plan, reviewed: agreed, code: ComputeRefusalPlansClosed},
		{name: "a network of own storage", tiers: testComputePersonTiers(true, false, ComputeRefusalOwnStorage, 10), args: plan, reviewed: agreed, code: ComputeRefusalOwnStorage},
		{name: "another price", tiers: testComputePersonTiers(true, true, "", 11), args: plan, reviewed: agreed},
		{name: "a plan nobody agreed to", tiers: testComputePersonTiers(true, true, "", 10), args: plan},
		{name: "credit with a plan's review", args: &ComputeCheckoutArgs{Credits: 25}, reviewed: agreed},
		{name: "an amount not on sale", args: &ComputeCheckoutArgs{Credits: 7}},
		{name: "nothing"},
	} {
		api := &testComputePersonApi{answers: map[string]string{"GET /compute/tiers": test.tiers, "POST /compute/checkout": testComputePersonCheckout}}
		checkout, sent, err := NewComputePersonClient(networkId, nil, api.send).Checkout(t.Context(), test.args, test.reviewed)
		var refused *SidecarApiError
		if errors.As(err, &refused); err == nil || checkout != nil || sent || slices.ContainsFunc(api.sent, func(call string) bool { return strings.HasPrefix(call, "POST") }) ||
			test.code != "" && (refused == nil || refused.Code != test.code) {
			t.Errorf("%s: %+v, sent %v, %v after %q", test.name, checkout, sent, err, api.sent)
		}
		if moved := errors.Is(err, ErrComputeReviewMoved); moved != (test.name == "another price") {
			t.Errorf("%s: %v", test.name, err)
		}
	}
	for _, answer := range []string{"", `{}`, `{"changed":true}`, `{"url":"https://pay.example/c/1","expire_time_ms":1797600000000}`, `{"url":"https://checkout.stripe.com/c/1"}`} {
		api := &testComputePersonApi{answers: map[string]string{"POST /compute/checkout": answer}}
		if checkout, sent, err := NewComputePersonClient(networkId, nil, api.send).Checkout(t.Context(), &ComputeCheckoutArgs{Credits: 25}, nil); err == nil || !sent || checkout != nil {
			t.Errorf("%q opened %+v, %v", answer, checkout, err)
		}
	}
}

// A refusal keeps its code and none of the server's text, and a lost answer isn't one.
func TestComputePersonRefusals(t *testing.T) {
	api := &testComputePersonApi{
		answers: map[string]string{"POST /compute/checkout": `{"code":"may_not_buy","message":"synthetic server text"}`},
		status:  map[string]int{"POST /compute/checkout": 403},
	}
	client := NewComputePersonClient(NewId(), nil, api.send)
	_, sent, err := client.Checkout(t.Context(), &ComputeCheckoutArgs{Credits: 25}, nil)
	var refused *SidecarApiError
	if !errors.As(err, &refused) || !sent || refused.Status != 403 || refused.Code != ComputeRefusalMayNotBuy || strings.Contains(err.Error(), "synthetic server text") {
		t.Fatalf("a refusal %v, sent %v", err, sent)
	}
	api.err = errors.New("synthetic loss")
	refused = nil
	if _, sent, err := client.Checkout(t.Context(), &ComputeCheckoutArgs{Credits: 25}, nil); !errors.Is(err, api.err) || !sent || errors.As(err, &refused) {
		t.Fatalf("a lost answer %v, sent %v", err, sent)
	}
}

// The person's own sign-in reads the network's charges, statement and spending and gets credit back, each asked once and
// held to what a device's answer is. The core's client puts nothing of its own beside the sign-in.
func TestComputePersonReadsAndRefunds(t *testing.T) {
	lotId := NewId()
	charges := fmt.Sprintf("GET /compute/charges?limit=%d", DefaultComputeClientSettings().ChargesPageRowCount)
	api := &testComputePersonApi{answers: map[string]string{
		charges: `{"charges":[],"next_cursor":""}`,
		"GET /compute/statement?month=2026-11": fmt.Sprintf(`{"month":"2026-11","rows":[],"lots":[{"lot_id":%q,"kind":1,"market":1,"amount_nano_usd":5000000000,"remaining_nano_usd":5000000000,`+
			`"create_time_ms":1794000000000,"refundable_nano_usd":5000000000,"refund_until_ms":1796592000000}]}`, lotId),
		"GET /compute/spend?by=member&days=30": testRecentComputeSpendBody(t, ComputeSpendByMember, 30),
		"POST /compute/refund":                 fmt.Sprintf(`{"lot_id":%q,"refunded_nano_usd":5000000000}`, lotId),
	}}
	client := NewComputePersonClient(NewId(), nil, api.send)
	if view, err := client.Charges(t.Context(), ""); err != nil || view.Charges == nil {
		t.Errorf("charges %+v, %v", view, err)
	}
	if view, err := client.Statement(t.Context(), "2026-11"); err != nil || len(view.Lots) != 1 || view.Lots[0].RefundableNanoUsd != 5_000_000_000 {
		t.Errorf("statement %+v, %v", view, err)
	}
	if view, err := client.Spend(t.Context(), ComputeSpendByMember); err != nil || len(view.Days) != 30 || view.FirstChargeDay != "2026-01-02" {
		t.Errorf("spending %+v, %v", view, err)
	}
	if refund, err := client.Refund(t.Context(), lotId); err != nil || refund.LotId != lotId || refund.RefundedNanoUsd != 5_000_000_000 {
		t.Errorf("refund %+v, %v", refund, err)
	}
	if expected := []string{charges, "GET /compute/statement?month=2026-11", "GET /compute/spend?by=member&days=30", fmt.Sprintf(`POST /compute/refund {"lot_id":%q}`, lotId)}; !slices.Equal(api.sent, expected) {
		t.Errorf("sent %q", api.sent)
	}
	api.status = map[string]int{"POST /compute/refund": 409}
	api.answers["POST /compute/refund"] = `{"code":"nothing_to_refund","message":"synthetic server text"}`
	var refused *SidecarApiError
	if _, err := client.Refund(t.Context(), lotId); !errors.As(err, &refused) || refused.Code != "nothing_to_refund" || strings.Contains(err.Error(), "synthetic server text") {
		t.Errorf("a refusal %v", err)
	}
}

// Credit and the plans have an answer each: credit is sold where a plan isn't, for the network's storage or since no
// enclave can run yet, and neither to one without the right.
func TestComputePersonCreditsWhereNoPlanIsSold(t *testing.T) {
	for _, test := range []struct {
		tiers   ComputeTiers
		credits string
		plan    string
	}{
		{tiers: ComputeTiers{MayBuy: true, SalesOpen: true, CreditOpen: true}},
		{tiers: ComputeTiers{MayBuy: true, CreditOpen: true, NotForSale: ComputeRefusalOwnStorage}, plan: ComputeRefusalOwnStorage},
		{tiers: ComputeTiers{MayBuy: true, CreditOpen: true}, plan: ComputeRefusalPlansClosed},
		{tiers: ComputeTiers{MayBuy: true, SalesOpen: true}, credits: ComputeRefusalSalesClosed},
		{tiers: ComputeTiers{MayBuy: true}, credits: ComputeRefusalSalesClosed, plan: ComputeRefusalPlansClosed},
		{tiers: ComputeTiers{SalesOpen: true, CreditOpen: true, BuysSignedIn: true}, credits: ComputeRefusalMayNotBuy, plan: ComputeRefusalMayNotBuy},
		{tiers: ComputeTiers{NotForSale: ComputeRefusalOwnStorage}, credits: ComputeRefusalMayNotBuy, plan: ComputeRefusalMayNotBuy},
	} {
		for expected, err := range map[string]error{"credits " + test.credits: test.tiers.CreditsRefusal(), "plan " + test.plan: test.tiers.PlanRefusal()} {
			_, code, _ := strings.Cut(expected, " ")
			var refused *SidecarApiError
			if errors.As(err, &refused); (code == "") != (err == nil) || refused != nil && refused.Code != code {
				t.Errorf("%+v: %s, got %v", test.tiers, expected, err)
			}
		}
	}
}
