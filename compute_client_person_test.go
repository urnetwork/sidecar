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

// A plan that a store sold stops no purchase (DESIGN-COMPUTE 48.6): the plans name the device whose app reported it, each
// read with an id of its own, and the person's yes to a change of that plan stands. One that another device reported since
// is another plan.
func TestComputePersonChangesAPlanAStoreSold(t *testing.T) {
	networkId, phoneId := NewId(), NewId()
	sold := func(deviceId Id) string {
		return strings.TrimSuffix(testComputePersonTiers(true, true, "", 10), "}") +
			fmt.Sprintf(`,"period":{"tier":"mini","state":"active","market":"app_store","start_ms":1,"end_ms":2,"store_sidecar_id":%q}}`, deviceId)
	}
	for _, test := range []struct {
		name     string
		deviceId Id
		shown    func(period *ComputePeriod)
		buys     bool
	}{
		{name: "the plan that was shown", deviceId: phoneId, buys: true},
		{name: "a plan that another device reported", deviceId: NewId()},
		// what an app shows is its device's own read, and the service names the store's device to nobody who may not buy there
		{name: "a plan shown without its device", deviceId: phoneId, shown: func(period *ComputePeriod) { period.StoreSidecarId = nil }, buys: true},
		// that device's config names the phone, and the person's own read has no config
		{name: "a plan shown with its device's name", deviceId: phoneId, shown: func(period *ComputePeriod) { period.StoreDevice = "Dana's iPhone" }, buys: true},
	} {
		api := &testComputePersonApi{answers: map[string]string{"GET /compute/tiers": sold(phoneId), "POST /compute/checkout": testComputePersonCheckout}}
		client := NewComputePersonClient(networkId, nil, api.send)
		tiers, err := client.Tiers(t.Context())
		if err != nil || tiers.Period == nil || tiers.Period.StoreSidecarId == nil || *tiers.Period.StoreSidecarId != phoneId {
			t.Fatalf("%s: %+v, %v", test.name, tiers, err)
		}
		if test.shown != nil {
			test.shown(tiers.Period)
		}
		reviewed := tiers.Review(ComputeTierPro)
		api.answers["GET /compute/tiers"] = sold(test.deviceId)
		checkout, sent, err := client.Checkout(t.Context(), &ComputeCheckoutArgs{Tier: ComputeTierPro}, reviewed)
		if test.buys && (err != nil || !sent || checkout.Url == "") || !test.buys && (!errors.Is(err, ErrComputeReviewMoved) || sent) {
			t.Errorf("%s: %+v, sent %v, %v", test.name, checkout, sent, err)
		}
	}
}

// A store's plan names the sidecar that reported it, and each answer that this is read from has its own copy of the id:
// the same plan is the same review, and another reporter's isn't.
func TestComputeTierReviewSameOfAStorePlan(t *testing.T) {
	networkId, reporter := NewId(), NewId()
	review := func(reporter Id, state string) *ComputeTierReview {
		tiers := &ComputeTiers{}
		if err := json.Unmarshal([]byte(testComputePersonTiers(true, true, "", 10)), tiers); err != nil {
			t.Fatal(err)
		}
		tiers.NetworkId = &networkId
		tiers.Period = &ComputePeriod{Tier: "mini", State: state, Market: "app_store", StoreSidecarId: &reporter, StoreDevice: "an iPhone"}
		return tiers.Review(ComputeTierMini)
	}
	agreed := review(reporter, "active")
	if agreed == nil || !agreed.Same(agreed) || !agreed.Same(review(reporter, "active")) {
		t.Fatalf("the same plan of the same store is another review: %+v", agreed)
	}
	for name, other := range map[string]*ComputeTierReview{
		"another reporter": review(NewId(), "active"), "another state": review(reporter, "ending"), "none": nil,
	} {
		if agreed.Same(other) || other.Same(agreed) {
			t.Errorf("%s is the same review", name)
		}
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
