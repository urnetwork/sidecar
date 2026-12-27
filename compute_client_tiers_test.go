//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"testing"
	"time"
)

// TIER-1 through TIER-4, TIER-13. The action is a refused hold, never
// local inference, onboarding, a budget refusal or a hold still in flight.
func TestComputeUpsellFromOneTable(t *testing.T) {
	for _, test := range []struct {
		action ComputeAction
		tier   string
		member bool
		// api knows nobody by the device's token, and a person buys signed in
		signedIn bool
		cap      int64
		sheet    string
		plan     string
	}{
		{action: ComputeAction{Action: "model", Reason: "balance"}, sheet: "tiers", plan: "pro"},
		{action: ComputeAction{Action: "search", Reason: "balance"}, sheet: "tiers", plan: "mini"},
		{action: ComputeAction{Action: "enclave", Reason: "balance"}, sheet: "tiers", plan: "mini"},
		{action: ComputeAction{Action: "model", Reason: "balance"}, tier: "mini", sheet: "upgrade", plan: "pro"},
		{action: ComputeAction{Action: "storage", Reason: "balance"}, tier: "pro", sheet: "upgrade", plan: "ultra"},
		{action: ComputeAction{Action: "search", Reason: "balance", CanBuyCredits: true}, tier: "ultra", sheet: "credits", plan: "credits"},
		{action: ComputeAction{Action: "model", Reason: "balance"}, tier: "ultra", sheet: "renewal", plan: "ultra"},
		{action: ComputeAction{Action: "model", Reason: "balance"}, member: true, sheet: "request", plan: "pro"},
		{action: ComputeAction{Action: "model", Reason: "balance"}, member: true, signedIn: true, sheet: "tiers", plan: "pro"},
		{action: ComputeAction{Action: "model", Reason: "balance", CanLink: true}, member: true, signedIn: true, tier: "mini", cap: 5, sheet: "upgrade", plan: "pro"},
		{action: ComputeAction{Action: "model", Reason: "balance"}, cap: 10},
		{action: ComputeAction{Action: "model", Reason: "balance", CanLink: true}, tier: "mini", cap: 5, sheet: "upgrade", plan: "pro"},
		{action: ComputeAction{Action: "local", Reason: "balance"}},
		{action: ComputeAction{Action: "model", Reason: "budget"}},
		{action: ComputeAction{Action: "model", Reason: "held"}},
		{action: ComputeAction{Action: "model", Reason: "balance", Onboarding: true}},
	} {
		facts := &ComputeTiers{MayBuy: !test.member, BuysSignedIn: test.signedIn, Plans: []*ComputePlan{{Tier: "ultra", ComputeCredits: 70}}}
		if test.tier != "" {
			facts.Period = &ComputePeriod{Tier: test.tier, EndMs: 1797600000000}
		}
		if test.cap != 0 {
			facts.Paygo = &ComputePaygo{State: "on", CapNanoUsd: test.cap, PeriodBlocksNanoUsd: 5, BlockNanoUsd: 5}
		}
		got := facts.Upsell(test.action)
		if got.Sheet != test.sheet || got.Plan != test.plan || got.RaiseCap != test.action.CanLink {
			t.Errorf("%+v chose %+v", test, got)
		}
		if got.Sheet == "renewal" && (got.ComputeCredits != 70 || got.RenewMs != facts.Period.EndMs) {
			t.Error("the renewal lost its date or amount")
		}
	}
}

// While credit is on sale and no plan is, since no enclave can run yet, the work leads to credit where this build sells it:
// with no plan, and with one that a larger one would follow. A network whose storage closes the plans sees them with why.
func TestComputeUpsellToCreditsWhileNoPlanIsSold(t *testing.T) {
	for _, test := range []struct {
		label      string
		tiers      ComputeTiers
		buyCredits bool
		want       ComputeUpsell
	}{
		{label: "no plan", tiers: ComputeTiers{MayBuy: true, CreditOpen: true}, buyCredits: true, want: ComputeUpsell{Sheet: "credits", Plan: "credits"}},
		{label: "a plan", tiers: ComputeTiers{MayBuy: true, CreditOpen: true, Period: &ComputePeriod{Tier: "mini"}}, buyCredits: true, want: ComputeUpsell{Sheet: "credits", Plan: "credits"}},
		{label: "a store's build", tiers: ComputeTiers{MayBuy: true, CreditOpen: true}, want: ComputeUpsell{Sheet: "tiers", Plan: "mini"}},
		{label: "own storage", tiers: ComputeTiers{MayBuy: true, CreditOpen: true, NotForSale: ComputeRefusalOwnStorage}, buyCredits: true, want: ComputeUpsell{Sheet: "tiers", Plan: "mini"}},
		{label: "nothing on sale", tiers: ComputeTiers{MayBuy: true}, buyCredits: true, want: ComputeUpsell{Sheet: "tiers", Plan: "mini"}},
		{label: "both on sale", tiers: ComputeTiers{MayBuy: true, SalesOpen: true, CreditOpen: true}, buyCredits: true, want: ComputeUpsell{Sheet: "tiers", Plan: "mini"}},
		{label: "a member", tiers: ComputeTiers{CreditOpen: true}, buyCredits: true, want: ComputeUpsell{Sheet: "request", Plan: "mini"}},
	} {
		if got := test.tiers.Upsell(ComputeAction{Action: ComputeActionSearch, Reason: "balance", CanBuyCredits: test.buyCredits}); *got != test.want {
			t.Errorf("%s: %+v, want %+v", test.label, got, test.want)
		}
	}
}

// Not now suppresses only the same action for exactly a day.
func TestComputeNeededDismissalPerAction(t *testing.T) {
	host := newTestComputeHost(t, testComputeApi(nil))
	clock := newTestComputeClock()
	client, err := NewComputeClient(&ComputeClientArgs{Host: host, Clock: clock, manual: true})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.NotNow("model")
	client.Needed("model")
	client.Needed("search")
	clock.advance(24*time.Hour - time.Second)
	client.Needed("model")
	clock.advance(time.Second)
	client.Needed("model")
	for _, action := range []string{"search", "model"} {
		event := host.nextEvent(t)
		if event.Kind != SidecarEventComputeNeeded || event.Outcome != action {
			t.Fatalf("wrong prompt %+v", event)
		}
	}
	select {
	case <-host.events:
		t.Fatal("another prompt")
	default:
	}
}

// Team's seats are kept through the client and the daemon's relay, and a plan the server gave
// no price for stays without one.
func TestComputePlanSeatsAndMissingPriceTravel(t *testing.T) {
	team := `{"plan":"team","name":"Team","month_nano_usd":11,"included_seats":4,"seat_month_nano_usd":7,"seat_year_nano_usd":56,"transfer_tib_nano_usd":3}`
	body := func(team string) string {
		return `{"plans":[{"plan":"community","name":"Community","month_nano_usd":0},{"plan":"network_pro","name":"Pro"},{"plan":"mini"},{"plan":"pro"},{"plan":"ultra"},` + team + `],"network_plan":"team","paygo":{"state":"off"},"price_list":{}}`
	}
	read := func(answer string) (*ComputeTiers, error) {
		client, _, _ := newTestRecentComputeClient(t, testComputeApi(map[string]func(request *http.Request, body []byte) (int, string){
			"GET /compute/tiers": func(request *http.Request, body []byte) (int, string) { return 200, answer },
		}))
		return client.Tiers(t.Context())
	}
	tiers, err := read(body(team))
	if err != nil {
		t.Fatal(err)
	}
	for index, expected := range map[int]string{
		0: `{"plan":"community","name":"Community","month_nano_usd":0}`,
		1: `{"plan":"network_pro","name":"Pro"}`,
		5: team,
	} {
		if data, err := json.Marshal(tiers.Plans[index]); err != nil || string(data) != expected {
			t.Errorf("plan %d: %s, %v", index, data, err)
		}
	}
	for _, field := range []string{"included_seats", "seat_month_nano_usd", "seat_year_nano_usd", "transfer_tib_nano_usd"} {
		if _, err := read(body(`{"plan":"team","` + field + `":-1}`)); err == nil {
			t.Errorf("took a negative %s", field)
		}
	}
}

// The client's actual wire paths, including a new catalog field kept for
// the CLI and SDK, the storage reserve, expiry and the crypto amount.
func TestComputePlanClientWire(t *testing.T) {
	enclave := NewId()
	transport := testComputeApi(map[string]func(request *http.Request, body []byte) (int, string){
		"GET /compute/tiers": func(request *http.Request, body []byte) (int, string) {
			if request.Header.Get("Authorization") == "" {
				t.Error("anonymous device read")
			}
			return 200, `{"plans":[{"plan":"community"},{"plan":"network_pro"},{"plan":"mini"},{"plan":"pro"},{"plan":"ultra"},{"plan":"team"}],"network_plan":"team","paygo":{"state":"off"},"price_list":{"new":1}}`
		},
		"GET /compute/balance": func(request *http.Request, body []byte) (int, string) {
			return 200, testComputeBalanceBody(ComputeAccountStateActive, 1, `,"storage_reserve":{"amount_nano_usd":7,"held_bytes":17,"target_nano_usd":7,"funded":true},"credit_expire_time_ms":1797600000000`)
		},
		"GET /compute/reserve": func(request *http.Request, body []byte) (int, string) {
			return 200, fmt.Sprintf(`{"reserves":[{"enclave_id":%q,"open":true,"left_nano_usd":9},{"open":false}]}`, enclave)
		},
		"POST /compute/credits/crypto": func(request *http.Request, body []byte) (int, string) {
			if string(body) != `{"asset":"btc","quantity":20}` {
				t.Errorf("unknown purchase %s", body)
			}
			return 200, `{"asset":"btc","quantity":20,"intent_id":"fake","network":"Bitcoin","network_warning":"Bitcoin only","amount":"0.01","address":"example","expires_at":"2027-01-15T00:00:00Z"}`
		},
		"POST /compute/request": func(request *http.Request, body []byte) (int, string) {
			if string(body) != `{"action":"search"}` {
				t.Error("unexpected request body")
			}
			return 200, `{}`
		},
	})
	client, _, _ := newTestRecentComputeClient(t, transport)
	tiers, err := client.Tiers(t.Context())
	if err != nil || string(tiers.PriceList) != `{"new":1}` {
		t.Fatalf("tiers %v %v", tiers, err)
	}
	balance, err := client.BalanceView(t.Context())
	if err != nil || balance.StorageReserve.HeldBytes != 17 || len(balance.Reserves) != 1 || balance.Reserves[0].EnclaveId != enclave || balance.CreditExpireTime.UnixMilli() != 1797600000000 {
		t.Fatalf("balance %v %v", balance, err)
	}
	if err := client.Request(t.Context(), "search"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Invoice(t.Context(), 100, "btc"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Invoice(t.Context(), 105, "btc"); err == nil {
		t.Fatal("past the crypto bound")
	}
}

// A plan that another store bills stops no payment: the client sends the checkout, and api adds that plan's paid days to
// the new one (§48.6). A purchase past a limit comes back with the most that can be bought now.
func TestComputePlanBesideAnotherStoreAndTheMostThatWorks(t *testing.T) {
	page := "https://" + testComputeCheckoutHost + "/plan"
	answer := `{"url":"` + page + `","expire_time_ms":1795003600000}`
	status := 200
	transport := testComputeApi(map[string]func(request *http.Request, body []byte) (int, string){
		"POST /compute/checkout": func(request *http.Request, body []byte) (int, string) { return status, answer },
	})
	client, _, _ := newTestRecentComputeClient(t, transport)
	checkout, err := client.Subscribe(t.Context(), "pro")
	if err != nil || checkout.Url != page {
		t.Fatalf("subscribe %v %v", checkout, err)
	}
	for _, market := range []string{"stripe", "app_store", "google_play"} {
		network := NewId()
		tiers := &ComputeTiers{
			NetworkId: &network, NetworkPlan: "community", SalesOpen: true, MayBuy: true,
			Plans:  []*ComputePlan{{Plan: "pro", Tier: "pro", MonthNanoUsd: 29_990_000_000}},
			Period: &ComputePeriod{Tier: "mini", State: "active", Market: market, StartMs: 1, EndMs: 2},
		}
		if review := tiers.Review(ComputeTierPro); review == nil || review.Current != *tiers.Period || review.MonthNanoUsd != 29_990_000_000 {
			t.Errorf("%s: no change to review: %+v", market, review)
		}
	}
	status = 409
	for _, test := range []struct {
		body string
		most int64
		wait uint32
	}{
		{body: `{"code":"balance_cap","max_nano_usd":40000000000}`, most: 40_000_000_000},
		{body: `{"code":"daily_limit","retry_after_ms":7000}`, wait: 7000},
		{body: `{"code":"daily_limit","retry_after_ms":7000,"max_nano_usd":-5}`, wait: 7000},
		{body: `{"code":"daily_limit","retry_after_ms":7000,"max_nano_usd":"all"}`, wait: 7000},
	} {
		answer = test.body
		_, err := client.Subscribe(t.Context(), "pro")
		var apiErr *SidecarApiError
		if !errors.As(err, &apiErr) || apiErr.MaxNanoUsd != test.most || apiErr.RetryAfterMs != test.wait {
			t.Errorf("%s: %+v", test.body, err)
		}
	}
}

// Cache writes are already part of all input. The count of longer writes
// is a subset of writes. Lifetime totals can approach int64's limit.
func TestComputePlanSpendCountsWritesOnce(t *testing.T) {
	units := ComputeUnits{InputTokens: 100, CachedTokens: 79, CacheWriteTokens: 20, CacheWriteLongTokens: 10}
	share := units.CacheUseBasisPoints()
	if share == nil || *share != 7900 {
		t.Fatal("incorrect share")
	}
	large := ComputeUnits{InputTokens: math.MaxInt64, CachedTokens: math.MaxInt64}
	if *large.CacheUseBasisPoints() != 10000 {
		t.Fatal("overflow")
	}
	data, err := json.Marshal(units)
	if err != nil {
		t.Fatal(err)
	}
	var read ComputeUnits
	if err := json.Unmarshal(data, &read); err != nil || read != units {
		t.Fatal("lost cache writes")
	}
}

// Keep the device response distinct from general crypto status. A stale
// market, duplicate amount or extra authority must not reach the payer.
func TestComputeInvoiceRejectsUnreviewedFields(t *testing.T) {
	const invoice = `{"intent_id":"synthetic","asset":"btc","quantity":2,"network":"Bitcoin","network_warning":"Bitcoin only","amount":"0.01","address":"example","expires_at":"2027-01-15T00:00:00Z"}`
	for _, extra := range []string{`"status_token":"private"`, `"status":{"refund_code":"private"}`, `"refund_code":"private"`, `"quantity":2`, `"Asset":"btc"`, `"refusal":{"code":"rate_limited"}`} {
		if result, err := ReadComputeInvoice([]byte(invoice[:len(invoice)-1]+","+extra+"}"), "btc", 2); result != nil || err == nil {
			t.Fatal("accepted extra invoice data")
		}
	}
	for _, bad := range []string{`{"refusal":{"code":"spaced text"}}`, `{"refusal":{"code":"limit","refund_code":"private"}}`, `{"refusal":{"code":"limit","code":"other"}}`, `{"refusal":{"code":"limit","retry_after_ms":-1}}`, `{"refusal":{"code":"limit","max_nano_usd":-1}}`, `{"refusal":{"code":"limit","max_nano_usd":"1"}}`, invoice + invoice} {
		if result, err := ReadComputeInvoice([]byte(bad), "btc", 2); result != nil || err == nil {
			t.Fatal("accepted a malformed reply")
		}
	}
	_, err := ReadComputeInvoice([]byte(`{"refusal":{"code":"daily_limit","retry_after_ms":5,"max_nano_usd":40000000000}}`), "btc", 2)
	var apiErr *SidecarApiError
	if !errors.As(err, &apiErr) || apiErr.Code != "daily_limit" || apiErr.RetryAfterMs != 5 || apiErr.MaxNanoUsd != 40_000_000_000 {
		t.Fatalf("lost the most that works now: %v", err)
	}
}
