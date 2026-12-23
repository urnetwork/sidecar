// FakeStripe's pay as you go (TIER-16, TIER-17, TIER-27, TIER-30), on the wire the product's compute_stripe_paygo.go
// uses: setup, the metered item and its threshold, blocks counted once, the threshold's and the period's invoices, a
// Team's seats beside its blocks, and a failed invoice retried, given up and voided. And the traffic every fake market
// keeps, with its faults.

package computetest

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A customer made on the wire.
func testPaygoCustomer(t *testing.T, stripe *FakeStripe) string {
	t.Helper()
	status, customer := testStripeCall(t, stripe, http.MethodPost, "/v1/customers", url.Values{"metadata[compute_network_id]": {"net"}}, "")
	connect.AssertEqual(t, status, http.StatusOK)
	return customer["id"].(string)
}

// The product's setup Checkout for customerId, finished by the person.
func testPaygoSetup(t *testing.T, stripe *FakeStripe, customerId string) *FakeStripePaygo {
	t.Helper()
	status, session := testStripeCall(t, stripe, http.MethodPost, "/v1/checkout/sessions", url.Values{
		"mode": {"setup"}, "customer": {customerId}, "payment_method_types[0]": {"card"}, "metadata[compute_paygo]": {"1"}}, "setup-"+customerId)
	if status != http.StatusOK || session["url"] == nil {
		t.Fatalf("the setup session: %d %v", status, session)
	}
	account := stripe.Paygo(customerId)
	if err := account.CompleteSetup(); err != nil {
		t.Fatal(err)
	}
	return account
}

// Sets the account's one compute item with a threshold, making a person's subscription.
func testPaygoItem(t *testing.T, stripe *FakeStripe, account *FakeStripePaygo, customerId string, thresholdBlocks int64) string {
	t.Helper()
	completed := testStripeEventObject(t, stripe, "checkout.session.completed")
	status, setup := testStripeCall(t, stripe, http.MethodGet, "/v1/setup_intents/"+completed["setup_intent"].(string), nil, "")
	if status != http.StatusOK || setup["customer"] != customerId {
		t.Fatalf("the setup intent: %d %v", status, setup)
	}
	settings := DefaultFakeStripePaygoSettings()
	form := url.Values{"items[0][price]": {settings.PriceId}, "items[0][billing_thresholds][usage_gte]": {strconv.FormatInt(thresholdBlocks, 10)}}
	path := "/v1/subscriptions"
	if existing := account.Subscription(); existing != "" {
		path += "/" + existing
		form.Set("items[0][price]", settings.TeamPriceId)
	} else {
		form.Set("customer", customerId)
		form.Set("default_payment_method", setup["payment_method"].(string))
		form.Set("metadata[compute]", "1")
	}
	status, subscription := testStripeCall(t, stripe, http.MethodPost, path, form, "item-"+customerId)
	if status != http.StatusOK {
		t.Fatalf("the metered item: %d %v", status, subscription)
	}
	connect.AssertEqual(t, subscription["id"], account.Subscription())
	return account.Subscription()
}

// Reports one block, at the clock's time, and answers its status.
func testPaygoBlock(t *testing.T, stripe *FakeStripe, clock *sidecartest.FakeClock, customerId string, reference string) int {
	t.Helper()
	status, _ := testStripeCall(t, stripe, http.MethodPost, "/v1/billing/meter_events", url.Values{
		"event_name": {DefaultFakeStripePaygoSettings().EventName}, "identifier": {reference}, "timestamp": {strconv.FormatInt(clock.Now().Unix(), 10)},
		"payload[stripe_customer_id]": {customerId}, "payload[value]": {"1"}}, reference)
	return status
}

// An invoice's lines by their price: quantity and amount.
func testPaygoLines(t *testing.T, invoice map[string]any) map[string][2]int64 {
	t.Helper()
	lines := map[string][2]int64{}
	for _, raw := range invoice["lines"].(map[string]any)["data"].([]any) {
		line := raw.(map[string]any)
		price := line["pricing"].(map[string]any)["price_details"].(map[string]any)["price"].(string)
		lines[price] = [2]int64{int64(line["quantity"].(float64)), int64(line["amount"].(float64))}
	}
	return lines
}

// TIER-16's person: the subscription at a threshold of 10 blocks, each block counted once however often it is sent, the
// tenth invoicing $50 at once with a line whose period holds every block, and the rest on the period's own invoice; two
// customers never meet in one account.
func TestFakeStripePaygoInvoicesAtTheThresholdAndThePeriodsEnd(t *testing.T) {
	stores, clock := newTestStores(t, "paygo threshold")
	stripe := stores.Stripe
	stripe.EnablePaygo(nil)
	customerId, otherId := testPaygoCustomer(t, stripe), testPaygoCustomer(t, stripe)
	account := testPaygoSetup(t, stripe, customerId)
	subscriptionId := testPaygoItem(t, stripe, account, customerId, 10)
	other := testPaygoSetup(t, stripe, otherId)
	testPaygoItem(t, stripe, other, otherId, 10)

	first := clock.Now()
	for i := range 9 {
		connect.AssertEqual(t, testPaygoBlock(t, stripe, clock, customerId, fmt.Sprintf("block-%d", i)), http.StatusOK)
		clock.Advance(time.Minute)
	}
	// the ninth again, under its own key: counted already
	connect.AssertEqual(t, testPaygoBlock(t, stripe, clock, customerId, "block-8"), http.StatusOK)
	connect.AssertEqual(t, len(account.Invoices()), 0)
	connect.AssertEqual(t, testPaygoBlock(t, stripe, clock, customerId, "block-9"), http.StatusOK)

	invoices := account.Invoices()
	connect.AssertEqual(t, len(invoices), 1)
	connect.AssertEqual(t, invoices[0].Reason, "subscription_threshold")
	connect.AssertEqual(t, invoices[0].Status, "paid")
	connect.AssertEqual(t, invoices[0].Blocks, int64(10))
	connect.AssertEqual(t, invoices[0].Amount, int64(5000))
	connect.AssertEqual(t, !first.Before(invoices[0].UsageStart) && clock.Now().Before(invoices[0].UsageEnd), true)
	paid := testStripeEventObject(t, stripe, "invoice.paid")
	connect.AssertEqual(t, paid["id"], any(invoices[0].Id))
	connect.AssertEqual(t, testPaygoLines(t, paid)["price_test_compute_block"], [2]int64{10, 5000})
	details := paid["parent"].(map[string]any)["subscription_details"].(map[string]any)
	connect.AssertEqual(t, details["subscription"], any(subscriptionId))
	connect.AssertEqual(t, details["metadata"].(map[string]any)["compute"], any("1"))

	// three more wait for the period's end, and a renewal before it is refused
	clock.Advance(time.Hour)
	for i := range 3 {
		connect.AssertEqual(t, testPaygoBlock(t, stripe, clock, customerId, fmt.Sprintf("late-%d", i)), http.StatusOK)
	}
	if _, err := account.Renew(); !errors.Is(err, ErrFakeStoreState) {
		t.Fatalf("a renewal before the period's end: %v", err)
	}
	clock.Advance(account.PeriodEnd().Sub(clock.Now()))
	invoiceId, err := account.Renew()
	if err != nil {
		t.Fatal(err)
	}
	status, read := testStripeCall(t, stripe, http.MethodGet, "/v1/invoices/"+invoiceId, url.Values{"expand[]": {"subscription"}}, "")
	connect.AssertEqual(t, status, http.StatusOK)
	connect.AssertEqual(t, read["billing_reason"], any("subscription_cycle"))
	connect.AssertEqual(t, read["amount_paid"], any(float64(1500)))
	connect.AssertEqual(t, read["subscription"].(map[string]any)["id"], any(subscriptionId))
	_, threshold, blocks, uninvoiced := account.Usage()
	connect.AssertEqual(t, []int64{threshold, blocks, uninvoiced}, []int64{10, 13, 0})
	_, _, otherBlocks, _ := other.Usage()
	connect.AssertEqual(t, otherBlocks, int64(0))
	connect.AssertEqual(t, len(other.Invoices()), 0)
}

// TIER-17's Team of five: one invoice at the period's end carries the base, the seats and nine blocks, and the next
// month's its three.
func TestFakeStripePaygoBillsATeamsSeatsWithItsBlocks(t *testing.T) {
	stores, clock := newTestStores(t, "paygo team")
	stripe := stores.Stripe
	customerId := testPaygoCustomer(t, stripe)
	account, err := stripe.OpenPaygoAccount(&FakeStripePaygoArgs{CustomerId: customerId, TeamNetworkId: "team-net", Seats: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stripe.OpenPaygoAccount(&FakeStripePaygoArgs{CustomerId: customerId}); !errors.Is(err, ErrFakeStoreState) {
		t.Fatalf("a second account of one customer: %v", err)
	}
	subscriptionId := account.Subscription()
	testPaygoSetup(t, stripe, customerId)
	connect.AssertEqual(t, testPaygoItem(t, stripe, account, customerId, 10), subscriptionId)

	renew := func(blocks int, label string) map[string]any {
		t.Helper()
		for i := range blocks {
			connect.AssertEqual(t, testPaygoBlock(t, stripe, clock, customerId, fmt.Sprintf("%s-%d", label, i)), http.StatusOK)
		}
		clock.Advance(account.PeriodEnd().Sub(clock.Now()))
		if _, err := account.Renew(); err != nil {
			t.Fatal(err)
		}
		return testStripeEventObject(t, stripe, "invoice.paid")
	}
	settings := DefaultFakeStripePaygoSettings()
	lines := testPaygoLines(t, renew(9, "first"))
	connect.AssertEqual(t, lines[settings.TeamBasePriceId], [2]int64{1, 1000})
	// three seats are the base's own, so two are bought
	connect.AssertEqual(t, lines[settings.TeamSeatPriceId], [2]int64{2, 2000})
	connect.AssertEqual(t, lines[settings.TeamPriceId], [2]int64{9, 4500})
	if err := account.SetSeats(6); err != nil {
		t.Fatal(err)
	}
	next := renew(3, "second")
	lines = testPaygoLines(t, next)
	connect.AssertEqual(t, lines[settings.TeamSeatPriceId], [2]int64{3, 3000})
	connect.AssertEqual(t, lines[settings.TeamPriceId], [2]int64{3, 1500})
	connect.AssertEqual(t, next["amount_paid"], any(float64(5500)))
	connect.AssertEqual(t, next["parent"].(map[string]any)["subscription_details"].(map[string]any)["metadata"].(map[string]any)["network_id"], any("team-net"))
	connect.AssertEqual(t, len(account.Invoices()), 2)
}

// A Team that already pays keeps its subscription and its billing day: its first period ends where the Team's does.
func TestFakeStripePaygoAdoptsATeamsSubscription(t *testing.T) {
	stores, clock := newTestStores(t, "paygo adopted team")
	stripe := stores.Stripe
	customerId, end := testPaygoCustomer(t, stripe), clock.Now().Add(9*24*time.Hour)
	account, err := stripe.OpenPaygoAccount(&FakeStripePaygoArgs{CustomerId: customerId, TeamNetworkId: "team-net", Seats: 3,
		TeamSubscriptionId: "sub_team_own", TeamPeriodEnd: end})
	if err != nil {
		t.Fatal(err)
	}
	connect.AssertEqual(t, account.Subscription(), "sub_team_own")
	testPaygoSetup(t, stripe, customerId)
	connect.AssertEqual(t, testPaygoItem(t, stripe, account, customerId, 10), "sub_team_own")
	connect.AssertEqual(t, testPaygoBlock(t, stripe, clock, customerId, "one"), http.StatusOK)
	if _, err := account.Renew(); !errors.Is(err, ErrFakeStoreState) {
		t.Fatalf("the Team's period ended early: %v", err)
	}
	clock.Advance(end.Sub(clock.Now()))
	if _, err := account.Renew(); err != nil {
		t.Fatal(err)
	}
	invoice := account.Invoices()[0]
	connect.AssertEqual(t, invoice.UsageEnd, end)
	connect.AssertEqual(t, []int64{invoice.Seats, invoice.Blocks, invoice.Amount}, []int64{3, 1, 1500})
	connect.AssertEqual(t, account.PeriodEnd(), end.AddDate(0, 1, 0))
}

// A declining card leaves the threshold invoice open and the subscription past due; a retry on a new card pays it, a
// last failure ends one uncollectible, a void ends another, and none of the three can be ended or paid again.
func TestFakeStripePaygoFailsRetriesAndGivesUp(t *testing.T) {
	stores, clock := newTestStores(t, "paygo failures")
	stripe := stores.Stripe
	stripe.EnablePaygo(&FakeStripeCard{Label: "short", Behavior: FakeStripeCardDeclines})
	customerId := testPaygoCustomer(t, stripe)
	account := testPaygoSetup(t, stripe, customerId)
	subscriptionId := testPaygoItem(t, stripe, account, customerId, 1)
	subscriptionStatus := func() any {
		_, subscription := testStripeCall(t, stripe, http.MethodGet, "/v1/subscriptions/"+subscriptionId, nil, "")
		return subscription["status"]
	}

	connect.AssertEqual(t, testPaygoBlock(t, stripe, clock, customerId, "one"), http.StatusOK)
	failed := account.Invoices()[0]
	connect.AssertEqual(t, failed.Status, "open")
	connect.AssertEqual(t, testStripeEventObject(t, stripe, "invoice.payment_failed")["id"], any(failed.Id))
	connect.AssertEqual(t, subscriptionStatus(), any("past_due"))
	if paid, err := account.Retry(failed.Id); err != nil || paid {
		t.Fatalf("the retry on the same card: %t %v", paid, err)
	}
	if err := account.SetCard(&FakeStripeCard{Label: "good", Behavior: FakeStripeCardSucceeds}); err != nil {
		t.Fatal(err)
	}
	if paid, err := account.Retry(failed.Id); err != nil || !paid {
		t.Fatalf("the retry on a good card: %t %v", paid, err)
	}
	connect.AssertEqual(t, subscriptionStatus(), any("active"))
	connect.AssertEqual(t, account.Invoices()[0].AttemptCount, 3)

	if err := account.SetCard(&FakeStripeCard{Label: "short", Behavior: FakeStripeCardDeclines}); err != nil {
		t.Fatal(err)
	}
	connect.AssertEqual(t, testPaygoBlock(t, stripe, clock, customerId, "two"), http.StatusOK)
	connect.AssertEqual(t, testPaygoBlock(t, stripe, clock, customerId, "three"), http.StatusOK)
	invoices := account.Invoices()
	if err := account.Uncollectible(invoices[1].Id); err != nil {
		t.Fatal(err)
	}
	if err := account.Void(invoices[2].Id); err != nil {
		t.Fatal(err)
	}
	connect.AssertEqual(t, testStripeEventObject(t, stripe, "invoice.marked_uncollectible")["id"], any(invoices[1].Id))
	connect.AssertEqual(t, testStripeEventObject(t, stripe, "invoice.voided")["id"], any(invoices[2].Id))
	for _, invoice := range invoices {
		if _, err := account.Retry(invoice.Id); !errors.Is(err, ErrFakeStoreState) {
			t.Fatalf("a closed invoice retried: %v", err)
		}
		if err := account.Uncollectible(invoice.Id); !errors.Is(err, ErrFakeStoreState) {
			t.Fatalf("a closed invoice given up: %v", err)
		}
		if err := account.Void(invoice.Id); !errors.Is(err, ErrFakeStoreState) {
			t.Fatalf("a closed invoice voided: %v", err)
		}
	}
	connect.AssertEqual(t, []string{account.Invoices()[0].Status, account.Invoices()[1].Status, account.Invoices()[2].Status}, []string{"paid", "uncollectible", "void"})
	if _, err := account.Retry("in_unknown"); !errors.Is(err, ErrFakeStoreUnknown) {
		t.Fatalf("an unknown invoice: %v", err)
	}
	if err := account.Cancel(); err != nil {
		t.Fatal(err)
	}
	connect.AssertEqual(t, testStripeEventObject(t, stripe, "customer.subscription.deleted")["id"], any(subscriptionId))
	if _, err := account.Renew(); !errors.Is(err, ErrFakeStoreState) {
		t.Fatalf("a renewal after the end: %v", err)
	}
}

// A kept draft holds its usage and charges nothing: the subscription stays active while the meter counts on, until
// Finalize charges the card once.
func TestFakeStripePaygoKeepsADraftUntilItIsFinalized(t *testing.T) {
	stores, clock := newTestStores(t, "paygo draft")
	stripe := stores.Stripe
	stripe.EnablePaygo(&FakeStripeCard{Label: "short", Behavior: FakeStripeCardDeclines})
	customerId := testPaygoCustomer(t, stripe)
	account := testPaygoSetup(t, stripe, customerId)
	subscriptionId := testPaygoItem(t, stripe, account, customerId, 2)
	subscriptionStatus := func() any {
		_, subscription := testStripeCall(t, stripe, http.MethodGet, "/v1/subscriptions/"+subscriptionId, nil, "")
		return subscription["status"]
	}
	account.KeepDrafts()
	for _, reference := range []string{"one", "two", "three"} {
		connect.AssertEqual(t, testPaygoBlock(t, stripe, clock, customerId, reference), http.StatusOK)
	}
	invoices := account.Invoices()
	connect.AssertEqual(t, len(invoices), 1)
	draft := invoices[0]
	connect.AssertEqual(t, draft.Status, "draft")
	connect.AssertEqual(t, []int64{draft.Blocks, draft.Amount, int64(draft.AttemptCount)}, []int64{2, 1000, 0})
	connect.AssertEqual(t, subscriptionStatus(), any("active"))
	if _, err := account.Retry(draft.Id); !errors.Is(err, ErrFakeStoreState) {
		t.Fatalf("a draft was retried: %v", err)
	}
	if paid, err := account.Finalize(draft.Id); err != nil || paid {
		t.Fatalf("the first charge: %t %v", paid, err)
	}
	connect.AssertEqual(t, testStripeEventObject(t, stripe, "invoice.payment_failed")["id"], any(draft.Id))
	connect.AssertEqual(t, subscriptionStatus(), any("past_due"))
	connect.AssertEqual(t, account.Invoices()[0].AttemptCount, 1)
	if _, err := account.Finalize(draft.Id); !errors.Is(err, ErrFakeStoreState) {
		t.Fatalf("a finalized invoice was finalized again: %v", err)
	}
}

// Every request is kept with its status and its body; an outage does nothing, a lost answer does the work and drops the
// connection, so the same key asked again finds it done once; each fault counts where it acted, on its own route.
func TestFakeStoresKeepTheirTrafficAndActTheirFaults(t *testing.T) {
	stores, _ := newTestStores(t, "traffic")
	stripe := stores.Stripe
	form := url.Values{"metadata[compute_network_id]": {"net"}}
	if err := stripe.Arm(FakeStoreFaultDown, "POST /v1/customers", 1); err != nil {
		t.Fatal(err)
	}
	// another route is not touched
	status, _ := testStripeCall(t, stripe, http.MethodGet, "/v1/customers/cus_none", nil, "")
	connect.AssertEqual(t, status, http.StatusNotFound)
	connect.AssertEqual(t, stripe.Acted(FakeStoreFaultDown), 0)

	send := func(key string) (int, error) {
		request, err := http.NewRequest(http.MethodPost, stripe.Url()+"/v1/customers?"+form.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+stripe.ApiKey())
		request.Header.Set("Idempotency-Key", key)
		// a transport of its own, so no kept connection hides the drop
		response, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(request)
		if err != nil {
			return 0, err
		}
		defer response.Body.Close()
		return response.StatusCode, nil
	}
	status, err := send("customer-1")
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, status, http.StatusServiceUnavailable)
	connect.AssertEqual(t, stripe.Acted(FakeStoreFaultDown), 1)
	if err := stripe.Arm(FakeStoreFaultAnswerLost, "POST /v1/customers", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := send("customer-1"); err == nil {
		t.Fatal("the lost answer arrived")
	}
	status, err = send("customer-1")
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, status, http.StatusOK)

	calls := stripe.Calls()
	connect.AssertEqual(t, len(calls), 4)
	connect.AssertEqual(t, []int{calls[1].Status, calls[2].Status, calls[3].Status}, []int{503, 200, 200})
	connect.AssertEqual(t, []FakeStoreFault{calls[1].Fault, calls[2].Fault, calls[3].Fault}, []FakeStoreFault{FakeStoreFaultDown, FakeStoreFaultAnswerLost, ""})
	connect.AssertEqual(t, calls[3].IdempotencyKey, "customer-1")
	connect.AssertEqual(t, calls[3].Query, form.Encode())
	// done once: the second was the first's kept answer
	status, found := testStripeCall(t, stripe, http.MethodGet, "/v1/customers/search", url.Values{"query": {"metadata['compute_network_id']:'net'"}}, "")
	connect.AssertEqual(t, status, http.StatusOK)
	connect.AssertEqual(t, len(found["data"].([]any)), 1)

	// a standing fault acts until it is disarmed, on every request of the market
	if err := stores.Play.Arm(FakeStoreFaultRateLimited, "", 0); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		status, _ := testPlayCall(t, stores.Play, http.MethodGet, "/androidpublisher/v3/applications/app/purchases/products/p/tokens/t")
		connect.AssertEqual(t, status, http.StatusTooManyRequests)
	}
	stores.Play.Disarm("")
	connect.AssertEqual(t, stores.Play.Acted(FakeStoreFaultRateLimited), 3)
	connect.AssertEqual(t, len(stores.AppStore.Calls()), 0)
	for _, refused := range []error{stripe.Arm("slow", "", 1), stripe.Arm(FakeStoreFaultDown, "customers", 1), stripe.Arm(FakeStoreFaultDown, "", -1)} {
		if !errors.Is(refused, ErrFakeStoreFault) {
			t.Fatalf("an unknown fault was armed: %v", refused)
		}
	}
}
