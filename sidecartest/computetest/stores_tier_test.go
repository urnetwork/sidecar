// FakeStores selling the compute tiers (DESIGN-COMPUTE §48.5, §48.6; D-TIER-1, D-TIER-18; entry 23 of
// DESIGN-SECOND-PASS.md until its fold; tier-plans-pro-grant): Stripe's Checkout in subscription mode for a tier, its
// change in place, an upgrade prorated at once and a downgrade from the renewal, a renewal's billing retry and a
// cancel's proration; the App Store's tiers in Pro's group, an upgrade from Pro and the billing retry; Play's billing
// retry. The calls a test makes stand in for BAL's server code, on the wire each market documents.

package computetest

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The data.object of the newest event of eventType.
func testStripeEventObject(t *testing.T, stripe *FakeStripe, eventType string) map[string]any {
	t.Helper()
	event := stripe.Events().Last(eventType)
	if event == nil {
		t.Fatalf("no %s event", eventType)
	}
	decoded := struct {
		Data struct {
			Object map[string]any `json:"object"`
		} `json:"data"`
	}{}
	if err := json.Unmarshal(event.Body, &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded.Data.Object
}

// An invoice's subtotal, billing reason and its subscription's metadata, as the webhook reads them.
func testStripeInvoiceOf(t *testing.T, invoice map[string]any) (int64, string, map[string]any, [2]int64) {
	t.Helper()
	subtotal, _ := invoice["subtotal"].(float64)
	reason, _ := invoice["billing_reason"].(string)
	parent, _ := invoice["parent"].(map[string]any)
	details, _ := parent["subscription_details"].(map[string]any)
	metadata, _ := details["metadata"].(map[string]any)
	lines, _ := invoice["lines"].(map[string]any)
	data, _ := lines["data"].([]any)
	period := [2]int64{}
	if len(data) == 1 {
		line, _ := data[0].(map[string]any)
		bounds, _ := line["period"].(map[string]any)
		start, _ := bounds["start"].(float64)
		end, _ := bounds["end"].(float64)
		period = [2]int64{int64(start), int64(end)}
	}
	return int64(subtotal), reason, metadata, period
}

// A tier on Stripe: Checkout in subscription mode at the tier's one price makes the subscription, its metadata from
// subscription_data, and pays its first invoice, checkout.session.completed naming it before invoice.paid; an upgrade in
// place invoices the prorated difference at once, a downgrade with no proration changes the price from the renewal; a
// renewal on a failing card leaves the invoice open and the subscription past_due until a new card pays it; and a
// cancel with proration credits the unused part.
func TestFakeStripeSellsATierAsASubscription(t *testing.T) {
	stores, clock := newTestStores(t, "stripe tier")
	stripe := stores.Stripe
	status, customer := testStripeCall(t, stripe, http.MethodPost, "/v1/customers", url.Values{"metadata[compute_network_id]": {"net"}}, "")
	if status != http.StatusOK {
		t.Fatalf("the customer: %d %v", status, customer)
	}
	customerId := customer["id"].(string)
	pro, _ := sidecar.ComputeStoreProductOfTier(nil, sidecar.ComputeTierPro)
	ultra, _ := sidecar.ComputeStoreProductOfTier(nil, sidecar.ComputeTierUltra)
	mini, _ := sidecar.ComputeStoreProductOfTier(nil, sidecar.ComputeTierMini)
	cents := func(product *sidecar.ComputeStoreProduct) int64 {
		return product.PriceNanoUsd / 10_000_000
	}
	form := url.Values{
		"mode":                                           {"subscription"},
		"customer":                                       {customerId},
		"line_items[0][price_data][currency]":            {"usd"},
		"line_items[0][price_data][product]":             {"prod_compute"},
		"line_items[0][price_data][unit_amount]":         {strconv.FormatInt(cents(pro), 10)},
		"line_items[0][price_data][recurring][interval]": {"month"},
		"line_items[0][quantity]":                        {"1"},
		"subscription_data[metadata][compute_tier]":      {"pro"},
		"subscription_data[metadata][compute_renewal]":   {"tier"},
		"metadata[compute_renewal]":                      {"tier"},
	}
	status, session := testStripeCall(t, stripe, http.MethodPost, "/v1/checkout/sessions", form, "")
	if status != http.StatusOK || session["mode"] != "subscription" || session["status"] != "open" {
		t.Fatalf("the tier's session: %d %v", status, session)
	}
	// the sessions listed: a customer's own, and since a time
	for _, listing := range []struct {
		customer string
		since    int64
		want     int
	}{{customerId, 0, 1}, {"cus_another", 0, 0}, {customerId, clock.Now().Unix(), 1}, {customerId, clock.Now().Unix() + 1, 0}} {
		query := url.Values{"customer": {listing.customer}, "created[gte]": {strconv.FormatInt(listing.since, 10)}}
		_, list := testStripeCall(t, stripe, http.MethodGet, "/v1/checkout/sessions", query, "")
		if data, _ := list["data"].([]any); len(data) != listing.want {
			t.Fatalf("the sessions of %v: %v", listing, list)
		}
	}
	weekly := url.Values{}
	for key, values := range form {
		weekly[key] = values
	}
	weekly.Set("line_items[0][price_data][recurring][interval]", "week")
	if status, _ := testStripeCall(t, stripe, http.MethodPost, "/v1/checkout/sessions", weekly, ""); status != http.StatusBadRequest {
		t.Fatalf("a weekly tier: %d", status)
	}
	if _, err := stripe.CompleteCheckout(session["id"].(string), &FakeStripeCard{Label: "dana", Behavior: FakeStripeCardSucceeds}); err != nil {
		t.Fatal(err)
	}
	completed := testStripeEventObject(t, stripe, "checkout.session.completed")
	subscriptionId, _ := completed["subscription"].(string)
	if subscriptionId == "" || completed["payment_intent"] != nil || completed["metadata"].(map[string]any)["compute_renewal"] != "tier" {
		t.Fatalf("the completed session: %v", completed)
	}
	events := stripe.Events().All()
	if len(events) < 2 || events[len(events)-2].Type != "checkout.session.completed" || events[len(events)-1].Type != "invoice.paid" {
		t.Fatal("the session's completion did not come before its first invoice's payment")
	}
	subtotal, reason, metadata, period := testStripeInvoiceOf(t, testStripeEventObject(t, stripe, "invoice.paid"))
	if subtotal != cents(pro) || reason != "subscription_create" || metadata["compute_tier"] != "pro" ||
		period[0] != clock.Now().Unix() || period[1] != clock.Now().AddDate(0, 1, 0).Unix() {
		t.Fatalf("the first invoice: %d %s %v %v", subtotal, reason, metadata, period)
	}
	invoices := stripe.SubscriptionInvoices(subscriptionId)
	status, payments := testStripeCall(t, stripe, http.MethodGet, "/v1/invoice_payments", url.Values{"invoice": {invoices[0]}}, "")
	if data, _ := payments["data"].([]any); status != http.StatusOK || len(data) != 1 {
		t.Fatalf("the first invoice's payments: %d %v", status, payments)
	}
	// a search by metadata finds it, and a retrieve shows its one monthly item
	status, found := testStripeCall(t, stripe, http.MethodGet, "/v1/subscriptions/search", url.Values{"query": {"metadata['compute_tier']:'pro'"}}, "")
	if data, _ := found["data"].([]any); status != http.StatusOK || len(data) != 1 {
		t.Fatalf("the search: %d %v", status, found)
	}
	status, subscription := testStripeCall(t, stripe, http.MethodGet, "/v1/subscriptions/"+subscriptionId, nil, "")
	items := subscription["items"].(map[string]any)["data"].([]any)
	itemId := items[0].(map[string]any)["id"].(string)
	if status != http.StatusOK || subscription["status"] != "active" || len(items) != 1 {
		t.Fatalf("the subscription: %d %v", status, subscription)
	}

	// an upgrade to Compute Ultra ten days in, prorated at once
	clock.Advance(10 * 24 * time.Hour)
	change := func(product *sidecar.ComputeStoreProduct, proration string, tier string) map[string]any {
		t.Helper()
		status, answer := testStripeCall(t, stripe, http.MethodPost, "/v1/subscriptions/"+subscriptionId, url.Values{
			"items[0][id]":                              {itemId},
			"items[0][price_data][currency]":            {"usd"},
			"items[0][price_data][product]":             {"prod_compute"},
			"items[0][price_data][unit_amount]":         {strconv.FormatInt(cents(product), 10)},
			"items[0][price_data][recurring][interval]": {"month"},
			"proration_behavior":                        {proration},
			"payment_behavior":                          {"error_if_incomplete"},
			"metadata[compute_tier]":                    {tier},
		}, "")
		if status != http.StatusOK {
			t.Fatalf("the change to %s: %d %v", tier, status, answer)
		}
		return answer
	}
	change(ultra, "always_invoice", "ultra")
	subtotal, reason, metadata, period = testStripeInvoiceOf(t, testStripeEventObject(t, stripe, "invoice.paid"))
	start, end := time.Unix(period[0], 0), time.Unix(period[1], 0)
	wantProration := fakeStripeProration(cents(pro), cents(ultra), clock.Now().Add(-10*24*time.Hour), end, clock.Now())
	if reason != "subscription_update" || metadata["compute_tier"] != "ultra" || subtotal != wantProration ||
		subtotal <= 0 || cents(ultra)-cents(pro) <= subtotal || !start.Equal(time.Unix(clock.Now().Unix(), 0)) {
		t.Fatalf("the upgrade's invoice: %d %s %v %v, want %d", subtotal, reason, metadata, period, wantProration)
	}
	// a downgrade with no proration: no invoice now, the renewal at Compute Mini's price
	paidBefore := len(stripe.SubscriptionInvoices(subscriptionId))
	change(mini, "none", "mini")
	if len(stripe.SubscriptionInvoices(subscriptionId)) != paidBefore {
		t.Fatal("a downgrade invoiced at once")
	}
	clock.Advance(21 * 24 * time.Hour)
	if _, err := stripe.RenewSubscription(subscriptionId); err != nil {
		t.Fatal(err)
	}
	subtotal, reason, metadata, _ = testStripeInvoiceOf(t, testStripeEventObject(t, stripe, "invoice.paid"))
	if subtotal != cents(mini) || reason != "subscription_cycle" || metadata["compute_tier"] != "mini" {
		t.Fatalf("the renewal after the downgrade: %d %s %v", subtotal, reason, metadata)
	}

	// a month begun is a draft for about an hour, at the price the subscription had: a change within it leaves the amount
	// as it is, and the invoice carries the metadata its subscription has when it is finalized
	clock.Advance(31 * 24 * time.Hour)
	queued := len(stripe.Events().All())
	draft, err := stripe.BeginRenewal(subscriptionId)
	if err != nil {
		t.Fatal(err)
	}
	if invoice := stripe.Invoice(draft); invoice["status"] != "draft" || len(stripe.Events().All()) != queued {
		t.Fatalf("a month begun: %v", invoice)
	}
	change(pro, "none", "pro")
	if err := stripe.FinalizeInvoice(draft); err != nil {
		t.Fatal(err)
	}
	subtotal, reason, metadata, _ = testStripeInvoiceOf(t, testStripeEventObject(t, stripe, "invoice.paid"))
	if subtotal != cents(mini) || reason != "subscription_cycle" || metadata["compute_tier"] != "pro" {
		t.Fatalf("the month changed before it was charged: %d %s %v", subtotal, reason, metadata)
	}
	if err := stripe.FinalizeInvoice(draft); err == nil {
		t.Fatal("an invoice was finalized twice")
	}

	// set to end on Stripe's page no month follows, whatever its price is moved to, until an update takes that back
	previously := func() map[string]any {
		t.Helper()
		decoded := struct {
			Data struct {
				PreviousAttributes map[string]any `json:"previous_attributes"`
			} `json:"data"`
		}{}
		if err := json.Unmarshal(stripe.Events().Last("customer.subscription.updated").Body, &decoded); err != nil {
			t.Fatal(err)
		}
		return decoded.Data.PreviousAttributes
	}
	if err := stripe.EndSubscriptionAtPeriodEnd(subscriptionId, true); err != nil {
		t.Fatal(err)
	}
	ends := testStripeEventObject(t, stripe, "customer.subscription.updated")
	if ends["cancel_at_period_end"] != true || ends["cancel_at"] == nil || ends["status"] != "active" || previously()["cancel_at_period_end"] != false {
		t.Fatalf("set to end: %v, before it %v", ends, previously())
	}
	if moved := change(mini, "none", "mini"); moved["cancel_at_period_end"] != true || len(previously()) != 0 {
		t.Fatalf("a move of a subscription set to end: %v, before it %v", moved, previously())
	}
	if _, err := stripe.BeginRenewal(subscriptionId); !errors.Is(err, ErrFakeStoreState) {
		t.Fatalf("a month after the end: %v", err)
	}
	status, resumed := testStripeCall(t, stripe, http.MethodPost, "/v1/subscriptions/"+subscriptionId, url.Values{"cancel_at_period_end": {"false"}}, "")
	if status != http.StatusOK || resumed["cancel_at_period_end"] != false || resumed["cancel_at"] != nil || previously()["cancel_at_period_end"] != true {
		t.Fatalf("renewing again: %d %v, before it %v", status, resumed, previously())
	}
	if price := resumed["items"].(map[string]any)["data"].([]any)[0].(map[string]any)["price"].(map[string]any)["unit_amount"]; price != float64(cents(mini)) {
		t.Fatalf("renewing again moved the price to %v", price)
	}

	// a renewal on a failing card: Stripe's billing retry, then a new card pays it
	declining := &FakeStripeCard{Label: "dana-declines", Behavior: FakeStripeCardDeclines}
	if err := stripe.RetryInvoice(stripe.SubscriptionInvoices(subscriptionId)[0], declining); err == nil {
		t.Fatal("a paid invoice was paid again")
	}
	_, other := testStripeCall(t, stripe, http.MethodPost, "/v1/customers", url.Values{}, "")
	failingId, err := stripe.AddSubscription(other["id"].(string), "prod_compute", cents(mini), map[string]string{"compute_tier": "mini"}, declining)
	if err != nil {
		t.Fatal(err)
	}
	failed, err := stripe.RenewSubscription(failingId)
	if err != nil {
		t.Fatal(err)
	}
	if object := testStripeEventObject(t, stripe, "invoice.payment_failed"); object["id"] != failed || object["status"] != "open" {
		t.Fatalf("the failed renewal: %v", object)
	}
	if stripe.Subscription(failingId)["status"] != "past_due" {
		t.Fatal("a failed renewal left the subscription active")
	}
	if err := stripe.RetryInvoice(failed, &FakeStripeCard{Label: "dana-new-card", Behavior: FakeStripeCardSucceeds}); err != nil {
		t.Fatal(err)
	}
	if object := testStripeEventObject(t, stripe, "invoice.paid"); object["id"] != failed || stripe.Subscription(failingId)["status"] != "active" {
		t.Fatalf("the recovered invoice: %v, %v", object, stripe.Subscription(failingId)["status"])
	}

	// a cancel with proration credits the unused part, as a tier replacing Pro's subscription asks
	status, canceled := testStripeCall(t, stripe, http.MethodDelete, "/v1/subscriptions/"+failingId, url.Values{"prorate": {"true"}, "invoice_now": {"true"}}, "")
	if status != http.StatusOK || canceled["status"] != "canceled" || stripe.Events().Last("customer.subscription.deleted") == nil {
		t.Fatalf("the cancel: %d %v", status, canceled)
	}
	if credit, prorate, invoiceNow, ok := stripe.SubscriptionCancelCredit(failingId); !ok || !prorate || !invoiceNow || credit <= 0 || cents(mini) < credit {
		t.Fatalf("the cancel's credit: %d %t %t %t", credit, prorate, invoiceNow, ok)
	}
	if status, _ := testStripeCall(t, stripe, http.MethodDelete, "/v1/subscriptions/"+failingId, nil, ""); status != http.StatusBadRequest {
		t.Fatalf("a second cancel: %d", status)
	}
}

// The App Store's tiers sit in URnetwork Pro's group: Pro's subscription upgrades to Compute Mini at once, the Pro
// transaction marked upgraded, and Compute Mini to Compute Pro likewise; a failed renewal is Apple's billing retry,
// DID_FAIL_TO_RENEW/GRACE_PERIOD and no transaction, the statuses in their grace period, until DID_RENEW/BILLING_RECOVERY
// bills the period at last.
func TestFakeAppStoreTiersUpgradeInProsGroupAndRetryBilling(t *testing.T) {
	stores, clock := newTestStores(t, "apple tier")
	apple := stores.AppStore
	group := DefaultFakeAppStoreSettings().ProGroupId
	pro, err := apple.Subscribe(&FakeApplePurchase{ProductId: "supporter", SubscriptionGroupId: group, AppAccountToken: "net", Payer: "sam", Price: 4_990})
	if err != nil {
		t.Fatal(err)
	}
	original := pro.OriginalTransactionId
	mini, err := apple.Upgrade(original, sidecar.ComputeStoreProductId(sidecar.ComputeTierMini), 14_990)
	if err != nil || mini.SubscriptionGroupId != group || mini.OriginalTransactionId != original || !apple.Transaction(pro.TransactionId).IsUpgraded {
		t.Fatalf("the upgrade from Pro: %+v %v", mini, err)
	}
	if _, err := apple.Upgrade(original, sidecar.ComputeStoreProductId(sidecar.ComputeTierPro), 29_990); err != nil {
		t.Fatal(err)
	}
	if apple.Notifications().Last("DID_CHANGE_RENEWAL_PREF/UPGRADE") == nil {
		t.Fatal("no upgrade notification")
	}
	clock.Advance(31 * 24 * time.Hour)
	if err := apple.FailRenewal(original); err != nil {
		t.Fatal(err)
	}
	if apple.Notifications().Last("DID_FAIL_TO_RENEW/GRACE_PERIOD") == nil {
		t.Fatal("no billing retry notification")
	}
	if _, err := apple.Renew(original); err == nil {
		t.Fatal("a renewal billed during the billing retry")
	}
	if err := apple.FailRenewal(original); err == nil {
		t.Fatal("a second failure while the retry runs")
	}
	recovered, err := apple.RecoverRenewal(original)
	if err != nil || recovered.ProductId != sidecar.ComputeStoreProductId(sidecar.ComputeTierPro) || recovered.TransactionReason != "RENEWAL" {
		t.Fatalf("the recovery: %+v %v", recovered, err)
	}
	if apple.Notifications().Last("DID_RENEW/BILLING_RECOVERY") == nil {
		t.Fatal("no recovery notification")
	}
	if _, err := apple.RecoverRenewal(original); err == nil {
		t.Fatal("a recovery with no retry running")
	}
}

// Play's billing retry: a failed renewal puts the subscription in its grace period, or on hold, with no new order,
// SUBSCRIPTION_IN_GRACE_PERIOD or SUBSCRIPTION_ON_HOLD queued; the recovery bills it with a new order id and
// SUBSCRIPTION_RECOVERED.
func TestFakePlayTierBillingRetry(t *testing.T) {
	stores, _ := newTestStores(t, "play tier")
	play := stores.Play
	productId := sidecar.ComputeStoreProductId(sidecar.ComputeTierMini)
	token, err := play.Subscribe(&FakePlayPurchase{ProductId: productId, BasePlanId: "monthly", ObfuscatedAccountId: "net"})
	if err != nil {
		t.Fatal(err)
	}
	first := play.LatestOrderId(token)
	if err := play.FailRenewal(token, false); err != nil {
		t.Fatal(err)
	}
	status, sub := testPlayCall(t, play, http.MethodGet, "purchases/subscriptionsv2/tokens/"+token)
	if status != http.StatusOK || sub["subscriptionState"] != "SUBSCRIPTION_STATE_IN_GRACE_PERIOD" || play.LatestOrderId(token) != first {
		t.Fatalf("in grace: %d %v", status, sub)
	}
	if _, err := play.Renew(token); err == nil {
		t.Fatal("a renewal billed during the billing retry")
	}
	if err := play.FailRenewal(token, true); err != nil {
		t.Fatal(err)
	}
	if play.Notifications().Last("subscriptionNotification.6") == nil || play.Notifications().Last("subscriptionNotification.5") == nil {
		t.Fatal("no grace or hold notification")
	}
	recovered, err := play.RecoverRenewal(token)
	if err != nil || recovered == first || play.Notifications().Last("subscriptionNotification.1") == nil {
		t.Fatalf("the recovery: %s %v", recovered, err)
	}
	status, sub = testPlayCall(t, play, http.MethodGet, "purchases/subscriptionsv2/tokens/"+token)
	if status != http.StatusOK || sub["subscriptionState"] != "SUBSCRIPTION_STATE_ACTIVE" || sub["latestOrderId"] != recovered {
		t.Fatalf("recovered: %d %v", status, sub)
	}
	if _, err := play.RecoverRenewal(token); err == nil {
		t.Fatal("a recovery with no retry running")
	}
}

// Another plan from the renewal, Play's DEFERRED: a new token that charges nothing, on which the plan in force stays and
// names the next one, which has no expiry yet. The renewal bills the next plan with an order of its own. Until then the
// change is taken back by the plan in force itself, with its billing date kept.
func TestFakePlayTierChangesAtTheRenewal(t *testing.T) {
	stores, _ := newTestStores(t, "play tier at the renewal")
	play := stores.Play
	pro, mini := sidecar.ComputeStoreProductId(sidecar.ComputeTierPro), sidecar.ComputeStoreProductId(sidecar.ComputeTierMini)
	items := func(token string) (inForce map[string]any, other map[string]any, sub map[string]any) {
		t.Helper()
		status, sub := testPlayCall(t, play, http.MethodGet, "purchases/subscriptionsv2/tokens/"+token)
		if status != http.StatusOK || sub["subscriptionState"] != "SUBSCRIPTION_STATE_ACTIVE" {
			t.Fatalf("%s: %d %v", token, status, sub)
		}
		listed := sub["lineItems"].([]any)
		inForce = listed[len(listed)-1].(map[string]any)
		if len(listed) == 2 {
			other = listed[0].(map[string]any)
		}
		return inForce, other, sub
	}
	first, err := play.Subscribe(&FakePlayPurchase{ProductId: pro, BasePlanId: "monthly", ObfuscatedAccountId: "net"})
	if err != nil {
		t.Fatal(err)
	}
	paid, _, _ := items(first)
	if _, err := play.ReplaceAtRenewal(first, &FakePlayPurchase{ProductId: pro, BasePlanId: "monthly"}); !errors.Is(err, ErrFakeStoreState) {
		t.Fatalf("a deferred change to the plan in force: %v", err)
	}

	waits, err := play.ReplaceAtRenewal(first, &FakePlayPurchase{ProductId: mini, BasePlanId: "monthly"})
	if err != nil {
		t.Fatal(err)
	}
	inForce, next, sub := items(waits)
	replacement, _ := inForce["deferredItemReplacement"].(map[string]any)
	if inForce["productId"] != pro || inForce["expiryTime"] != paid["expiryTime"] || inForce["latestSuccessfulOrderId"] != nil || replacement["productId"] != mini {
		t.Fatalf("the plan in force: %v", inForce)
	}
	if next["productId"] != mini || next["expiryTime"] != nil || sub["linkedPurchaseToken"] != first || play.LatestOrderId(waits) != "" {
		t.Fatalf("the plan that waits: %v of %v", next, sub)
	}
	if _, over := testPlayCall(t, play, http.MethodGet, "purchases/subscriptionsv2/tokens/"+first); over["subscriptionState"] != "SUBSCRIPTION_STATE_EXPIRED" || !reflect.DeepEqual(over["canceledStateContext"], map[string]any{"replacementCancellation": map[string]any{}}) {
		t.Fatalf("the subscription that was replaced: %v", over)
	}
	if status, answer := testPlayCall(t, play, http.MethodPost, "orders/:refund?revoke=true"); status != http.StatusNotFound {
		t.Fatalf("a refund of a change that made no order: %d %v", status, answer)
	}

	kept, err := play.Replace(waits, &FakePlayPurchase{ProductId: pro, BasePlanId: "monthly", KeepsBillingDate: true})
	if err != nil {
		t.Fatal(err)
	}
	if inForce, other, _ := items(kept); other != nil || inForce["productId"] != pro || inForce["expiryTime"] != paid["expiryTime"] || inForce["deferredItemReplacement"] != nil {
		t.Fatalf("taken back: %v %v", inForce, other)
	}

	again, err := play.ReplaceAtRenewal(kept, &FakePlayPurchase{ProductId: mini, BasePlanId: "monthly"})
	if err != nil {
		t.Fatal(err)
	}
	order, err := play.Renew(again)
	if err != nil || order == "" || play.Notifications().Last("subscriptionNotification.2") == nil {
		t.Fatalf("the renewal: %q %v", order, err)
	}
	inForce, past, _ := items(again)
	if inForce["productId"] != mini || inForce["latestSuccessfulOrderId"] != order || inForce["expiryTime"] == paid["expiryTime"] ||
		past["productId"] != pro || past["expiryTime"] != paid["expiryTime"] {
		t.Fatalf("renewed as the next plan: %v, before it %v", inForce, past)
	}
	second, err := play.Renew(again)
	if err != nil || second == order {
		t.Fatalf("the renewal after it: %q %v", second, err)
	}
	if inForce, past, _ := items(again); past != nil || inForce["productId"] != mini || inForce["latestSuccessfulOrderId"] != second {
		t.Fatalf("a month later: %v %v", inForce, past)
	}
}
