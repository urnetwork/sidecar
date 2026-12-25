package computetest

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

// A yearly plan bought five months ago and moved to a monthly one now: the unused seven months are more than the month's
// price, so nothing is charged, the rest is the customer's balance, and it pays the renewals until it is spent. A change
// whose card fails puts the balance back.
func TestFakeStripeYearlyCreditPaysTheMonthsThatFollow(t *testing.T) {
	stores, clock := newTestStores(t, "stripe yearly")
	stripe := stores.Stripe
	_, customer := testStripeCall(t, stripe, http.MethodPost, "/v1/customers", url.Values{}, "")
	customerId := customer["id"].(string)
	card := &FakeStripeCard{Label: "dana", Behavior: FakeStripeCardSucceeds}
	start := clock.Now()
	clock.AdvanceTo(start.AddDate(0, 5, 0))
	for _, outside := range []time.Time{clock.Now().Add(time.Second), clock.Now().AddDate(-1, 0, 0)} {
		if _, _, err := stripe.AddYearlySubscription(customerId, "prod_pro", 4000, nil, card, outside); err == nil {
			t.Fatalf("a year from %s covers %s", outside, clock.Now())
		}
	}
	subscriptionId, firstInvoiceId, err := stripe.AddYearlySubscription(customerId, "prod_pro", 4000, map[string]string{"network_id": "net"}, card, start)
	if err != nil {
		t.Fatal(err)
	}
	first := stripe.Invoice(firstInvoiceId)
	if subtotal, reason, metadata, period := testStripeInvoiceOf(t, testStripeEventObject(t, stripe, "invoice.paid")); subtotal != 4000 || reason != "subscription_create" ||
		metadata["network_id"] != "net" || period[1] != start.AddDate(1, 0, 0).Unix() || first["amount_paid"] != int64(4000) {
		t.Fatalf("the year's invoice: %d %s %v %v", subtotal, reason, metadata, period)
	}
	if paidAt := first["status_transitions"].(map[string]any)["paid_at"]; paidAt != start.Unix() ||
		stripe.Subscription(subscriptionId)["billing_cycle_anchor"] != start.Unix() || stripe.Subscription(subscriptionId)["latest_invoice"] != firstInvoiceId {
		t.Fatalf("the year begun at %d was paid at %v: %v", start.Unix(), paidAt, stripe.Subscription(subscriptionId))
	}
	item := stripe.Subscription(subscriptionId)["items"].(map[string]any)["data"].([]any)[0].(map[string]any)
	if interval := item["price"].(map[string]any)["recurring"].(map[string]any)["interval"]; interval != "year" {
		t.Fatalf("the year's price renews every %v", interval)
	}

	status, answer := testStripeCall(t, stripe, http.MethodPost, "/v1/subscriptions/"+subscriptionId, url.Values{
		"items[0][id]":                              {item["id"].(string)},
		"items[0][price_data][currency]":            {"usd"},
		"items[0][price_data][product]":             {"prod_compute"},
		"items[0][price_data][unit_amount]":         {"1499"},
		"items[0][price_data][recurring][interval]": {"month"},
		"proration_behavior":                        {"always_invoice"},
		"billing_cycle_anchor":                      {"now"},
		"payment_behavior":                          {"error_if_incomplete"},
	}, "")
	if status != http.StatusOK {
		t.Fatalf("the move to a month: %d %v", status, answer)
	}
	credit := fakeStripeProration(0, 4000, start, start.AddDate(1, 0, 0), clock.Now())
	moved := testStripeEventObject(t, stripe, "invoice.paid")
	lines := moved["lines"].(map[string]any)["data"].([]any)
	if credit <= 1499 || moved["amount_due"] != float64(0) || moved["amount_paid"] != float64(0) || moved["status"] != "paid" ||
		moved["total"] != float64(1499-credit) || len(lines) != 2 ||
		lines[0].(map[string]any)["amount"] != float64(1499) || lines[1].(map[string]any)["amount"] != float64(-credit) ||
		lines[1].(map[string]any)["period"].(map[string]any)["end"] != float64(start.AddDate(1, 0, 0).Unix()) {
		t.Fatalf("the move's invoice with %d unused: %v", credit, moved)
	}
	if _, payments := testStripeCall(t, stripe, http.MethodGet, "/v1/invoice_payments", url.Values{"invoice": {moved["id"].(string)}}, ""); len(payments["data"].([]any)) != 0 {
		t.Fatalf("an invoice with nothing due was charged: %v", payments)
	}
	if balance, err := stripe.CustomerBalance(customerId); err != nil || balance != 1499-credit {
		t.Fatalf("the customer's balance is %d, %v, want %d", balance, err, 1499-credit)
	}
	if after := stripe.Subscription(subscriptionId); after["billing_cycle_anchor"] != clock.Now().Unix() || after["latest_invoice"] != moved["id"] {
		t.Fatalf("the months of the move are counted from %v, with the invoice %v", after["billing_cycle_anchor"], after["latest_invoice"])
	}
	// the balance changed by hand and back, each change listed with its metadata
	for _, amount := range []string{"-250", "250"} {
		if status, answer := testStripeCall(t, stripe, http.MethodPost, "/v1/customers/"+customerId+"/balance_transactions", url.Values{
			"amount": {amount}, "currency": {"usd"}, "metadata[label]": {amount},
		}, ""); status != http.StatusOK {
			t.Fatalf("a balance transaction of %s: %d %v", amount, status, answer)
		}
	}
	_, listed := testStripeCall(t, stripe, http.MethodGet, "/v1/customers/"+customerId+"/balance_transactions", nil, "")
	if data, _ := listed["data"].([]any); len(data) != 2 || data[1].(map[string]any)["ending_balance"] != float64(1499-credit-250) ||
		data[0].(map[string]any)["metadata"].(map[string]any)["label"] != "250" {
		t.Fatalf("the balance transactions: %v", listed)
	}

	// the next month is paid in part by the balance, and the one after by the card alone
	paid := int64(0)
	for month, wantBalance := range []int64{0, 0} {
		clock.Advance(31 * 24 * time.Hour)
		invoiceId, err := stripe.RenewSubscription(subscriptionId)
		if err != nil {
			t.Fatal(err)
		}
		invoice := stripe.Invoice(invoiceId)
		paid += invoice["amount_paid"].(int64)
		if balance, err := stripe.CustomerBalance(customerId); err != nil || balance != wantBalance || invoice["total"] != int64(1499) {
			t.Fatalf("month %d: balance %d, %v, invoice %v", month+2, balance, err, invoice)
		}
	}
	if paid != 3*1499-credit {
		t.Fatalf("three months took %d from the card after a credit of %d", paid, credit)
	}

	// a refused change takes nothing from the balance
	_, other := testStripeCall(t, stripe, http.MethodPost, "/v1/customers", url.Values{}, "")
	otherId := other["id"].(string)
	declinedId, err := stripe.AddSubscription(otherId, "prod_pro", 500, nil, &FakeStripeCard{Label: "declines", Behavior: FakeStripeCardDeclines})
	if err != nil {
		t.Fatal(err)
	}
	stripe.customers[len(stripe.customers)-1].balance = -100
	declinedItem := stripe.Subscription(declinedId)["items"].(map[string]any)["data"].([]any)[0].(map[string]any)["id"].(string)
	status, _ = testStripeCall(t, stripe, http.MethodPost, "/v1/subscriptions/"+declinedId, url.Values{
		"items[0][id]":                              {declinedItem},
		"items[0][price_data][unit_amount]":         {"1499"},
		"items[0][price_data][recurring][interval]": {"month"},
		"proration_behavior":                        {"always_invoice"},
		"billing_cycle_anchor":                      {"now"},
		"payment_behavior":                          {"error_if_incomplete"},
	}, "")
	if balance, err := stripe.CustomerBalance(otherId); status != http.StatusPaymentRequired || err != nil || balance != -100 {
		t.Fatalf("a refused change (HTTP %d) left the balance at %d, %v", status, balance, err)
	}
}
