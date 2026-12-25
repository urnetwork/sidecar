// A customer's balance on the fake Stripe (DESIGN-COMPUTE §9.12, §48.9): what the product credits comes off the next
// metered invoice once, and a subscription cancelled with invoice_now bills its last blocks first.

package computetest

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/urnetwork/connect"
)

// A credit to the customer's balance is kept with its metadata, asked twice under one key it is one, and the next
// invoice, the last one of a subscription that ends, bills every block and charges the card for the rest alone.
func TestFakeStripeBalanceCreditComesOffTheLastInvoiceOnce(t *testing.T) {
	stores, clock := newTestStores(t, "paygo balance")
	stripe := stores.Stripe
	stripe.EnablePaygo(nil)
	customerId := testPaygoCustomer(t, stripe)
	account := testPaygoSetup(t, stripe, customerId)
	subscriptionId := testPaygoItem(t, stripe, account, customerId, 10)
	for _, reference := range []string{"one", "two"} {
		connect.AssertEqual(t, testPaygoBlock(t, stripe, clock, customerId, reference), http.StatusOK)
	}
	path := "/v1/customers/" + customerId + "/balance_transactions"
	credit := url.Values{"amount": {"-300"}, "currency": {"usd"}, "metadata[compute_refund_lot]": {"lot-synthetic"}}
	for range 2 {
		status, made := testStripeCall(t, stripe, http.MethodPost, path, credit, "credit-1")
		if status != http.StatusOK || made["amount"] != any(float64(-300)) || made["ending_balance"] != any(float64(-300)) {
			t.Fatalf("the credit: %d %v", status, made)
		}
	}
	if credits := stripe.BalanceCredits(customerId); len(credits) != 1 || credits[0].Amount != -300 || credits[0].Metadata["compute_refund_lot"] != "lot-synthetic" {
		t.Fatalf("the credits kept: %+v", credits)
	}
	status, listed := testStripeCall(t, stripe, http.MethodGet, path, nil, "")
	if data, ok := listed["data"].([]any); status != http.StatusOK || !ok || len(data) != 1 {
		t.Fatalf("the credits listed: %d %v", status, listed)
	}
	if status, _ := testStripeCall(t, stripe, http.MethodPost, "/v1/customers/cus_unknown/balance_transactions", credit, "credit-2"); status != http.StatusNotFound {
		t.Fatalf("a credit to nobody: %d", status)
	}

	status, ended := testStripeCall(t, stripe, http.MethodDelete, "/v1/subscriptions/"+subscriptionId, url.Values{"invoice_now": {"true"}}, "end-1")
	if status != http.StatusOK || ended["status"] != any("canceled") {
		t.Fatalf("the end: %d %v", status, ended)
	}
	invoices := account.Invoices()
	if len(invoices) != 1 || invoices[0].Blocks != 2 || invoices[0].Amount != 1000 || invoices[0].AmountDue != 700 || invoices[0].Status != "paid" {
		t.Fatalf("the last invoice: %+v", invoices[0])
	}
	if _, _, _, uninvoiced := account.Usage(); uninvoiced != 0 {
		t.Fatalf("%d blocks with no invoice after the end", uninvoiced)
	}
	if owed, err := stripe.CustomerBalance(customerId); err != nil || owed != 0 {
		t.Fatalf("the balance after the last invoice: %d %v", owed, err)
	}
	connect.AssertEqual(t, testStripeEventObject(t, stripe, "invoice.paid")["amount_due"], any(float64(700)))
}

// A subscription with every block invoiced ends with no further invoice, and an invoice written off may still be paid.
func TestFakeStripePaygoPaysAWrittenOffInvoice(t *testing.T) {
	stores, clock := newTestStores(t, "paygo written off")
	stripe := stores.Stripe
	stripe.EnablePaygo(&FakeStripeCard{Label: "short", Behavior: FakeStripeCardDeclines})
	customerId := testPaygoCustomer(t, stripe)
	account := testPaygoSetup(t, stripe, customerId)
	subscriptionId := testPaygoItem(t, stripe, account, customerId, 1)
	connect.AssertEqual(t, testPaygoBlock(t, stripe, clock, customerId, "one"), http.StatusOK)
	invoiceId := account.Invoices()[0].Id
	if _, err := account.PayWrittenOff(invoiceId); err == nil {
		t.Fatal("an open invoice was paid as one written off")
	}
	if err := account.Uncollectible(invoiceId); err != nil {
		t.Fatal(err)
	}
	if err := account.SetCard(&FakeStripeCard{Label: "good", Behavior: FakeStripeCardSucceeds}); err != nil {
		t.Fatal(err)
	}
	if paid, err := account.PayWrittenOff(invoiceId); err != nil || !paid {
		t.Fatalf("the payment after the write-off: %t %v", paid, err)
	}
	connect.AssertEqual(t, testStripeEventObject(t, stripe, "invoice.paid")["id"], any(invoiceId))
	if status, _ := testStripeCall(t, stripe, http.MethodDelete, "/v1/subscriptions/"+subscriptionId, url.Values{"invoice_now": {"true"}}, "end-1"); status != http.StatusOK {
		t.Fatalf("the end: %d", status)
	}
	connect.AssertEqual(t, len(account.Invoices()), 1)
}
