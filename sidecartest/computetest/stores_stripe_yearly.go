// FakeStripe's yearly subscriptions and customer balances (TIER-8; DESIGN-COMPUTE §48.6, D-TIER-18): the network's Pro
// for a year, which a compute tier replaces in place. The unused part of the year is given back as a proration, and
// where it is more than the tier's month, Stripe charges nothing: the invoice is paid with nothing due, and what is
// left of the credit is the customer's balance, which pays the next invoices until it is spent. A negative balance is
// money Stripe owes the customer, as its API writes it. A balance transaction posted to a customer changes it by hand,
// and the list of them holds those alone, none of what an invoice took.

package computetest

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"
)

// Stripe's word for a yearly price: an identifier.
const fakeStripeIntervalYear = "year"

// The end of the period of interval that starts at start.
func fakeStripePeriodEnd(interval string, start time.Time) time.Time {
	if interval == fakeStripeIntervalYear {
		return start.AddDate(1, 0, 0)
	}
	return start.AddDate(0, 1, 0)
}

// The customer id names, nil for none. Called with the lock.
func (self *FakeStripe) customerWithLock(id string) *fakeStripeCustomer {
	index := slices.IndexFunc(self.customers, func(customer *fakeStripeCustomer) bool {
		return customer.id == id
	})
	if index < 0 {
		return nil
	}
	return self.customers[index]
}

// Settles invoice's total against its customer's balance, which leaves the invoice's amount as what is due: a total
// below nothing is credited to the balance and a balance that is owed pays what it can. Called with the lock.
func (self *FakeStripe) applyBalanceWithLock(invoice *fakeStripeInvoice) {
	invoice.amount = max(0, invoice.total)
	customer := self.customerWithLock(invoice.customer)
	if customer == nil {
		return
	}
	invoice.startingBalance = customer.balance
	if invoice.total < 0 {
		customer.balance += invoice.total
	} else if customer.balance < 0 {
		used := min(-customer.balance, invoice.total)
		customer.balance += used
		invoice.amount -= used
	}
	invoice.endingBalance = customer.balance
}

// Puts back what a voided invoice took from its customer's balance. Called with the lock.
func (self *FakeStripe) restoreBalanceWithLock(invoice *fakeStripeInvoice) {
	if customer := self.customerWithLock(invoice.customer); customer != nil {
		customer.balance += invoice.startingBalance - invoice.endingBalance
	}
}

// Makes a yearly subscription for customer, as Pro's own checkout does after its trial, its first year paid by card and
// that invoice's event queued. The year began at start, a time already past with its year still running, or begins now
// where start is zero. Answers the subscription's id and the invoice's.
func (self *FakeStripe) AddYearlySubscription(customer string, product string, unitAmount int64, metadata map[string]string, card *FakeStripeCard, start time.Time) (string, string, error) {
	if now := self.clock.Now(); start.IsZero() {
		start = now
	} else if now.Before(start) || !now.Before(fakeStripePeriodEnd(fakeStripeIntervalYear, start)) {
		return "", "", fmt.Errorf("%w: the year from %s does not cover now", ErrFakeStoreState, start.Format(time.RFC3339))
	}
	subscriptionId, err := self.AddSubscription(customer, product, unitAmount, metadata, card)
	if err != nil {
		return "", "", err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	subscription := self.subscriptionWithLock(subscriptionId)
	subscription.interval = fakeStripeIntervalYear
	subscription.created, subscription.anchor = start.Unix(), start
	subscription.periodStart, subscription.periodEnd = start, fakeStripePeriodEnd(fakeStripeIntervalYear, start)
	invoice := self.newInvoiceWithLock(subscription, unitAmount, fakeStripeBillingReasonCreate, subscription.periodStart, subscription.periodEnd)
	invoice.paidAt = start
	if failure := self.payInvoiceWithLock(invoice, self.paymentMethodWithLock(subscription.paymentMethod)); failure != nil {
		return "", "", fmt.Errorf("%w: %s", ErrFakeStoreState, failure["code"])
	}
	return subscriptionId, invoice.id, nil
}

// Changes a customer's balance by amount: below nothing credits the customer.
func (self *FakeStripe) serveBalanceTransactionCreate(writer http.ResponseWriter, request *http.Request, form url.Values) (int, any) {
	amount, ok := fakeStripeInt(form, "amount")
	if !ok || amount == 0 || form.Get("currency") == "" {
		return fakeStripeInvalid("A balance transaction needs an amount and a currency.")
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	customer := self.customerWithLock(request.PathValue("id"))
	if customer == nil {
		return fakeStripeMissing("customer", request.PathValue("id"))
	}
	customer.balance += amount
	transaction := map[string]any{
		"id":             self.newIdWithLock("cbtxn"),
		"object":         "customer_balance_transaction",
		"amount":         amount,
		"created":        self.clock.Now().Unix(),
		"currency":       form.Get("currency"),
		"customer":       customer.id,
		"ending_balance": customer.balance,
		"livemode":       false,
		"metadata":       fakeStripeMetadata(form, "metadata"),
		"type":           "adjustment",
	}
	customer.balanceTransactions = append(customer.balanceTransactions, transaction)
	return http.StatusOK, transaction
}

// Lists a customer's balance transactions, newest first as Stripe does.
func (self *FakeStripe) serveBalanceTransactionList(writer http.ResponseWriter, request *http.Request, form url.Values) (int, any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	customer := self.customerWithLock(request.PathValue("id"))
	if customer == nil {
		return fakeStripeMissing("customer", request.PathValue("id"))
	}
	transactions := append([]any{}, customer.balanceTransactions...)
	slices.Reverse(transactions)
	return http.StatusOK, fakeStripeList(transactions[:min(len(transactions), self.limit(form))], "/v1/customers/"+customer.id+"/balance_transactions")
}

// What Stripe holds for customer, in cents: below nothing is owed to the customer.
func (self *FakeStripe) CustomerBalance(customer string) (int64, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stored := self.customerWithLock(customer)
	if stored == nil {
		return 0, ErrFakeStoreUnknown
	}
	return stored.balance, nil
}
