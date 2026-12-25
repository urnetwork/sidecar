// FakeStripe's customer balance transactions (DESIGN-COMPUTE §9.12, §48.6, §48.9): what the product gives a customer back
// without a card's refund, a pay-as-you-go block's unspent part before any invoice bills it, or the credit an invoice took
// for a Pro that is given back. The customer's next metered invoice takes it off what it charges, and shows the whole usage
// on its line, as Stripe's does. The list holds what the product made alone, none of what an invoice took.

package computetest

import (
	"net/http"
	"net/url"
	"slices"
)

// One balance transaction the product made.
type fakeStripeBalanceCredit struct {
	id       string
	created  int64
	amount   int64
	ending   int64
	metadata map[string]string
}

// A balance transaction as a test reads it: its amount in cents, below nothing for a credit to the customer.
type FakeStripeBalanceCredit struct {
	Id       string
	Amount   int64
	Metadata map[string]string
}

// The balance transactions the product made for customer, oldest first.
func (self *FakeStripe) BalanceCredits(customer string) []*FakeStripeBalanceCredit {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	credits := []*FakeStripeBalanceCredit{}
	if stored := self.customerWithLock(customer); stored != nil {
		for _, credit := range stored.credits {
			credits = append(credits, &FakeStripeBalanceCredit{Id: credit.id, Amount: credit.amount, Metadata: fakeStripeMetadataCopy(credit.metadata)})
		}
	}
	return credits
}

// Renders a balance transaction of customer.
func renderFakeStripeBalanceCredit(customer *fakeStripeCustomer, credit *fakeStripeBalanceCredit) map[string]any {
	return map[string]any{"id": credit.id, "object": "customer_balance_transaction", "created": credit.created, "amount": credit.amount,
		"currency": "usd", "customer": customer.id, "ending_balance": credit.ending, "livemode": false, "metadata": credit.metadata, "type": "adjustment"}
}

func (self *FakeStripe) serveBalanceCreditCreate(writer http.ResponseWriter, request *http.Request, form url.Values) (int, any) {
	amount, ok := fakeStripeInt(form, "amount")
	if !ok || amount == 0 || form.Get("currency") != "usd" {
		return fakeStripeInvalid("A balance transaction has an amount in cents and its currency.")
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	customer := self.customerWithLock(request.PathValue("id"))
	if customer == nil || customer.deleted {
		return fakeStripeMissing("customer", request.PathValue("id"))
	}
	customer.balance += amount
	credit := &fakeStripeBalanceCredit{id: self.newIdWithLock("cbtxn"), created: self.clock.Now().Unix(), amount: amount, ending: customer.balance,
		metadata: fakeStripeMetadata(form, "metadata")}
	customer.credits = append(customer.credits, credit)
	return http.StatusOK, renderFakeStripeBalanceCredit(customer, credit)
}

// Newest first, as Stripe lists them.
func (self *FakeStripe) serveBalanceCreditList(writer http.ResponseWriter, request *http.Request, form url.Values) (int, any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	customer := self.customerWithLock(request.PathValue("id"))
	if customer == nil || customer.deleted {
		return fakeStripeMissing("customer", request.PathValue("id"))
	}
	listed := []any{}
	for _, credit := range slices.Backward(customer.credits) {
		if len(listed) < self.limit(form) {
			listed = append(listed, renderFakeStripeBalanceCredit(customer, credit))
		}
	}
	return http.StatusOK, fakeStripeList(listed, "/v1/customers/"+customer.id+"/balance_transactions")
}

// Takes what the customer's balance owes them off invoice, once, before its first charge. Called with the lock.
func (self *fakeStripePaygoInvoice) applyBalanceWithLock() {
	customer := self.account.stripe.customerWithLock(self.account.customer)
	if customer == nil || customer.balance >= 0 || 0 < self.attemptCount {
		return
	}
	self.credited = min(-customer.balance, self.amount())
	customer.balance += self.credited
}

// What the invoice asks of the card: its lines less what the customer's balance paid.
func (self *fakeStripePaygoInvoice) due() int64 {
	return self.amount() - self.credited
}
