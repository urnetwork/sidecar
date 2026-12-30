// FakeStripe's subscriptions and invoices (DESIGN-COMPUTE §48.5, §48.6, D-BAL-8, D-TIER-18; entry 23 of
// DESIGN-SECOND-PASS.md until its fold; tier-plans-pro-grant): what a compute tier on Stripe needs of Stripe, beside
// stores_stripe.go's payments.
//
//	checkout        a session in subscription mode, one monthly line with its subscription_data's metadata; the person
//	                paying it (CompleteCheckout) makes the subscription, its card the customer's default, and its first
//	                invoice paid: checkout.session.completed naming the subscription, then invoice.paid
//	subscriptions   GET by id; GET /v1/subscriptions/search on metadata clauses; POST an update of its one item's price
//	                and metadata, proration_behavior always_invoice invoicing an upgrade's prorated difference at once
//	                (error_if_incomplete refusing the change where the card fails) and none changing the price from the
//	                next renewal (D-BAL-8); cancel_at_period_end, alone or with either, which the customer sets on
//	                Stripe's page (EndSubscriptionAtPeriodEnd): no month follows, and the event's previous_attributes
//	                say what it was; DELETE a cancel, with prorate and invoice_now recorded and the unused part
//	                credited to the customer's balance (SubscriptionCancelCredit), customer.subscription.deleted queued.
//	                Each names its latest invoice and its billing_cycle_anchor, when its months began
//	invoices        GET by id, with when it was paid; GET /v1/invoice_payments?invoice= naming the PaymentIntent that
//	                paid it, or ?payment[payment_intent]= the invoice it paid
//	renewals        RenewSubscription bills the next month on the default card: invoice.paid, or invoice.payment_failed
//	                with the subscription past_due, Stripe's billing retry; BeginRenewal and FinalizeInvoice are its two
//	                halves, the draft Stripe leaves for about an hour between them; RetryInvoice pays a failed invoice
//	                with another card, as the customer updating their card does
//
// A yearly subscription, and the customer's balance an invoice is settled against, are stores_stripe_yearly.go's.
//
// Each invoice carries its subscription's metadata in parent.subscription_details, its lines' periods, its subtotal and
// its billing_reason (subscription_create, subscription_cycle or subscription_update), as Stripe's basil API writes
// them. Metered prices, billing thresholds and Team seats are stores_stripe_paygo.go's. Not built: Stripe Tax's amounts,
// trials and pauses; a session in setup mode answers 501 until a test opens or enables pay as you go.

package computetest

import (
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Stripe's words the subscriptions use: identifiers.
const (
	fakeStripeModeSubscription          = "subscription"
	fakeStripeIntervalMonth             = "month"
	fakeStripeBillingReasonCreate       = "subscription_create"
	fakeStripeBillingReasonCycle        = "subscription_cycle"
	fakeStripeBillingReasonUpdate       = "subscription_update"
	fakeStripeProrationAlwaysInvoice    = "always_invoice"
	fakeStripeProrationNone             = "none"
	fakeStripeProrationCreate           = "create_prorations"
	fakeStripePaymentBehaviorIncomplete = "error_if_incomplete"
)

// A subscription: one item, monthly but for a yearly Pro's (stores_stripe_yearly.go).
type fakeStripeSubscription struct {
	id         string
	created    int64
	customer   string
	status     string
	itemId     string
	product    string
	currency   string
	unitAmount int64
	// fakeStripeIntervalYear, or empty for a month
	interval string
	// where its periods are counted from: its beginning, or a move with billing_cycle_anchor now
	anchor        time.Time
	periodStart   time.Time
	periodEnd     time.Time
	metadata      map[string]string
	paymentMethod string
	// set to end with its period, so no month follows it
	endsAtPeriodEnd bool
	canceledAt      time.Time
	// a cancel's prorate and invoice_now, and the unused part credited to the customer's balance, in cents
	cancelProrate    bool
	cancelInvoiceNow bool
	cancelCredit     int64
	cancelComment    string
}

// An invoice of a subscription.
type fakeStripeInvoice struct {
	id           string
	created      int64
	subscription string
	customer     string
	currency     string
	// what its lines come to, and what is due of it after the customer's balance
	total           int64
	amount          int64
	startingBalance int64
	endingBalance   int64
	// The unused part of the old period credited against the first full month, and that period's end.
	prorationCredit int64
	prorationEnd    time.Time
	billingReason   string
	periodStart     time.Time
	periodEnd       time.Time
	status          string
	paidAt          time.Time
	paymentIntent   string
	// the subscription's metadata when the invoice was made
	metadata map[string]string
}

// The subscription id names, nil for none. Called with the lock.
func (self *FakeStripe) subscriptionWithLock(id string) *fakeStripeSubscription {
	for _, subscription := range self.subscriptions {
		if subscription.id == id {
			return subscription
		}
	}
	return nil
}

// The invoice id names, nil for none. Called with the lock.
func (self *FakeStripe) invoiceWithLock(id string) *fakeStripeInvoice {
	for _, invoice := range self.invoices {
		if invoice.id == id {
			return invoice
		}
	}
	return nil
}

// The payment method id names, nil for none. Called with the lock.
func (self *FakeStripe) paymentMethodWithLock(id string) *fakeStripePaymentMethod {
	for _, method := range self.paymentMethods {
		if method.id == id {
			return method
		}
	}
	return nil
}

// A copy of metadata.
func fakeStripeMetadataCopy(metadata map[string]string) map[string]string {
	copied := map[string]string{}
	for key, value := range metadata {
		copied[key] = value
	}
	return copied
}

// Renders a subscription, its one item carrying its period as the basil API writes it. Called with the lock.
func (self *FakeStripe) renderSubscriptionWithLock(subscription *fakeStripeSubscription) map[string]any {
	interval := fakeStripeIntervalMonth
	if subscription.interval != "" {
		interval = subscription.interval
	}
	latestInvoice := any(nil)
	for _, invoice := range self.invoices {
		// one of a change that did not take is as if never made
		if invoice.subscription == subscription.id && invoice.status != "void" {
			latestInvoice = invoice.id
		}
	}
	rendered := map[string]any{
		"id":                     subscription.id,
		"object":                 "subscription",
		"created":                subscription.created,
		"billing_cycle_anchor":   subscription.anchor.Unix(),
		"latest_invoice":         latestInvoice,
		"customer":               subscription.customer,
		"status":                 subscription.status,
		"metadata":               subscription.metadata,
		"currency":               subscription.currency,
		"default_payment_method": subscription.paymentMethod,
		"cancel_at_period_end":   subscription.endsAtPeriodEnd,
		"cancel_at":              nil,
		"canceled_at":            nil,
		"livemode":               false,
		"items": map[string]any{
			"object": "list",
			"data": []any{map[string]any{
				"id":                   subscription.itemId,
				"object":               "subscription_item",
				"quantity":             1,
				"current_period_start": subscription.periodStart.Unix(),
				"current_period_end":   subscription.periodEnd.Unix(),
				"price": map[string]any{
					"id":          "price_" + strings.TrimPrefix(subscription.itemId, "si_"),
					"object":      "price",
					"product":     subscription.product,
					"currency":    subscription.currency,
					"unit_amount": subscription.unitAmount,
					"recurring":   map[string]any{"interval": interval, "interval_count": 1},
				},
			}},
			"has_more": false,
		},
	}
	if subscription.endsAtPeriodEnd {
		rendered["cancel_at"] = subscription.periodEnd.Unix()
	}
	if !subscription.canceledAt.IsZero() {
		rendered["canceled_at"] = subscription.canceledAt.Unix()
		rendered["cancellation_details"] = map[string]any{"comment": subscription.cancelComment, "feedback": nil, "reason": "cancellation_requested"}
	}
	return rendered
}

// Renders an invoice. Called with the lock.
func (self *FakeStripe) renderInvoiceWithLock(invoice *fakeStripeInvoice) map[string]any {
	paid, paidAt := int64(0), any(nil)
	if invoice.status == "paid" {
		paid, paidAt = invoice.amount, invoice.paidAt.Unix()
	}
	lines := []any{map[string]any{
		"id":       "il_" + strings.TrimPrefix(invoice.id, "in_"),
		"object":   "line_item",
		"amount":   invoice.total + invoice.prorationCredit,
		"currency": invoice.currency,
		"period":   map[string]any{"start": invoice.periodStart.Unix(), "end": invoice.periodEnd.Unix()},
	}}
	if 0 < invoice.prorationCredit {
		// the unused part of the plan it replaced
		lines = append(lines, map[string]any{
			"id":       "il_unused_" + strings.TrimPrefix(invoice.id, "in_"),
			"object":   "line_item",
			"amount":   -invoice.prorationCredit,
			"currency": invoice.currency,
			"period":   map[string]any{"start": invoice.periodStart.Unix(), "end": invoice.prorationEnd.Unix()},
		})
	}
	return map[string]any{
		"id":               invoice.id,
		"object":           "invoice",
		"created":          invoice.created,
		"customer":         invoice.customer,
		"currency":         invoice.currency,
		"status":           invoice.status,
		"billing_reason":   invoice.billingReason,
		"subtotal":         invoice.total,
		"total":            invoice.total,
		"starting_balance": invoice.startingBalance,
		"ending_balance":   invoice.endingBalance,
		"amount_due":       invoice.amount,
		"amount_paid":      paid,
		"status_transitions": map[string]any{
			"finalized_at": nil, "marked_uncollectible_at": nil, "paid_at": paidAt, "voided_at": nil,
		},
		"livemode": false,
		"lines": map[string]any{
			"object":   "list",
			"data":     lines,
			"has_more": false,
		},
		"parent": map[string]any{
			"type": "subscription_details",
			"subscription_details": map[string]any{
				"metadata":     invoice.metadata,
				"subscription": invoice.subscription,
			},
		},
	}
}

// Bills invoice on method off session, as Stripe's invoice payment does: paid, invoice.paid queued; or open, the card's
// failure queued as invoice.payment_failed, and the failure answered. Called with the lock.
func (self *FakeStripe) payInvoiceWithLock(invoice *fakeStripeInvoice, method *fakeStripePaymentMethod) map[string]any {
	if invoice.paidAt.IsZero() {
		invoice.paidAt = self.clock.Now()
	}
	if invoice.amount == 0 {
		// the customer's balance paid all of it: no payment is made
		invoice.status = "paid"
		self.emitWithLock("invoice.paid", self.renderInvoiceWithLock(invoice))
		return nil
	}
	intent := &fakeStripePaymentIntent{
		id:            self.newIdWithLock("pi"),
		created:       self.clock.Now().Unix(),
		amount:        invoice.amount,
		currency:      invoice.currency,
		captureMethod: "automatic",
		status:        "requires_payment_method",
		customer:      invoice.customer,
		offSession:    true,
		metadata:      map[string]string{},
	}
	self.paymentIntents = append(self.paymentIntents, intent)
	invoice.paymentIntent = intent.id
	if failure := self.confirmWithLock(intent, method, true); failure != nil {
		invoice.status, invoice.paidAt = "open", time.Time{}
		self.emitWithLock("invoice.payment_failed", self.renderInvoiceWithLock(invoice))
		return failure
	}
	invoice.status = "paid"
	self.emitWithLock("invoice.paid", self.renderInvoiceWithLock(invoice))
	return nil
}

// A new invoice of subscription for amount over [start, end). Called with the lock.
func (self *FakeStripe) newInvoiceWithLock(subscription *fakeStripeSubscription, amount int64, billingReason string, start time.Time, end time.Time) *fakeStripeInvoice {
	invoice := &fakeStripeInvoice{
		id:            self.newIdWithLock("in"),
		created:       self.clock.Now().Unix(),
		subscription:  subscription.id,
		customer:      subscription.customer,
		currency:      subscription.currency,
		total:         amount,
		billingReason: billingReason,
		periodStart:   start,
		periodEnd:     end,
		status:        "draft",
		metadata:      fakeStripeMetadataCopy(subscription.metadata),
	}
	self.applyBalanceWithLock(invoice)
	self.invoices = append(self.invoices, invoice)
	return invoice
}

// The subscription a paid subscription-mode session makes, its first invoice paid by intent, which the session's
// confirmation already charged. Called with the lock.
func (self *FakeStripe) subscribeWithLock(session *fakeStripeSession, method *fakeStripePaymentMethod, intent *fakeStripePaymentIntent) *fakeStripeSubscription {
	now := self.clock.Now()
	line := session.lineItems[0]
	method.customer = session.customer
	subscription := &fakeStripeSubscription{
		id:            self.newIdWithLock("sub"),
		created:       now.Unix(),
		customer:      session.customer,
		status:        "active",
		itemId:        self.newIdWithLock("si"),
		product:       line.product,
		currency:      line.currency,
		unitAmount:    line.unitAmount,
		anchor:        now,
		periodStart:   now,
		periodEnd:     now.AddDate(0, 1, 0),
		metadata:      fakeStripeMetadataCopy(session.subscriptionMetadata),
		paymentMethod: method.id,
	}
	self.subscriptions = append(self.subscriptions, subscription)
	session.subscription = subscription.id
	invoice := self.newInvoiceWithLock(subscription, line.unitAmount*line.quantity, fakeStripeBillingReasonCreate, subscription.periodStart, subscription.periodEnd)
	invoice.paymentIntent = intent.id
	invoice.status, invoice.paidAt = "paid", now
	return subscription
}

// Read the requested subscription or report a missing subscription.
func (self *FakeStripe) serveSubscriptionGet(writer http.ResponseWriter, request *http.Request, form url.Values) (int, any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	subscription := self.subscriptionWithLock(request.PathValue("id"))
	if subscription == nil {
		return fakeStripeMissing("subscription", request.PathValue("id"))
	}
	return http.StatusOK, self.renderSubscriptionWithLock(subscription)
}

// Match subscriptions against the search clauses used by the store client.
func (self *FakeStripe) serveSubscriptionSearch(writer http.ResponseWriter, request *http.Request, form url.Values) (int, any) {
	clauses := map[string]string{}
	for _, clause := range strings.Split(form.Get("query"), " AND ") {
		match := fakeStripeMetadataClause.FindStringSubmatch(strings.TrimSpace(clause))
		if match == nil {
			return fakeStripeInvalid("The fake searches metadata clauses alone, joined by AND.")
		}
		clauses[match[1]] = match[2]
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	found := []any{}
	for _, subscription := range self.subscriptions {
		matches := true
		for key, value := range clauses {
			matches = matches && subscription.metadata[key] == value
		}
		if matches && len(found) < self.limit(form) {
			found = append(found, self.renderSubscriptionWithLock(subscription))
		}
	}
	for _, account := range self.paygos {
		matches := account.sub != ""
		for key, value := range clauses {
			matches = matches && account.metadata[key] == value
		}
		if matches && len(found) < self.limit(form) {
			found = append(found, account.renderSubscriptionWithLock())
		}
	}
	return http.StatusOK, map[string]any{"object": "search_result", "data": found, "has_more": false, "next_page": nil, "url": "/v1/subscriptions/search"}
}

// An upgrade's prorated difference for the part of the period from now: (new − old) × unused ÷ period, in cents,
// rounded to the nearest cent as Stripe's proration rounds; nothing for a lower price or a period ended.
func fakeStripeProration(oldUnitAmount int64, newUnitAmount int64, start time.Time, end time.Time, now time.Time) int64 {
	period, unused := end.Sub(start), end.Sub(now)
	if newUnitAmount <= oldUnitAmount || period <= 0 || unused <= 0 {
		return 0
	}
	unused = min(unused, period)
	numerator := new(big.Int).Mul(big.NewInt(newUnitAmount-oldUnitAmount), big.NewInt(int64(unused)))
	numerator.Add(numerator, big.NewInt(int64(period)/2))
	return numerator.Quo(numerator, big.NewInt(int64(period))).Int64()
}

// Apply a price change and invoice any amount due immediately; set or clear the end with the period.
func (self *FakeStripe) serveSubscriptionUpdate(writer http.ResponseWriter, request *http.Request, form url.Values) (int, any) {
	unitAmount, ok := fakeStripeInt(form, "items[0][price_data][unit_amount]")
	if !ok || form.Get("items[1][id]") != "" || form.Get("items[0][price]") != "" {
		return fakeStripeInvalid("The fake changes its one item's price_data alone.")
	}
	ends := form.Get("cancel_at_period_end")
	if !slices.Contains([]string{"", "true", "false"}, ends) || form.Has("cancel_at") {
		return fakeStripeInvalid("The fake ends a subscription with its period alone: cancel_at_period_end is true or false.")
	}
	interval := form.Get("items[0][price_data][recurring][interval]")
	if unitAmount != 0 && interval != fakeStripeIntervalMonth {
		return fakeStripeInvalid("The fake's subscriptions are monthly.")
	}
	proration := form.Get("proration_behavior")
	if proration == "" {
		proration = fakeStripeProrationCreate
	}
	if !slices.Contains([]string{fakeStripeProrationAlwaysInvoice, fakeStripeProrationNone, fakeStripeProrationCreate}, proration) {
		return fakeStripeInvalid("proration_behavior is always_invoice, create_prorations or none.")
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	subscription := self.subscriptionWithLock(request.PathValue("id"))
	if subscription == nil {
		return fakeStripeMissing("subscription", request.PathValue("id"))
	}
	if subscription.status == "canceled" {
		return fakeStripeInvalid("A canceled subscription can't be updated.")
	}
	if unitAmount != 0 && form.Get("items[0][id]") != subscription.itemId {
		return fakeStripeInvalid("items[0][id] names no item of this subscription.")
	}
	previous := *subscription
	previous.metadata = fakeStripeMetadataCopy(subscription.metadata)
	for key, value := range fakeStripeMetadata(form, "metadata") {
		if value == "" {
			delete(subscription.metadata, key)
		} else {
			subscription.metadata[key] = value
		}
	}
	if unitAmount != 0 {
		if product := form.Get("items[0][price_data][product]"); product != "" {
			subscription.product = product
		}
		subscription.unitAmount = unitAmount
	}
	if ends != "" {
		subscription.endsAtPeriodEnd = ends == "true"
	}
	if proration == fakeStripeProrationAlwaysInvoice {
		now := self.clock.Now()
		amount := fakeStripeProration(previous.unitAmount, subscription.unitAmount, subscription.periodStart, subscription.periodEnd, now)
		credit := int64(0)
		if form.Get("billing_cycle_anchor") == "now" {
			credit = fakeStripeProration(0, previous.unitAmount, previous.periodStart, previous.periodEnd, now)
			subscription.interval = ""
			subscription.anchor = now
			subscription.periodStart, subscription.periodEnd = now, now.AddDate(0, 1, 0)
			amount = subscription.unitAmount - credit
		}
		if unitAmount != 0 && previous.unitAmount == subscription.unitAmount && form.Get("billing_cycle_anchor") == "" {
			// price_data makes a price of its own, so Stripe gives back the old one's rest of the month and charges the new
			// one's: an invoice of nothing
			credit = fakeStripeProration(0, previous.unitAmount, previous.periodStart, previous.periodEnd, now)
		}
		if 0 < amount || 0 < credit {
			invoice := self.newInvoiceWithLock(subscription, amount, fakeStripeBillingReasonUpdate, now, subscription.periodEnd)
			invoice.prorationCredit = credit
			invoice.prorationEnd = previous.periodEnd
			method := self.paymentMethodWithLock(subscription.paymentMethod)
			if method == nil {
				return fakeStripeInvalid("The subscription has no default payment method.")
			}
			if failure := self.payInvoiceWithLock(invoice, method); failure != nil && form.Get("payment_behavior") == fakeStripePaymentBehaviorIncomplete {
				// error_if_incomplete: the change does not take
				*subscription = previous
				invoice.status = "void"
				self.restoreBalanceWithLock(invoice)
				intent := self.paymentIntentWithLock(invoice.paymentIntent)
				return http.StatusPaymentRequired, &fakeStripeErrorAnswer{body: fakeStripeErrorBody("card_error", failure["code"].(string), failure["decline_code"].(string), failure["message"].(string), self.renderPaymentIntentWithLock(intent, false, false))}
			}
		}
	}
	return http.StatusOK, self.emitSubscriptionUpdatedWithLock(&previous, subscription)
}

// Queues customer.subscription.updated of subscription, which was previous, and answers it rendered. Its
// previous_attributes name the end with the period where that changed, and nothing else of what did. Called with the
// lock.
func (self *FakeStripe) emitSubscriptionUpdatedWithLock(previous *fakeStripeSubscription, subscription *fakeStripeSubscription) map[string]any {
	rendered, before := self.renderSubscriptionWithLock(subscription), self.renderSubscriptionWithLock(previous)
	attributes := map[string]any{}
	if previous.endsAtPeriodEnd != subscription.endsAtPeriodEnd {
		for _, name := range []string{"cancel_at_period_end", "cancel_at"} {
			attributes[name] = before[name]
		}
	}
	self.emitDataWithLock("customer.subscription.updated", map[string]any{"object": rendered, "previous_attributes": attributes})
	return rendered
}

// Sets subscriptionId to end with its period, or to renew again, as its customer does on Stripe's own page:
// customer.subscription.updated queued. A subscription that is over is ErrFakeStoreState.
func (self *FakeStripe) EndSubscriptionAtPeriodEnd(subscriptionId string, ends bool) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	subscription := self.subscriptionWithLock(subscriptionId)
	if subscription == nil {
		return ErrFakeStoreUnknown
	}
	if subscription.status == "canceled" {
		return fmt.Errorf("%w: the subscription is canceled", ErrFakeStoreState)
	}
	previous := *subscription
	subscription.endsAtPeriodEnd = ends
	self.emitSubscriptionUpdatedWithLock(&previous, subscription)
	return nil
}

// Cancel a subscription and record how the caller handled proration.
func (self *FakeStripe) serveSubscriptionCancel(writer http.ResponseWriter, request *http.Request, form url.Values) (int, any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	subscription := self.subscriptionWithLock(request.PathValue("id"))
	if subscription == nil {
		return fakeStripeMissing("subscription", request.PathValue("id"))
	}
	if subscription.status == "canceled" {
		return fakeStripeInvalid("The subscription is canceled already.")
	}
	now := self.clock.Now()
	subscription.status = "canceled"
	subscription.canceledAt = now
	subscription.cancelProrate = form.Get("prorate") == "true"
	subscription.cancelInvoiceNow = form.Get("invoice_now") == "true"
	subscription.cancelComment = form.Get("cancellation_details[comment]")
	if subscription.cancelProrate {
		// the unused part, credited to the customer's balance as a negative proration
		subscription.cancelCredit = fakeStripeProration(0, subscription.unitAmount, subscription.periodStart, subscription.periodEnd, now)
	}
	rendered := self.renderSubscriptionWithLock(subscription)
	self.emitWithLock("customer.subscription.deleted", rendered)
	return http.StatusOK, rendered
}

// Return the invoice identified in the request path.
func (self *FakeStripe) serveInvoiceGet(writer http.ResponseWriter, request *http.Request, form url.Values) (int, any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, invoice := self.paygoInvoiceWithLock(request.PathValue("id")); invoice != nil {
		return http.StatusOK, invoice.renderWithLock(form)
	}
	invoice := self.invoiceWithLock(request.PathValue("id"))
	if invoice == nil {
		return fakeStripeMissing("invoice", request.PathValue("id"))
	}
	return http.StatusOK, self.renderInvoiceWithLock(invoice)
}

// The invoice that intentId pays, "" for a payment of none. Called with the lock.
func (self *FakeStripe) invoiceOfIntentWithLock(intentId string) string {
	for _, invoice := range self.invoices {
		if invoice.paymentIntent == intentId {
			return invoice.id
		}
	}
	for _, account := range self.paygos {
		for _, invoice := range account.invoices {
			if invoice.paymentIntent == intentId {
				return invoice.id
			}
		}
	}
	return ""
}

// List payments associated with the requested invoice, or with the PaymentIntent that made them.
func (self *FakeStripe) serveInvoicePayments(writer http.ResponseWriter, request *http.Request, form url.Values) (int, any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if intentId := form.Get("payment[payment_intent]"); intentId != "" && !form.Has("invoice") {
		invoiceId := self.invoiceOfIntentWithLock(intentId)
		if invoiceId == "" {
			return http.StatusOK, fakeStripeList([]any{}, "/v1/invoice_payments")
		}
		form.Set("invoice", invoiceId)
	}
	var expanded any
	id, status, intentId := "", "", ""
	if invoice := self.invoiceWithLock(form.Get("invoice")); invoice != nil {
		expanded = self.renderInvoiceWithLock(invoice)
		id, status, intentId = invoice.id, invoice.status, invoice.paymentIntent
	} else if _, metered := self.paygoInvoiceWithLock(form.Get("invoice")); metered != nil {
		expanded = metered.renderWithLock(nil)
		id, status, intentId = metered.id, metered.status, metered.paymentIntent
	} else if slices.ContainsFunc(self.paygos, func(account *FakeStripePaygo) bool {
		return account.named != nil && account.named["id"] == form.Get("invoice")
	}) {
		// one that InvoicePaygo named, which no payment of the fake's paid
		return http.StatusOK, fakeStripeList([]any{}, "/v1/invoice_payments")
	} else {
		return fakeStripeMissing("invoice", form.Get("invoice"))
	}
	if !fakeStripeExpands(form, "data.invoice") {
		expanded = id
	}
	payments := []any{}
	if intentId != "" {
		if status != "paid" {
			status = "open"
		}
		payments = append(payments, map[string]any{
			"id":      "inpay_" + strings.TrimPrefix(id, "in_"),
			"object":  "invoice_payment",
			"invoice": expanded,
			"status":  status,
			"payment": map[string]any{"type": "payment_intent", "payment_intent": map[string]any{"id": intentId, "object": "payment_intent"}},
		})
	}
	return http.StatusOK, fakeStripeList(payments, "/v1/invoice_payments")
}

// Bills subscriptionId's next month on its default card, from its period's end: invoice.paid and the period moved
// on; or, the card failing, the invoice open, invoice.payment_failed queued and the subscription past_due, the period
// moved on as Stripe's billing retry runs. Answers the invoice's id.
func (self *FakeStripe) RenewSubscription(subscriptionId string) (string, error) {
	invoiceId, err := self.BeginRenewal(subscriptionId)
	if err != nil {
		return "", err
	}
	return invoiceId, self.FinalizeInvoice(invoiceId)
}

// Begins subscriptionId's next month from its period's end: the period moves on, and its invoice at the price the
// subscription has now stands as a draft, as Stripe leaves one for about an hour before it is charged
// (FinalizeInvoice). A change of the subscription meanwhile leaves the draft as it is. Answers the invoice's id.
func (self *FakeStripe) BeginRenewal(subscriptionId string) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	subscription := self.subscriptionWithLock(subscriptionId)
	if subscription == nil {
		return "", ErrFakeStoreUnknown
	}
	if subscription.status == "canceled" {
		return "", fmt.Errorf("%w: the subscription is canceled", ErrFakeStoreState)
	}
	if subscription.endsAtPeriodEnd {
		return "", fmt.Errorf("%w: the subscription ends with its period", ErrFakeStoreState)
	}
	if self.paymentMethodWithLock(subscription.paymentMethod) == nil {
		return "", fmt.Errorf("%w: the subscription has no default payment method", ErrFakeStoreState)
	}
	subscription.periodStart, subscription.periodEnd = subscription.periodEnd, fakeStripePeriodEnd(subscription.interval, subscription.periodEnd)
	invoice := self.newInvoiceWithLock(subscription, subscription.unitAmount, fakeStripeBillingReasonCycle, subscription.periodStart, subscription.periodEnd)
	return invoice.id, nil
}

// Finalizes invoiceId, a renewal's draft, and charges it on its subscription's card. The metadata it carries of its
// subscription is the subscription's now, not the draft's: Stripe keeps its copy at the finalization.
func (self *FakeStripe) FinalizeInvoice(invoiceId string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	invoice := self.invoiceWithLock(invoiceId)
	if invoice == nil {
		return ErrFakeStoreUnknown
	}
	if invoice.status != "draft" {
		return fmt.Errorf("%w: the invoice is %s", ErrFakeStoreState, invoice.status)
	}
	subscription := self.subscriptionWithLock(invoice.subscription)
	if subscription == nil {
		return ErrFakeStoreUnknown
	}
	method := self.paymentMethodWithLock(subscription.paymentMethod)
	if method == nil {
		return fmt.Errorf("%w: the subscription has no default payment method", ErrFakeStoreState)
	}
	invoice.metadata = fakeStripeMetadataCopy(subscription.metadata)
	if failure := self.payInvoiceWithLock(invoice, method); failure != nil {
		subscription.status = "past_due"
		self.emitWithLock("customer.subscription.updated", self.renderSubscriptionWithLock(subscription))
	}
	return nil
}

// Pays invoiceId, open after a failure, with card, which becomes its subscription's default, as the customer updating
// their card during the billing retry does: invoice.paid and the subscription active again; the card's own failure
// answered as an error, the invoice still open.
func (self *FakeStripe) RetryInvoice(invoiceId string, card *FakeStripeCard) error {
	if card == nil || card.Label == "" {
		return fmt.Errorf("%w: a card needs a label", ErrFakeStoreState)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	invoice := self.invoiceWithLock(invoiceId)
	if invoice == nil {
		return ErrFakeStoreUnknown
	}
	if invoice.status != "open" {
		return fmt.Errorf("%w: the invoice is %s", ErrFakeStoreState, invoice.status)
	}
	subscription := self.subscriptionWithLock(invoice.subscription)
	if subscription == nil {
		return ErrFakeStoreUnknown
	}
	method := &fakeStripePaymentMethod{
		id:          self.newIdWithLock("pm"),
		created:     self.clock.Now().Unix(),
		customer:    subscription.customer,
		card:        &FakeStripeCard{Label: card.Label, Behavior: card.Behavior},
		fingerprint: self.fingerprint(card),
		last4:       self.last4(card),
	}
	self.paymentMethods = append(self.paymentMethods, method)
	subscription.paymentMethod = method.id
	if failure := self.payInvoiceWithLock(invoice, method); failure != nil {
		return fmt.Errorf("%w: %s", ErrFakeStoreState, failure["code"])
	}
	if subscription.status == "past_due" {
		subscription.status = "active"
		self.emitWithLock("customer.subscription.updated", self.renderSubscriptionWithLock(subscription))
	}
	return nil
}

// Makes a subscription for customer directly, as one made outside these tests does, such as the network's Pro
// subscription from Pro's own checkout: monthly at unitAmount cents on product, its metadata as given, paid by card.
// Answers its id.
func (self *FakeStripe) AddSubscription(customer string, product string, unitAmount int64, metadata map[string]string, card *FakeStripeCard) (string, error) {
	if card == nil || card.Label == "" || unitAmount <= 0 {
		return "", fmt.Errorf("%w: a subscription needs a price and a card", ErrFakeStoreState)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !slices.ContainsFunc(self.customers, func(stored *fakeStripeCustomer) bool { return stored.id == customer }) {
		return "", ErrFakeStoreUnknown
	}
	now := self.clock.Now()
	method := &fakeStripePaymentMethod{
		id:          self.newIdWithLock("pm"),
		created:     now.Unix(),
		customer:    customer,
		card:        &FakeStripeCard{Label: card.Label, Behavior: card.Behavior},
		fingerprint: self.fingerprint(card),
		last4:       self.last4(card),
	}
	self.paymentMethods = append(self.paymentMethods, method)
	subscription := &fakeStripeSubscription{
		id:            self.newIdWithLock("sub"),
		created:       now.Unix(),
		customer:      customer,
		status:        "active",
		itemId:        self.newIdWithLock("si"),
		product:       product,
		currency:      "usd",
		unitAmount:    unitAmount,
		anchor:        now,
		periodStart:   now,
		periodEnd:     now.AddDate(0, 1, 0),
		metadata:      fakeStripeMetadataCopy(metadata),
		paymentMethod: method.id,
	}
	self.subscriptions = append(self.subscriptions, subscription)
	return subscription.id, nil
}

// Puts card on subscriptionId's subscription as its default, as its payer does on Stripe's page: what its next invoice
// is paid with.
func (self *FakeStripe) SetSubscriptionCard(subscriptionId string, card *FakeStripeCard) error {
	if card == nil || card.Label == "" {
		return fmt.Errorf("%w: a card needs a label", ErrFakeStoreState)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	subscription := self.subscriptionWithLock(subscriptionId)
	if subscription == nil {
		return ErrFakeStoreUnknown
	}
	method := &fakeStripePaymentMethod{
		id:          self.newIdWithLock("pm"),
		created:     self.clock.Now().Unix(),
		customer:    subscription.customer,
		card:        &FakeStripeCard{Label: card.Label, Behavior: card.Behavior},
		fingerprint: self.fingerprint(card),
		last4:       self.last4(card),
	}
	self.paymentMethods = append(self.paymentMethods, method)
	subscription.paymentMethod = method.id
	return nil
}

// subscriptionId's subscription as Stripe renders it, nil for none.
func (self *FakeStripe) Subscription(subscriptionId string) map[string]any {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	subscription := self.subscriptionWithLock(subscriptionId)
	if subscription == nil {
		return nil
	}
	return self.renderSubscriptionWithLock(subscription)
}

// What canceling subscriptionId credited the customer's balance for its unused part, in cents, and whether the cancel
// asked prorate and invoice_now; ok false where it is not canceled.
func (self *FakeStripe) SubscriptionCancelCredit(subscriptionId string) (credit int64, prorate bool, invoiceNow bool, ok bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	subscription := self.subscriptionWithLock(subscriptionId)
	if subscription == nil || subscription.status != "canceled" {
		return 0, false, false, false
	}
	return subscription.cancelCredit, subscription.cancelProrate, subscription.cancelInvoiceNow, true
}

// The subscription's invoices' ids, oldest first.
func (self *FakeStripe) SubscriptionInvoices(subscriptionId string) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.subscriptionInvoicesWithLock(subscriptionId)
}

// SubscriptionInvoices, called with the lock.
func (self *FakeStripe) subscriptionInvoicesWithLock(subscriptionId string) []string {
	ids := []string{}
	for _, invoice := range self.invoices {
		if invoice.subscription == subscriptionId {
			ids = append(ids, invoice.id)
		}
	}
	return ids
}

// invoiceId's invoice as Stripe renders it, nil for none.
func (self *FakeStripe) Invoice(invoiceId string) map[string]any {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	invoice := self.invoiceWithLock(invoiceId)
	if invoice == nil {
		return nil
	}
	return self.renderInvoiceWithLock(invoice)
}
