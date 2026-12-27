// FakeStripe's pay as you go (DESIGN-COMPUTE §48.9, §48.10; TIER-16, TIER-17, TIER-27, TIER-30): the metered
// subscription the product keeps for a payer, and the compute item it adds to a Team's.
//
//	setup         Checkout in setup mode for one customer, its setup intent and card; CompleteSetup is the person
//	              finishing the hosted page, checkout.session.completed queued
//	subscription  made for a person, or one item added to a Team's, whose base and seats the fake bills beside it;
//	              billing_thresholds[usage_gte] in blocks, prices and metered recurrence as the product checks them
//	usage         POST /v1/billing/meter_events, each identifier counted once however often it is sent
//	invoices      an account opened by OpenPaygoAccount or EnablePaygo bills as Stripe does: an invoice as soon as the
//	              usage not yet invoiced reaches the threshold (subscription_threshold), and one at each period's end
//	              (subscription_cycle, Renew) with the rest and, for a Team, its base and seats; each charged to the
//	              account's card, paid or failed; Retry pays a failed one, and Uncollectible and Void end it. After
//	              KeepDrafts each waits as a draft, as Stripe keeps one for about an hour, until Finalize charges it.
//	              What the customer's balance owes them comes off the charge first (stores_stripe_balance.go), and a
//	              subscription cancelled with invoice_now bills the usage no invoice has yet
//
// Two ways to use it. EnablePaygo serves every customer's setup from then on, the way a world runs: the account is
// found by its customer (Paygo) once the product asked for it. OpenPaygo, CompletePaygo, InvoicePaygo and PaygoUsage are
// the older calls over the last account OpenPaygo opened, which bills nothing by itself: the test names each invoice. Such
// an account may have several subscriptions standing at once, as Stripe allows (PaygoBilled); one that bills by itself
// takes a new one only once the last has ended.
//
// Not served until a test opens or enables it: a setup session and a subscription made outside Checkout then answer 501
// computetest_not_built, as every request the fake does not build.
//
// Safe for concurrent use: an account shares its FakeStripe's lock.

package computetest

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"
)

// Pay as you go's prices and meter, and a Team's (QD-702): synthetic ids at the design's prices, in cents.
type FakeStripePaygoSettings struct {
	// The compute block's price for a person's subscription and for a Team's: $5 a block of the one meter.
	PriceId         string
	TeamPriceId     string
	BlockUnitAmount int64
	MeterId         string
	EventName       string
	// A Team's base, which covers its included seats, and each further seat: $10 a month for three, then $10 a seat
	// (owner decision 922).
	TeamBasePriceId    string
	TeamBaseUnitAmount int64
	TeamSeatPriceId    string
	TeamSeatUnitAmount int64
	TeamIncludedSeats  int64
}

// The defaults, the only place one is set.
func DefaultFakeStripePaygoSettings() *FakeStripePaygoSettings {
	return &FakeStripePaygoSettings{
		PriceId:            "price_test_compute_block",
		TeamPriceId:        "price_test_team_compute_block",
		BlockUnitAmount:    500,
		MeterId:            "mtr_test_compute_blocks",
		EventName:          "compute_blocks",
		TeamBasePriceId:    "price_test_team_base",
		TeamBaseUnitAmount: 1000,
		TeamSeatPriceId:    "price_test_team_seats",
		TeamSeatUnitAmount: 1000,
		TeamIncludedSeats:  3,
	}
}

// Stripe's words the metered invoices use: identifiers.
const (
	fakeStripeBillingReasonThreshold = "subscription_threshold"
	fakeStripeTeamBaseItem           = "si_team_base"
	fakeStripeTeamSeatItem           = "si_seats"
)

// What OpenPaygoAccount opens.
type FakeStripePaygoArgs struct {
	// The customer it bills.
	CustomerId string
	// Its card; nil takes one that pays.
	Card *FakeStripeCard
	// A Team's: its network, and its seats, the included ones among them. Empty for a person, whose subscription the
	// product makes once the setup completes.
	TeamNetworkId string
	Seats         int64
	// The subscription a Team's own Checkout made, and the end of its current period, from which it bills monthly.
	// Empty takes a new subscription, whose period starts now.
	TeamSubscriptionId string
	TeamPeriodEnd      time.Time
}

// One block the meter took.
type fakeStripeMeterEvent struct {
	reference string
	time      time.Time
}

// One metered billing account: a person's subscription or a Team's.
type FakeStripePaygo struct {
	stripe *FakeStripe

	customer      string
	card          *FakeStripeCard
	method        string
	sub           string
	status        string
	item          string
	price         string
	setup         string
	session       string
	setupMetadata map[string]string
	metadata      map[string]string
	anchor        time.Time
	periodStart   time.Time
	team          bool
	seats         int64
	threshold     int64
	created       time.Time
	// every setup it was asked for, the newest setup's among them
	setups []string
	// the subscriptions made before the current one, as they were then
	others []*FakeStripePaygo
	// called once, when the next subscription is made and before Stripe answers
	subscribed func()
	// how many cancels fail before one works
	cancelFailures int
	// whether it bills by itself: threshold and period invoices
	invoicing bool
	// whether a new invoice stays a draft until Finalize
	keepDrafts bool
	usage      []*fakeStripeMeterEvent
	// how many of usage, in its order, an invoice of the account's own has
	invoicedCount int
	invoices      []*fakeStripePaygoInvoice
	// the invoice the older InvoicePaygo named last
	named map[string]any
}

// An invoice of a metered account.
type fakeStripePaygoInvoice struct {
	account       *FakeStripePaygo
	id            string
	created       time.Time
	reason        string
	status        string
	blocks        int64
	seats         int64
	usageStart    time.Time
	usageEnd      time.Time
	nextEnd       time.Time
	paymentIntent string
	attemptCount  int
	// what the customer's balance paid of it
	credited int64
	metadata map[string]string
}

// An invoice as a test reads it.
type FakeStripePaygoInvoice struct {
	Id string
	// subscription_threshold or subscription_cycle, and draft, paid, open, uncollectible or void.
	Reason string
	Status string
	// The compute blocks it bills, and a Team's seats, 0 on a threshold invoice.
	Blocks int64
	Seats  int64
	// What it bills, in cents: the blocks alone, and all of it.
	BlocksAmount int64
	Amount       int64
	// What it asks of the card: all of it less what the customer's balance paid.
	AmountDue int64
	// The usage it bills was reported from UsageStart to before UsageEnd.
	UsageStart time.Time
	UsageEnd   time.Time
	// How many times its card was charged.
	AttemptCount int
}

// Opens args's metered account, which bills by itself (see the file header). A second for one customer is refused.
func (self *FakeStripe) OpenPaygoAccount(args *FakeStripePaygoArgs) (*FakeStripePaygo, error) {
	if args == nil || args.CustomerId == "" || args.Seats < 0 || (args.TeamNetworkId == "") != (args.Seats == 0) {
		return nil, fmt.Errorf("%w: an account names its customer, and a Team its network and seats", ErrFakeStoreState)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.paygoOfWithLock(args.CustomerId) != nil {
		return nil, fmt.Errorf("%w: the customer has a metered account", ErrFakeStoreState)
	}
	return self.openPaygoWithLock(args, true), nil
}

// Serves every customer's setup from now on, opening the customer's account with card, one that pays where it is nil,
// when the product asks for the setup.
func (self *FakeStripe) EnablePaygo(card *FakeStripeCard) {
	if card == nil {
		card = &FakeStripeCard{Label: "meter payer", Behavior: FakeStripeCardSucceeds}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.paygoCard = &FakeStripeCard{Label: card.Label, Behavior: card.Behavior}
}

// The customer's metered account, nil for none.
func (self *FakeStripe) Paygo(customerId string) *FakeStripePaygo {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.paygoOfWithLock(customerId)
}

func (self *FakeStripe) paygoOfWithLock(customerId string) *FakeStripePaygo {
	// the newest, since the older calls may open one customer's account again
	for _, account := range slices.Backward(self.paygos) {
		if account.customer == customerId {
			return account
		}
	}
	return nil
}

func (self *FakeStripe) paygoInvoiceWithLock(invoiceId string) (*FakeStripePaygo, *fakeStripePaygoInvoice) {
	for _, account := range self.paygos {
		for _, invoice := range account.invoices {
			if invoice.id == invoiceId {
				return account, invoice
			}
		}
	}
	return nil, nil
}

func (self *FakeStripe) openPaygoWithLock(args *FakeStripePaygoArgs, invoicing bool) *FakeStripePaygo {
	now := self.clock.Now()
	card := args.Card
	if card == nil {
		card = &FakeStripeCard{Label: "meter payer", Behavior: FakeStripeCardSucceeds}
	}
	account := &FakeStripePaygo{stripe: self, customer: args.CustomerId, status: "active", created: now, anchor: now, periodStart: now,
		seats: args.Seats, invoicing: invoicing}
	account.setCardWithLock(card)
	if args.TeamNetworkId != "" {
		account.team = true
		account.sub = args.TeamSubscriptionId
		if account.sub == "" {
			account.sub = self.newIdWithLock("sub")
		}
		if !args.TeamPeriodEnd.IsZero() {
			account.anchor, account.periodStart = args.TeamPeriodEnd, args.TeamPeriodEnd.AddDate(0, -1, 0)
		}
		account.metadata = map[string]string{"team": "1", "network_id": args.TeamNetworkId}
	}
	self.paygos = append(self.paygos, account)
	return account
}

func (self *FakeStripePaygo) setCardWithLock(card *FakeStripeCard) {
	self.card = &FakeStripeCard{Label: card.Label, Behavior: card.Behavior}
	method := &fakeStripePaymentMethod{id: self.stripe.newIdWithLock("pm"), created: self.stripe.clock.Now().Unix(), customer: self.customer,
		card: self.card, fingerprint: self.stripe.fingerprint(self.card), last4: self.stripe.last4(self.card)}
	self.stripe.paymentMethods = append(self.stripe.paymentMethods, method)
	self.method = method.id
}

// ----- an account, as a test reads and moves it -----

// Its subscription's id, empty until the product makes a person's.
func (self *FakeStripePaygo) Subscription() string {
	self.stripe.stateLock.Lock()
	defer self.stripe.stateLock.Unlock()
	return self.sub
}

// Its seats, its threshold in blocks, the blocks the meter took and how many of those no invoice of its own has yet.
func (self *FakeStripePaygo) Usage() (seats int64, thresholdBlocks int64, blocks int64, uninvoicedBlocks int64) {
	self.stripe.stateLock.Lock()
	defer self.stripe.stateLock.Unlock()
	return self.seats, self.threshold, int64(len(self.usage)), int64(len(self.usage) - self.invoicedCount)
}

// Its invoices, oldest first.
func (self *FakeStripePaygo) Invoices() []*FakeStripePaygoInvoice {
	self.stripe.stateLock.Lock()
	defer self.stripe.stateLock.Unlock()
	invoices := make([]*FakeStripePaygoInvoice, len(self.invoices))
	for i, invoice := range self.invoices {
		invoices[i] = &FakeStripePaygoInvoice{Id: invoice.id, Reason: invoice.reason, Status: invoice.status, Blocks: invoice.blocks,
			Seats: invoice.seats, BlocksAmount: invoice.blocksAmount(), Amount: invoice.amount(), AmountDue: invoice.due(), UsageStart: invoice.usageStart,
			UsageEnd: invoice.usageEnd, AttemptCount: invoice.attemptCount}
	}
	return invoices
}

// Changes its card from now on, as the customer does on the billing portal: what its next charge meets.
func (self *FakeStripePaygo) SetCard(card *FakeStripeCard) error {
	if card == nil || card.Label == "" {
		return fmt.Errorf("%w: a card needs a label", ErrFakeStoreState)
	}
	self.stripe.stateLock.Lock()
	defer self.stripe.stateLock.Unlock()
	self.setCardWithLock(card)
	return nil
}

// Changes a Team's seats from now on: its next period invoice bills them.
func (self *FakeStripePaygo) SetSeats(seats int64) error {
	self.stripe.stateLock.Lock()
	defer self.stripe.stateLock.Unlock()
	if !self.team || seats <= 0 {
		return fmt.Errorf("%w: a Team has a seat", ErrFakeStoreState)
	}
	self.seats = seats
	return nil
}

// The person finishes the hosted setup page: the product's session completed.
func (self *FakeStripePaygo) CompleteSetup() error {
	self.stripe.stateLock.Lock()
	defer self.stripe.stateLock.Unlock()
	if self.session == "" {
		return fmt.Errorf("%w: no setup session", ErrFakeStoreState)
	}
	self.stripe.emitWithLock("checkout.session.completed", map[string]any{"id": self.session, "object": "checkout.session",
		"mode": "setup", "status": "complete", "customer": self.customer, "metadata": self.setupMetadata, "setup_intent": self.setup})
	return nil
}

// When its billing period ends.
func (self *FakeStripePaygo) PeriodEnd() time.Time {
	self.stripe.stateLock.Lock()
	defer self.stripe.stateLock.Unlock()
	return self.periodStart.AddDate(0, 1, 0)
}

// Closes its period once the clock is past its end: one invoice of the blocks reported in it that no threshold invoice
// has, with a Team's base for the next period and its seats, charged to its card. Answers the invoice's id.
func (self *FakeStripePaygo) Renew() (string, error) {
	self.stripe.stateLock.Lock()
	defer self.stripe.stateLock.Unlock()
	end := self.periodStart.AddDate(0, 1, 0)
	switch {
	case self.sub == "" || self.status == "canceled":
		return "", fmt.Errorf("%w: no live subscription", ErrFakeStoreState)
	case self.stripe.clock.Now().Before(end):
		return "", fmt.Errorf("%w: the period ends at %s", ErrFakeStoreState, end.Format(time.RFC3339))
	}
	start := self.periodStart
	self.periodStart = end
	invoice := self.invoiceWithLock(fakeStripeBillingReasonCycle, start, end)
	if self.team {
		invoice.seats, invoice.nextEnd = self.seats, end.AddDate(0, 1, 0)
	}
	self.billWithLock(invoice)
	return invoice.id, nil
}

// Keeps each invoice from now on a draft, neither charged nor announced, until Finalize: the time between the usage that
// makes an invoice and the charge of its card, which Stripe leaves the merchant.
func (self *FakeStripePaygo) KeepDrafts() {
	self.stripe.stateLock.Lock()
	defer self.stripe.stateLock.Unlock()
	self.keepDrafts = true
}

// Ends invoiceId's time as a draft and charges it to the account's card for the first time: whether it is paid.
func (self *FakeStripePaygo) Finalize(invoiceId string) (bool, error) {
	self.stripe.stateLock.Lock()
	defer self.stripe.stateLock.Unlock()
	invoice, err := self.invoiceInWithLock(invoiceId, "draft")
	if err != nil {
		return false, err
	}
	invoice.status = "open"
	self.chargeWithLock(invoice)
	return invoice.status == "paid", nil
}

// Charges invoiceId's invoice, open after a failure, to the account's card again, as Stripe's retry does: whether it is
// paid.
func (self *FakeStripePaygo) Retry(invoiceId string) (bool, error) {
	self.stripe.stateLock.Lock()
	defer self.stripe.stateLock.Unlock()
	invoice, err := self.invoiceInWithLock(invoiceId, "open")
	if err != nil {
		return false, err
	}
	self.chargeWithLock(invoice)
	return invoice.status == "paid", nil
}

// Ends invoiceId's invoice, open after its last retry failed, as uncollectible: the final failure.
func (self *FakeStripePaygo) Uncollectible(invoiceId string) error {
	return self.endInvoice(invoiceId, "uncollectible", "invoice.marked_uncollectible")
}

// Charges invoiceId's invoice, written off as uncollectible, to the account's card after all, as its payer may from
// Stripe's own page: whether it is paid.
func (self *FakeStripePaygo) PayWrittenOff(invoiceId string) (bool, error) {
	self.stripe.stateLock.Lock()
	defer self.stripe.stateLock.Unlock()
	invoice, err := self.invoiceInWithLock(invoiceId, "uncollectible")
	if err != nil {
		return false, err
	}
	self.chargeWithLock(invoice)
	return invoice.status == "paid", nil
}

// Voids invoiceId's open invoice, as support does.
func (self *FakeStripePaygo) Void(invoiceId string) error {
	return self.endInvoice(invoiceId, "void", "invoice.voided")
}

func (self *FakeStripePaygo) endInvoice(invoiceId string, status string, eventType string) error {
	self.stripe.stateLock.Lock()
	defer self.stripe.stateLock.Unlock()
	invoice, err := self.invoiceInWithLock(invoiceId, "open")
	if err != nil {
		return err
	}
	invoice.status = status
	self.stripe.emitWithLock(eventType, invoice.renderWithLock(nil))
	return nil
}

// Ends its subscription now, customer.subscription.deleted queued.
func (self *FakeStripePaygo) Cancel() error {
	self.stripe.stateLock.Lock()
	defer self.stripe.stateLock.Unlock()
	if self.sub == "" || self.status == "canceled" {
		return fmt.Errorf("%w: no live subscription", ErrFakeStoreState)
	}
	self.status = "canceled"
	self.stripe.emitWithLock("customer.subscription.deleted", self.renderSubscriptionWithLock())
	return nil
}

// The account's invoice, refused in any status but the one given.
func (self *FakeStripePaygo) invoiceInWithLock(invoiceId string, status string) (*fakeStripePaygoInvoice, error) {
	for _, invoice := range self.invoices {
		if invoice.id == invoiceId {
			if invoice.status != status {
				return nil, fmt.Errorf("%w: the invoice is %s", ErrFakeStoreState, invoice.status)
			}
			return invoice, nil
		}
	}
	return nil, ErrFakeStoreUnknown
}

// ----- invoices -----

// A new invoice of the usage no invoice has yet, reported before end. Usage reported at end or later waits for the next.
func (self *FakeStripePaygo) invoiceWithLock(reason string, start time.Time, end time.Time) *fakeStripePaygoInvoice {
	invoice := &fakeStripePaygoInvoice{account: self, id: self.stripe.newIdWithLock("in"), created: self.stripe.clock.Now(), reason: reason, status: "open",
		usageStart: start, usageEnd: end, metadata: fakeStripeMetadataCopy(self.metadata)}
	for _, event := range self.usage[self.invoicedCount:] {
		if !event.time.Before(end) {
			break
		}
		invoice.blocks += 1
	}
	self.invoicedCount += int(invoice.blocks)
	self.invoices = append(self.invoices, invoice)
	return invoice
}

// The end of an invoice of every block reported: the second after the newest, since Stripe's times are whole seconds and
// an end is past what it bills; a block may name a time after this clock's.
func (self *FakeStripePaygo) usageEndWithLock() time.Time {
	end := self.stripe.clock.Now()
	for _, reported := range self.usage {
		if end.Before(reported.time) {
			end = reported.time
		}
	}
	return end.Truncate(time.Second).Add(time.Second)
}

// Charges a new invoice at once, or leaves it a draft after KeepDrafts.
func (self *FakeStripePaygo) billWithLock(invoice *fakeStripePaygoInvoice) {
	if self.keepDrafts {
		invoice.status = "draft"
		return
	}
	self.chargeWithLock(invoice)
}

func (self *fakeStripePaygoInvoice) settings() *FakeStripePaygoSettings {
	return self.account.stripe.stripe.Paygo
}

func (self *fakeStripePaygoInvoice) blocksAmount() int64 {
	return self.blocks * self.settings().BlockUnitAmount
}

// The base and the seats past the included ones, 0 on an invoice with no seats.
func (self *fakeStripePaygoInvoice) teamAmounts() (base int64, seats int64) {
	if self.seats == 0 {
		return 0, 0
	}
	settings := self.settings()
	return settings.TeamBaseUnitAmount, settings.furtherSeats(self.seats) * settings.TeamSeatUnitAmount
}

// Of a Team's seats, those bought past the base's, which are the licensed quantity its subscription holds.
func (self *FakeStripePaygoSettings) furtherSeats(seats int64) int64 {
	return max(0, seats-self.TeamIncludedSeats)
}

func (self *fakeStripePaygoInvoice) amount() int64 {
	base, seats := self.teamAmounts()
	return base + seats + self.blocksAmount()
}

// Charges invoice to the account's card: paid, or open with the failure's event and the subscription past due; an
// invoice of nothing is paid with no charge.
func (self *FakeStripePaygo) chargeWithLock(invoice *fakeStripePaygoInvoice) {
	invoice.applyBalanceWithLock()
	invoice.attemptCount += 1
	paid := true
	if 0 < invoice.due() {
		intent := &fakeStripePaymentIntent{id: self.stripe.newIdWithLock("pi"), created: self.stripe.clock.Now().Unix(), amount: invoice.due(),
			currency: "usd", captureMethod: "automatic", status: "requires_payment_method", customer: self.customer, offSession: true,
			metadata: map[string]string{}}
		self.stripe.paymentIntents = append(self.stripe.paymentIntents, intent)
		invoice.paymentIntent = intent.id
		paid = self.stripe.confirmWithLock(intent, self.stripe.paymentMethodWithLock(self.method), true) == nil
	}
	status := self.status
	if paid {
		invoice.status = "paid"
		self.stripe.emitWithLock("invoice.paid", invoice.renderWithLock(nil))
		if !slices.ContainsFunc(self.invoices, func(other *fakeStripePaygoInvoice) bool { return other.status == "open" }) && self.status == "past_due" {
			self.status = "active"
		}
	} else {
		self.stripe.emitWithLock("invoice.payment_failed", invoice.renderWithLock(nil))
		if self.status == "active" {
			self.status = "past_due"
		}
	}
	if self.status != status {
		self.stripe.emitWithLock("customer.subscription.updated", self.renderSubscriptionWithLock())
	}
}

// Renders the invoice, its customer and subscription in full where form expands them.
func (self *fakeStripePaygoInvoice) renderWithLock(form url.Values) map[string]any {
	account, settings := self.account, self.settings()
	line := func(suffix string, item string, price string, quantity int64, amount int64, start time.Time, end time.Time) map[string]any {
		return map[string]any{"id": "il_" + self.id[len("in_"):] + "_" + suffix, "object": "line_item", "currency": "usd", "quantity": quantity, "amount": amount,
			"period":  map[string]int64{"start": start.Unix(), "end": end.Unix()},
			"pricing": map[string]any{"type": "price_details", "price_details": map[string]any{"price": price}},
			"parent": map[string]any{"type": "subscription_item_details", "subscription_item_details": map[string]any{
				"subscription": account.sub, "subscription_item": item, "proration": false}}}
	}
	lines := []any{}
	if 0 < self.seats {
		base, seats := self.teamAmounts()
		// the base and the seats bought past it are paid ahead, the blocks for the period past
		lines = append(lines, line("base", fakeStripeTeamBaseItem, settings.TeamBasePriceId, 1, base, self.usageEnd, self.nextEnd))
		if further := settings.furtherSeats(self.seats); 0 < further {
			lines = append(lines, line("seats", fakeStripeTeamSeatItem, settings.TeamSeatPriceId, further, seats, self.usageEnd, self.nextEnd))
		}
	}
	if account.item != "" {
		lines = append(lines, line("blocks", account.item, account.price, self.blocks, self.blocksAmount(), self.usageStart, self.usageEnd))
	}
	paid := int64(0)
	if self.status == "paid" {
		paid = self.due()
	}
	rendered := map[string]any{"id": self.id, "object": "invoice", "created": self.created.Unix(), "customer": account.customer, "currency": "usd",
		"status": self.status, "billing_reason": self.reason, "subtotal": self.amount(), "total": self.amount(), "amount_due": self.due(),
		"amount_paid": paid, "attempt_count": self.attemptCount, "livemode": false,
		"lines": fakeStripeList(lines, "/v1/invoices/"+self.id+"/lines"),
		"parent": map[string]any{"type": "subscription_details", "subscription_details": map[string]any{
			"metadata": self.metadata, "subscription": account.sub}}}
	if fakeStripeExpands(form, "customer") {
		rendered["customer"] = map[string]any{"id": account.customer, "object": "customer"}
	}
	if fakeStripeExpands(form, "subscription") {
		rendered["subscription"] = account.renderSubscriptionWithLock()
	}
	return rendered
}

// Renders the subscription: a Team's base and seats, and the compute item with its threshold in blocks.
func (self *FakeStripePaygo) renderSubscriptionWithLock() map[string]any {
	settings := self.stripe.stripe.Paygo
	items := []any{}
	if self.seats > 0 {
		item := func(itemId string, priceId string, quantity int64) map[string]any {
			return map[string]any{"id": itemId, "object": "subscription_item", "price": map[string]string{"id": priceId}, "quantity": quantity,
				"current_period_start": self.periodStart.Unix(), "current_period_end": self.periodStart.AddDate(0, 1, 0).Unix()}
		}
		items = append(items, item(fakeStripeTeamBaseItem, settings.TeamBasePriceId, 1))
		// the first seat bought past the base adds the item
		if further := settings.furtherSeats(self.seats); 0 < further {
			items = append(items, item(fakeStripeTeamSeatItem, settings.TeamSeatPriceId, further))
		}
	}
	if self.item != "" {
		items = append(items, map[string]any{"id": self.item, "object": "subscription_item", "price": map[string]string{"id": self.price},
			"billing_thresholds": map[string]any{"usage_gte": self.threshold}})
	}
	return map[string]any{"id": self.sub, "object": "subscription", "created": self.created.Unix(), "customer": self.customer, "status": self.status, "metadata": self.metadata,
		"billing_cycle_anchor": self.anchor.Unix(), "default_payment_method": self.method, "livemode": false,
		"items": fakeStripeList(items, "/v1/subscription_items")}
}

// ----- the requests -----

// Answers a metered account's requests, or status 0 for one that is not theirs, which keeps the store's other behavior
// and its answer to what it does not build.
func (self *FakeStripe) servePaygo(request *http.Request, form url.Values) (int, any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.paygos) == 0 && self.paygoCard == nil {
		return 0, nil
	}
	settings := self.stripe.Paygo
	switch request.Pattern {
	case "POST /v1/checkout/sessions":
		if form.Get("mode") != "setup" {
			return 0, nil
		}
		return self.servePaygoSetupWithLock(form)
	case "GET /v1/setup_intents/{id}":
		for _, account := range self.paygos {
			if id := request.PathValue("id"); slices.Contains(account.setups, id) {
				return http.StatusOK, map[string]any{"id": id, "customer": account.customer, "status": "succeeded", "payment_method": account.method}
			}
		}
		return fakeStripeMissing("setup_intent", request.PathValue("id"))
	case "GET /v1/prices/{id}":
		if id := request.PathValue("id"); id == settings.PriceId || id == settings.TeamPriceId {
			return http.StatusOK, map[string]any{"id": id, "active": true, "billing_scheme": "per_unit", "unit_amount": settings.BlockUnitAmount, "currency": "usd",
				"recurring": map[string]any{"interval": "month", "interval_count": 1, "usage_type": "metered", "meter": settings.MeterId}}
		}
	case "GET /v1/subscriptions":
		account := self.paygoOfWithLock(form.Get("customer"))
		if account == nil {
			return fakeStripeInvalid("wrong customer")
		}
		standing := []any{}
		for _, one := range account.subscriptionsWithLock() {
			if one.status != "canceled" {
				standing = append(standing, one.renderSubscriptionWithLock())
			}
		}
		return http.StatusOK, fakeStripeList(standing, "/v1/subscriptions")
	case "GET /v1/subscriptions/{id}":
		if account := self.paygoSubscriptionWithLock(request.PathValue("id")); account != nil {
			return http.StatusOK, account.renderSubscriptionWithLock()
		}
	case "DELETE /v1/subscriptions/{id}":
		if account := self.paygoSubscriptionWithLock(request.PathValue("id")); account != nil {
			if account.status == "canceled" {
				return fakeStripeInvalid("The subscription is canceled already.")
			}
			if owner := self.paygoOfWithLock(account.customer); 0 < owner.cancelFailures {
				owner.cancelFailures -= 1
				return http.StatusBadRequest, &fakeStripeErrorAnswer{body: fakeStripeErrorBody("api_error", "", "", "Try again.", nil)}
			}
			if form.Get("invoice_now") == "true" && account.invoicing && account.invoicedCount < len(account.usage) {
				// the usage no invoice has yet, billed as the subscription ends
				account.billWithLock(account.invoiceWithLock(fakeStripeBillingReasonCycle, account.periodStart, account.usageEndWithLock()))
			}
			account.status = "canceled"
			rendered := account.renderSubscriptionWithLock()
			self.emitWithLock("customer.subscription.deleted", rendered)
			return http.StatusOK, rendered
		}
	case "POST /v1/subscriptions":
		account := self.paygoOfWithLock(form.Get("customer"))
		if account == nil || account.invoicing && account.sub != "" && account.status != "canceled" {
			return fakeStripeInvalid("no metered setup for this customer")
		}
		if form.Get("default_payment_method") != account.method {
			return fakeStripeInvalid("wrong customer")
		}
		return account.setItemWithLock(request, form, true)
	case "POST /v1/subscriptions/{id}":
		if account := self.paygoSubscriptionWithLock(request.PathValue("id")); account != nil {
			if account.isPastWithLock() || form.Get("items[0][id]") != account.item || account.team && form.Has("default_payment_method") {
				return fakeStripeInvalid("existing subscription changed")
			}
			return account.setItemWithLock(request, form, false)
		}
	case "POST /v1/billing/meter_events":
		return self.servePaygoUsageWithLock(request, form)
	}
	return 0, nil
}

// The account whose subscription it is, or the account as it was with one it had before.
func (self *FakeStripe) paygoSubscriptionWithLock(subscriptionId string) *FakeStripePaygo {
	for _, account := range slices.Backward(self.paygos) {
		for _, one := range account.subscriptionsWithLock() {
			if one.sub == subscriptionId {
				return one
			}
		}
	}
	return nil
}

// The current subscription and those made before it.
func (self *FakeStripePaygo) subscriptionsWithLock() []*FakeStripePaygo {
	if self.sub == "" {
		return self.others
	}
	return append([]*FakeStripePaygo{self}, self.others...)
}

// Whether this is an account as it was with a subscription before its current one.
func (self *FakeStripePaygo) isPastWithLock() bool {
	return !slices.Contains(self.stripe.paygos, self)
}

// A setup session: the customer and a card alone, never a line.
func (self *FakeStripe) servePaygoSetupWithLock(form url.Values) (int, any) {
	account := self.paygoOfWithLock(form.Get("customer"))
	if account == nil && self.paygoCard != nil && slices.ContainsFunc(self.customers, func(stored *fakeStripeCustomer) bool { return stored.id == form.Get("customer") }) {
		account = self.openPaygoWithLock(&FakeStripePaygoArgs{CustomerId: form.Get("customer"), Card: self.paygoCard}, true)
	}
	if account == nil || form.Get("payment_method_types[0]") != "card" || form.Has("line_items[0][price]") {
		return fakeStripeInvalid("not setup-only")
	}
	account.setup = self.newIdWithLock("seti")
	account.setups = append(account.setups, account.setup)
	account.session = self.newIdWithLock("cs")
	account.setupMetadata = fakeStripeMetadata(form, "metadata")
	return http.StatusOK, map[string]any{"id": account.session, "url": self.stripe.CheckoutUrlBase + account.session}
}

// Makes the subscription, or sets its one compute item: the price, and a threshold in blocks. With another, a new one is
// made beside one that stands.
func (self *FakeStripePaygo) setItemWithLock(request *http.Request, form url.Values, another bool) (int, any) {
	if request.Header.Get("Idempotency-Key") == "" || form.Has("items[1][id]") || form.Has("items[1][price]") {
		return fakeStripeInvalid("meter must be a single idempotent item")
	}
	threshold, ok := fakeStripeInt(form, "items[0][billing_thresholds][usage_gte]")
	if !ok || threshold < 1 {
		return fakeStripeInvalid("no threshold")
	}
	now := self.stripe.clock.Now()
	if another || self.sub == "" || self.status == "canceled" {
		if self.sub != "" {
			before := *self
			before.others = nil
			self.others = append([]*FakeStripePaygo{&before}, self.others...)
		}
		self.created = now
		self.sub, self.status = self.stripe.newIdWithLock("sub"), "active"
		self.item = ""
		self.metadata = fakeStripeMetadata(form, "metadata")
		self.anchor, self.periodStart = now, now
	}
	if self.item == "" {
		self.item = self.stripe.newIdWithLock("si")
	}
	if method := form.Get("default_payment_method"); method != "" {
		self.method = method
	}
	self.price, self.threshold = form.Get("items[0][price]"), threshold
	return http.StatusOK, self.renderSubscriptionWithLock()
}

// One block of usage: counted once an identifier, and invoiced at once where it reaches the threshold.
func (self *FakeStripe) servePaygoUsageWithLock(request *http.Request, form url.Values) (int, any) {
	reference, eventName := form.Get("identifier"), self.stripe.Paygo.EventName
	account := self.paygoOfWithLock(form.Get("payload[stripe_customer_id]"))
	at, ok := fakeStripeInt(form, "timestamp")
	if reference == "" || reference != request.Header.Get("Idempotency-Key") || account == nil || form.Get("payload[value]") != "1" ||
		form.Get("event_name") != eventName || !ok {
		return fakeStripeInvalid("meter event mismatch")
	}
	if !slices.ContainsFunc(account.usage, func(event *fakeStripeMeterEvent) bool { return event.reference == reference }) {
		event := &fakeStripeMeterEvent{reference: reference, time: self.clock.Now()}
		if at != 0 {
			event.time = time.Unix(at, 0).UTC()
		}
		account.usage = append(account.usage, event)
		if account.invoicing && 0 < account.threshold && account.threshold <= int64(len(account.usage)-account.invoicedCount) {
			account.billWithLock(account.invoiceWithLock(fakeStripeBillingReasonThreshold, account.periodStart, account.usageEndWithLock()))
		}
	}
	return http.StatusOK, map[string]any{"identifier": reference, "event_name": eventName}
}

// Keep unsupported paths distinguishable from missing subscriptions.
func (self *FakeStripe) servePaygoOnly(writer http.ResponseWriter, request *http.Request, form url.Values) (int, any) {
	return http.StatusNotImplemented, &fakeStripeNotBuiltAnswer{}
}

// ----- the older calls, over the last account OpenPaygo opened -----

// Enable a new personal subscription, or an existing Team with seats. The account bills nothing by itself: InvoicePaygo
// names each invoice.
func (self *FakeStripe) OpenPaygo(customerId string, teamNetworkId string, seats int64) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.paygo = self.openPaygoWithLock(&FakeStripePaygoArgs{CustomerId: customerId, TeamNetworkId: teamNetworkId, Seats: seats}, false)
	return self.paygo.sub
}

// Subscription, seats, meter threshold and number of unique reported units.
func (self *FakeStripe) PaygoUsage() (string, int64, int64, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	account := self.paygo
	return account.sub, account.seats, account.threshold, len(account.usage)
}

// The payer ends the subscription on Stripe's own page. The next setup may start another one.
func (self *FakeStripe) EndPaygo() error {
	account := func() *FakeStripePaygo {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.paygo
	}()
	if account == nil {
		return errors.New("no metered subscription")
	}
	return account.Cancel()
}

// Calls subscribed once, when Stripe has made the next subscription and before it answers.
func (self *FakeStripe) OnPaygoSubscribed(subscribed func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.paygo.subscribed = subscribed
}

func (self *FakeStripe) paygoSubscribed() {
	self.stateLock.Lock()
	var subscribed func()
	if self.paygo != nil {
		subscribed, self.paygo.subscribed = self.paygo.subscribed, nil
	}
	self.stateLock.Unlock()
	if subscribed != nil {
		subscribed()
	}
}

// Stripe refuses the next count cancels of a metered subscription.
func (self *FakeStripe) FailPaygoCancels(count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.paygo.cancelFailures = count
}

// Stripe forgets every idempotency key, as it does after a day.
func (self *FakeStripe) ForgetIdempotencyKeys() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.keyIdempotents = map[string]*fakeStripeIdempotent{}
}

// The metered subscriptions that Stripe bills: each counts every unit reported for the customer.
func (self *FakeStripe) PaygoBilled() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ids := []string{}
	for _, one := range self.paygo.subscriptionsWithLock() {
		if one.status != "canceled" {
			ids = append(ids, one.sub)
		}
	}
	return ids
}

// Whether Stripe names no fingerprint of the current payer's card.
func (self *FakeStripe) LosePaygoFingerprint(lost bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, method := range self.paymentMethods {
		if method.id == self.paygo.method {
			method.fingerprint = ""
			if !lost {
				method.fingerprint = self.fingerprint(method.card)
			}
		}
	}
}

// The current setup's session, "" for none: the last part of its page's address.
func (self *FakeStripe) PaygoSession() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.paygo == nil {
		return ""
	}
	return self.paygo.session
}

// Complete the current setup through the same signed notification queue.
func (self *FakeStripe) CompletePaygo() error {
	account := func() *FakeStripePaygo {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.paygo
	}()
	if account == nil {
		return errors.New("no setup session")
	}
	return account.CompleteSetup()
}

// A monthly or threshold invoice. Reusing the invoice id redelivers the
// same usage interval and quantity, even after another block is sent.
func (self *FakeStripe) InvoicePaygo(invoiceId string, kind string, blocks int64) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	account := self.paygo
	if account == nil || account.item == "" || blocks <= 0 || int64(len(account.usage)) < blocks {
		return errors.New("no such metered usage")
	}
	if account.named == nil || account.named["id"] != invoiceId {
		line := map[string]any{"id": "il_meter", "quantity": blocks, "amount": blocks * self.stripe.Paygo.BlockUnitAmount,
			"period":  map[string]int64{"start": account.anchor.Unix(), "end": self.clock.Now().Unix()},
			"pricing": map[string]any{"price_details": map[string]any{"price": account.price}},
			"parent":  map[string]any{"subscription_item_details": map[string]any{"subscription": account.sub, "subscription_item": account.item}}}
		lines := []any{line}
		if account.seats > 0 {
			lines = append(lines, map[string]any{"quantity": account.seats, "parent": map[string]any{"subscription_item_details": map[string]any{"subscription": account.sub, "subscription_item": fakeStripeTeamSeatItem}}})
		}
		account.named = map[string]any{"id": invoiceId, "object": "invoice", "customer": account.customer, "currency": "usd",
			"parent": map[string]any{"subscription_details": map[string]any{"metadata": account.metadata, "subscription": account.sub}},
			"lines":  fakeStripeList(lines, "/v1/invoices/"+invoiceId+"/lines")}
	}
	account.named["amount_paid"] = int64(0)
	if kind == "invoice.paid" {
		account.named["amount_paid"] = blocks * self.stripe.Paygo.BlockUnitAmount
	}
	self.emitWithLock(kind, account.named)
	return nil
}
