// The opt-in metered Stripe fixture for §48.9 and §48.10. It takes setup
// Checkout, attaches a single metered item, and adds unique block events.
// A test advances the clock and chooses each invoice's outcome.
package computetest

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// One synthetic billing account and its current invoice.
type fakeStripePaygo struct {
	customer      string
	sub           string
	item          string
	price         string
	method        string
	setup         string
	setups        []string
	session       string
	setupMetadata map[string]string
	metadata      map[string]string
	anchor        int64
	seats         int64
	threshold     int64
	usage         map[string]bool
	ended         bool
	invoice       map[string]any
	created       int64
	// those made before the current one, as they were then
	others []*fakeStripePaygo
	// called once, when the next subscription is made and before Stripe answers
	subscribed func()
	// how many cancels fail before one works
	cancelFailures int
}

// Enable a new personal subscription, or an existing Team with seats.
func (self *FakeStripe) OpenPaygo(customerId string, teamNetworkId string, seats int64) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	meter := &fakeStripePaygo{customer: customerId, anchor: self.clock.Now().Unix(), usage: map[string]bool{}, seats: seats}
	card := &FakeStripeCard{Label: "meter payer", Behavior: FakeStripeCardSucceeds}
	meter.method = self.newIdWithLock("pm")
	self.paymentMethods = append(self.paymentMethods, &fakeStripePaymentMethod{id: meter.method, customer: customerId, card: card,
		created: meter.anchor, fingerprint: self.fingerprint(card), last4: self.last4(card)})
	if teamNetworkId != "" {
		meter.sub = self.newIdWithLock("sub")
		meter.metadata = map[string]string{"team": "1", "network_id": teamNetworkId}
	}
	self.paygo = meter
	return meter.sub
}

// Subscription, seats, meter threshold and number of unique reported units.
func (self *FakeStripe) PaygoUsage() (string, int64, int64, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	m := self.paygo
	return m.sub, m.seats, m.threshold, len(m.usage)
}

// The payer ends the subscription on Stripe's own page. The next setup may start another one.
func (self *FakeStripe) EndPaygo() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	m := self.paygo
	if m == nil || m.sub == "" {
		return errors.New("no metered subscription")
	}
	m.ended = true
	self.emitWithLock("customer.subscription.deleted", m.subscription())
	return nil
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
	for _, one := range self.paygo.subscriptions() {
		if !one.ended {
			ids = append(ids, one.sub)
		}
	}
	return ids
}

// The current subscription and those made before it.
func (self *fakeStripePaygo) subscriptions() []*fakeStripePaygo {
	if self.sub == "" {
		return self.others
	}
	return append([]*fakeStripePaygo{self}, self.others...)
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
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	m := self.paygo
	if m == nil || m.session == "" {
		return errors.New("no setup session")
	}
	self.emitWithLock("checkout.session.completed", map[string]any{"id": m.session, "object": "checkout.session",
		"mode": "setup", "status": "complete", "customer": m.customer, "metadata": m.setupMetadata, "setup_intent": m.setup})
	return nil
}

// A monthly or threshold invoice. Reusing the invoice id redelivers the
// same usage interval and quantity, even after another block is sent.
func (self *FakeStripe) InvoicePaygo(invoiceId string, kind string, blocks int64) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	m := self.paygo
	if m == nil || m.item == "" || blocks <= 0 || int64(len(m.usage)) < blocks {
		return errors.New("no such metered usage")
	}
	if m.invoice == nil || m.invoice["id"] != invoiceId {
		line := map[string]any{"id": "il_meter", "quantity": blocks, "amount": blocks * 500,
			"period":  map[string]int64{"start": m.anchor, "end": self.clock.Now().Unix()},
			"pricing": map[string]any{"price_details": map[string]any{"price": m.price}},
			"parent":  map[string]any{"subscription_item_details": map[string]any{"subscription": m.sub, "subscription_item": m.item}}}
		lines := []any{line}
		if m.seats > 0 {
			lines = append(lines, map[string]any{"quantity": m.seats, "parent": map[string]any{"subscription_item_details": map[string]any{"subscription": m.sub, "subscription_item": "si_seats"}}})
		}
		m.invoice = map[string]any{"id": invoiceId, "object": "invoice", "customer": m.customer, "currency": "usd",
			"parent": map[string]any{"subscription_details": map[string]any{"metadata": m.metadata, "subscription": m.sub}},
			"lines":  fakeStripeList(lines, "/v1/invoices/"+invoiceId+"/lines")}
	}
	m.invoice["amount_paid"] = int64(0)
	if kind == "invoice.paid" {
		m.invoice["amount_paid"] = blocks * 500
	}
	self.emitWithLock(kind, m.invoice)
	return nil
}

// Render both items after a Team update. A threshold is in blocks.
func (self *fakeStripePaygo) subscription() map[string]any {
	items := []any{}
	if self.seats > 0 {
		items = append(items, map[string]any{"id": "si_seats", "price": map[string]string{"id": "price_seats"}, "quantity": self.seats})
	}
	if self.item != "" {
		items = append(items, map[string]any{"id": self.item, "price": map[string]string{"id": self.price}, "billing_thresholds": map[string]any{"usage_gte": self.threshold}})
	}
	status := "active"
	if self.ended {
		status = "canceled"
	}
	return map[string]any{"id": self.sub, "object": "subscription", "created": self.created, "customer": self.customer, "status": status, "metadata": self.metadata,
		"billing_cycle_anchor": self.anchor, "default_payment_method": self.method, "items": fakeStripeList(items, "/v1/subscription_items")}
}

// Dispatch only the explicitly enabled meter's requests. Everything else
// keeps the ordinary store's behavior and unsupported-operation signal.
func (self *FakeStripe) servePaygo(request *http.Request, form url.Values) (int, any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	m := self.paygo
	if m == nil {
		return 0, nil
	}
	switch request.Method + " " + request.URL.Path {
	case "POST /v1/checkout/sessions":
		if form.Get("mode") != "setup" {
			return 0, nil
		}
		if form.Get("customer") != m.customer || form.Get("payment_method_types[0]") != "card" || form.Has("line_items[0][price]") {
			return fakeStripeInvalid("not setup-only")
		}
		m.setup = self.newIdWithLock("seti")
		m.setups = append(m.setups, m.setup)
		m.session = self.newIdWithLock("cs")
		m.setupMetadata = fakeStripeMetadata(form, "metadata")
		return http.StatusOK, map[string]any{"id": m.session, "url": self.stripe.CheckoutUrlBase + m.session}
	case "GET /v1/prices/price_test_compute_block", "GET /v1/prices/price_test_team_compute_block":
		return http.StatusOK, map[string]any{"id": request.PathValue("id"), "active": true, "billing_scheme": "per_unit", "unit_amount": 500, "currency": "usd",
			"recurring": map[string]any{"interval": "month", "interval_count": 1, "usage_type": "metered", "meter": "mtr_test_compute_blocks"}}
	case "GET /v1/subscriptions":
		if form.Get("customer") != m.customer {
			return fakeStripeInvalid("wrong customer")
		}
		standing := []any{}
		for _, one := range m.subscriptions() {
			if !one.ended {
				standing = append(standing, one.subscription())
			}
		}
		return http.StatusOK, fakeStripeList(standing, "/v1/subscriptions")
	case "POST /v1/subscriptions", "POST /v1/subscriptions/" + m.sub:
		if request.Header.Get("Idempotency-Key") == "" || form.Has("items[1][id]") {
			return fakeStripeInvalid("meter must be a single idempotent item")
		}
		if request.PathValue("id") == "" {
			if form.Get("customer") != m.customer || form.Get("default_payment_method") != m.method {
				return fakeStripeInvalid("wrong customer")
			}
			if m.sub != "" {
				before := *m
				before.others = nil
				m.others = append([]*fakeStripePaygo{&before}, m.others...)
			}
			m.sub, m.item, m.ended, m.created = self.newIdWithLock("sub"), "", false, self.clock.Now().Unix()
			m.metadata = fakeStripeMetadata(form, "metadata")
		} else if request.PathValue("id") != m.sub || form.Get("items[0][id]") != m.item || m.seats > 0 && form.Has("default_payment_method") {
			return fakeStripeInvalid("existing subscription changed")
		}
		if m.item == "" {
			m.item = self.newIdWithLock("si")
		}
		m.price = form.Get("items[0][price]")
		m.threshold, _ = fakeStripeInt(form, "items[0][billing_thresholds][usage_gte]")
		if m.threshold < 1 {
			return fakeStripeInvalid("no threshold")
		}
		return http.StatusOK, m.subscription()
	case "POST /v1/billing/meter_events":
		ref := form.Get("identifier")
		if ref == "" || ref != request.Header.Get("Idempotency-Key") || form.Get("payload[stripe_customer_id]") != m.customer ||
			form.Get("payload[value]") != "1" || form.Get("event_name") != "compute_blocks" {
			return fakeStripeInvalid("meter event mismatch")
		}
		m.usage[ref] = true
		return http.StatusOK, map[string]any{"identifier": ref, "event_name": "compute_blocks"}
	}
	if setup, ok := strings.CutPrefix(request.URL.Path, "/v1/setup_intents/"); ok && slices.Contains(m.setups, setup) {
		return http.StatusOK, map[string]any{"id": setup, "customer": m.customer, "status": "succeeded", "payment_method": m.method}
	}
	for _, one := range m.subscriptions() {
		if request.URL.Path != "/v1/subscriptions/"+one.sub {
			continue
		}
		switch request.Method {
		case http.MethodGet:
			return http.StatusOK, one.subscription()
		case http.MethodDelete:
			if 0 < m.cancelFailures {
				m.cancelFailures -= 1
				return http.StatusBadRequest, &fakeStripeErrorAnswer{body: fakeStripeErrorBody("api_error", "", "", "Try again.", nil)}
			}
			one.ended = true
			self.emitWithLock("customer.subscription.deleted", one.subscription())
			return http.StatusOK, one.subscription()
		}
	}
	return 0, nil
}

// Keep unsupported paths distinguishable from missing subscriptions.
func (self *FakeStripe) servePaygoOnly(writer http.ResponseWriter, request *http.Request, form url.Values) (int, any) {
	return http.StatusNotImplemented, &fakeStripeNotBuiltAnswer{}
}
