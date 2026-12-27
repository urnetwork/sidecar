// The opt-in metered Stripe fixture for §48.9 and §48.10. It takes setup
// Checkout, attaches a single metered item, and adds unique block events.
// A test advances the clock and chooses each invoice's outcome.
package computetest

import (
	"errors"
	"net/http"
	"net/url"
)

// One synthetic billing account and its current invoice.
type fakeStripePaygo struct {
	customer      string
	sub           string
	item          string
	price         string
	method        string
	setup         string
	session       string
	setupMetadata map[string]string
	metadata      map[string]string
	anchor        int64
	seats         int64
	threshold     int64
	usage         map[string]bool
	ended         bool
	invoice       map[string]any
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
	return map[string]any{"id": self.sub, "customer": self.customer, "status": status, "metadata": self.metadata,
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
		m.session = self.newIdWithLock("cs")
		m.setupMetadata = fakeStripeMetadata(form, "metadata")
		return http.StatusOK, map[string]any{"id": m.session, "url": "https://checkout.example/" + m.session}
	case "GET /v1/setup_intents/" + m.setup:
		return http.StatusOK, map[string]any{"id": m.setup, "customer": m.customer, "status": "succeeded", "payment_method": m.method}
	case "GET /v1/prices/price_test_compute_block", "GET /v1/prices/price_test_team_compute_block":
		return http.StatusOK, map[string]any{"id": request.PathValue("id"), "active": true, "billing_scheme": "per_unit", "unit_amount": 500, "currency": "usd",
			"recurring": map[string]any{"interval": "month", "interval_count": 1, "usage_type": "metered", "meter": "mtr_test_compute_blocks"}}
	case "GET /v1/subscriptions/" + m.sub:
		return http.StatusOK, m.subscription()
	case "POST /v1/subscriptions", "POST /v1/subscriptions/" + m.sub:
		if request.Header.Get("Idempotency-Key") == "" || form.Has("items[1][id]") {
			return fakeStripeInvalid("meter must be a single idempotent item")
		}
		if m.sub == "" || m.ended && request.PathValue("id") == "" {
			if form.Get("customer") != m.customer || form.Get("default_payment_method") != m.method {
				return fakeStripeInvalid("wrong customer")
			}
			m.sub, m.item, m.ended = self.newIdWithLock("sub"), "", false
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
	return 0, nil
}

// Keep unsupported paths distinguishable from missing subscriptions.
func (self *FakeStripe) servePaygoOnly(writer http.ResponseWriter, request *http.Request, form url.Values) (int, any) {
	return http.StatusNotImplemented, &fakeStripeNotBuiltAnswer{}
}
