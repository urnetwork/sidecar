// Exercise manual capture of credit purchases in five-dollar increments.
package computetest

import (
	"net/http"
	"net/url"
	"strconv"
	"testing"
)

// FakeStores' Stripe Checkout for credits in §48.7's $5 steps (TIER-5, PAY-1): a session as server's compute_stripe.go
// makes one for $5, $35, $10 and $500 (one line at a dollar a credit, captured by hand, the credits under the metadata
// key a pack's credits had), paid on the hosted page, held, then captured at exactly that many dollars; each session
// lists its one line at that amount.
func TestFakeStripeSellsCreditsInFiveDollarSteps(t *testing.T) {
	stores, _ := newTestStores(t, "stripe")
	stripe := stores.Stripe
	endpoint := newTestStoreEndpoint(t)
	stripe.Events().SetEndpoint(endpoint.server.URL, nil)
	card := &FakeStripeCard{Label: "dana-visa", Behavior: FakeStripeCardSucceeds}
	for _, credits := range []int64{5, 35, 10, 500} {
		cents := strconv.FormatInt(credits*100, 10)
		status, session := testStripeCall(t, stripe, http.MethodPost, "/v1/checkout/sessions", url.Values{
			"mode":                                                {"payment"},
			"automatic_tax[enabled]":                              {"true"},
			"line_items[0][price_data][currency]":                 {"usd"},
			"line_items[0][price_data][product]":                  {"prod_compute"},
			"line_items[0][price_data][unit_amount]":              {cents},
			"line_items[0][price_data][tax_behavior]":             {"exclusive"},
			"line_items[0][quantity]":                             {"1"},
			"payment_method_types[0]":                             {"card"},
			"payment_intent_data[capture_method]":                 {"manual"},
			"payment_intent_data[metadata][urnetwork_compute]":    {"1"},
			"payment_intent_data[metadata][compute_pack_credits]": {strconv.FormatInt(credits, 10)},
			"metadata[urnetwork_compute]":                         {"1"},
			"metadata[compute_pack_credits]":                      {strconv.FormatInt(credits, 10)},
			"success_url":                                         {"https://app.example/compute/done"},
			"cancel_url":                                          {"https://app.example/compute/cancel"},
		}, "")
		if status != http.StatusOK || session["status"] != "open" {
			t.Fatalf("$%d's session: %d %v", credits, status, session)
		}
		sessionId := session["id"].(string)
		_, lines := testStripeCall(t, stripe, http.MethodGet, "/v1/checkout/sessions/"+sessionId+"/line_items", nil, "")
		data := lines["data"].([]any)
		if len(data) != 1 || data[0].(map[string]any)["price"].(map[string]any)["unit_amount"].(float64) != float64(credits*100) {
			t.Fatalf("$%d's line: %v", credits, lines)
		}
		intentId, err := stripe.CompleteCheckout(sessionId, card)
		if err != nil {
			t.Fatal(err)
		}
		_, intent := testStripeCall(t, stripe, http.MethodGet, "/v1/payment_intents/"+intentId, nil, "")
		if intent["status"] != "requires_capture" || intent["amount_capturable"].(float64) != float64(credits*100) ||
			intent["metadata"].(map[string]any)["compute_pack_credits"] != strconv.FormatInt(credits, 10) {
			t.Fatalf("$%d held: %v", credits, intent)
		}
		status, captured := testStripeCall(t, stripe, http.MethodPost, "/v1/payment_intents/"+intentId+"/capture", nil, "capture-"+intentId)
		if status != http.StatusOK || captured["status"] != "succeeded" || captured["amount_received"].(float64) != float64(credits*100) {
			t.Fatalf("$%d captured: %d %v", credits, status, captured)
		}
	}
}
