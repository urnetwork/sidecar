package handler

import "testing"

// The request is only an enum. Its sender cannot name a recipient or
// attach work, and the server never selects among conflicting actions.
func TestComputePlanRequestAction(t *testing.T) {
	for _, action := range []string{"model", "enclave", "search", "storage"} {
		actual, ok := computeRequestAction([]byte(`{"action":"` + action + `"}`))
		if !ok || actual != action {
			t.Fatalf("action %q: got %q, %t", action, actual, ok)
		}
	}
	for _, body := range []string{
		`{}`, `{"action":"unknown"}`, `{"action":"model","member":"other"}`,
		`{"action":"model","acti\u006fn":"search"}`, `{"action":"storage"} {}`,
		`{"action":{"work":"example"}}`, `{"Action":"model"}`,
	} {
		if _, ok := computeRequestAction([]byte(body)); ok {
			t.Fatalf("accepted request %s", body)
		}
	}
}

// An invoice accepts the rail's asset and step count without a destination.
func TestComputeInvoiceStepCount(t *testing.T) {
	for _, body := range []string{`{"quantity":1,"asset":"usdc_solana"}`, `{"asset":"btc","quantity":20}`} {
		if _, _, ok := computeInvoiceArgs([]byte(body)); !ok {
			t.Fatalf("refused invoice %s", body)
		}
	}
	for _, body := range []string{
		`{"asset":"btc","quantity":0}`, `{"asset":"btc","quantity":21}`,
		`{"asset":"btc","quantity":3,"quantity":2}`, `{"asset":"btc","quantity":1,"address":"other"}`,
		`{"asset":"btc","quantity":1.5}`, `{"asset":"usd","quantity":1}`,
	} {
		if _, _, ok := computeInvoiceArgs([]byte(body)); ok {
			t.Fatalf("accepted invoice %s", body)
		}
	}
}
