package handler

import "testing"

// An explicit switch carries only limits. The authenticated network and
// payer are added later, from the current session.
func TestComputePaygoSetupFields(t *testing.T) {
	change, ok := computePaygoArgs([]byte(`{"cap_nano_usd":15000000000,"on":true,"threshold_nano_usd":5000000000,"bill_at_nano_usd":50000000000}`))
	if !ok || !change.On || change.CapNanoUsd != 15_000_000_000 || change.ThresholdNanoUsd != 5_000_000_000 || change.BillAtNanoUsd != 50_000_000_000 {
		t.Fatalf("setup limits %+v", change)
	}
	for _, raw := range []string{`{"on":true}`, `{"on":false}`} {
		change, ok := computePaygoArgs([]byte(raw))
		if !ok || change.On != (raw == `{"on":true}`) || change.CapNanoUsd != 0 || change.ThresholdNanoUsd != 0 || change.BillAtNanoUsd != 0 {
			t.Fatalf("default limits %+v", change)
		}
	}
	for _, raw := range []string{
		"", `[]`, `{}`, `{"on":null}`, `{"on":true}{}`, `{"on":true}]`,
		`{"on":true,"on":false}`, `{"On":true}`, `{"on":"true"}`,
		`{"on":false,"cap_nano_usd":1}`, `{"on":true,"cap_nano_usd":null}`,
		`{"on":true,"cap_nano_usd":5,"cap_nano_usd":10}`,
		`{"on":true,"threshold_nano_usd":0}`, `{"on":true,"bill_at_nano_usd":-1}`,
		`{"on":true,"cap_nano_usd":1.5}`, `{"on":true,"member_id":"payer"}`,
		`{"on":true,"network_id":"other"}`, `{"on":true,"stripe_sub":"sub"}`,
	} {
		if _, ok := computePaygoArgs([]byte(raw)); ok {
			t.Errorf("accepted %q", raw)
		}
	}
}
