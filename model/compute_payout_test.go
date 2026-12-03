package model

// The recorded payment (GAMMA-M12-01; QD-1637): compute_payout holds exactly the provider, the method, the dollars, the
// reference, who recorded it and why, its times and the provider's credit, and no user, network or device
// (compute-7); a payment refused before any database is asked where it does not check; and the methods' words, which
// the treasury's commands take. Its reads and writes run on the private stack (server/computet3's
// compute_payout_t3_test.go).

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// compute_payout's columns are the recorded payment's and nothing else: no subject a user, network or device could be
// told apart by, and no rail, address, state, cap or minimum (QD-1637).
func TestComputePaymentRowHoldsNoUser(t *testing.T) {
	var payout *testComputeTable
	for _, table := range testComputeGammaTables(t) {
		if table.name == "compute_payout" {
			payout = table
		}
	}
	if payout == nil {
		t.Fatal("GAMMA's part makes no compute_payout")
	}
	want := []string{
		"payment_id", "provider", "method", "amount_nano_usd", "reference", "recorded_by", "reason", "paid_time", "record_time",
		"credited_time", "credited_nano_usd",
	}
	if !slices.Equal(payout.columns, want) {
		t.Fatalf("compute_payout holds %v", payout.columns)
	}
	for _, column := range payout.columns {
		for _, word := range append(slices.Clone(testComputeGammaSubjectWords), "rail", "asset", "chain", "state", "cap", "minimum") {
			if strings.Contains(column, word) {
				t.Errorf("compute_payout.%s names a %s", column, word)
			}
		}
	}
}

// A payment checks: its id, provider and times, a known method, more than nothing paid, a reference, an operator and a
// reason each words within the bound, recorded uncredited and no earlier than it was paid.
func TestComputePaymentChecksBeforeItIsWritten(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	payment := func() *ComputePayment {
		return &ComputePayment{
			PaymentId: sidecar.NewId(), Provider: 1, Method: ComputePaymentMethodCard, AmountNanoUsd: 500 * ComputeCreditNanoUsd,
			Reference: "receipt-0001", RecordedBy: "operator-a", Reason: "the balance check paged at 4 days",
			PaidTime: now.Add(-time.Hour), RecordTime: now,
		}
	}
	if err := computePaymentCheck(payment(), 1024); err != nil {
		t.Fatal(err)
	}
	credited := now
	creditedNanoUsd := int64(1)
	for label, change := range map[string]func(payment *ComputePayment){
		"no id":                func(payment *ComputePayment) { payment.PaymentId = sidecar.Id{} },
		"no provider":          func(payment *ComputePayment) { payment.Provider = 0 },
		"no paid time":         func(payment *ComputePayment) { payment.PaidTime = time.Time{} },
		"recorded before paid": func(payment *ComputePayment) { payment.RecordTime = payment.PaidTime.Add(-time.Second) },
		"an unknown method":    func(payment *ComputePayment) { payment.Method = 9 },
		"nothing paid":         func(payment *ComputePayment) { payment.AmountNanoUsd = 0 },
		"no reference":         func(payment *ComputePayment) { payment.Reference = "" },
		"no operator":          func(payment *ComputePayment) { payment.RecordedBy = "" },
		"a blank reason":       func(payment *ComputePayment) { payment.Reason = "  " },
		"a reason of lines":    func(payment *ComputePayment) { payment.Reason = "paged\nagain" },
		"a reference too long": func(payment *ComputePayment) { payment.Reference = strings.Repeat("r", 1025) },
		"not UTF-8":            func(payment *ComputePayment) { payment.RecordedBy = "\xff" },
		"recorded credited": func(payment *ComputePayment) {
			payment.CreditedTime = &credited
			payment.CreditedNanoUsd = &creditedNanoUsd
		},
	} {
		recorded := payment()
		change(recorded)
		if err := computePaymentCheck(recorded, 1024); !errors.Is(err, ErrComputePaymentArgs) {
			t.Errorf("%s: %v", label, err)
		}
	}
	// a reason in any script, within the bound, is words
	unicodeReason := payment()
	unicodeReason.Reason = "Überweisung — the balance check paged"
	if err := computePaymentCheck(unicodeReason, 1024); err != nil {
		t.Errorf("a reason in another script: %v", err)
	}
}

// Each method reads back from its word, and no other word names one.
func TestComputePaymentMethodWords(t *testing.T) {
	for word, method := range map[string]ComputePaymentMethod{
		"card": ComputePaymentMethodCard, "tao": ComputePaymentMethodTao, "usdc": ComputePaymentMethodUsdc, "gamma": ComputePaymentMethodGamma,
	} {
		parsed, ok := ParseComputePaymentMethod(word)
		if !ok || parsed != method || method.String() != word || !method.Valid() {
			t.Errorf("%s reads %v, %v", word, parsed, ok)
		}
	}
	for _, word := range []string{"", "alpha", "Card", "manual", "method9"} {
		if _, ok := ParseComputePaymentMethod(word); ok {
			t.Errorf("%q names a method", word)
		}
	}
	if ComputePaymentMethod(0).Valid() || ComputePaymentMethod(5).Valid() {
		t.Error("a method outside the four is valid")
	}
}
