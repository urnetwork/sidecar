package computetest

// The fake seller bill's tests (INTEGRATION-SECOND-PASS.md §4, CACHE-20's fake): computeservice's cached-price check
// reads it as a seller's monthly export, a month billed at a tenth of input for one model and half for another
// confirming each at its billed price, and an unclosed, failing or never-offered bill confirming nothing; the fake
// answers the bill alone and records each read.

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// Two Chutes TEE models at the network's prices a million, in nano-USD: one listing cached input at a tenth of input,
// the other at a quarter.
func testSellerBillAnswer() *protocol.InferCatalogAnswer {
	return &protocol.InferCatalogAnswer{Version: 7, Models: []*protocol.InferCatalogModel{
		{Provider: "chutes", Model: "glm-5.2", ProviderModelId: "zai-org/GLM-5.2-TEE", Kind: protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE,
			InputNanoUsdPerMillion: 1_500_000_000, CachedInputNanoUsdPerMillion: 150_000_000, OutputNanoUsdPerMillion: 4_740_000_000},
		{Provider: "chutes", Model: "qwen3.5-27b", ProviderModelId: "Qwen/Qwen3.5-27B-TEE", Kind: protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE,
			InputNanoUsdPerMillion: 216_000_000, CachedInputNanoUsdPerMillion: 54_000_000, OutputNanoUsdPerMillion: 1_800_000_000},
	}}
}

// The check over bill as Chutes', reading served as the month's sums.
func testSellerBillCheck(t *testing.T, bill *FakeSellerBill, served []*model.ComputeServedCachedTokens) *computeservice.ComputeCachedPriceCheck {
	t.Helper()
	check, err := computeservice.NewComputeCachedPriceCheck(&computeservice.ComputeCachedPriceCheckArgs{
		Bills: map[computeservice.ComputeProviderId]computeservice.ComputeSellerBill{computeservice.ComputeProviderIdChutes: bill},
		Served: func(ctx context.Context, start time.Time, end time.Time) ([]*model.ComputeServedCachedTokens, error) {
			return served, nil
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return check
}

// CACHE-20's bill: GLM-5.2's cached input billed at a tenth of its input cost and Qwen3.5 27B's at half; the check
// confirms each at the billed price times the markup, a million at $0.15 and $0.108, and the bill was read once, for
// the closed month alone.
func TestFakeSellerBillConfirmsEachModelAtItsBilledPrice(t *testing.T) {
	month := time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC)
	chutes, _ := computeservice.ComputeProviderCodeOf(computeservice.ComputeProviderIdChutes)
	bill := NewFakeSellerBill()
	// the seller's costs a million: GLM-5.2's input $1.25, Qwen3.5 27B's $0.18
	if err := bill.Bill(month, "zai-org/GLM-5.2-TEE", 4_000_000, 125_000_000); err != nil {
		t.Fatal(err)
	}
	if err := bill.Bill(month, "Qwen/Qwen3.5-27B-TEE", 1_500_000, 90_000_000); err != nil {
		t.Fatal(err)
	}
	if err := bill.Bill(month, "Qwen/Qwen3.5-27B-TEE", 500_000, 90_000_000); err != nil {
		t.Fatal(err)
	}
	check := testSellerBillCheck(t, bill, []*model.ComputeServedCachedTokens{
		{Provider: int16(chutes), CatalogId: "chutes-glm-5.2", CachedTokens: 4_000_000, Count: 40},
		{Provider: int16(chutes), CatalogId: "chutes-qwen3.5-27b", CachedTokens: 2_000_000, Count: 20},
	})
	asOf := month.AddDate(0, 1, 2)
	report, err := check.Check(context.Background(), month, asOf, testSellerBillAnswer(), nil)
	if err != nil {
		t.Fatal(err)
	}
	glm := report.Confirmed(computeservice.ComputeProviderIdChutes, "zai-org/GLM-5.2-TEE")
	qwen := report.Confirmed(computeservice.ComputeProviderIdChutes, "Qwen/Qwen3.5-27B-TEE")
	if glm == nil || glm.BilledNanoUsdPerMillion != 125_000_000 || glm.BilledRetailNanoUsdPerMillion != 150_000_000 {
		t.Errorf("GLM-5.2: %+v", glm)
	}
	if qwen == nil || qwen.BilledCachedTokens != 2_000_000 || qwen.BilledNanoUsdPerMillion != 90_000_000 ||
		qwen.BilledRetailNanoUsdPerMillion != 108_000_000 {
		t.Errorf("Qwen3.5 27B: %+v", qwen)
	}
	if !slices.Equal(report.Read, []computeservice.ComputeProviderId{computeservice.ComputeProviderIdChutes}) ||
		!slices.Equal(bill.Reads(), []time.Time{month}) {
		t.Errorf("read %v, the bill read for %v", report.Read, bill.Reads())
	}
}

// A month the seller has not closed, a failing export and a seller that sends no such bill confirm nothing: the first
// two are read again later, the third never.
func TestFakeSellerBillUnclosedFailingAndNotOffered(t *testing.T) {
	month := time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC)
	asOf := month.AddDate(0, 1, 2)
	bill := NewFakeSellerBill()
	check := testSellerBillCheck(t, bill, nil)

	report, err := check.Check(context.Background(), month, asOf, testSellerBillAnswer(), nil)
	if err != nil || len(report.Unavailable) != 1 || len(report.Models) != 0 {
		t.Fatalf("an unclosed month: %+v, %v", report, err)
	}
	if _, err := bill.CachedBill(context.Background(), month); !errors.Is(err, ErrFakeSellerBillUnscripted) {
		t.Errorf("an unclosed month's read: %v", err)
	}

	bill.SetFailing(month, true)
	report, err = check.Check(context.Background(), month, asOf, testSellerBillAnswer(), nil)
	if err != nil || len(report.Unavailable) != 1 {
		t.Fatalf("a failing export: %+v, %v", report, err)
	}

	bill.SetFailing(month, false)
	report, err = check.Check(context.Background(), month, asOf, testSellerBillAnswer(), nil)
	if err != nil || len(report.Read) != 1 || len(report.Models) != 2 ||
		report.Models[0].Outcome != computeservice.ComputeCachedPriceUnused || report.Models[1].Outcome != computeservice.ComputeCachedPriceUnused {
		t.Fatalf("a closed month with nothing billed or served: %+v, %v", report, err)
	}

	bill.SetNotOffered(true)
	report, err = check.Check(context.Background(), month, asOf, testSellerBillAnswer(), nil)
	if err != nil || len(report.NotOffered) != 1 || len(report.Read) != 0 {
		t.Fatalf("no bill offered: %+v, %v", report, err)
	}
	if err := bill.Bill(month, "zai-org/GLM-5.2-TEE", -1, 1); !errors.Is(err, ErrFakeSellerBillLine) {
		t.Errorf("a negative line: %v", err)
	}
}
