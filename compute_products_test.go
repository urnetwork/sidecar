//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The compute tiers' products (DESIGN-COMPUTE §48.5, §48.6; D-TIER-1, D-TIER-18; TIER-7): each product id, price,
// compute credits and level in Pro's subscription group as vectors; no consumable, no yearly product and one price;
// the family telling compute's ids from Pro's; an id the settings do not list being no product; and the device's
// client offering the same three tiers in both stores and on Stripe.

import (
	"go/build"
	"testing"
)

// The page and ordinary js builds include payments and enclave launch.
// The HTTP Worker only shares the approval text and EVS refusal action.
func TestComputePaymentsKeepToTheirLegs(t *testing.T) {
	worker := sidecarHttpBuildContext()
	page := worker
	page.BuildTags = []string{"sidecar_page"}
	js := worker
	js.BuildTags = nil
	extension := build.Default
	extension.GOOS = "ios"
	extension.GOARCH = "arm64"
	extension.CgoEnabled = true
	extension.BuildTags = []string{"sdk_mobile_bind", "ios_extension", "ios"}
	for _, file := range []string{
		"compute_products.go", "compute_x402.go", "compute_tiers.go",
		"compute_invoice.go", "compute_storage_price.go", "compute_enclave_month.go",
		"compute_enclave_price.go", "approval_enclave_reserve.go", "enclave_cathedral.go",
		"evs_compute.go", "approval_compute_render.go",
	} {
		for _, leg := range []struct {
			context build.Context
			want    bool
		}{
			{context: worker, want: file == "evs_compute.go" || file == "approval_compute_render.go"},
			{context: extension, want: false},
			{context: page, want: true},
			{context: js, want: true},
		} {
			got, err := leg.context.MatchFile(".", file)
			if err != nil {
				t.Fatal(err)
			}
			if got != leg.want {
				t.Errorf("%s on %s/%s with tags %v: compiled %t, want %t", file, leg.context.GOOS, leg.context.GOARCH, leg.context.BuildTags, got, leg.want)
			}
		}
	}
}

func TestComputeStoreProductsVectors(t *testing.T) {
	type vector struct {
		productId      string
		tier           ComputeTier
		name           string
		level          int
		priceNanoUsd   int64
		computeCredits int64
	}
	vectors := []vector{
		{productId: "compute.mini.monthly", tier: ComputeTierMini, name: "Compute Mini", level: 1, priceNanoUsd: 14_990_000_000, computeCredits: 5},
		{productId: "compute.pro.monthly", tier: ComputeTierPro, name: "Compute Pro", level: 2, priceNanoUsd: 29_990_000_000, computeCredits: 15},
		{productId: "compute.ultra.monthly", tier: ComputeTierUltra, name: "Compute Ultra", level: 3, priceNanoUsd: 99_990_000_000, computeCredits: 70},
	}
	products := ComputeStoreProducts(nil)
	if len(products) != len(vectors) {
		t.Fatalf("%d products, %d vectors", len(products), len(vectors))
	}
	for i, v := range vectors {
		product := products[i]
		if product.ProductId != v.productId || product.Tier != v.tier || product.GroupLevel != v.level ||
			product.PriceNanoUsd != v.priceNanoUsd || product.ComputeCredits != v.computeCredits {
			t.Errorf("product %d: %+v, want %+v", i, product, v)
		}
		// every tier is monthly and includes Pro; none is a consumable or a yearly product
		if !product.Monthly || !product.IncludesPro {
			t.Errorf("%s: monthly %t, includes Pro %t", v.productId, product.Monthly, product.IncludesPro)
		}
		if ComputeStoreProductId(v.tier) != v.productId || !ComputeStoreProductFamilyOf(v.productId) || v.tier.Name() != v.name {
			t.Errorf("%s: its id, family or name", v.productId)
		}
		if parsed, ok := ParseComputeTier(v.tier.String()); !ok || parsed != v.tier {
			t.Errorf("%s: the word %q parses as %d", v.productId, v.tier.String(), parsed)
		}
		found, ok := ComputeStoreProductOf(nil, v.productId)
		if !ok || *found != *product {
			t.Errorf("%s: looked up as %+v", v.productId, found)
		}
		byTier, ok := ComputeStoreProductOfTier(nil, v.tier)
		if !ok || *byTier != *product {
			t.Errorf("%s: by its tier, %+v", v.productId, byTier)
		}
	}
	// the earlier consumables and monthly plans, Pro's products, a yearly tier and ids the settings do not list are
	// none of compute's
	for _, productId := range []string{
		"compute.credits_10", "compute.credits_100", "compute.monthly_10", "compute.monthly_250", "compute.mini.yearly",
		"compute.mini", "compute.max.monthly", "supporter", "supporter_yearly", "supporter_monthly_26", "supporter_yearly_26",
		"compute.", "mini.monthly", "Compute.mini.monthly",
	} {
		if _, ok := ComputeStoreProductOf(nil, productId); ok {
			t.Errorf("%s is a compute product", productId)
		}
	}
	for _, productId := range []string{"supporter", "supporter_yearly_26", "data_1tib", "team_monthly"} {
		if ComputeStoreProductFamilyOf(productId) {
			t.Errorf("Pro's %s is of compute's family", productId)
		}
	}
	for _, tier := range []ComputeTier{0, 4, -1} {
		if tier.String() != "" || tier.Name() != "" || ComputeStoreProductId(tier) != "" {
			t.Errorf("tier %d has a word, name or product", tier)
		}
		if _, ok := ComputeStoreProductOfTier(nil, tier); ok {
			t.Errorf("tier %d is sold", tier)
		}
	}
	if _, ok := ParseComputeTier("max"); ok {
		t.Error("max parses as a tier")
	}
	// a tier the settings retire is no product, and the levels close up over the ones left
	retired := DefaultComputeStoreProductSettings()
	retired.Tiers = retired.Tiers[1:]
	if _, ok := ComputeStoreProductOf(retired, "compute.mini.monthly"); ok {
		t.Error("a retired tier is still sold")
	}
	if pro, ok := ComputeStoreProductOf(retired, "compute.pro.monthly"); !ok || pro.GroupLevel != 1 {
		t.Errorf("Compute Pro over a retired Mini: %+v", pro)
	}
	// a tier listed twice, one with no price, and one §48.5 does not name are skipped
	odd := &ComputeStoreProductSettings{Tiers: []*ComputeTierSettings{
		{Tier: ComputeTierPro, PriceNanoUsd: 29_990_000_000, ComputeCredits: 15},
		{Tier: ComputeTierPro, PriceNanoUsd: 1, ComputeCredits: 1},
		{Tier: ComputeTierUltra, PriceNanoUsd: 0, ComputeCredits: 70},
		{Tier: 9, PriceNanoUsd: 1, ComputeCredits: 1},
		nil,
	}}
	if listed := ComputeStoreProducts(odd); len(listed) != 1 || listed[0].Tier != ComputeTierPro || listed[0].PriceNanoUsd != 29_990_000_000 {
		t.Errorf("odd settings list %+v", listed)
	}
}

// The device's client offers exactly the three tiers in each store, Compute Mini in the App Store too (CO-121), at the
// one price, and on Stripe the same tiers beside the packs of credits; no store offers credits (D-TIER-13).
func TestComputeStoreProductsOfferedInEveryMarket(t *testing.T) {
	client := newTestComputeClient(t, newTestComputeHost(t, testComputeApi(nil)), nil)
	products := ComputeStoreProducts(nil)
	for _, market := range []ComputeMarket{ComputeMarketAppStore, ComputeMarketGooglePlay, ComputeMarketStripe} {
		packs, err := client.Packs(market)
		if err != nil {
			t.Fatal(err)
		}
		tiers := []*ComputePack{}
		for _, pack := range packs {
			if pack.Monthly {
				tiers = append(tiers, pack)
			} else if market != ComputeMarketStripe {
				t.Errorf("%s offers a pack of %d credits", market, pack.Credits)
			}
		}
		if len(tiers) != len(products) {
			t.Fatalf("%s: %d tiers", market, len(tiers))
		}
		for i, pack := range tiers {
			product := products[i]
			if pack.Market != market || pack.ProductId != product.ProductId || pack.Tier != product.Tier ||
				pack.PriceNanoUsd != product.PriceNanoUsd || pack.Credits != product.ComputeCredits || !pack.IncludesPro {
				t.Errorf("%s tier %d: %+v", market, i, pack)
			}
		}
	}
}
