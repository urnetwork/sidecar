//go:build !ios_extension && !sidecar_http && !js

// The compute tiers' products (DESIGN-COMPUTE §48.5, §48.6; D-TIER-1, D-TIER-2, D-TIER-12, D-TIER-18; R-TIER-1 to
// R-TIER-3; entry 23 of DESIGN-SECOND-PASS.md until its fold): the compute.* product family the App Store, Google Play
// and Stripe sell, which server's store and Stripe paths credit and the apps' sdk offers, all reading it here so they
// never disagree on what a product is or grants.
//
//	compute.mini.monthly    Compute Mini, $14.99 a month: Pro, the mail enclave's month and 5 compute credits more
//	compute.pro.monthly     Compute Pro, $29.99 a month: Pro, the mail enclave's month and 15 compute credits more
//	compute.ultra.monthly   Compute Ultra, $99.99 a month: Pro, the mail enclave's month and 70 compute credits more
//
// Each is an auto-renewing monthly subscription in URnetwork Pro's own subscription group, as its higher levels, in
// the order Pro, Compute Mini, Compute Pro, Compute Ultra (Q-TIER-11): a Pro subscriber who takes a tier upgrades,
// which the store prorates, so no one pays for Pro twice, and a downgrade takes effect at the next renewal (D-BAL-8).
// Pro's monthly and yearly products stay in the group below them; Team stays a product of its own. There are no
// consumables, no yearly tiers and no regional price (CO-120, Q-TIER-3): one price in every app, store and on Stripe,
// each store showing it at its matching price point.
//
// Every tier includes Pro (D-TIER-2): server's store and Stripe paths grant Pro for a compute.* product through Pro's
// cycle chain, its market compute_tier, as they grant Pro's own products. A Pro subscription still grants no credits:
// none of Pro's products starts with the family's prefix, so none reaches compute's paths.
//
// A tier's month's grant is the mail enclave's month on cpu-1 at the cheapest verified seller plus its compute credits
// (§48.5); the enclave's part is the catalog's at each renewal (sidecar/controller's ComputeTierGrant), so the products
// carry only the compute credits.
//
// A product id is an identifier: the family's prefix, the tier's word and its period. What a product costs and grants
// is the settings' (QD-702): a tier the settings do not list is no product, so retiring one is a settings change,
// never a code one. A credit is one US dollar of compute balance, whichever market sold it.

package sidecar

import (
	"slices"
	"strings"
)

// The prefix every compute product id starts with, and nothing of Pro's does: an identifier.
const ComputeStoreProductFamily = "compute."

// The period's word ending every tier's product id: the tiers are monthly only (CO-120). An identifier.
const computeStoreProductPeriod = ".monthly"

// A compute tier, as compute_tier's tier column numbers it (§48.17): identifiers.
type ComputeTier int16

const (
	ComputeTierMini  ComputeTier = 1
	ComputeTierPro   ComputeTier = 2
	ComputeTierUltra ComputeTier = 3
)

// The tier's word in its product id and on the surfaces that take one: mini, pro or ultra; "" for a tier §48.5 does
// not name.
func (self ComputeTier) String() string {
	switch self {
	case ComputeTierMini:
		return "mini"
	case ComputeTierPro:
		return "pro"
	case ComputeTierUltra:
		return "ultra"
	}
	return ""
}

// The tier's name as copy says it, always with "Compute", since "Pro" alone names the network plan (§48.4); "" for a
// tier §48.5 does not name.
func (self ComputeTier) Name() string {
	switch self {
	case ComputeTierMini:
		return "Compute Mini"
	case ComputeTierPro:
		return "Compute Pro"
	case ComputeTierUltra:
		return "Compute Ultra"
	}
	return ""
}

// The tier a word names, for the surfaces that take one: mini, pro or ultra.
func ParseComputeTier(word string) (ComputeTier, bool) {
	for _, tier := range []ComputeTier{ComputeTierMini, ComputeTierPro, ComputeTierUltra} {
		if tier.String() == word {
			return tier, true
		}
	}
	return 0, false
}

// One tier as the settings sell it (§48.5).
type ComputeTierSettings struct {
	Tier ComputeTier
	// Its one price a month, in nano-USD, before tax: the same in every store and on Stripe (D-TIER-1).
	PriceNanoUsd int64
	// The compute credits its month's grant adds to the mail enclave's month: 5, 15 or 70 (D-TIER-12, Q-TIER-12).
	ComputeCredits int64
}

// What the compute tiers' products cost and grant (§48.5).
type ComputeStoreProductSettings struct {
	// The tiers sold, in Pro's subscription group above Pro, lowest first: Compute Mini $14.99 and 5 credits, Compute
	// Pro $29.99 and 15, Compute Ultra $99.99 and 70.
	Tiers []*ComputeTierSettings
}

// The defaults, the only place one is set.
func DefaultComputeStoreProductSettings() *ComputeStoreProductSettings {
	return &ComputeStoreProductSettings{
		Tiers: []*ComputeTierSettings{
			{Tier: ComputeTierMini, PriceNanoUsd: 14_990_000_000, ComputeCredits: 5},
			{Tier: ComputeTierPro, PriceNanoUsd: 29_990_000_000, ComputeCredits: 15},
			{Tier: ComputeTierUltra, PriceNanoUsd: 99_990_000_000, ComputeCredits: 70},
		},
	}
}

// One compute product: a tier as every store and Stripe sell it.
type ComputeStoreProduct struct {
	// The product id, compute.<tier>.monthly: the same in the App Store, Google Play and the config's Stripe prices.
	ProductId string
	Tier      ComputeTier
	// Its level in Pro's subscription group: 1 for the lowest tier above Pro's own products, which are level 0, and one
	// more for each tier above it. A move to a higher level is an upgrade the store prorates at once; to a lower one a
	// downgrade at the next renewal (D-BAL-8).
	GroupLevel int
	// Its one price a month, in nano-USD, before tax.
	PriceNanoUsd int64
	// The compute credits its month's grant adds to the mail enclave's month.
	ComputeCredits int64
	// Always true: every tier is an auto-renewing monthly subscription, and none is a consumable (Q-TIER-3).
	Monthly bool
	// Always true: every tier includes Pro (D-TIER-2).
	IncludesPro bool
}

// The product id of a tier: compute.<word>.monthly; "" for a tier §48.5 does not name.
func ComputeStoreProductId(tier ComputeTier) string {
	word := tier.String()
	if word == "" {
		return ""
	}
	return ComputeStoreProductFamily + word + computeStoreProductPeriod
}

// Whether productId is of the compute family, sold or not: what routes a store's report or notification, or a Stripe
// line, to compute's paths rather than Pro's alone.
func ComputeStoreProductFamilyOf(productId string) bool {
	return strings.HasPrefix(productId, ComputeStoreProductFamily)
}

// Every product the settings list, in their order, which is the group's from the lowest level up; a tier §48.5 does
// not name, a second listing of a tier, or a tier with no price, is skipped.
func ComputeStoreProducts(settings *ComputeStoreProductSettings) []*ComputeStoreProduct {
	if settings == nil {
		settings = DefaultComputeStoreProductSettings()
	}
	products := []*ComputeStoreProduct{}
	seen := map[ComputeTier]bool{}
	for _, tier := range settings.Tiers {
		if tier == nil || tier.Tier.String() == "" || seen[tier.Tier] || tier.PriceNanoUsd <= 0 || tier.ComputeCredits < 0 {
			continue
		}
		seen[tier.Tier] = true
		products = append(products, &ComputeStoreProduct{
			ProductId:      ComputeStoreProductId(tier.Tier),
			Tier:           tier.Tier,
			GroupLevel:     len(products) + 1,
			PriceNanoUsd:   tier.PriceNanoUsd,
			ComputeCredits: tier.ComputeCredits,
			Monthly:        true,
			IncludesPro:    true,
		})
	}
	return products
}

// The product productId names, false for one the settings do not sell: a compute.* id the settings do not list, a
// retired product's, or any other id.
func ComputeStoreProductOf(settings *ComputeStoreProductSettings, productId string) (*ComputeStoreProduct, bool) {
	products := ComputeStoreProducts(settings)
	index := slices.IndexFunc(products, func(product *ComputeStoreProduct) bool {
		return product.ProductId == productId
	})
	if index < 0 {
		return nil, false
	}
	return products[index], true
}

// The product of tier, false where the settings do not sell it.
func ComputeStoreProductOfTier(settings *ComputeStoreProductSettings, tier ComputeTier) (*ComputeStoreProduct, bool) {
	return ComputeStoreProductOf(settings, ComputeStoreProductId(tier))
}

// The products as the device's ComputeClient offers them: the same three tiers in the App Store, Google Play and on
// Stripe, each with its product id and price.
func init() {
	registerComputeStoreProducts(func(market ComputeMarket) []*ComputePack {
		packs := []*ComputePack{}
		for _, product := range ComputeStoreProducts(nil) {
			packs = append(packs, &ComputePack{
				Market:       market,
				Monthly:      true,
				Credits:      product.ComputeCredits,
				ProductId:    product.ProductId,
				Tier:         product.Tier,
				PriceNanoUsd: product.PriceNanoUsd,
				IncludesPro:  true,
			})
		}
		return packs
	})
}
