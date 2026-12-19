//go:build !ios_extension && !sidecar_http && !js

// The compute tiers as the device's ComputeClient offers them (compute_products.go; §48.5, §48.6), registered on the
// legs the client builds on.

package sidecar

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
