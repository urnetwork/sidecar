//go:build !ios_extension && !sidecar_http

// What the picker says beside Any verified seller (DESIGN-COMPUTE §6.6.1; DESIGN-UI's T4 and T48): how many verified
// sellers a run of the model could start at, and what they ask. An offer counts here by the rule a run's start judges
// it by. Each price is one seller's own, from the catalog the listing itself shows, so its input and its output price
// are always a pair that someone sells at. A listing has them only where a run could really change its seller.
package sidecar

import (
	"slices"
	"time"
)

// What one verified seller asks for a model.
type InferModelsSellerPrice struct {
	// The model's canonical name at this seller, and the seller's slug.
	Name     string `json:"name"`
	Provider string `json:"provider"`
	// Per million tokens, in nano-USD.
	InputNanoUsdPerMillion  int64 `json:"input_nano_usd_per_million"`
	OutputNanoUsdPerMillion int64 `json:"output_nano_usd_per_million"`
}

// The verified sellers a run of one model could start at, the model's own among them.
type InferModelsSellers struct {
	Count int `json:"count"`
	// The offer with the lowest input price, and the one with the highest. The output price decides between equals.
	Lowest  InferModelsSellerPrice `json:"lowest"`
	Highest InferModelsSellerPrice `json:"highest"`
}

// The catalog's TEE offers a run could start at now, by the weights policy pins them to. It leaves out one that is
// unavailable, asks no price, was not measured by the bench, or whose seller has no price of its own to check against.
func inferModelsSellerOffers(catalog *InferCatalog, policy *ComputePolicy, now time.Time) map[string][]inferTeeOffer {
	offers := map[string][]inferTeeOffer{}
	for _, entry := range catalog.entries {
		if entry.Kind != InferCatalogKindTee || entry.Unavailable != "" || entry.Remote == nil || entry.Remote.Weights == "" ||
			inferTeePlaceRefusal(entry.Remote.RegionClaim) != "" || len(inferModelsPublicationProfiles(entry, policy, now)) == 0 {
			continue
		}
		seller := policy.Provider(entry.Provider)
		model := seller.Model(entry.Model)
		if seller.PriceList == nil && seller.PriceKey == "" || model == nil || model.BenchScore == nil {
			continue
		}
		tier := slices.IndexFunc(entry.Remote.Tiers, func(tier InferOfferTier) bool { return tier.Name == inferTierInteractive })
		if tier < 0 || entry.Remote.Tiers[tier].InputNanoUsdPerMillion <= 0 || entry.Remote.Tiers[tier].OutputNanoUsdPerMillion <= 0 {
			continue
		}
		offers[entry.Remote.Weights] = append(offers[entry.Remote.Weights], inferTeeOffer{
			name: entry.Name(entry.DefaultEffort), provider: entry.Provider, weights: entry.Remote.Weights, label: entry.Label,
			verified: true, allowed: true, bench: model.BenchTasks, score: int(*model.BenchScore), tier: entry.Remote.Tiers[tier],
		})
	}
	return offers
}

// The sellers a run of the model named name could start at among offers, all of its weights. It is nil below two, where
// there is nothing to choose between.
func (self *inferTeeSellerChoice) sellers(name string, offers []inferTeeOffer) *InferModelsSellers {
	index := slices.IndexFunc(offers, func(offer inferTeeOffer) bool { return offer.name == name })
	if index < 0 {
		return nil
	}
	sellers := &InferModelsSellers{}
	seen := map[string]bool{}
	for _, offer := range offers {
		if !self.equivalent(offers[index], offer) {
			continue
		}
		price := InferModelsSellerPrice{
			Name: offer.name, Provider: offer.provider,
			InputNanoUsdPerMillion: offer.tier.InputNanoUsdPerMillion, OutputNanoUsdPerMillion: offer.tier.OutputNanoUsdPerMillion,
		}
		if len(seen) == 0 || price.below(sellers.Lowest) {
			sellers.Lowest = price
		}
		if len(seen) == 0 || sellers.Highest.below(price) {
			sellers.Highest = price
		}
		seen[offer.provider] = true
	}
	if len(seen) < 2 {
		return nil
	}
	sellers.Count = len(seen)
	return sellers
}

// Whether this price is under other's, by the input price and then the output price.
func (self InferModelsSellerPrice) below(other InferModelsSellerPrice) bool {
	if self.InputNanoUsdPerMillion != other.InputNanoUsdPerMillion {
		return self.InputNanoUsdPerMillion < other.InputNanoUsdPerMillion
	}
	return self.OutputNanoUsdPerMillion < other.OutputNanoUsdPerMillion
}

// Gives the listing its sellers where a run could change its seller at all: one that can't read a seller's own price
// stays with the seller its model names, so no other price is shown.
func (self *sidecarInfer) addSellers(listing *InferModelsListing, catalog *InferCatalog, policy *ComputePolicy, settings *InferSettings, now time.Time) {
	if self.sellerPrice != nil {
		listing.addSellers(catalog, policy, settings, now)
	}
}

// Gives each of the listing's TEE rows that may take any seller its sellers. The offers come from the whole catalog, so
// a list filtered to one provider still counts the others.
func (self *InferModelsListing) addSellers(catalog *InferCatalog, policy *ComputePolicy, settings *InferSettings, now time.Time) {
	if !slices.ContainsFunc(self.Entries, func(row *InferModelsEntry) bool { return row.SellerEligible }) {
		return
	}
	tee := DefaultInferTeeSettings()
	if settings != nil && settings.Tee != nil {
		tee = settings.Tee
	}
	choice := &inferTeeSellerChoice{settings: tee, anySeller: true, now: now}
	offers := inferModelsSellerOffers(catalog, policy, now)
	for _, row := range self.Entries {
		if row.SellerEligible && row.Remote != nil {
			row.Sellers = choice.sellers(row.Name, offers[row.Remote.Weights])
		}
	}
}
