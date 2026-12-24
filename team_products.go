//go:build !ios_extension && !sidecar_http

// The Team plan's store products (DESIGN.md §20.4, §20.9; owner decisions 911, 922, 930; Q-UI-46): the team.* family the
// App Store and Google Play sell, which server's store paths credit and the apps' sdk offers, both reading it here.
//
//	team.seats3.monthly   the first three seats, a month
//	team.seats3.yearly    the first three seats, a year
//
// A store sells the first price alone: a Team that wants more seats buys them on ur.io, and Stripe bills those beside
// the store's. Both products are in a subscription group of their own, "URnetwork Team" (owner decision 1205), so buying a
// Team never ends the person's compute plan or UR Pro there: those are in another group, and a store runs one plan of each
// group. No product here starts with the compute family's prefix, and none of Pro's starts with this one.
//
// An app shows the store's own price and never one written here, so these carry none.

package sidecar

import (
	"slices"
	"strings"
)

// The prefix every Team product id starts with, and nothing else of ours does: an identifier.
const TeamStoreProductFamily = "team."

// One Team product, as every store sells it.
type TeamStoreProduct struct {
	// The same in the App Store and Google Play.
	ProductId string
	// The seats it pays for.
	SeatCount int64
	// Bought by the year.
	Year bool
}

// The Team products the stores sell: identifiers, fixed once a store holds them.
var teamStoreProducts = []TeamStoreProduct{
	{ProductId: "team.seats3.monthly", SeatCount: 3},
	{ProductId: "team.seats3.yearly", SeatCount: 3, Year: true},
}

// The Team products, the month's first.
func TeamStoreProducts() []TeamStoreProduct {
	return slices.Clone(teamStoreProducts)
}

// The Team product productId names; false for none that is sold.
func TeamStoreProductOf(productId string) (TeamStoreProduct, bool) {
	for _, product := range teamStoreProducts {
		if product.ProductId == productId {
			return product, true
		}
	}
	return TeamStoreProduct{}, false
}

// Whether productId is of the Team family, sold or not.
func TeamStoreProductFamilyOf(productId string) bool {
	return strings.HasPrefix(productId, TeamStoreProductFamily)
}
