// FakeStores' product listings (TIER-7; DESIGN-COMPUTE §48.5, §48.6, D-TIER-1, D-TIER-18): what App Store Connect and
// the Play Console hold for the app, which its purchase sheet reads by product id for the person's storefront. A test
// that names a store's Products has the store sell those alone, each for its own period and at its storefront's price;
// one that names none has the store sell whatever product a purchase names, at the price the purchase gives.
//
// Two subscriptions of one group are ranked by their GroupLevel: a move to a higher level takes effect at once, the
// unused part of the old period given back, and a move to a lower one at the next renewal, as both stores do.

package computetest

import (
	"fmt"
	"slices"
)

// One storefront of the App Store, and the country a Play purchase is billed in there.
type FakeStorefront struct {
	// Apple's code and id for it.
	Code string
	Id   string
	// Play's region code.
	RegionCode string
	Currency   string
}

// The storefronts the fakes know: identifiers of the App Store's own.
func FakeStorefronts() []*FakeStorefront {
	return []*FakeStorefront{
		{Code: "USA", Id: "143441", RegionCode: "US", Currency: "USD"},
		{Code: "DEU", Id: "143443", RegionCode: "DE", Currency: "EUR"},
		{Code: "JPN", Id: "143462", RegionCode: "JP", Currency: "JPY"},
		{Code: "BRA", Id: "143503", RegionCode: "BR", Currency: "BRL"},
	}
}

// The storefront code names, nil for one the fakes do not know.
func FakeStorefrontOf(code string) *FakeStorefront {
	for _, storefront := range FakeStorefronts() {
		if storefront.Code == code {
			return storefront
		}
	}
	return nil
}

// One subscription a store lists.
type FakeStoreProduct struct {
	ProductId string
	// Its subscription group in the App Store.
	SubscriptionGroupId string
	// Its rank in the group: a move to a higher level is an upgrade.
	GroupLevel int
	// Its period, in months.
	PeriodMonths int
	// Its price in each storefront that sells it, by the storefront's code, in milliunits of its currency.
	Prices map[string]int64
}

// What a purchase sheet reads of one product in one storefront.
type FakeStoreOffer struct {
	ProductId    string
	PeriodMonths int
	GroupLevel   int
	Price        int64
	Currency     string
}

// A copy of product for a caller.
func fakeStoreProductCopy(product *FakeStoreProduct) *FakeStoreProduct {
	copied := *product
	copied.Prices = map[string]int64{}
	for code, price := range product.Prices {
		copied.Prices[code] = price
	}
	return &copied
}

// The listed product productId names, nil for none.
func fakeStoreProductOf(products []*FakeStoreProduct, productId string) *FakeStoreProduct {
	index := slices.IndexFunc(products, func(product *FakeStoreProduct) bool {
		return product.ProductId == productId
	})
	if index < 0 {
		return nil
	}
	return products[index]
}

// The offers a sheet that asks for productIds is given in storefront, in the listing's order: an id the store does not
// list, or does not sell there, is left out, as StoreKit and Play Billing leave it out.
func fakeStoreOffers(products []*FakeStoreProduct, storefrontCode string, productIds []string) ([]*FakeStoreOffer, error) {
	storefront := FakeStorefrontOf(storefrontCode)
	if storefront == nil {
		return nil, fmt.Errorf("%w: no storefront %q", ErrFakeStoreUnknown, storefrontCode)
	}
	offers := []*FakeStoreOffer{}
	for _, product := range products {
		price, sold := product.Prices[storefrontCode]
		if !sold || !slices.Contains(productIds, product.ProductId) {
			continue
		}
		offers = append(offers, &FakeStoreOffer{
			ProductId: product.ProductId, PeriodMonths: product.PeriodMonths, GroupLevel: product.GroupLevel,
			Price: price, Currency: storefront.Currency,
		})
	}
	return offers, nil
}

// Every subscription the App Store lists for the app, copies, in the listing's order.
func (self *FakeAppStore) Products() []*FakeStoreProduct {
	products := []*FakeStoreProduct{}
	for _, product := range self.apple.Products {
		products = append(products, fakeStoreProductCopy(product))
	}
	return products
}

// What StoreKit answers a sheet that asks for productIds in storefront.
func (self *FakeAppStore) Offers(storefront string, productIds ...string) ([]*FakeStoreOffer, error) {
	return fakeStoreOffers(self.apple.Products, storefront, productIds)
}

// Every subscription the Play Console lists for the app, copies, in the listing's order.
func (self *FakePlay) Products() []*FakeStoreProduct {
	products := []*FakeStoreProduct{}
	for _, product := range self.play.Products {
		products = append(products, fakeStoreProductCopy(product))
	}
	return products
}

// What Play Billing answers a sheet that asks for productIds in storefront's country.
func (self *FakePlay) Offers(storefront string, productIds ...string) ([]*FakeStoreOffer, error) {
	return fakeStoreOffers(self.play.Products, storefront, productIds)
}
