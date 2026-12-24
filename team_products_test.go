//go:build !ios_extension && !sidecar_http

package sidecar

import "testing"

// The two families never overlap, so a purchase reaches one path alone, and each product names its period.
func TestTeamStoreProducts(t *testing.T) {
	products := TeamStoreProducts()
	if len(products) != 2 || products[0].Year || !products[1].Year {
		t.Fatalf("the products: %+v", products)
	}
	for _, product := range products {
		if !TeamStoreProductFamilyOf(product.ProductId) || ComputeStoreProductFamilyOf(product.ProductId) || product.SeatCount != 3 {
			t.Errorf("%+v", product)
		}
		held, ok := TeamStoreProductOf(product.ProductId)
		if !ok || held != product {
			t.Errorf("%s reads %+v", product.ProductId, held)
		}
	}
	for _, productId := range []string{"", "team.seats5.monthly", "supporter", "compute.pro.monthly", "team"} {
		if _, ok := TeamStoreProductOf(productId); ok {
			t.Errorf("%q is a Team product", productId)
		}
	}
	// a caller's change of its copy changes nothing sold
	products[0].SeatCount = 9
	if TeamStoreProducts()[0].SeatCount != 3 {
		t.Error("the products changed through a copy")
	}
}
