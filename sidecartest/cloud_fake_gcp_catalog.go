//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The rows of FakeGcp's Billing Catalog (FakeGcp.SetCatalogPages; DESIGN-COMPUTE §11.7, QD-2195): Compute Engine's SKUs
// in the form Google publishes them, for a test that needs a Google Cloud machine's price. The names are the ones the
// adapter's settings look for (cloud_gcp_rate.go) and the amounts are made up: no row came from Google.

package sidecartest

import (
	"fmt"
	"slices"
	"strings"
)

// A SKU's row: its name and category, the regions it sells in, and one flat price for a usage unit.
type FakeGcpSku struct {
	Id          string
	Description string
	// Compute or Storage, and OnDemand unless it is another kind of use.
	Family string
	Usage  string
	// h, GiBy.h or GiBy.mo.
	Unit     string
	Currency string
	Regions  []string
	// The price of a unit: whole units of the currency, and billionths of one.
	Units int64
	Nanos int64
	// A second tier's start, 0 for none.
	Tier int64
	// The start of a later version at a price of its own, empty for none.
	Later string
}

// What an hour of each part of FakeGcpEnclaveSkus' machines costs, in nano-USD: a vCPU and a GiB of memory, the
// confidential fee on each, and a GiB of disk, whose SKU is by the month.
const (
	FakeGcpCoreNanoUsd             = 20_000_000
	FakeGcpRamNanoUsd              = 3_000_000
	FakeGcpConfidentialCoreNanoUsd = 4_000_000
	FakeGcpConfidentialRamNanoUsd  = 500_000
	FakeGcpDiskNanoUsd             = 200_000
)

// The SKUs a confidential machine of family, n2d on SEV-SNP or c3 on TDX, and its balanced disk are billed by in
// regions: a vCPU, a GiB of memory, the confidential fee on each, and the disk, in this order.
func FakeGcpEnclaveSkus(family string, regions ...string) []FakeGcpSku {
	machine, confidential := "N2D AMD Instance", "SEV-SNP"
	if family == "c3" {
		machine, confidential = "C3 Instance", "TDX"
	}
	sku := func(id string, description string, family string, unit string, nanos int64) FakeGcpSku {
		return FakeGcpSku{Id: id, Description: description, Family: family, Usage: "OnDemand", Unit: unit, Currency: "USD", Regions: regions, Nanos: nanos}
	}
	fee, id := "Confidential Computing "+confidential+" "+machine, strings.ToUpper(family)
	return []FakeGcpSku{
		sku(id+"-CORE", machine+" Core running in Americas", "Compute", "h", FakeGcpCoreNanoUsd),
		sku(id+"-RAM", machine+" Ram running in Americas", "Compute", "GiBy.h", FakeGcpRamNanoUsd),
		sku(id+"-FEE-CORE", fee+" Core running in Americas", "Compute", "h", FakeGcpConfidentialCoreNanoUsd),
		sku(id+"-FEE-RAM", fee+" Ram running in Americas", "Compute", "GiBy.h", FakeGcpConfidentialRamNanoUsd),
		// 730 hours a month
		sku("DISK", "Balanced PD Capacity", "Storage", "GiBy.mo", 730*FakeGcpDiskNanoUsd),
	}
}

// The row as services.skus.list writes it.
func (self *FakeGcpSku) row() string {
	price := func(units int64, nanos int64) string {
		return fmt.Sprintf(`"unitPrice":{"currencyCode":%q,"units":"%d","nanos":%d}`, self.Currency, units, nanos)
	}
	version := func(effective string, units int64, nanos int64) string {
		tiers := `{"startUsageAmount":0,` + price(units, nanos) + `}`
		if self.Tier != 0 {
			tiers += fmt.Sprintf(`,{"startUsageAmount":%d,`, self.Tier) + price(units, nanos/2) + `}`
		}
		return fmt.Sprintf(`{"effectiveTime":%q,"currencyConversionRate":1,"pricingExpression":{"usageUnit":%q,"displayQuantity":1,"tieredRates":[%s]}}`,
			effective, self.Unit, tiers)
	}
	versions := version("2026-01-01T00:00:00Z", self.Units, self.Nanos)
	if self.Later != "" {
		versions += "," + version(self.Later, self.Units+7, self.Nanos)
	}
	return fmt.Sprintf(`{"name":"services/6F81-5844-456A/skus/%s","skuId":%q,"description":%q,`+
		`"category":{"serviceDisplayName":"Compute Engine","resourceFamily":%q,"resourceGroup":"any","usageType":%q},`+
		`"serviceRegions":["%s"],"pricingInfo":[%s]}`,
		self.Id, self.Id, self.Description, self.Family, self.Usage, strings.Join(self.Regions, `","`), versions)
}

// The pages SetCatalogPages takes for skus, two rows on each.
func FakeGcpCatalogPages(skus []FakeGcpSku) []string {
	pages := []string{}
	chunks := slices.Collect(slices.Chunk(skus, 2))
	for i, chunk := range chunks {
		rows := []string{}
		for _, sku := range chunk {
			rows = append(rows, sku.row())
		}
		page := `{"skus":[` + strings.Join(rows, ",") + `]`
		if i+1 < len(chunks) {
			page += fmt.Sprintf(`,"nextPageToken":"page-%d"`, i+1)
		}
		pages = append(pages, page+"}")
	}
	return pages
}
