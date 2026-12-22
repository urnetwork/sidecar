//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// A Google Cloud plan's price from catalog pages the test writes (cloud_gcp_rate.go; DESIGN-COMPUTE §6.6.1, §11.3,
// §11.7; QD-1541, QD-2027, QD-2195), through the adapter, its sign-in and sidecartest's Google Cloud. The pages carry
// Google's published form; no row of them came from Google.

package sidecar_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A SKU's row: its name and category, the regions it sells in, and one flat price for a usage unit.
type testCloudGcpSku struct {
	id          string
	description string
	family      string
	usage       string
	unit        string
	currency    string
	regions     []string
	units       int64
	nanos       int64
	// a second tier's start, 0 for none
	tier int64
	// a version that begins later at a price of its own, "" for none
	later string
}

// The row as services.skus.list writes it.
func (self testCloudGcpSku) row() string {
	price := func(units int64, nanos int64) string {
		return fmt.Sprintf(`"unitPrice":{"currencyCode":%q,"units":"%d","nanos":%d}`, self.currency, units, nanos)
	}
	version := func(effective string, units int64, nanos int64) string {
		tiers := `{"startUsageAmount":0,` + price(units, nanos) + `}`
		if self.tier != 0 {
			tiers += fmt.Sprintf(`,{"startUsageAmount":%d,`, self.tier) + price(units, nanos/2) + `}`
		}
		return fmt.Sprintf(`{"effectiveTime":%q,"currencyConversionRate":1,"pricingExpression":{"usageUnit":%q,"displayQuantity":1,"tieredRates":[%s]}}`,
			effective, self.unit, tiers)
	}
	versions := version("2026-01-01T00:00:00Z", self.units, self.nanos)
	if self.later != "" {
		versions += "," + version(self.later, self.units+7, self.nanos)
	}
	return fmt.Sprintf(`{"name":"services/6F81-5844-456A/skus/%s","skuId":%q,"description":%q,`+
		`"category":{"serviceDisplayName":"Compute Engine","resourceFamily":%q,"resourceGroup":"any","usageType":%q},`+
		`"serviceRegions":["%s"],"pricingInfo":[%s]}`,
		self.id, self.id, self.description, self.family, self.usage, strings.Join(self.regions, `","`), versions)
}

// The catalog of an n2d machine and its disk in the world's region: a vCPU at 0.02, a GiB of memory at 0.003, the
// confidential fees 0.004 and 0.0005 an hour, and a GiB of disk 0.146 a month, 0.0002 an hour.
func testCloudGcpSkus() []testCloudGcpSku {
	regions := []string{testCloudGcpRegion, "us-east1"}
	sku := func(id string, description string, family string, unit string, nanos int64) testCloudGcpSku {
		return testCloudGcpSku{id: id, description: description, family: family, usage: "OnDemand", unit: unit, currency: "USD", regions: regions, nanos: nanos}
	}
	return []testCloudGcpSku{
		sku("CORE", "N2D AMD Instance Core running in Americas", "Compute", "h", 20_000_000),
		sku("RAM", "N2D AMD Instance Ram running in Americas", "Compute", "GiBy.h", 3_000_000),
		sku("SNP-CORE", "Confidential Computing SEV-SNP N2D AMD Instance Core running in Americas", "Compute", "h", 4_000_000),
		sku("SNP-RAM", "Confidential Computing SEV-SNP N2D AMD Instance Ram running in Americas", "Compute", "GiBy.h", 500_000),
		sku("DISK", "Balanced PD Capacity", "Storage", "GiBy.mo", 146_000_000),
	}
}

// Pages of two rows each.
func testCloudGcpPages(skus []testCloudGcpSku) []string {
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

// The whole reads of a catalog of three pages the fake was asked for.
func testCloudGcpCatalogReads(world *testCloudGcpWorld) int {
	pages := 0
	for _, call := range world.fake.Calls() {
		if strings.HasSuffix(call.Path, "/skus") {
			pages += 1
		}
	}
	return pages / 3
}

// A plan is priced once the person is signed in: a plain indexer by its vCPUs, memory and data disk, an enclave with
// the confidential fee beside them. One read of the catalog serves every plan until it is a day old, and what an ended
// sign-in read still does; before any sign-in there is no price and no call.
func TestCloudGcpPlanPrice(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	world.fake.SetCatalogPages(testCloudGcpPages(testCloudGcpSkus()))
	if plan := device.plan(t, sidecar.CloudKindIndexer, "cpu-2"); plan.Price != nil || len(world.fake.Calls()) != 0 {
		t.Fatalf("with no sign-in: %+v, %d calls", plan.Price, len(world.fake.Calls()))
	}
	device.signIn(t, sidecar.Id{})
	for _, want := range []struct {
		kind  string
		shape string
		vm    int64
	}{
		// 2 vCPUs and 8 GiB, then 8 and 32
		{kind: sidecar.CloudKindIndexer, shape: "cpu-2", vm: 2*20_000_000 + 8*3_000_000},
		{kind: sidecar.CloudKindIndexerEnclave, shape: "cpu-2", vm: 2*24_000_000 + 8*3_500_000},
		{kind: sidecar.CloudKindAgentsEnclave, shape: "cpu-8", vm: 8*24_000_000 + 32*3_500_000},
	} {
		plan := device.plan(t, want.kind, want.shape)
		if plan.Price == nil || plan.Price.VmNanoUsdPerHour != want.vm || plan.Price.DiskNanoUsdPerHour != 10*200_000 ||
			plan.Price.Source != sidecar.CloudPriceSourceCatalog || plan.Price.TableDate != "" {
			t.Fatalf("%s on %s: %+v, want %d", want.kind, want.shape, plan.Price, want.vm)
		}
	}
	if reads := testCloudGcpCatalogReads(world); reads != 1 {
		t.Fatalf("%d reads of the catalog", reads)
	}
	machine, disk, confidential, ok := sidecar.CloudGcpConnectedPriceForTest(device.adapter, testCloudGcpProject, testCloudGcpRegion)
	if !ok || machine != "CORE+RAM" || disk != "DISK" || confidential != "SNP-CORE+SNP-RAM" {
		t.Fatalf("the connected rate's SKUs: %q, %q, %q, %t", machine, disk, confidential, ok)
	}
	if _, _, _, ok := sidecar.CloudGcpConnectedPriceForTest(device.adapter, "another-project", testCloudGcpRegion); ok {
		t.Fatal("the price went to a project no sign-in read the catalog for")
	}

	// the sign-in lapses, the read stays; a day after it nothing does
	world.clock.Advance(2 * time.Hour)
	if plan := device.plan(t, sidecar.CloudKindIndexer, "cpu-2"); plan.Price == nil || testCloudGcpCatalogReads(world) != 1 {
		t.Fatalf("after the sign-in lapsed: %+v, %d reads", plan.Price, testCloudGcpCatalogReads(world))
	}
	world.clock.Advance(23 * time.Hour)
	if plan := device.plan(t, sidecar.CloudKindIndexer, "cpu-2"); plan.Price != nil || testCloudGcpCatalogReads(world) != 1 {
		t.Fatalf("a day later: %+v, %d reads", plan.Price, testCloudGcpCatalogReads(world))
	}
	if _, _, _, ok := sidecar.CloudGcpConnectedPriceForTest(device.adapter, testCloudGcpProject, testCloudGcpRegion); ok {
		t.Fatal("a connected rate outlived its read")
	}
}

// A price is whole or absent: a resource with no SKU, two of them, a spot or commitment price alone, another unit,
// currency or region, more than one tier, no price, or a version that has not begun leaves an enclave's plan without
// one, and the plan still stands. A later version does not change today's price.
func TestCloudGcpPriceNeedsEachSku(t *testing.T) {
	for _, change := range []struct {
		name   string
		edit   func(skus []testCloudGcpSku) []testCloudGcpSku
		priced bool
	}{
		{name: "every SKU", priced: true, edit: func(skus []testCloudGcpSku) []testCloudGcpSku { return skus }},
		{name: "a later price announced", priced: true, edit: func(skus []testCloudGcpSku) []testCloudGcpSku {
			skus[0].later = "2099-01-01T00:00:00Z"
			return skus
		}},
		{name: "SKUs of other machines and disks beside them", priced: true, edit: func(skus []testCloudGcpSku) []testCloudGcpSku {
			for i, description := range []string{"N2D AMD Custom Instance Core running in Americas", "Spot Preemptible N2D AMD Instance Core running in Americas", "Regional Balanced PD Capacity"} {
				other := skus[0]
				other.id, other.description = fmt.Sprintf("OTHER-%d", i), description
				skus = append(skus, other)
			}
			return skus
		}},
		{name: "no vCPU", edit: func(skus []testCloudGcpSku) []testCloudGcpSku { return skus[1:] }},
		{name: "no confidential memory fee", edit: func(skus []testCloudGcpSku) []testCloudGcpSku { return slices.Delete(skus, 3, 4) }},
		{name: "no disk", edit: func(skus []testCloudGcpSku) []testCloudGcpSku { return skus[:4] }},
		{name: "two SKUs for one resource", edit: func(skus []testCloudGcpSku) []testCloudGcpSku {
			second := skus[4]
			second.id = "DISK-2"
			return append(skus, second)
		}},
		{name: "a commitment's price", edit: func(skus []testCloudGcpSku) []testCloudGcpSku { skus[0].usage = "Commit1Yr"; return skus }},
		{name: "another unit", edit: func(skus []testCloudGcpSku) []testCloudGcpSku { skus[4].unit = "GiBy.h"; return skus }},
		{name: "another currency", edit: func(skus []testCloudGcpSku) []testCloudGcpSku { skus[1].currency = "EUR"; return skus }},
		{name: "another region", edit: func(skus []testCloudGcpSku) []testCloudGcpSku { skus[2].regions = []string{"us-east1"}; return skus }},
		{name: "two tiers", edit: func(skus []testCloudGcpSku) []testCloudGcpSku { skus[4].tier = 100; return skus }},
		{name: "a free resource", edit: func(skus []testCloudGcpSku) []testCloudGcpSku { skus[3].nanos = 0; return skus }},
		{name: "a price past an int64", edit: func(skus []testCloudGcpSku) []testCloudGcpSku { skus[0].units = 9_000_000_000; return skus }},
	} {
		world := newTestCloudGcpWorld(t)
		device := world.adapterDevice(t, nil)
		world.fake.SetCatalogPages(testCloudGcpPages(change.edit(testCloudGcpSkus())))
		device.signIn(t, sidecar.Id{})
		plan := device.plan(t, sidecar.CloudKindAgentsEnclave, "cpu-2")
		if (plan.Price != nil) != change.priced {
			t.Errorf("%s: %+v", change.name, plan.Price)
		}
		if change.priced && plan.Price != nil && plan.Price.VmNanoUsdPerHour != 2*24_000_000+8*3_500_000 {
			t.Errorf("%s: %+v", change.name, plan.Price)
		}
	}
}

// A catalog that cannot be read whole leaves the plan without a price and without an error, and is not asked again at
// once; once it answers, the next plan has its price.
func TestCloudGcpPriceAfterAFailedRead(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	pages := testCloudGcpPages(testCloudGcpSkus())
	world.fake.SetCatalogPages(pages[:2])
	device.signIn(t, sidecar.Id{})
	for range 2 {
		if plan := device.plan(t, sidecar.CloudKindIndexer, "cpu-2"); plan.Price != nil {
			t.Fatalf("a catalog that ends early priced a plan: %+v", plan.Price)
		}
	}
	if reads := testCloudGcpCatalogReads(world); reads != 1 {
		t.Fatalf("%d reads within the retry interval", reads)
	}
	world.fake.SetCatalogPages(pages)
	world.clock.Advance(2 * time.Minute)
	if plan := device.plan(t, sidecar.CloudKindIndexer, "cpu-2"); plan.Price == nil {
		t.Fatal("no price once the catalog answers")
	}
}
