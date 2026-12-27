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
	"github.com/urnetwork/sidecar/sidecartest"
)

// The catalog of an n2d machine and its disk in the world's region: a vCPU at 0.02, a GiB of memory at 0.003, the
// confidential fees 0.004 and 0.0005 an hour, and a GiB of disk 0.146 a month, 0.0002 an hour.
func testCloudGcpSkus() []sidecartest.FakeGcpSku {
	return sidecartest.FakeGcpEnclaveSkus("n2d", testCloudGcpRegion, "us-east1")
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
	world.fake.SetCatalogPages(sidecartest.FakeGcpCatalogPages(testCloudGcpSkus()))
	if plan := device.plan(t, sidecar.CloudKindIndexer, "cpu-2"); plan.Price != nil || len(world.fake.Calls()) != 0 {
		t.Fatalf("with no sign-in: %+v, %d calls", plan.Price, len(world.fake.Calls()))
	}
	device.signIn(t, sidecar.Id{})
	for _, want := range []struct {
		kind  string
		shape string
		vm    int64
		// the machine's own disks, in GiB
		own int64
	}{
		// 2 vCPUs and 8 GiB, then 8 and 32
		{kind: sidecar.CloudKindIndexer, shape: "cpu-2", vm: 2*20_000_000 + 8*3_000_000, own: 20},
		{kind: sidecar.CloudKindIndexerEnclave, shape: "cpu-2", vm: 2*24_000_000 + 8*3_500_000, own: 20 + 32},
		{kind: sidecar.CloudKindAgentsEnclave, shape: "cpu-8", vm: 8*24_000_000 + 32*3_500_000, own: 20 + 32},
	} {
		plan := device.plan(t, want.kind, want.shape)
		if plan.Price == nil || plan.Price.VmNanoUsdPerHour != want.vm || plan.Price.DiskNanoUsdPerHour != 10*200_000 ||
			plan.Price.BootDiskNanoUsdPerHour != want.own*200_000 || plan.Price.AddressNanoUsdPerHour != 5_000_000 ||
			plan.Price.Source != sidecar.CloudPriceSourceCatalog || plan.Price.TableDate != "" {
			t.Fatalf("%s on %s: %+v, want %d", want.kind, want.shape, plan.Price, want.vm)
		}
	}
	if reads := testCloudGcpCatalogReads(world); reads != 1 {
		t.Fatalf("%d reads of the catalog", reads)
	}
	machine, disk, confidential, ok := sidecar.CloudGcpConnectedPriceForTest(device.adapter, testCloudGcpProject, testCloudGcpRegion)
	if !ok || machine != "N2D-CORE+N2D-RAM" || disk != "DISK" || confidential != "N2D-FEE-CORE+N2D-FEE-RAM" {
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
		edit   func(skus []sidecartest.FakeGcpSku) []sidecartest.FakeGcpSku
		priced bool
	}{
		{name: "every SKU", priced: true, edit: func(skus []sidecartest.FakeGcpSku) []sidecartest.FakeGcpSku { return skus }},
		{name: "a later price announced", priced: true, edit: func(skus []sidecartest.FakeGcpSku) []sidecartest.FakeGcpSku {
			skus[0].Later = "2099-01-01T00:00:00Z"
			return skus
		}},
		{name: "SKUs of other machines and disks beside them", priced: true, edit: func(skus []sidecartest.FakeGcpSku) []sidecartest.FakeGcpSku {
			for i, description := range []string{"N2D AMD Custom Instance Core running in Americas", "Spot Preemptible N2D AMD Instance Core running in Americas", "Regional Balanced PD Capacity"} {
				other := skus[0]
				other.Id, other.Description = fmt.Sprintf("OTHER-%d", i), description
				skus = append(skus, other)
			}
			return skus
		}},
		{name: "no vCPU", edit: func(skus []sidecartest.FakeGcpSku) []sidecartest.FakeGcpSku { return skus[1:] }},
		{name: "no confidential memory fee", edit: func(skus []sidecartest.FakeGcpSku) []sidecartest.FakeGcpSku { return slices.Delete(skus, 3, 4) }},
		{name: "no disk", edit: func(skus []sidecartest.FakeGcpSku) []sidecartest.FakeGcpSku { return skus[:4] }},
		{name: "two SKUs for one resource", edit: func(skus []sidecartest.FakeGcpSku) []sidecartest.FakeGcpSku {
			second := skus[4]
			second.Id = "DISK-2"
			return append(skus, second)
		}},
		{name: "a commitment's price", edit: func(skus []sidecartest.FakeGcpSku) []sidecartest.FakeGcpSku { skus[0].Usage = "Commit1Yr"; return skus }},
		{name: "another unit", edit: func(skus []sidecartest.FakeGcpSku) []sidecartest.FakeGcpSku { skus[4].Unit = "GiBy.h"; return skus }},
		{name: "another currency", edit: func(skus []sidecartest.FakeGcpSku) []sidecartest.FakeGcpSku { skus[1].Currency = "EUR"; return skus }},
		{name: "another region", edit: func(skus []sidecartest.FakeGcpSku) []sidecartest.FakeGcpSku {
			skus[2].Regions = []string{"us-east1"}
			return skus
		}},
		{name: "two tiers", edit: func(skus []sidecartest.FakeGcpSku) []sidecartest.FakeGcpSku { skus[4].Tier = 100; return skus }},
		{name: "a free resource", edit: func(skus []sidecartest.FakeGcpSku) []sidecartest.FakeGcpSku { skus[3].Nanos = 0; return skus }},
		{name: "a price past an int64", edit: func(skus []sidecartest.FakeGcpSku) []sidecartest.FakeGcpSku {
			skus[0].Units = 9_000_000_000
			return skus
		}},
	} {
		world := newTestCloudGcpWorld(t)
		device := world.adapterDevice(t, nil)
		world.fake.SetCatalogPages(sidecartest.FakeGcpCatalogPages(change.edit(testCloudGcpSkus())))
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
	pages := sidecartest.FakeGcpCatalogPages(testCloudGcpSkus())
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

// A catalog read for one project prices no plan of a person signed in to another, neither while theirs cannot be read nor
// before it is asked for again.
func TestCloudGcpPriceIsItsProjects(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	pages := sidecartest.FakeGcpCatalogPages(testCloudGcpSkus())
	world.fake.SetCatalogPages(pages)
	device.signIn(t, sidecar.Id{})
	if plan := device.plan(t, sidecar.CloudKindIndexer, "cpu-2"); plan.Price == nil {
		t.Fatal("no price from the project's own catalog")
	}
	sidecar.CloudGcpCatalogOfProjectForTest(device.adapter, "another-project")
	world.fake.SetCatalogPages(pages[:2])
	for range 2 {
		if plan := device.plan(t, sidecar.CloudKindIndexer, "cpu-2"); plan.Price != nil {
			t.Fatalf("another project's catalog priced the plan: %+v", plan.Price)
		}
	}
	world.fake.SetCatalogPages(pages)
	world.clock.Advance(2 * time.Minute)
	if plan := device.plan(t, sidecar.CloudKindIndexer, "cpu-2"); plan.Price == nil {
		t.Fatal("no price once the project's catalog answers")
	}
}
