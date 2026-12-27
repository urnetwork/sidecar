//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What a plan's machine and data disk cost on Google Cloud (DESIGN-COMPUTE §6.6.1, §11.3, §11.7; QD-1541, QD-2027,
// QD-2195), from the Billing Catalog cloud_gcp_price.go streams.
//
//	read     once for every plan: Plan's first call after a person's sign-in reads the catalog through that sign-in and
//	         keeps only the rates the offer's machines and disks need, in memory alone, for PriceMaxAge. With no
//	         sign-in and nothing kept there is no price; nothing is read at startup, by a listing or for a stack that runs
//	SKU      one on-demand SKU per resource and region: its description before " running in " or " in " is exactly the
//	         rule's, its family and unit are the resource's, and it names the region. No such SKU, two of them, more
//	         than one tier, another currency or a rate of zero leaves the resource without a rate
//	price    a machine is its vCPUs and memory, a confidential one also its confidential vCPU and memory fee, the data
//	         disk and the machine's own disks their GiB by the month over PriceHoursPerMonth, each rounded up to a
//	         nano-USD, and its address the settings' price. A resource without a rate, or a sum past an int64, is no
//	         price at all: nothing is left out of a total
//	bound    to the project the catalog was read through and to the SKUs it used, for the connected offers (QD-2195)
//
// The estimate is the list price: neither network traffic nor a discount of the person's account is in it, as with
// AWS's table. The rules below are written from Google's published names and have only met catalog pages this
// repository wrote: a name Google spells otherwise gives no price, never another SKU's.

package sidecar

import (
	"context"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The catalog's category, unit and usage words: identifiers of Google's.
const (
	cloudGcpSkuFamilyCompute = "Compute"
	cloudGcpSkuFamilyStorage = "Storage"
	cloudGcpSkuUsageOnDemand = "OnDemand"
	cloudGcpSkuUnitHour      = "h"
	cloudGcpSkuUnitGibHour   = "GiBy.h"
	cloudGcpSkuUnitGibMonth  = "GiBy.mo"
	cloudGcpSkuCurrency      = "USD"
)

// Money's nanos in one unit, an identifier of its format.
const cloudGcpNanosPerUnit = 1_000_000_000

// The catalog's names of what a vCPU and a GiB of memory are billed as: each SKU's description without its place.
type CloudGcpMachineSkus struct {
	Core string
	Ram  string
}

// How a machine family is billed.
type CloudGcpFamilyPrice struct {
	// The machine itself.
	Machine CloudGcpMachineSkus
	// The fee beside it, by confidential type (CloudGcpConfidentialSevSnp, CloudGcpConfidentialTdx).
	Confidential map[string]CloudGcpMachineSkus
	// The memory of its standard machine types, MiB for each vCPU.
	StandardMibPerVcpu int64
}

// One resource in one region.
type cloudGcpResource struct {
	region      string
	family      string
	unit        string
	description string
}

// The SKU that sells a resource and its price for one of the SKU's units; skuCount past 1 or a nanoUsd of 0 is no rate.
type cloudGcpResourceRate struct {
	sku      string
	nanoUsd  int64
	skuCount int
}

// One whole read of the catalog: what it holds for the offer, the project whose sign-in read it, and when. Read-only
// once made.
type cloudGcpCatalog struct {
	project  string
	observed time.Time
	expires  time.Time
	rates    map[cloudGcpResource]*cloudGcpResourceRate
}

// A plan's price and the SKUs it is made of, the vCPUs' and the memory's joined.
type cloudGcpPlanRate struct {
	price           CloudPrice
	machineSku      string
	diskSku         string
	confidentialSku string
}

// Every resource a VM of the offer can be billed by, in the offer's regions.
func (self *CloudGcpAdapter) catalogResources() map[cloudGcpResource]*cloudGcpResourceRate {
	regions := []string{}
	for _, kindRegions := range self.offer.KindRegions {
		regions = append(regions, kindRegions...)
	}
	resources := map[cloudGcpResource]*cloudGcpResourceRate{}
	for _, region := range regions {
		for _, machineType := range self.offer.ShapeMachineTypes {
			machineFamily := cloudGcpMachineFamily(machineType)
			family := self.settings.PriceFamilies[machineFamily]
			if family == nil {
				continue
			}
			for _, skus := range []CloudGcpMachineSkus{family.Machine, family.Confidential[self.settings.FamilyConfidentialTypes[machineFamily]]} {
				resources[cloudGcpCoreResource(region, skus)] = &cloudGcpResourceRate{}
				resources[cloudGcpRamResource(region, skus)] = &cloudGcpResourceRate{}
			}
			resources[self.diskResource(region, self.settings.DataDiskTypes[machineFamily])] = &cloudGcpResourceRate{}
			resources[self.diskResource(region, self.settings.BootDiskTypes[machineFamily])] = &cloudGcpResourceRate{}
		}
	}
	return resources
}

// A vCPU of skus in region.
func cloudGcpCoreResource(region string, skus CloudGcpMachineSkus) cloudGcpResource {
	return cloudGcpResource{region: region, family: cloudGcpSkuFamilyCompute, unit: cloudGcpSkuUnitHour, description: skus.Core}
}

// A GiB of skus' memory in region.
func cloudGcpRamResource(region string, skus CloudGcpMachineSkus) cloudGcpResource {
	return cloudGcpResource{region: region, family: cloudGcpSkuFamilyCompute, unit: cloudGcpSkuUnitGibHour, description: skus.Ram}
}

// A GiB of a disk of diskType in region.
func (self *CloudGcpAdapter) diskResource(region string, diskType string) cloudGcpResource {
	return cloudGcpResource{
		region: region, family: cloudGcpSkuFamilyStorage, unit: cloudGcpSkuUnitGibMonth,
		description: self.settings.PriceDisks[diskType],
	}
}

// Takes sku's rate at now into each of rates it sells.
func cloudGcpTakeSku(rates map[cloudGcpResource]*cloudGcpResourceRate, sku CloudGcpPriceSku, now time.Time) {
	if sku.UsageType != cloudGcpSkuUsageOnDemand {
		return
	}
	description, _, placed := strings.Cut(sku.Description, " running in ")
	if !placed {
		description, _, _ = strings.Cut(sku.Description, " in ")
	}
	if description == "" {
		// a resource the settings name no SKU for
		return
	}
	// the version in effect: the newest that has begun, the page's reader having checked their order
	var version *CloudGcpPriceVersion
	for i := range sku.PricingInfo {
		if !now.Before(sku.PricingInfo[i].EffectiveTime) {
			version = &sku.PricingInfo[i]
		}
	}
	if version == nil {
		return
	}
	nanoUsd := cloudGcpNanoUsd(version)
	for _, region := range slices.Compact(slices.Sorted(slices.Values(sku.ServiceRegions))) {
		rate := rates[cloudGcpResource{region: region, family: sku.ResourceFamily, unit: version.UsageUnit, description: description}]
		if rate != nil {
			rate.sku, rate.nanoUsd = sku.SkuId, nanoUsd
			rate.skuCount += 1
		}
	}
}

// The price of one of version's units in nano-USD, 0 where it is not one flat positive price in USD.
func cloudGcpNanoUsd(version *CloudGcpPriceVersion) int64 {
	if len(version.TieredRates) != 1 {
		return 0
	}
	tier := version.TieredRates[0]
	start, err := tier.StartUsageAmount.Float64()
	if err != nil || start != 0 || tier.CurrencyCode != cloudGcpSkuCurrency || tier.Units < 0 || tier.Nanos < 0 ||
		(math.MaxInt64-int64(tier.Nanos))/cloudGcpNanosPerUnit < tier.Units {
		return 0
	}
	return tier.Units*cloudGcpNanosPerUnit + int64(tier.Nanos)
}

// amount of divisor's parts of a unit at nanoUsd a unit, rounded up; false past an int64.
func cloudGcpAmount(nanoUsd int64, amount int64, divisor int64) (int64, bool) {
	product := new(big.Int).Mul(big.NewInt(nanoUsd), big.NewInt(amount))
	product.Add(product, big.NewInt(divisor-1)).Div(product, big.NewInt(divisor))
	return product.Int64(), product.IsInt64()
}

// The vCPUs and memory in MiB of a family's standard machine type, <family>-standard-<vCPUs>; false for another.
func (self *CloudGcpFamilyPrice) standard(machineType string) (int64, int64, bool) {
	parts := strings.Split(machineType, "-")
	if self == nil || len(parts) != 3 || parts[1] != "standard" || self.StandardMibPerVcpu <= 0 {
		return 0, 0, false
	}
	vcpus, err := strconv.ParseInt(parts[2], 10, 32)
	if err != nil || vcpus <= 0 || math.MaxInt64/self.StandardMibPerVcpu < vcpus {
		return 0, 0, false
	}
	return vcpus, vcpus * self.StandardMibPerVcpu, true
}

// The price of vcpus and memoryMib billed by skus in region, and the SKUs; false where either has no rate.
func (self *cloudGcpCatalog) machine(region string, skus CloudGcpMachineSkus, vcpus int64, memoryMib int64) (int64, string, bool) {
	core, ram := self.rates[cloudGcpCoreResource(region, skus)], self.rates[cloudGcpRamResource(region, skus)]
	if !core.sold() || !ram.sold() {
		return 0, "", false
	}
	coreNanoUsd, coreOk := cloudGcpAmount(core.nanoUsd, vcpus, 1)
	ramNanoUsd, ramOk := cloudGcpAmount(ram.nanoUsd, memoryMib, 1024)
	if !coreOk || !ramOk || math.MaxInt64-coreNanoUsd < ramNanoUsd {
		return 0, "", false
	}
	return coreNanoUsd + ramNanoUsd, core.sku + "+" + ram.sku, true
}

// Whether exactly one SKU sells the resource, at a price.
func (self *cloudGcpResourceRate) sold() bool {
	return self != nil && self.skuCount == 1 && 0 < self.nanoUsd
}

// The price in catalog of a VM of kind on machineType in region with dataDiskGib, nil where the catalog leaves any part
// of it without one.
func (self *CloudGcpAdapter) rateIn(catalog *cloudGcpCatalog, kind string, machineType string, region string, dataDiskGib int64) *cloudGcpPlanRate {
	machineFamily := cloudGcpMachineFamily(machineType)
	family := self.settings.PriceFamilies[machineFamily]
	vcpus, memoryMib, ok := family.standard(machineType)
	if catalog == nil || !ok || dataDiskGib <= 0 || self.settings.PriceHoursPerMonth <= 0 {
		return nil
	}
	rate := &cloudGcpPlanRate{price: CloudPrice{Source: CloudPriceSourceCatalog}}
	rate.price.VmNanoUsdPerHour, rate.machineSku, ok = catalog.machine(region, family.Machine, vcpus, memoryMib)
	if !ok {
		return nil
	}
	if cloudGcpKindIsEnclave(kind) {
		fee, sku, ok := catalog.machine(region, family.Confidential[self.settings.FamilyConfidentialTypes[machineFamily]], vcpus, memoryMib)
		if !ok || math.MaxInt64-rate.price.VmNanoUsdPerHour < fee {
			return nil
		}
		rate.price.VmNanoUsdPerHour += fee
		rate.confidentialSku = sku
	}
	disk, own := catalog.rates[self.diskResource(region, self.settings.DataDiskTypes[machineFamily])], catalog.rates[self.diskResource(region, self.settings.BootDiskTypes[machineFamily])]
	if !disk.sold() || !own.sold() {
		return nil
	}
	ownGib := self.settings.BootDiskGiB
	if cloudGcpKindIsEnclave(kind) {
		ownGib += CloudEnclaveScratchGiB
	}
	ownOk := false
	rate.price.DiskNanoUsdPerHour, ok = cloudGcpAmount(disk.nanoUsd, dataDiskGib, self.settings.PriceHoursPerMonth)
	rate.price.BootDiskNanoUsdPerHour, ownOk = cloudGcpAmount(own.nanoUsd, ownGib, self.settings.PriceHoursPerMonth)
	if !ok || !ownOk {
		return nil
	}
	rate.price.AddressNanoUsdPerHour = self.settings.PriceAddressNanoUsdPerHour
	rate.diskSku = disk.sku
	return rate
}

// The catalog in memory where it is current at now, nil otherwise.
func (self *CloudGcpAdapter) currentCatalog(now time.Time) *cloudGcpCatalog {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	catalog := self.catalog
	if catalog == nil || now.Before(catalog.observed) || !now.Before(catalog.expires) {
		return nil
	}
	return catalog
}

// A current catalog for a plan: the one in memory, read anew through the person's sign-in where it is not current or was
// read for another project than the one they are signed in to, whose catalog never prices this one's plan. Nil where there
// is none and it could not be read; a failed read is not tried again for PriceRetryInterval. ctx's own end is the only
// error.
func (self *CloudGcpAdapter) planCatalog(ctx context.Context) (*cloudGcpCatalog, error) {
	select {
	case self.catalogRead <- struct{}{}:
		defer func() { <-self.catalogRead }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	now := self.api.clock.Now()
	kept := self.currentCatalog(now)
	setup := self.priceSetup(now)
	if setup != nil && kept != nil && kept.project != setup.project {
		kept = nil
	}
	if setup == nil || kept != nil || now.Before(self.catalogRetry) {
		return kept, nil
	}
	token, done, err := self.setupToken(setup)
	if err != nil {
		return nil, nil
	}
	defer done()
	readCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := self.api.clock.AfterFunc(self.settings.PriceReadTimeout, cancel)
	defer stop()
	catalog := &cloudGcpCatalog{
		project: setup.project, observed: now, expires: now.Add(self.settings.PriceMaxAge), rates: self.catalogResources(),
	}
	err = self.api.readCatalog(readCtx, token, func(sku CloudGcpPriceSku) error {
		cloudGcpTakeSku(catalog.rates, sku, now)
		return nil
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		// no price is a plan's to have (QD-2027), so the read's failure is not the plan's
		self.catalogRetry = self.api.clock.Now().Add(self.settings.PriceRetryInterval)
		return nil, nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.catalog = catalog
	return catalog, nil
}

// The live sign-in a catalog is read through: a new stack's, else the first by stack id; nil for none.
func (self *CloudGcpAdapter) priceSetup(now time.Time) *cloudGcpSetup {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ids := []Id{}
	for id, setup := range self.setups {
		if setup.token.live(now) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	// the zero id, a new stack's, sorts first
	return self.setups[slices.MinFunc(ids, func(a Id, b Id) int { return a.Cmp(b) })]
}
