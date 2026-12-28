//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// QD-2195. T3 may show an already verifiable price on the connected
// account. It cannot obtain a new plan or ask a cloud for a price.
package sidecar

import (
	"math"
	"time"
)

// An already checked result from the Billing Catalog, bound to this
// exact project and machine, disk and confidential-compute SKUs.
type cloudConnectedRate struct {
	project           string
	plan              CloudPlanArgs
	machine           string
	machineSku        string
	diskSku           string
	confidentialSku   string
	price             CloudPrice
	observed, expires time.Time
}

// Only an in-process adapter with a complete, previously verified
// catalog result can supply one.
type cloudConnectedCatalog interface {
	connectedCatalogPrice(project string, plan CloudPlanArgs) (cloudConnectedRate, bool)
}

// See cloudConnectedCatalog. The catalog a sign-in to the same project
// read for a plan, while it is current. Nothing is asked of Google here.
func (self *CloudGcpAdapter) connectedCatalogPrice(project string, plan CloudPlanArgs) (cloudConnectedRate, bool) {
	catalog := self.currentCatalog(self.api.clock.Now())
	if catalog == nil || project == "" || catalog.project != project {
		return cloudConnectedRate{}, false
	}
	machine := self.offer.ShapeMachineTypes[plan.Shape]
	rate := self.rateIn(catalog, plan.Kind, machine, plan.Region, plan.DataDiskGiB)
	if rate == nil || rate.confidentialSku == "" {
		return cloudConnectedRate{}, false
	}
	return cloudConnectedRate{
		project: project, plan: plan, machine: machine, machineSku: rate.machineSku, diskSku: rate.diskSku,
		confidentialSku: rate.confidentialSku, price: rate.price, observed: catalog.observed, expires: catalog.expires,
	}, true
}

// Verify the exact release entries before multiplying anything. In
// particular a missing disk entry would otherwise price it at zero.
func cloudConnectedAws(settings *CloudSettings, request CloudPlanArgs, machine string, now time.Time) *CloudPrice {
	config, err := newCloudAwsConfig(settings)
	if err != nil || config.SevSnpFeePercent <= 0 || request.DataDiskGiB <= 0 ||
		config.offer.ShapeMachineTypes[request.Shape] != machine || CloudEnclaveMachine(CloudAws, machine) != "sev-snp" {
		return nil
	}
	table := config.PriceTable
	date, err := time.Parse(time.DateOnly, table.Date)
	if err != nil || date.After(now) {
		return nil
	}
	vm := table.VmNanoUsdPerHour[request.Region][machine]
	disk := table.DiskGibNanoUsdPerHour[request.Region]
	if vm <= 0 || disk <= 0 || request.DataDiskGiB > math.MaxInt64/disk ||
		vm > math.MaxInt64/config.SevSnpFeePercent || vm > math.MaxInt64-vm*config.SevSnpFeePercent/100 {
		return nil
	}
	price, err := cloudAwsPlanPrice(config, &CloudPlan{Cloud: CloudAws, Region: request.Region, Kind: request.Kind,
		Shape: request.Shape, MachineType: machine, DataDiskGiB: request.DataDiskGiB})
	if err != nil || price == nil || price.Source != CloudPriceSourceTable || price.TableDate != table.Date ||
		price.VmNanoUsdPerHour <= vm || price.DiskNanoUsdPerHour != disk*request.DataDiskGiB {
		return nil
	}
	return price
}

// The provider's checked terms participate in the second read, so a
// repriced disk or a new SKU invalidates even an unchanged total.
func (self *CloudWizard) connectedPrice(request CloudPlanArgs, account string) *cloudConnectedRate {
	adapter, err := self.checkOffer(&request)
	if err != nil || !cloudEnclaveKind(request.Kind) || account == "" || self.canMake(adapter, request.Kind) != nil {
		return nil
	}
	offer := self.settings.Clouds[request.Cloud]
	machine := offer.ShapeMachineTypes[request.Shape]
	if request.DataDiskGiB == 0 {
		request.DataDiskGiB = offer.DataDiskMinGiB
	}
	if request.DataDiskGiB <= 0 || machine == "" {
		return nil
	}
	now := self.args.Now()
	switch request.Cloud {
	case CloudAws:
		if !cloudAwsAccountPattern.MatchString(account) {
			return nil
		}
		price := cloudConnectedAws(self.settings, request, machine, now)
		if price == nil {
			return nil
		}
		return &cloudConnectedRate{project: account, plan: request, machine: machine, price: *price}
	case CloudGcp:
		catalog, ok := adapter.(cloudConnectedCatalog)
		if !ok || !cloudGcpIsProjectId(account) {
			return nil
		}
		rate, ok := catalog.connectedCatalogPrice(account, request)
		if !ok || rate.project != account || rate.plan != request || rate.machine != machine ||
			rate.price.Source != CloudPriceSourceCatalog || rate.price.TableDate != "" ||
			rate.price.VmNanoUsdPerHour <= 0 || rate.price.DiskNanoUsdPerHour <= 0 ||
			rate.machineSku == "" || rate.diskSku == "" || rate.confidentialSku == "" ||
			rate.machineSku == rate.diskSku || rate.machineSku == rate.confidentialSku || rate.diskSku == rate.confidentialSku ||
			rate.observed.IsZero() || rate.observed.After(now) || !now.Before(rate.expires) {
			return nil
		}
		return &rate
	}
	return nil
}
