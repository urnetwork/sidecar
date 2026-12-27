//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// AWS's list prices for the wizard's plan (question storage-plan-cloud-prices, QD-1541; DESIGN-COMPUTE.md §11.3,
// §11.7's step 1): AWS has no price API the kept credential's role reaches, so each promoted release publishes a dated
// table, listed in its sums, of each offered region's on-demand hourly price per instance type and per GiB of gp3
// volume, and CloudAwsSettings.PriceTable carries it. An enclave on shared tenancy adds SevSnpFeePercent of the
// on-demand rate (§11.3). A plan whose region or type the table does not list, or a build no release set a table in,
// shows no price, as the engine allows; the person's AWS account bills the stack, never the compute balance (D-BAL-16).

package sidecar

import (
	"fmt"
	"time"
)

// An EC2 instance type's name, as the table keys them.
var cloudAwsInstanceTypePattern = &lazyRegexp{expression: `^[a-z][a-z0-9-]*\.[a-z0-9]+$`}

// Refuses a price table that is not dated YYYY-MM-DD, names a region or instance type out of AWS's forms, or holds a
// negative price; the zero table, undated and empty, is no table.
func checkCloudAwsPriceTable(table *CloudPriceTable) error {
	if table.Date == "" && len(table.VmNanoUsdPerHour) == 0 && len(table.DiskGibNanoUsdPerHour) == 0 {
		return nil
	}
	if _, err := time.Parse(time.DateOnly, table.Date); err != nil {
		return fmt.Errorf("%w: the price table is not dated", errCloudAwsSettings)
	}
	for region, types := range table.VmNanoUsdPerHour {
		if !cloudAwsRegionPattern.MatchString(region) {
			return fmt.Errorf("%w: the price table names a malformed region", errCloudAwsSettings)
		}
		for instanceType, price := range types {
			if !cloudAwsInstanceTypePattern.MatchString(instanceType) || price < 0 {
				return fmt.Errorf("%w: the price table holds a malformed price", errCloudAwsSettings)
			}
		}
	}
	for _, prices := range []map[string]int64{table.DiskGibNanoUsdPerHour, table.AddressNanoUsdPerHour} {
		for region, price := range prices {
			if !cloudAwsRegionPattern.MatchString(region) || price < 0 {
				return fmt.Errorf("%w: the price table holds a malformed disk or address price", errCloudAwsSettings)
			}
		}
	}
	return nil
}

// The plan's price from the release's table, the SEV-SNP fee added for an enclave; nil where no table is set or it
// lists not the plan's region and type.
func cloudAwsPlanPrice(settings *cloudAwsConfig, plan *CloudPlan) (*CloudPrice, error) {
	price, err := (&settings.PriceTable).Price(plan)
	if err != nil || price == nil {
		return nil, err
	}
	ownDisksGiB := int64(CloudAwsBootDiskGiB)
	if cloudAwsKindIsEnclave(plan.Kind) {
		ownDisksGiB += CloudEnclaveScratchGiB
		price.VmNanoUsdPerHour += price.VmNanoUsdPerHour * settings.SevSnpFeePercent / 100
	}
	price.BootDiskNanoUsdPerHour = settings.PriceTable.DiskGibNanoUsdPerHour[plan.Region] * ownDisksGiB
	if err := price.check(); err != nil {
		return nil, err
	}
	return price, nil
}
