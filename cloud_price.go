//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A plan's price (question storage-plan-cloud-prices, QD-1541): live on GCP through the Billing Catalog, decoded as a
// stream by its adapter; on AWS from the dated price table each promoted release publishes, listed in its sums. The
// person's cloud bills it; no call reaches the compute balance, a reserve or gamma (D-BAL-16). The engine only carries
// and checks what an adapter answers.

package sidecar

import (
	"fmt"
	"slices"
)

// A price as the wizard shows it, per hour, in nano-USD, and where it came from.
type CloudPrice struct {
	// The VM's and its data disk's hourly prices, each at least zero.
	VmNanoUsdPerHour   int64 `json:"vm_nano_usd_per_hour"`
	DiskNanoUsdPerHour int64 `json:"disk_nano_usd_per_hour"`
	// The hourly prices of what comes with every VM: its own disks, which go with it (the boot disk and an enclave's
	// scratch disk), and its public address.
	BootDiskNanoUsdPerHour int64 `json:"boot_disk_nano_usd_per_hour,omitempty"`
	AddressNanoUsdPerHour  int64 `json:"address_nano_usd_per_hour,omitempty"`
	// "catalog" for GCP's live Billing Catalog, "table" for a release's published table.
	Source string `json:"source"`
	// The table's date, YYYY-MM-DD, for a table's price; "" for the catalog's.
	TableDate string `json:"table_date,omitempty"`
}

// A price's sources.
const (
	CloudPriceSourceCatalog = "catalog"
	CloudPriceSourceTable   = "table"
)

// A release's published price table: its date and each region's machine types' and disk's hourly prices.
type CloudPriceTable struct {
	Date string `json:"date"`
	// Region, then machine type, to the VM's nano-USD per hour.
	VmNanoUsdPerHour map[string]map[string]int64 `json:"vm_nano_usd_per_hour"`
	// Region to a GiB of data disk's nano-USD per hour.
	DiskGibNanoUsdPerHour map[string]int64 `json:"disk_gib_nano_usd_per_hour"`
	// Region to a public IPv4 address's nano-USD per hour.
	AddressNanoUsdPerHour map[string]int64 `json:"address_nano_usd_per_hour"`
}

// Everything the stack costs for an hour in which its VM runs. Only of a price that check took.
func (self *CloudPrice) hourNanoUsd() uint64 {
	return uint64(self.VmNanoUsdPerHour) + uint64(self.DiskNanoUsdPerHour) + uint64(self.BootDiskNanoUsdPerHour) + uint64(self.AddressNanoUsdPerHour)
}

// The most nano-USD an hour of anything here may cost, far above every price there is, so that no sum overflows.
const cloudPriceMaxNanoUsdPerHour = 1_000_000_000_000_000

// The plan's price from the table, nil without error where the table does not list the region or machine type.
func (self *CloudPriceTable) Price(plan *CloudPlan) (*CloudPrice, error) {
	if self == nil || plan == nil {
		return nil, nil
	}
	types, ok := self.VmNanoUsdPerHour[plan.Region]
	if !ok {
		return nil, nil
	}
	vm, ok := types[plan.MachineType]
	if !ok {
		return nil, nil
	}
	disk := self.DiskGibNanoUsdPerHour[plan.Region] * plan.DataDiskGiB
	price := &CloudPrice{VmNanoUsdPerHour: vm, DiskNanoUsdPerHour: disk, AddressNanoUsdPerHour: self.AddressNanoUsdPerHour[plan.Region], Source: CloudPriceSourceTable, TableDate: self.Date}
	if err := price.check(); err != nil {
		return nil, err
	}
	return price, nil
}

// Refuses a price that is negative or of no known source.
func (self *CloudPrice) check() error {
	if self == nil {
		return nil
	}
	isOutside := func(nanoUsd int64) bool { return nanoUsd < 0 || cloudPriceMaxNanoUsdPerHour < nanoUsd }
	if isOutside(self.VmNanoUsdPerHour) || isOutside(self.DiskNanoUsdPerHour) || isOutside(self.BootDiskNanoUsdPerHour) ||
		isOutside(self.AddressNanoUsdPerHour) || !slices.Contains([]string{CloudPriceSourceCatalog, CloudPriceSourceTable}, self.Source) {
		return fmt.Errorf("%w: the cloud's price is malformed", ErrCloud)
	}
	return nil
}
