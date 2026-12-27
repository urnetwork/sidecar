//go:build !ios_extension && !sidecar_http && !js

// The wire of a desktop app's two price comparisons (daemon_cloud_offers.go), whose replies are CloudRegionOffer and
// CloudEnclaveOffer rows.

package sidecar

// The comparisons' methods, each a Confirm method: the person's own ask.
const (
	DaemonMethodCloudRegions       = "cloud.regions"
	DaemonMethodCloudEnclaveOffers = "cloud.enclave_offers"
)

// cloud.regions' params: what the person chose. It names no region, which is what the answer compares.
type DaemonCloudRegionsParams struct {
	Network     string `json:"network"`
	Cloud       string `json:"cloud"`
	Kind        string `json:"kind"`
	Shape       string `json:"shape"`
	DataDiskGiB int64  `json:"data_disk_gib,omitempty"`
}

// cloud.enclave_offers' params. It names no cloud: every connected one is matched.
type DaemonCloudEnclaveOffersParams struct {
	Network     string `json:"network"`
	Kind        string `json:"kind"`
	Shape       string `json:"shape"`
	DataDiskGiB int64  `json:"data_disk_gib,omitempty"`
}
