//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// The bridge cloud_gcp_rate_test.go reaches the connected offers' price through, as cloud_gcp_export_test.go's.

package sidecar

// The SKUs of the connected price of an agents' enclave on cpu-2 with 10 GiB in region for project: the machine's, the
// disk's and the confidential fee's; false where there is none.
func CloudGcpConnectedPriceForTest(adapter *CloudGcpAdapter, project string, region string) (string, string, string, bool) {
	rate, ok := adapter.connectedCatalogPrice(project, CloudPlanArgs{Cloud: CloudGcp, Kind: CloudKindAgentsEnclave, Shape: "cpu-2", Region: region, DataDiskGiB: 10})
	return rate.machineSku, rate.diskSku, rate.confidentialSku, ok
}

// The catalog in memory as another project's sign-in would have read it.
func CloudGcpCatalogOfProjectForTest(adapter *CloudGcpAdapter, project string) {
	adapter.stateLock.Lock()
	defer adapter.stateLock.Unlock()
	catalog := *adapter.catalog
	catalog.project = project
	adapter.catalog = &catalog
}
