//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

// The cloud wizard's settings that allow zero, in the order NewSidecar checks them. Its enclaves' compute policy fetch
// interval runs no schedule at zero (attest_settings.go).
var testCloudZeroSettingNames = []string{
	"settings.Cloud.Enclave.Attest.FetchInterval",
}
