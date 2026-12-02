//go:build !ios_extension && !sidecar_http

package sidecar

// The compute components' settings whose zero means something, in the order NewSidecar's check walks them, on the legs
// that build those components: DESIGN-COMPUTE §11.13's GPU enclaves per tier, Community's none (enclave_settings.go).
var testComputeZeroSettingNames = []string{
	"settings.Enclave.Tiers.Community.GpuEnclaveMaxCount",
	"settings.Enclave.Tiers.Pro.GpuEnclaveMaxCount",
	"settings.Enclave.Tiers.Team.GpuEnclaveMaxCount",
}
