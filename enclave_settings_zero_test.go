//go:build !ios_extension && !sidecar_http

package sidecar

// The compute settings that allow zero, in the order NewSidecar checks them. DESIGN-COMPUTE §29.10 allows a zero
// catch-up window, §11.13 allows zero GPU enclaves per tier, settings from before the skill limits leave the skill's
// two legacy limits at zero, and the support scope may try a held lock again at once (support_settings.go).
var testComputeZeroSettingNames = []string{
	"settings.Program.CatchUpMin",
	"settings.Enclave.Tiers.Community.GpuEnclaveMaxCount",
	"settings.Enclave.Tiers.Pro.GpuEnclaveMaxCount",
	"settings.Enclave.Tiers.Team.GpuEnclaveMaxCount",
	"settings.Skill.DescriptionCharCount",
	"settings.Skill.TextBodyByteCount",
	"settings.Support.ScopeRetryInterval",
}
