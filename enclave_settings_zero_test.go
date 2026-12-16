//go:build !ios_extension && !sidecar_http

package sidecar

// The compute settings that allow zero, in the order NewSidecar checks them. An attended question with a zero timeout
// waits until an answer or a stop (harness_settings.go), a zero .agentx working set spills every payload (QD-641),
// DESIGN-COMPUTE §29.10 allows a zero catch-up window, and §11.13 allows zero GPU enclaves per tier. Settings from
// before the skill limits leave both at zero, and the support scope may try a held lock again at once
// (support_settings.go).
var testComputeZeroSettingNames = []string{
	"settings.Harness.QuestionTimeout",
	"settings.Program.ArchiveMemoryMaxByteCount",
	"settings.Program.CatchUpMin",
	"settings.Enclave.Tiers.Community.GpuEnclaveMaxCount",
	"settings.Enclave.Tiers.Pro.GpuEnclaveMaxCount",
	"settings.Enclave.Tiers.Team.GpuEnclaveMaxCount",
	"settings.Skill.DescriptionCharCount",
	"settings.Skill.TextBodyByteCount",
	"settings.Support.ScopeRetryInterval",
}
