//go:build !ios_extension && !sidecar_http

package sidecar

// The compute settings that allow zero, in the order NewSidecar checks them. A zero Harness question timeout never times a
// question out, and a zero situation note token count turns the note off, a zero label or commit count leaving those
// out of it (harness_settings.go). A zero .agentx working set spills every
// payload (QD-641), DESIGN-COMPUTE §29.10 allows a zero catch-up window, and §11.13 allows zero GPU enclaves per
// tier. Settings from before the skill limits leave both at zero, and the support scope may try a held lock again at
// once (support_settings.go).
var testComputeZeroSettingNames = []string{
	"settings.Harness.QuestionTimeout",
	"settings.Harness.Situation.TokenCount",
	"settings.Harness.Situation.DeviceLabelByteCount",
	"settings.Harness.Situation.CommitCount",
	"settings.Program.ArchiveMemoryMaxByteCount",
	"settings.Program.CatchUpMin",
	"settings.Enclave.Tiers.Community.GpuEnclaveMaxCount",
	"settings.Enclave.Tiers.Pro.GpuEnclaveMaxCount",
	"settings.Enclave.Tiers.Team.GpuEnclaveMaxCount",
	"settings.Skill.DescriptionCharCount",
	"settings.Skill.TextBodyByteCount",
	"settings.Support.ScopeRetryInterval",
}
