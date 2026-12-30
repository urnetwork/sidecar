//go:build !ios_extension && !sidecar_http

package sidecar

// The compute settings that allow zero, in the order NewSidecar checks them. A zero Harness question timeout never times a
// question out, a zero idle wait or idle test count keeps idle cores out of a first pass (§35.18), and a zero situation
// note token count turns the note off, a zero label, commit or program byte count leaving those out of it
// (harness_settings.go). A template's run with a zero result size keeps no result, with a zero fuzz time fuzzes
// nothing, with zero proposals asks for no property, with zero seeds puts no fault into the code to prove a property by
// (§41.17) and with zero history commits reads no history; its evaluation reads
// back without a limit of age at a zero history age, and proves its approval at every step at a zero proof age. A zero
// .agentx working set spills every payload (QD-641), DESIGN-COMPUTE §29.10 allows a zero catch-up window, and §11.13
// allows zero GPU enclaves per tier. An enclave whose share of the machine's memory for Go is zero sets Go no limit
// (enclave_memory.go). A zero compute policy fetch interval runs no schedule (attest_settings.go). An
// agent asks once for a repo whose group is not formed yet at a zero wait count
// (skill_settings.go), as a list of a person's calendar links or connections does for a secret repo that another of
// their devices is making (calendar_settings.go, oauth_settings.go). Settings from before the skill limits leave both at zero, and the support scope may try a held
// lock again at once (support_settings.go). The cloud wizard's release-file limits are the same AttestSettings, whose
// fetch interval it runs no schedule by.
var testComputeZeroSettingNames = []string{
	"settings.Harness.Deadline.IdleWait",
	"settings.Harness.Deadline.IdleTestCount",
	"settings.Harness.QuestionTimeout",
	"settings.Harness.Situation.TokenCount",
	"settings.Harness.Situation.ProgramByteCount",
	"settings.Harness.Situation.DeviceLabelByteCount",
	"settings.Harness.Situation.CommitCount",
	"settings.Program.TemplateResultMaxByteCount",
	"settings.Program.TemplateFuzzTargetTimeout",
	"settings.Program.TemplateFuzzRunTimeout",
	"settings.Program.TemplateProposalMaxCount",
	"settings.Program.TemplateSeedMaxCount",
	"settings.Program.TemplateHistoryCommitMaxCount",
	"settings.Program.TemplateEval.HistoryMaxAge",
	"settings.Program.TemplateEval.ProofMaxAge",
	"settings.Program.TemplateEval.PracticeSpareTaskCount",
	"settings.Program.ArchiveMemoryMaxByteCount",
	"settings.Program.CatchUpMin",
	"settings.Attest.FetchInterval",
	"settings.Enclave.Memory.GoLimitPercent",
	"settings.Enclave.Tiers.Community.GpuEnclaveMaxCount",
	"settings.Enclave.Tiers.Pro.GpuEnclaveMaxCount",
	"settings.Enclave.Tiers.Team.GpuEnclaveMaxCount",
	"settings.Skill.EnclaveRepoWaitCount",
	"settings.Skill.AgentsRepoWaitCount",
	"settings.Skill.DescriptionCharCount",
	"settings.Skill.TextBodyByteCount",
	"settings.Calendar.LinkListRepoWaitCount",
	"settings.Oauth.ListRepoWaitCount",
	"settings.Support.ScopeRetryInterval",
}
