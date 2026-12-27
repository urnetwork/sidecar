//go:build !ios_extension && !sidecar_http

// The models key's settings, DESIGN-COMPUTE §16.4's, with the member's harness config file the key lives in (DESIGN
// §16.7; plan-MCP-harness-config-schema #1), which CACL's tasks fill. Every limit, size, count, time, interval,
// threshold, retry or budget the component reads is a field here, its default set only in DefaultModelsKeySettings,
// protocol and format limits included; only identifiers stay constants (QD-702). The struct is created by the compute
// skeleton (CARCH-M11-01, CONTRACTS C-38), so no later task edits settings.go: SidecarSettings holds it, and
// DefaultSidecarSettings sets it from DefaultModelsKeySettings.
//
// Only the legs that run compute build this file. The forwarding leg, which runs only IP and port forwarding (owner
// decision 197), and the page Worker's sidecar_http leg, which gets no compute surface (DESIGN-COMPUTE §15.4), declare
// an empty stand-in instead (sidecar_compute_leg.go).

package sidecar

import "time"

// DESIGN-COMPUTE §16.4, the person's models key: the default model, TEE-only, the models allowed and each harness's
// tiers; and the member's harness config file that holds it beside the other compute keys (CACL-M11-01).
type ModelsKeySettings struct {
	// The harness config file's cap, in bytes: 64 KiB (plan-MCP-harness-config-schema #1). A format limit every reader
	// and writer of the file shares: a version past it reads as unreadable, defaults and a config_unreadable gap, and
	// a write that would pass it is refused with nothing written. Must be positive.
	ConfigMaxByteCount int
	// The most versions of the file one read passes over, a removed device's, an enclave's or a tagged sidecar's
	// (DESIGN-COMPUTE §16.6's reading row), each a round with evs: 256. The next read goes on from there, and until one
	// reaches the end the file is not read to its end, never an older copy. Must be positive.
	ConfigReadVersionMaxCount int
	// The most devices the file names whose versions count no longer: 16. Must be positive.
	ConfigPassedOverMaxCount int
	// How many times one write tries, reading the file again and applying its change again each time another write
	// landed first: 4, past which ErrHarnessConfigConflict and nothing written. Must be positive.
	ConfigWriteAttemptCount int
	// How long a read of the file for a start or for a model on this device waits before the store counts as silent, 3 s, and how long
	// the steps after it then take the device's own copy without waiting again, 10 s (models_member_held.go).
	ConfigOfflineAfter   time.Duration
	ConfigSilenceTimeout time.Duration
	// How many times one read of the standing instructions tries, starting over each time the network's config moved on
	// while it read: 4, past which ErrHarnessConfigUnavailable. An agents' enclave reads its sponsor's file as often,
	// starting over each time the vault's other writers overtook it, past which the read's own error, and so does a
	// person's own change of the file. A nonpositive count tries once.
	ConfigReadAttemptCount int
	// How long a person's own write of the file waits, starting over, while the network's config moves on under it
	// (Sidecar.harnessConfigAct), and how often it looks: 20 s, as an act on mail and a mount wait for a first key, and
	// 50 ms. Past it ErrHarnessConfigMoving. A nonpositive timeout tries once.
	ConfigWriteMovedTimeout  time.Duration
	ConfigWriteMovedInterval time.Duration
	// How long a run's read of the file waits for the store before the file as last read answers in its place
	// (MemberHarnessConfig.ReadKept; D-PAR-10): 2 s. Must be positive.
	ConfigReadWaitTimeout time.Duration
	// How long a read of the current model rule, a model call and its way out wait for the policy of a head this device has
	// applied and is still installing (Sidecar.settledPolicy), and how often they look: 5 s, far past one install, and
	// 50 ms. Past it the read or the call is refused, the policy unread. Must be positive.
	ReadRuleMovedTimeout  time.Duration
	ReadRuleMovedInterval time.Duration
	// How a person's first change waits for the vault this device files for it (RecordVault.Ensure): one second at a
	// time, for a minute. Nil takes the default.
	Vault *RecordVaultSettings
	// The most UTF-8 bytes the person's standing instructions hold (DESIGN-COMPUTE §33.7): 8 KiB, the format's own
	// limit, which every device that reads or writes them shares. A longer text is refused, on write and on read
	// (ErrHarnessInstructionsInvalid). Nonpositive takes the default.
	InstructionsMaxByteCount int
	// The most globs `allow` holds: 64. A key with more is refused.
	AllowMaxCount int
	// The most `*` one glob holds: 4, which bounds what one match costs. A glob is also no longer than a canonical
	// name (InferSettings.NameMaxByteCount), since it lies within one.
	AllowGlobWildcardMaxCount int
	// The most entries `agents` holds: 256. A key with more is refused.
	AgentMaxCount int
	// What an agent's label under `agents` may be: the agent label format's own, which every `.ur` and hello share
	// (SidecarAgentLabelSettings).
	AgentLabel *SidecarAgentLabelSettings
	// The most entries `egress` holds, `default` and the providers' own choices together (DESIGN-COMPUTE §30.8): 64,
	// far past the providers a catalog names. A key with more is refused. Must be positive.
	EgressMaxCount int
	// The longest provider slug an `egress` entry names: the compute block's provider slug bound, a format limit the
	// key shares with the network's `providers` list, so its default is DefaultAclComputeBlockSettings's. Must be
	// positive.
	EgressProviderMaxByteCount int
	// The longest name `exit:<name>` or `enclave:<name>` carries after its colon: 63, one DNS label's (RFC 1035
	// 2.3.4), as an exit's name is a device's private label. A longer one is refused. Must be positive.
	EgressTargetMaxByteCount int
}

// The component's defaults, the only place one is set.
func DefaultModelsKeySettings() *ModelsKeySettings {
	return &ModelsKeySettings{
		ConfigMaxByteCount:        64 * 1024,
		ConfigReadVersionMaxCount: 256,
		ConfigPassedOverMaxCount:  16,
		ConfigWriteAttemptCount:   4,
		ConfigOfflineAfter:        3 * time.Second,
		ConfigSilenceTimeout:      10 * time.Second,
		ConfigReadAttemptCount:    4,
		ConfigWriteMovedTimeout:   20 * time.Second,
		ConfigWriteMovedInterval:  50 * time.Millisecond,
		ConfigReadWaitTimeout:     2 * time.Second,
		ReadRuleMovedTimeout:      5 * time.Second,
		ReadRuleMovedInterval:     50 * time.Millisecond,
		Vault:                     DefaultRecordVaultSettings(),
		InstructionsMaxByteCount:  8 * 1024,
		AllowMaxCount:             64,
		AllowGlobWildcardMaxCount: 4,
		AgentMaxCount:             256,
		AgentLabel:                DefaultSidecarAgentLabelSettings(),
		EgressMaxCount:            64,
		// the compute block's, where the provider slug's format is defined
		EgressProviderMaxByteCount: DefaultAclComputeBlockSettings().ProviderMaxByteCount,
		EgressTargetMaxByteCount:   63,
	}
}
