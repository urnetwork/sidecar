//go:build !ios_extension && !sidecar_http

// Enclaves' settings, DESIGN-COMPUTE §11's, which ENC's tasks fill. Every limit, size, count, time, interval,
// threshold, retry or budget the component reads is a field here, its default set only in DefaultEnclaveSettings,
// protocol and format limits included; only identifiers stay constants (QD-702). The struct is created empty by the
// compute skeleton (CARCH-M11-01, CONTRACTS C-38), so no later task edits settings.go: SidecarSettings holds it, and
// DefaultSidecarSettings sets it from DefaultEnclaveSettings.
//
// These are the device side's (ENC-M14-02): §11.6's timeouts and tries, §11.11's silence and notice, §11.10's
// indexer's wait to receive, §11.7's keeper, the readiness poll, §11.13's limits by tier and the sponsor's settings
// file's bounds. The broker reads its own copy of §11.6's timeouts and §11.13's limits (ENC-M14-04), each with these
// defaults. NewSidecar refuses a number here that is not positive (settings_validate.go), but GpuEnclaveMaxCount, whose
// zero admits none; past that check a non-positive time or count still refuses rather than waits: a state whose timeout
// is not positive times out at once, and a try count below 1 allows no try, so a misset field fails closed.
//
// Only the legs that run compute build this file. The forwarding leg, which runs only IP and port forwarding (owner
// decision 197), and the page Worker's sidecar_http leg, which gets no compute surface (DESIGN-COMPUTE §15.4), declare
// an empty stand-in instead (sidecar_compute_leg.go).

package sidecar

import (
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// DESIGN-COMPUTE §11, secure enclaves: their formats, admission, provisioning, egress and runtime. ENC's tasks add
// their fields.
type EnclaveSettings struct {
	// §11.10's agents' and edit containers and the container socket, which the enclave's daemon runs
	// (enclave_container.go; ENC-M14-13, ENC-M14-14).
	Container *EnclaveContainerSettings
	// The formats' limits, which the device, the incarnation and the EVIDENCE call's two ends read alike
	// (enclave_formats.go; ENC-M14-01).
	Formats *EnclaveFormatSettings
	// `ur enclave boot`'s measured init: its launch input, its TEE's quotes and the evidence long poll
	// (enclave_guest.go; ENC-M14-10).
	Guest *EnclaveGuestSettings
	// The host firewall's table (enclave_firewall.go; ENC-M14-11).
	Firewall *EnclaveFirewallSettings
	// The scratch volume under dm-crypt and dm-integrity (enclave_scratch.go; ENC-M14-11).
	Scratch *EnclaveScratchSettings
	// What Go's runtime may hold of the machine's memory (enclave_memory.go; TIER-12).
	Memory *EnclaveMemorySettings
	// The egress modes' application on the incarnation's daemon (enclave_egress.go; ENC-M14-12).
	Egress *EnclaveEgressSettings
	// The daemon's resolver, which the agents' container resolves through (enclave_resolver.go).
	Resolver *EnclaveResolverSettings
	// Where root's own sessions on the enclave reach the daemon, in a directory of its own (cli's enclave_control.go).
	ControlSocketPath string
	// The device's client of the broker's enclave routes (enclave_client.go; ENC-M14-07).
	Client *EnclaveClientSettings
	// Step 6's verifier on the device (enclave_verify.go; ENC-M14-07).
	Verify *EnclaveVerifySettings

	// §11.6: how long each state before running may last before its VM is destroyed and the state is failed.
	// requested and creating 15 minutes each, attesting, provisioned and joining 10.
	RequestedTimeout   time.Duration
	CreatingTimeout    time.Duration
	AttestingTimeout   time.Duration
	ProvisionedTimeout time.Duration
	JoiningTimeout     time.Duration
	// §11.6: tries under one approval, each a new incarnation, before the person is asked. 3.
	TryMaxCount int
	// §11.11: silence before a running incarnation shows unreachable, still running and charged. 5 minutes.
	UnreachableAfter time.Duration
	// §11.11: how far a stop's time at the broker may stand outside a suspension of the account as the device read it,
	// whose clock and reads differ from the broker's, and still be the balance's. 10 minutes.
	BalanceStopSlack time.Duration
	// §11.7: how old the step running is before its record, where none stands, is held to be missing and is made: the
	// device that saved the step writes it at once, and its entry reaches the member's other devices within it. 10
	// minutes.
	RunningRecordWait time.Duration
	// §11.11: how long before the image profile's expires an incarnation's card says so and its keeper replaces it. 7
	// days.
	ProfileExpiryNotice time.Duration
	// §11.10: how long after running a planned restart's next indexer incarnation has to receive before it is stopped
	// as failed and the old one serves on. 30 minutes. Its key's two TTLs are the mail receiver's settings' (DESIGN
	// §15.5), read there.
	IndexerReceiveTimeout time.Duration
	// §11.10, Appendix D's §3.6 row: in a Team, an IndexerSet naming an enclave takes effect for reception this long
	// after its signing, readers keeping the receivers before it until then. 24 hours.
	IndexerTeamReceptionDelay time.Duration
	// §11.10: whether an enclave may be given the network's mail (owner decisions 1491 and 1499): every member is told at
	// once who can read it there, by each app and `ur` (EnclaveIndexerNotice). Without the device's own look at the
	// reader (enclave_indexer_check.go) it stays closed whatever this says, as it does for a reader that a device can't
	// look at. On.
	IndexerMail bool
	// §11.10: how far apart a member's devices look whether the indexer's new incarnation is due a seat in their mailbox,
	// in the order of their ids, and how long one that could not seat it waits until it looks again, twice as long each
	// time. 5 seconds, 15 seconds and 10 minutes.
	IndexerReseatTurn    time.Duration
	IndexerReseatMinWait time.Duration
	IndexerReseatMaxWait time.Duration
	// How often a check of the indexer is made anew because the network's log moved while it ran, before the person is
	// told to try again. 3.
	IndexerReviewTryCount int
	// §11.7, §11.13: new machines the keeper takes alone in a week, the next one paging a person. 2.
	KeeperNewMachineMaxPerWeek int
	// §11.7: whether this process is a daemon its service manager keeps running, so the device may keep an enclave: `ur
	// daemon` from the unit `ur install-daemon` installed says so. False, the default, for a daemon somebody's command
	// started and for an app.
	AlwaysOn bool `json:"-"`
	// §11.7: whether the unit that runs this device's daemon is installed, asked where this process was started otherwise,
	// as by a ur command while the unit is stopped. The device then goes on keeping its enclaves. Nil, the default, where
	// there is no such unit; an error where that can't be told, which ends nothing.
	UnitInstalled func() (bool, error) `json:"-"`
	// §11.7: how long a keeper's review waits for what the enclave costs and has reserved, which it then leaves out. 10
	// seconds.
	KeeperSpendingTimeout time.Duration
	// §11.7: how long a device that stops being a keeper tries to end its appointments before it leaves them to its next
	// look. 10 seconds.
	KeeperEndTimeout time.Duration
	// How often it reads an enclave's settings anew because another write landed meanwhile. 5.
	KeeperEndTryCount int
	// §11.6, step 9: how often the device asks a joining incarnation whether its role is ready, and how long each ask
	// may take. 5 seconds and 30 seconds; the role not ready by joining's timeout fails.
	ReadinessPollInterval time.Duration
	ReadinessPollTimeout  time.Duration
	// §11.7 step 5: how long the broker holds one ask for a room's evidence, or one poll of the room's, before it answers
	// that there is nothing yet. 25 seconds, inside the 30 the load balancer and the broker's own server give an answer.
	EvidencePollTimeout time.Duration
	// §43.16: how long an import's update waits for the enclave it replaced to end, asking each ReadinessPollInterval,
	// before it says that one may still run. 5 minutes.
	ReplacedEndTimeout time.Duration
	// §11.7 step 7: how long the incarnation's client's single-use auth key lasts, from its mint to the enrollment the
	// bundle carries it to; within api's 5 minutes to 90 days (POST /network/auth-keys). 15 minutes.
	AuthKeyDuration time.Duration
	// §11.13's limits by the network's tier.
	Tiers *EnclaveTierLimits
	// The sponsor's settings file, enclaves/<id>.json (enclave_store.go): at most this many bytes. 256 KiB.
	SettingsFileMaxByteCount int
	// The most versions of the file one read passes over, each a round with evs; the next goes on from there. 256.
	SettingsReadVersionMaxCount int
	// How many times the file is read where the vault's other writers overtook the read, which refused nothing. 4, past
	// evs's own reads again (EvsSettings.ReadStaleRetryCount). Positive.
	SettingsReadAttemptCount int
	// Readings of the member's whole directory of files a lookup makes while pushes move the vault's head under it, the
	// first among them, before it is refused as moved. 5.
	SettingsWalkMaxCount int
	// The removed enclaves one view of charges is given the last names of, each a read or two of the member's vault. 64.
	SettingsRemovedNameMaxCount int
	// Incarnations' provisioning states the file keeps. 16.
	SettingsIncarnationMaxCount int
	// Chip identities the file keeps for the keeper's rule (§11.7). 64.
	SettingsChipIdMaxCount int
	// Versions released from §7.8's hold the file keeps. 1,024.
	SettingsReleasedMaxCount int
}

// One tier's §11.13 limits.
type EnclaveTierLimit struct {
	// Enclaves per network running or on their way (requested to joining). Community 2, Pro 5, Team 50.
	EnclaveMaxCount int
	// GPU enclaves per network. Community 0, Pro 1, Team 10: zero admits none.
	GpuEnclaveMaxCount int `settings:"zero"`
	// Incarnations started per enclave per day. 10 on every tier.
	IncarnationMaxCountPerDay int
	// Failed tries, creates and starts, per network per day. Community 5, Pro 10, Team 50.
	FailedTryMaxCountPerDay int
}

// §11.13's table: a limit per tier, Community's for a tier this build does not know or cannot read, so an unread tier
// gets the least.
type EnclaveTierLimits struct {
	Community *EnclaveTierLimit
	Pro       *EnclaveTierLimit
	Team      *EnclaveTierLimit
}

// The tier names QuotaLimits.Tier carries (§20.5).
const (
	enclaveTierPro  = "pro"
	enclaveTierTeam = "team"
)

// The limit of the tier QuotaLimits.Tier names: "pro" and "team" their own, anything else, "free" among them,
// Community's.
func (self *EnclaveTierLimits) For(tier string) *EnclaveTierLimit {
	switch tier {
	case enclaveTierPro:
		return self.Pro
	case enclaveTierTeam:
		return self.Team
	}
	return self.Community
}

// §11.13's values.
func DefaultEnclaveTierLimits() *EnclaveTierLimits {
	return &EnclaveTierLimits{
		Community: &EnclaveTierLimit{EnclaveMaxCount: 2, GpuEnclaveMaxCount: 0, IncarnationMaxCountPerDay: 10, FailedTryMaxCountPerDay: 5},
		Pro:       &EnclaveTierLimit{EnclaveMaxCount: 5, GpuEnclaveMaxCount: 1, IncarnationMaxCountPerDay: 10, FailedTryMaxCountPerDay: 10},
		Team:      &EnclaveTierLimit{EnclaveMaxCount: 50, GpuEnclaveMaxCount: 10, IncarnationMaxCountPerDay: 10, FailedTryMaxCountPerDay: 50},
	}
}

// The component's defaults, the only place one is set. The guest reads the formats' one object, which the device reads.
func DefaultEnclaveSettings() *EnclaveSettings {
	formats := DefaultEnclaveFormatSettings()
	guest := DefaultEnclaveGuestSettings()
	guest.Formats = formats
	return &EnclaveSettings{
		Container:                   DefaultEnclaveContainerSettings(),
		Formats:                     formats,
		Guest:                       guest,
		Firewall:                    DefaultEnclaveFirewallSettings(),
		Scratch:                     DefaultEnclaveScratchSettings(),
		Memory:                      DefaultEnclaveMemorySettings(),
		Egress:                      DefaultEnclaveEgressSettings(),
		Resolver:                    DefaultEnclaveResolverSettings(),
		ControlSocketPath:           "/run/ur-enclave-control/ur.sock",
		Client:                      DefaultEnclaveClientSettings(),
		Verify:                      DefaultEnclaveVerifySettings(),
		RequestedTimeout:            15 * time.Minute,
		CreatingTimeout:             15 * time.Minute,
		AttestingTimeout:            10 * time.Minute,
		ProvisionedTimeout:          10 * time.Minute,
		JoiningTimeout:              10 * time.Minute,
		TryMaxCount:                 3,
		UnreachableAfter:            5 * time.Minute,
		BalanceStopSlack:            10 * time.Minute,
		RunningRecordWait:           10 * time.Minute,
		ProfileExpiryNotice:         7 * 24 * time.Hour,
		IndexerReceiveTimeout:       30 * time.Minute,
		IndexerTeamReceptionDelay:   24 * time.Hour,
		IndexerMail:                 true,
		IndexerReseatTurn:           5 * time.Second,
		IndexerReseatMinWait:        15 * time.Second,
		IndexerReseatMaxWait:        10 * time.Minute,
		IndexerReviewTryCount:       3,
		KeeperNewMachineMaxPerWeek:  2,
		KeeperSpendingTimeout:       10 * time.Second,
		KeeperEndTimeout:            10 * time.Second,
		KeeperEndTryCount:           5,
		ReadinessPollInterval:       5 * time.Second,
		ReadinessPollTimeout:        30 * time.Second,
		EvidencePollTimeout:         25 * time.Second,
		ReplacedEndTimeout:          5 * time.Minute,
		AuthKeyDuration:             15 * time.Minute,
		Tiers:                       DefaultEnclaveTierLimits(),
		SettingsFileMaxByteCount:    256 * 1024,
		SettingsReadVersionMaxCount: 256,
		SettingsReadAttemptCount:    4,
		SettingsWalkMaxCount:        5,
		SettingsRemovedNameMaxCount: 64,
		SettingsIncarnationMaxCount: 16,
		SettingsChipIdMaxCount:      64,
		SettingsReleasedMaxCount:    1024,
	}
}

// How long a state before running may last (§11.6), and false for a state with no timeout: running and after. A
// non-positive setting times the state out at once.
func (self *EnclaveSettings) StateTimeout(state protocol.EnclaveState) (time.Duration, bool) {
	var timeout time.Duration
	switch state {
	case protocol.EnclaveState_ENCLAVE_STATE_REQUESTED:
		timeout = self.RequestedTimeout
	case protocol.EnclaveState_ENCLAVE_STATE_CREATING:
		timeout = self.CreatingTimeout
	case protocol.EnclaveState_ENCLAVE_STATE_ATTESTING:
		timeout = self.AttestingTimeout
	case protocol.EnclaveState_ENCLAVE_STATE_PROVISIONED:
		timeout = self.ProvisionedTimeout
	case protocol.EnclaveState_ENCLAVE_STATE_JOINING:
		timeout = self.JoiningTimeout
	default:
		return 0, false
	}
	return max(timeout, 0), true
}

// Whether one more try fits under an approval that has used tries: below TryMaxCount, so a count below 1 allows none.
func (self *EnclaveSettings) TryAllowed(tries int) bool {
	return 0 <= tries && tries < self.TryMaxCount
}
