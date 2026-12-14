//go:build !ios_extension && !sidecar_http

// What DESIGN-COMPUTE §5.3's CPU verifiers share (ATTEST-M14-01's TDX, attest_tdx.go; ATTEST-M14-02's SEV-SNP,
// attest_snp.go): the refusal each check names, which tee_unverified repeats (§6.6); what each verifier takes and what
// a pass claims; the collateral they read, only through ATTEST-M14-04's client (§5.7); and a measurement profile's own
// rules, its expiry and the policy's revocations.
//
// This file builds on every leg that runs compute, the js legs included; the verifiers themselves do not build on js,
// where the vendored libraries cannot link (attest_tee_js.go), so their arguments and claims live here, in the
// formats' own sizes, for ATTEST-M14-05's front door to read on every leg.
//
// Every verifier refuses on any doubt (R-ATTEST-4): a check it cannot make is a refusal, never a pass, and nothing is
// retried on a lesser provider. Each refusal is an *AttestTeeError naming one check from the closed set below; a
// collateral refusal also carries the client's own *AttestCollateralError, which AttestCollateralCheckOf reads.
//
// The vendored libraries log through github.com/google/logger, whose default go-tdx-guest's verify package points at
// standard output when it initializes. The verifiers call only paths that log at verbosity levels nothing enables (TDX)
// or not at all (SEV-SNP: no certificate fetching, no certificate table options, no table without its signer's key), so
// no verification writes to a process's standard output, where ur mcp speaks its protocol.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"
)

// What every refused piece of evidence wraps, beside its *AttestTeeError.
var ErrAttestTeeUnverified = errors.New("tee evidence unverified")

// The checks a refusal names, a closed set (§5.3's lines), which tee_unverified repeats.
const (
	// Not evidence of a format this build verifies: a quote or report that does not parse, a version or signing
	// scheme it does not read, bytes past its bounds.
	AttestTeeCheckFormat = "format"
	// The policy gives nothing to check against: no policy, no provider entry, a provider without this CPU type or
	// its profiles, a family with no minimum.
	AttestTeeCheckPolicy = "policy"
	// The evidence's chain ends at a root the policy does not pin.
	AttestTeeCheckRoot = "root"
	// An item of collateral the collateral client refused (§5.7); AttestCollateralCheckOf names its own check.
	AttestTeeCheckCollateral = "collateral"
	// A certificate of the evidence's chain on its issuer's revocation list.
	AttestTeeCheckRevocation = "revocation"
	// The evidence's signature, its certificate chain, or the vendor's collateral over them does not verify.
	AttestTeeCheckSignature = "signature"
	// The TCB fails the policy: a status §5.3 never allows, SWHardeningNeeded for an advisory the policy does not
	// name, no matching TCB level, or an SEV-SNP reported TCB that is not its certificate's.
	AttestTeeCheckTcb = "tcb"
	// SEV-SNP firmware under the policy's minimum for its family.
	AttestTeeCheckFirmware = "firmware"
	// Debug is on.
	AttestTeeCheckDebug = "debug"
	// TDX's TD attributes: SEPT_VE_DISABLE unset.
	AttestTeeCheckTdAttributes = "td_attributes"
	// TDX's XFAM other than the profile's.
	AttestTeeCheckXfam = "xfam"
	// SEV-SNP's guest policy: MIGRATE_MA set, PAGE_SWAP_DISABLE unset, SINGLE_SOCKET unset where the profile asks
	// it, or a bit the policy requires set or clear.
	AttestTeeCheckGuestPolicy = "guest_policy"
	// SEV-SNP's platform info: ALIAS_CHECK_COMPLETE unset, or bits this build does not read.
	AttestTeeCheckPlatformInfo = "platform_info"
	// SEV-SNP's VMPL other than 0.
	AttestTeeCheckVmpl = "vmpl"
	// The measurements match no profile of the provider: TDX's MRTD and RTMR0-2, SEV-SNP's MEASUREMENT.
	AttestTeeCheckMeasurement = "measurement"
	// A register the profile replays does not equal its replay, or cannot be replayed from this evidence.
	AttestTeeCheckReplay = "replay"
	// The profile matched is past its expiry.
	AttestTeeCheckProfileExpired = "profile_expired"
	// The policy revokes the profile matched.
	AttestTeeCheckProfileRevoked = "profile_revoked"
	// The policy revokes the chip: an Intel PPID or an AMD chip id.
	AttestTeeCheckChipRevoked = "chip_revoked"
	// The chip's identity is masked, so no revocation of it could be applied.
	AttestTeeCheckChipId = "chip_id"
	// The binding scheme's check of report data and its other fields refused (§5.5), or no scheme's check was given.
	AttestTeeCheckBinding = "binding"
	// A kind of evidence this leg cannot check: TDX and SEV-SNP on the js legs (attest_tee_js.go).
	AttestTeeCheckUnverifiable = "unverifiable"
)

// One refused piece of evidence: the verifier's CPU type, the check, and the cause. Its message names no value of
// the evidence beyond what the check reads.
type AttestTeeError struct {
	// tdx or snp.
	Cpu string
	// One of the AttestTeeCheck words.
	Check string
	// What caused it, nil for none.
	Err error
}

// The CPU type, the check and the cause.
func (self *AttestTeeError) Error() string {
	if self.Err != nil {
		return fmt.Sprintf("%s: %s: %s: %s", ErrAttestTeeUnverified, self.Cpu, self.Check, self.Err)
	}
	return fmt.Sprintf("%s: %s: %s", ErrAttestTeeUnverified, self.Cpu, self.Check)
}

// ErrAttestTeeUnverified, then the cause.
func (self *AttestTeeError) Unwrap() []error {
	if self.Err != nil {
		return []error{ErrAttestTeeUnverified, self.Err}
	}
	return []error{ErrAttestTeeUnverified}
}

// The check that refused err's evidence, empty for an error that is no refusal.
func AttestTeeCheckOf(err error) string {
	if refusal := (*AttestTeeError)(nil); errors.As(err, &refusal) {
		return refusal.Check
	}
	return ""
}

// The refusal of cpu's evidence by check.
func attestTeeRefusal(cpu string, check string, format string, args ...any) *AttestTeeError {
	return &AttestTeeError{Cpu: cpu, Check: check, Err: fmt.Errorf(format, args...)}
}

// The refusal of cpu's evidence for an item of collateral the client refused, which it wraps.
func attestTeeCollateralRefusal(cpu string, err error) *AttestTeeError {
	return &AttestTeeError{Cpu: cpu, Check: AttestTeeCheckCollateral, Err: err}
}

// What attestVerifyTdx checks a quote against.
type attestTdxArgs struct {
	// The quote as received.
	Quote []byte
	// The newest verified policy, and the TEE provider whose evidence the quote must be.
	Policy   *ComputePolicy
	Provider *ComputePolicyProvider
	// The binding scheme's check of the verified claims' report data, MRCONFIGID, MROWNER and MROWNERCONFIG (§5.5),
	// which ATTEST-M14-05 supplies per scheme. nil refuses every quote.
	Binding func(claims *AttestTdxClaims) error
	// Event data the scheme appends to RTMR3's replay after the profile's events, each extended as its SHA-384: an
	// enclave's SHA-256(B) (§11.7). Empty for none; any given for a profile that does not replay RTMR3 refuses.
	Rtmr3TailEvents [][]byte
	// ATTEST-M14-04's collateral client.
	Collateral attestCollateralGetter
	// This device's time, by the clock the collateral client reads.
	Now time.Time
	// nil: DefaultAttestSettings.
	Settings *AttestSettings

	// Called with each URL the vendored library asks its getter for, and whether it was answered; nil for none.
	libraryAsked func(url string, answered bool)
}

// What a verified TDX quote says (§5.3, §5.8): ATTEST-M14-05 builds AttestationResult from it, and the binding
// scheme's check reads its body, each field at its size in the TD quote's format. Read-only once returned.
type AttestTdxClaims struct {
	// The provider's id, and the version of the policy the quote passed under.
	Provider      string
	PolicyVersion uint64
	// The SHA-256 of the quote as received.
	EvidenceSha256 [sha256.Size]byte
	// 4 or 5.
	QuoteVersion uint32
	// The PCK certificate's platform in lowercase hex: its FMSPC, its PCE id, and its PPID, the chip identity the
	// policy's revocations and custody name (intel_ppid).
	Fmspc string
	PceId string
	Ppid  string
	// The CA that issued the PCK certificate: platform or processor.
	PckCa string
	// The TCB that passed: UpToDate, or SWHardeningNeeded where the platform's or the module's level is, with the
	// advisories those levels name; and the TCB info's evaluation data number.
	TcbStatus               string
	TcbAdvisories           []string
	TcbEvaluationDataNumber uint32
	// The TD's body: TEE_TCB_SVN, MRSEAM, TD_ATTRIBUTES, XFAM, MRTD, MRCONFIGID, MROWNER, MROWNERCONFIG, RTMR0-3 and
	// REPORTDATA.
	TeeTcbSvn     [16]byte
	MrSeam        [48]byte
	TdAttributes  [8]byte
	Xfam          [8]byte
	MrTd          [48]byte
	MrConfigId    [48]byte
	MrOwner       [48]byte
	MrOwnerConfig [48]byte
	Rtmrs         [len(attestRtmrNames)][attestRtmrByteCount]byte
	ReportData    [64]byte
	// The policy's profile the measurements matched.
	Profile *ComputePolicyProfile
	// When it was verified, by the device's clock.
	VerifiedAt time.Time
}

// The endorsement keys an SEV-SNP report is signed by, as the claims name them: identifiers.
const (
	AttestSnpSignerVcek = "vcek"
	AttestSnpSignerVlek = "vlek"
)

// What attestVerifySnp checks a report against.
type attestSnpArgs struct {
	// The ATTESTATION_REPORT as received.
	Report []byte
	// The extended report's certificate table, where the host gave one: a VLEK-signed report's VLEK comes only from
	// here. A VCEK in it is not read; the device takes its VCEK from KDS through the collateral client.
	CertificateTable []byte
	// The newest verified policy, and the TEE provider whose evidence the report must be.
	Policy   *ComputePolicy
	Provider *ComputePolicyProvider
	// The binding scheme's check of the verified claims' HOST_DATA and REPORT_DATA (§5.5), which ATTEST-M14-05 supplies
	// per scheme. nil refuses every report.
	Binding func(claims *AttestSnpClaims) error
	// ATTEST-M14-04's collateral client.
	Collateral attestCollateralGetter
	// This device's time, by the clock the collateral client reads.
	Now time.Time
	// nil: DefaultAttestSettings.
	Settings *AttestSettings
}

// The TCB a VCEK or VLEK certifies (AMD's KDS extensions), which a verified report's reported TCB equals.
type AttestSnpTcb struct {
	BlSpl    uint8
	TeeSpl   uint8
	SnpSpl   uint8
	UcodeSpl uint8
}

// What a verified SEV-SNP report says (§5.3, §5.8): ATTEST-M14-05 builds AttestationResult from it, and the binding
// scheme's check reads HOST_DATA and REPORT_DATA, each field at its size in the report's format. Read-only once
// returned.
type AttestSnpClaims struct {
	// The provider's id, and the version of the policy the report passed under.
	Provider      string
	PolicyVersion uint64
	// The SHA-256 of the report as received.
	EvidenceSha256 [sha256.Size]byte
	// The report's version, 3 or later.
	ReportVersion uint32
	// milan, genoa or turin.
	Family string
	// vcek or vlek.
	Signer string
	// The chip's id, the identity the policy's revocations and custody name (amd_chip_id).
	ChipId [64]byte
	// The certified TCB, TCB[SNP] its firmware level; and the report's own TCB words.
	Tcb          AttestSnpTcb
	CurrentTcb   uint64
	ReportedTcb  uint64
	CommittedTcb uint64
	LaunchTcb    uint64
	// The firmware's current version: its build, and its API's major and minor.
	FirmwareBuild uint32
	FirmwareMajor uint32
	FirmwareMinor uint32
	// The guest policy, and what it says of SMT and SINGLE_SOCKET.
	GuestPolicy  uint64
	SmtAllowed   bool
	SingleSocket bool
	// The platform info, and whether SMT is on: §5.3 reports it and refuses nothing for it (StackWarp, disclosed).
	PlatformInfo uint64
	SmtEnabled   bool
	// 0.
	Vmpl uint32
	// MEASUREMENT, HOST_DATA and REPORT_DATA.
	Measurement [48]byte
	HostData    [32]byte
	ReportData  [64]byte
	// The policy's profile MEASUREMENT matched.
	Profile *ComputePolicyProfile
	// When it was verified, by the device's clock.
	VerifiedAt time.Time
}

// What the verifiers read collateral through: ATTEST-M14-04's AttestCollateralClient, which checks every item against
// the newest verified policy and this device's clock before it answers (§5.7).
type attestCollateralGetter interface {
	Get(ctx context.Context, ref *AttestCollateralRef, policy *ComputePolicy) (*AttestCollateralItem, error)
}

// The provider's profiles for cpu, in the policy's order.
func attestTeeProfiles(provider *ComputePolicyProvider, cpu string) []*ComputePolicyProfile {
	profiles := []*ComputePolicyProfile{}
	for _, profile := range provider.Profiles {
		if profile.Cpu == cpu {
			profiles = append(profiles, profile)
		}
	}
	return profiles
}

// A profile's own rules at now (§5.4): past its expiry, or named in the policy's revocations, it fails, whatever the
// evidence says.
func attestTeeProfileCurrent(cpu string, policy *ComputePolicy, profile *ComputePolicyProfile, now time.Time) error {
	if policy.ProfileRevoked(profile.Id) {
		return attestTeeRefusal(cpu, AttestTeeCheckProfileRevoked, "the policy revokes profile %s", profile.Id)
	}
	if !now.Before(time.UnixMilli(profile.ExpiresMs)) {
		return attestTeeRefusal(cpu, AttestTeeCheckProfileExpired, "profile %s expired", profile.Id)
	}
	return nil
}
