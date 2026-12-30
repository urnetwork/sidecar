//go:build !js

// computetest.FakeTeeEvidence (CTEST-M14-01; DESIGN-COMPUTE §18's Attestation and Enclaves rows, §5.3, §5.7): TEE
// evidence a verifier can check, for ATTEST, INFER and ENC, made under test roots the fake holds and nothing else
// trusts:
//
//	tdx         Intel TDX quotes, version 4 or 5 (TdxQuote, tee_tdx.go): a root under Intel's names, its PCK platform
//	            CA and its TCB signer, one PCK certificate per named platform with its SGX extensions (PPID, FMSPC,
//	            TCB), the QE's report under the PCK key binding the platform's attestation key, and the TD body the
//	            caller sets (MRTD, RTMR0-3, XFAM, MRCONFIGID, MROWNER, MROWNERCONFIG, REPORTDATA)
//	snp         AMD SEV-SNP reports, versions 3 to 5 (SnpReport, tee_sev.go): per family an ARK, an ASK and an ASVK
//	            under AMD's names, a VCEK per named chip at its TCB, a VLEK whose certificate the extended report's
//	            table carries; MEASUREMENT, HOST_DATA, REPORT_DATA, VMPL and SINGLE_SOCKET as the caller sets them; and
//	            an SVSM vTPM's quote where asked (FakeVtpm, tee_vtpm.go)
//	collateral  what a device's collateral client reads (§5.7), each item signed under the same test roots with its
//	            own issue and next-update times from the fake's clock: Intel's TCB info per FMSPC, the TD QE identity,
//	            the PCK CA's CRL and the root CA's CRL; AMD's chains, VCEKs and the ARKs' CRLs. Served on one loopback
//	            HTTPS listener (fake_https.go) at the broker's cache paths, /v1/collateral/<vendor>/<item> on
//	            CollateralHost (CollateralClient), and at the vendors' own paths on their hosts (AttestSettings,
//	            HttpClient), so a test builds a device's collateral client over the fake, or points the broker's own
//	            cache at it, and both ask the very urls ATTEST's format writes
//	gpus        NVIDIA GPU evidence and an NRAS that answers it (GpuEvidence, tee_gpu.go; CTEST-M15-01)
//	roots       FakeTeeRoots: the root certificates, and the policy's roots line pinning them (ApplyPolicy for the CPU
//	            vendors', ApplyGpuPolicy for NVIDIA's)
//	faults      §18's negative vectors as options of one quote or report (FakeTeeFault): debug set, a measurement or
//	            RTMR off the profile, a stale or revoked TCB, a PCK (or VCEK) on its CRL, collateral past its own next
//	            update, older than the policy's maximum age or under its minimum TCB evaluation data number, wrong
//	            report data, a replayed nonce. A fault of the body changes the quote; a fault of the collateral marks
//	            the quote's platform (or chip), whose collateral carries the faults of the newest quote made on it until
//	            another says otherwise. A collateral client keeps what it verified (§5.7), so a test that changes a
//	            platform's collateral verifies through a new client or on another platform.
//
// Every quote and report is encoded by the vendored libraries' own encoders (go-tdx-guest's abi, go-sev-guest's abi)
// and signed with crypto/ecdsa, so a field-order mistake fails in the parser, never here; nothing is laid out by hand
// but Intel's signed JSON, the PCK certificate's SGX extension and the VCEK's and VLEK's KDS extensions, whose bytes no
// encoder the vendored libraries ship for use writes.
//
// The test-root seam (ATTEST C§5.3): ATTEST's verifier reads every root from the newest verified policy, so evidence
// here passes only under a policy whose roots line pins FakeTeeRoots, and only FakeComputePolicy's test release keys,
// which only the sidecar_testhooks build pins (sidecar.NewComputePolicyVerifierForTest), sign one a device takes. A
// production build pins the release's keys alone (attest_policy_root.go) and refuses every quote here.
//
// The fixture generator and FakeEnclaveProvider, which uses it for its VMs' evidence, build on the native test legs.
//
// Keys. Intel's and AMD's elliptic keys are drawn from the seed, so two fakes of one seed make the same keys,
// certificates' subjects and measurements (signatures are randomized: Go ignores a caller's randomness since 1.26).
// AMD's ARK, ASK and ASVK are RSA-4096 as KDS's are, whose keys no seed could make in a test's time, so they are
// go-sev-guest's published test keys (testing/data), which sign test certificates and nothing else. Nothing here holds
// an Intel, AMD or NVIDIA key.
//
// Safe for concurrent use: the roots and settings are fixed once built, and the platforms, chips and the replay record
// live under stateLock. Close ends the listener.

package computetest

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

var (
	// A quote, report or option the fake does not make: a fault the CPU type has no form of, an unknown family or
	// version, a replay with nothing made before it.
	ErrFakeTeeInvalid = errors.New("computetest: not evidence the fake makes")
	// An item of collateral the fake does not serve: another platform's or chip's, a kind it has no copy of.
	ErrFakeTeeCollateralUnknown = errors.New("computetest: the fake serves no such collateral")
)

// One of §18's negative vectors, an option of one quote or report. Each names the check ATTEST's verifier refuses it
// at; a fault with no form on a CPU type is refused with ErrFakeTeeInvalid.
type FakeTeeFault string

const (
	// Debug on: TD_ATTRIBUTES' DEBUG bit, or the SEV-SNP guest policy's DEBUG. Refused at debug.
	FakeTeeFaultDebug FakeTeeFault = "debug"
	// The measurement off the caller's: MRTD's first byte (TDX) or MEASUREMENT's (SEV-SNP) flipped, so the evidence
	// matches no profile made of the caller's measurements. Refused at measurement.
	FakeTeeFaultMeasurement FakeTeeFault = "measurement"
	// An RTMR off the caller's: RTMR1's first byte flipped (TDX alone). Refused at measurement.
	FakeTeeFaultRtmr FakeTeeFault = "rtmr"
	// A stale TCB: on TDX the platform's TCB level OutOfDate (refused at tcb); on SEV-SNP the chip's certified firmware
	// level StaleSnpSpl, under every family's minimum (refused at firmware).
	FakeTeeFaultTcbStale FakeTeeFault = "tcb_stale"
	// A revoked TCB: on TDX the platform's TCB level Revoked (refused at tcb); on SEV-SNP a reported TCB above the one
	// the chip's VCEK certifies, a TCB rollback the report claims (refused at collateral, the client's binding check,
	// for a VCEK the device fetches at the reported TCB; at tcb for a VLEK the table carries).
	FakeTeeFaultTcbRevoked FakeTeeFault = "tcb_revoked"
	// The endorsement key's certificate revoked: TDX's PCK certificate on its CA's CRL, or on SEV-SNP the chip's VCEK,
	// or the family's VLEK, on the ARK's CRL. Refused at revocation.
	FakeTeeFaultPckRevoked FakeTeeFault = "pck_revoked"
	// Collateral past its own next update, as a cache serving last month's would: on TDX the platform's TCB info, on
	// SEV-SNP the family's ARK CRLs, ExpiredCollateralOverdue past it. Refused at collateral, the client's validity
	// check.
	FakeTeeFaultCollateralExpired FakeTeeFault = "collateral_expired"
	// Collateral older than the policy's maximum age: on TDX the platform's TCB info, on SEV-SNP the family's ARK
	// CRLs, issued AgedCollateralAge before now and still inside their own next update. Refused at collateral, the
	// client's age check.
	FakeTeeFaultCollateralAged FakeTeeFault = "collateral_aged"
	// Intel's TCB info under the policy's minimum TCB evaluation data number: it carries LowTcbEvaluationDataNumber
	// (TDX alone). Refused at collateral, the client's tcb_evaluation check.
	FakeTeeFaultTcbEvaluationLow FakeTeeFault = "tcb_evaluation_low"
	// Report data other than the caller's: its first byte flipped, so the evidence binds another key or nonce.
	// Refused at binding.
	FakeTeeFaultReportData FakeTeeFault = "report_data"
	// The previous quote or report made on the platform or chip, answered again byte for byte, as a TEE replaying an
	// earlier nonce's evidence would. Refused at binding, its report data the earlier nonce's.
	FakeTeeFaultReplayedNonce FakeTeeFault = "replayed_nonce"
	// The states §5.3's CPU floors refuse (D-TEE-13), first on TDX. A platform whose TCB level Intel calls
	// ConfigurationAndSWHardeningNeeded or OutOfDateConfigurationNeeded: refused at tcb.
	FakeTeeFaultConfigurationAndSwHardening FakeTeeFault = "configuration_and_sw_hardening"
	FakeTeeFaultOutOfDateConfiguration      FakeTeeFault = "out_of_date_configuration"
	// A platform whose TCB level Intel calls SWHardeningNeeded for the advisory FakeTeeSwHardeningAdvisory (TDX alone).
	// Refused at tcb by a policy that does not admit the status, or that admits it and does not name the advisory; it
	// passes one that does both.
	FakeTeeFaultSwHardening FakeTeeFault = "sw_hardening"
	// A TD launched under a TDX module Intel has called OutOfDate since and not relaunched under the platform's current
	// one, which Intel's own verifier calls TD_RELAUNCH_ADVISED: a version 5 quote whose TEE_TCB_SVN is the old module's
	// and whose TEE_TCB_SVN2 is the current one's. Refused at tcb.
	FakeTeeFaultTdRelaunchAdvised FakeTeeFault = "td_relaunch_advised"
	// A TD under profiling, one of TD_ATTRIBUTES' TUP bits, or one that may migrate, MIGRATABLE. Refused at
	// td_attributes.
	FakeTeeFaultTdProfiling  FakeTeeFault = "td_profiling"
	FakeTeeFaultTdMigratable FakeTeeFault = "td_migratable"
	// A service TD bound to the TD: a version 5 quote whose SERVTD_HASH is not zero. Refused at measurement by a profile
	// that names no service TD.
	FakeTeeFaultServiceTd FakeTeeFault = "service_td"
	// The rest are SEV-SNP's. A guest policy without PAGE_SWAP_DISABLE, bit 25: refused at guest_policy.
	FakeTeeFaultPageSwap FakeTeeFault = "page_swap"
	// PLATFORM_INFO without ALIAS_CHECK_COMPLETE, bit 5: refused at platform_info.
	FakeTeeFaultAliasCheck FakeTeeFault = "alias_check"
	// A chip whose VCEK or VLEK certifies StaleUcodeSpl, under the microcode floor ApplyPolicy signs: refused at
	// firmware.
	FakeTeeFaultMicrocodeLow FakeTeeFault = "microcode_low"
	// Firmware without its family's newest mitigation active, neither now nor at the guest's launch: refused at
	// firmware.
	FakeTeeFaultMitigationMissing FakeTeeFault = "mitigation_missing"
	// A report the host asked for, not the guest: VMPL 0xffffffff. Refused at vmpl.
	FakeTeeFaultHostRequested FakeTeeFault = "host_requested"
	// SMT on, in the guest policy and on the platform: refused at platform_info for an enclave, whose guest holds keys,
	// and only reported for any other guest.
	FakeTeeFaultSmt FakeTeeFault = "smt"
)

// The advisory FakeTeeFaultSwHardening's TCB level names: a synthetic number, none of Intel's.
const FakeTeeSwHardeningAdvisory = "INTEL-SA-99001"

// Every fault, in the order §18's list gives them, an expired item beside the revocations, then §5.3's CPU floors.
var FakeTeeFaults = []FakeTeeFault{
	FakeTeeFaultDebug,
	FakeTeeFaultMeasurement,
	FakeTeeFaultRtmr,
	FakeTeeFaultTcbStale,
	FakeTeeFaultTcbRevoked,
	FakeTeeFaultPckRevoked,
	FakeTeeFaultCollateralExpired,
	FakeTeeFaultCollateralAged,
	FakeTeeFaultTcbEvaluationLow,
	FakeTeeFaultReportData,
	FakeTeeFaultReplayedNonce,
	FakeTeeFaultConfigurationAndSwHardening,
	FakeTeeFaultOutOfDateConfiguration,
	FakeTeeFaultSwHardening,
	FakeTeeFaultTdRelaunchAdvised,
	FakeTeeFaultTdProfiling,
	FakeTeeFaultTdMigratable,
	FakeTeeFaultServiceTd,
	FakeTeeFaultPageSwap,
	FakeTeeFaultAliasCheck,
	FakeTeeFaultMicrocodeLow,
	FakeTeeFaultMitigationMissing,
	FakeTeeFaultHostRequested,
	FakeTeeFaultSmt,
}

// The faults with no form on a CPU type: SEV-SNP's alone, which no TDX quote has, and TDX's alone, which no SEV-SNP
// report has.
var (
	fakeTeeSnpOnlyFaults = []FakeTeeFault{
		FakeTeeFaultPageSwap, FakeTeeFaultAliasCheck, FakeTeeFaultMicrocodeLow, FakeTeeFaultMitigationMissing,
		FakeTeeFaultHostRequested, FakeTeeFaultSmt,
	}
	fakeTeeTdxOnlyFaults = []FakeTeeFault{
		FakeTeeFaultRtmr, FakeTeeFaultTcbEvaluationLow, FakeTeeFaultConfigurationAndSwHardening,
		FakeTeeFaultOutOfDateConfiguration, FakeTeeFaultSwHardening, FakeTeeFaultTdRelaunchAdvised,
		FakeTeeFaultTdProfiling, FakeTeeFaultTdMigratable, FakeTeeFaultServiceTd,
	}
)

// Every fault a quote of cpu has a form of.
func FakeTeeFaultsOf(cpu string) []FakeTeeFault {
	others := fakeTeeSnpOnlyFaults
	if cpu == sidecar.ComputePolicyCpuSnp {
		others = fakeTeeTdxOnlyFaults
	}
	return slices.DeleteFunc(slices.Clone(FakeTeeFaults), func(fault FakeTeeFault) bool { return slices.Contains(others, fault) })
}

// The faults a platform's or chip's collateral carries, as against those of the quote's own bytes.
var fakeTeeCollateralFaults = []FakeTeeFault{
	FakeTeeFaultTcbStale,
	FakeTeeFaultTcbRevoked,
	FakeTeeFaultPckRevoked,
	FakeTeeFaultCollateralExpired,
	FakeTeeFaultCollateralAged,
	FakeTeeFaultTcbEvaluationLow,
	FakeTeeFaultConfigurationAndSwHardening,
	FakeTeeFaultOutOfDateConfiguration,
	FakeTeeFaultSwHardening,
}

// The fake's settings (QD-702).
type FakeTeeEvidenceSettings struct {
	// ATTEST's settings, whose format limits the fake's quotes, reports and collateral are read under and whose
	// collateral client a test builds over the fake. Nil takes DefaultAttestSettings. AttestSettings gives a copy with
	// its vendor urls pointed at the fake's hosts.
	Attest *sidecar.AttestSettings
	// The fake's hosts, synthetic .example names its listener serves: the broker's collateral cache, Intel PCS, the
	// host of Intel's root CA CRL, and AMD's KDS.
	CollateralHost        string
	IntelPcsHost          string
	IntelCertificatesHost string
	AmdKdsHost            string
	// NRAS's host (tee_gpu.go). A world whose evidence passes the broker's tunnel, which reaches NRAS at the one
	// authority it knows, names the host of sidecar.DefaultAttestSettings' NrasUrl.
	NrasHost string
	// The driver and VBIOS versions a GPU reports unless its evidence is asked for others: the pair ATTEST's own test
	// tokens carry.
	GpuDriverVersion string
	GpuVbiosVersion  string
	// The BIOS version of the NVSwitches on a whole board.
	GpuSwitchBiosVersion string
	// How long an NRAS token lasts from its issue: an hour, as NRAS's.
	NrasTokenLifetime time.Duration
	// How long before the fake's clock each item of collateral was issued: an hour, under the client's own-fetch age
	// of a day, so a device takes the cache's copy.
	CollateralAge time.Duration
	// From an issue of Intel's TCB info and QE identity to its next update: 30 days, about Intel's (§5.7).
	IntelCollateralLifetime time.Duration
	// From a CRL's this update to its next: 7 days, as a vendor re-signing weekly writes it.
	CrlLifetime time.Duration
	// How long before the fake's clock FakeTeeFaultCollateralAged's item was issued: 8 days, a day past §5.7's 7, and
	// inside the item's own next update.
	AgedCollateralAge time.Duration
	// How far past its own next update FakeTeeFaultCollateralExpired's item is: an hour.
	ExpiredCollateralOverdue time.Duration
	// The TCB evaluation data number Intel's TCB info and QE identity carry: 17, the policy's minimum
	// FakeComputePolicy writes; and the one FakeTeeFaultTcbEvaluationLow's TCB info carries: 16, under it.
	TcbEvaluationDataNumber    uint32
	LowTcbEvaluationDataNumber uint32
	// The TCB each family's chips and VLEK are certified at, by family; a family it does not name makes no chip. Milan's
	// SNP level 0x20 and Genoa's 0x1F, each one over §5.3's minimum for the family (0x1F, 0x1E).
	SnpTcbs map[string]sidecar.AttestSnpTcb
	// The certified SNP firmware level FakeTeeFaultTcbStale gives a chip: 0x07, under every family's minimum §5.3
	// gives (0x1F, 0x1E, 0x08).
	StaleSnpSpl uint8
	// The certified microcode level FakeTeeFaultMicrocodeLow gives a chip: 0x01, under every family's SnpTcbs level,
	// which ApplyPolicy signs as the policy's floor.
	StaleUcodeSpl uint8
	// How long before the fake's start the vendors' certificates' validity begins, and how long it lasts: 30 days, and
	// 10 years, past any test's clock.
	CertificateBackdate time.Duration
	CertificateLifetime time.Duration
	// How long a profile TdxProfile or SnpProfile makes passes from the fake's start: 180 days, two policies' lives.
	ProfileLifetime time.Duration
	// How many PCRs a vTPM's SHA-256 bank holds: 24, the PC Client platform's.
	VtpmPcrCount uint
	// The most quotes and reports the replay record keeps per platform or chip: the newest is all FakeTeeFaultReplayedNonce
	// reads, so 1.
	ReplayKeptCount int
	// The most requests the fake records for a test to read, the oldest dropped past it: 4096.
	RequestKeptMaxCount int
}

// The fake's defaults, the only place one is set.
func DefaultFakeTeeEvidenceSettings() *FakeTeeEvidenceSettings {
	gpuDriver, gpuVbios := fakeTeeGpuVersions()
	return &FakeTeeEvidenceSettings{
		Attest:                     sidecar.DefaultAttestSettings(),
		CollateralHost:             "collateral.tee.example",
		IntelPcsHost:               "pcs.tee.example",
		IntelCertificatesHost:      "certificates.tee.example",
		AmdKdsHost:                 "kds.tee.example",
		NrasHost:                   "nras.tee.example",
		GpuDriverVersion:           gpuDriver,
		GpuVbiosVersion:            gpuVbios,
		GpuSwitchBiosVersion:       "96.10.88.00.01",
		NrasTokenLifetime:          time.Hour,
		CollateralAge:              time.Hour,
		IntelCollateralLifetime:    30 * 24 * time.Hour,
		CrlLifetime:                7 * 24 * time.Hour,
		AgedCollateralAge:          8 * 24 * time.Hour,
		ExpiredCollateralOverdue:   time.Hour,
		TcbEvaluationDataNumber:    17,
		LowTcbEvaluationDataNumber: 16,
		SnpTcbs: map[string]sidecar.AttestSnpTcb{
			sidecar.ComputePolicyAmdMilan: {BlSpl: 3, TeeSpl: 0, SnpSpl: 0x20, UcodeSpl: 0xd5},
			sidecar.ComputePolicyAmdGenoa: {BlSpl: 4, TeeSpl: 0, SnpSpl: 0x1f, UcodeSpl: 0x54},
		},
		StaleSnpSpl:         0x07,
		StaleUcodeSpl:       0x01,
		CertificateBackdate: 30 * 24 * time.Hour,
		CertificateLifetime: 10 * 365 * 24 * time.Hour,
		ProfileLifetime:     180 * 24 * time.Hour,
		VtpmPcrCount:        24,
		ReplayKeptCount:     1,
		RequestKeptMaxCount: 4096,
	}
}

// What NewFakeTeeEvidence builds on.
type FakeTeeEvidenceArgs struct {
	// What every key, identity and measurement is drawn from; empty takes "computetest". Two fakes of one seed make the
	// same keys and measurements.
	Seed string
	// Nil takes DefaultFakeTeeEvidenceSettings.
	Settings *FakeTeeEvidenceSettings
	// The test's clock: the certificates' dates from its start, each item's issue and next update from its now. Nil
	// takes a FakeClock at sidecartest.DefaultClockStart.
	Clock sidecar.Clock
}

// The fake's test roots, which only a test policy pins (ApplyPolicy) and only a sidecar_testhooks build trusts a
// policy pinning. Read-only.
type FakeTeeRoots struct {
	// The root Intel's SGX root stands in for, under Intel's name and marked a test's.
	IntelSgx *x509.Certificate
	// Each family's ARK, by family (milan, genoa, turin).
	AmdArks map[string]*x509.Certificate
	// The roots of a GPU's device certificate and of NRAS's signing key (tee_gpu.go).
	NvidiaDevice *x509.Certificate
	NvidiaNras   *x509.Certificate
}

// The SHA-256 of a certificate in lowercase hex, as the policy pins a root (§5.4).
func fakeTeeCertificateSha256(certificate *x509.Certificate) string {
	sum := sha256.Sum256(certificate.Raw)
	return hex.EncodeToString(sum[:])
}

// The policy's roots line pinning these roots, by SHA-256 of each certificate.
func (self *FakeTeeRoots) PolicyRoots() sidecar.ComputePolicyRoots {
	roots := sidecar.ComputePolicyRoots{
		IntelSgx:     []string{fakeTeeCertificateSha256(self.IntelSgx)},
		AmdArks:      []*sidecar.ComputePolicyAmdArk{},
		NvidiaDevice: []string{fakeTeeCertificateSha256(self.NvidiaDevice)},
		NvidiaNras:   []string{fakeTeeCertificateSha256(self.NvidiaNras)},
	}
	families := []string{}
	for family := range self.AmdArks {
		families = append(families, family)
	}
	slices.Sort(families)
	for _, family := range families {
		roots.AmdArks = append(roots.AmdArks, &sidecar.ComputePolicyAmdArk{Family: family, Sha256: fakeTeeCertificateSha256(self.AmdArks[family])})
	}
	return roots
}

// One recorded request: its host, path and query.
type FakeTeeRequest struct {
	Host     string
	Path     string
	RawQuery string
}

// See the file header.
type FakeTeeEvidence struct {
	seed     string
	settings *FakeTeeEvidenceSettings
	clock    sidecar.Clock
	// the clock when the fake was built, from which its certificates and profiles are dated
	start  time.Time
	intel  *fakeIntelPki
	amd    map[string]*fakeAmdPki
	nvidia *fakeNvidiaPki
	roots  *FakeTeeRoots
	beacon *FakeBeacon
	server *fakeHttpsServer

	stateLock    sync.Mutex
	tdxPlatforms map[string]*fakeTdxPlatform
	snpChips     map[string]*fakeSnpChip
	requests     []*FakeTeeRequest
	gpus         map[string]*fakeGpu
	nrasFaults   []FakeNrasFault
	nrasHeld     FakeNrasFault
	nrasCalls    []*FakeNrasCall
	nrasKeyIndex int
}

// A fake over args, its roots made and its listener serving.
func NewFakeTeeEvidence(args *FakeTeeEvidenceArgs) (*FakeTeeEvidence, error) {
	if args == nil {
		args = &FakeTeeEvidenceArgs{}
	}
	seed := args.Seed
	if seed == "" {
		seed = "computetest"
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultFakeTeeEvidenceSettings()
	}
	if settings.Attest == nil {
		copied := *settings
		copied.Attest = sidecar.DefaultAttestSettings()
		settings = &copied
	}
	clock := args.Clock
	if clock == nil {
		clock = sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	}
	self := &FakeTeeEvidence{
		seed:         seed,
		settings:     settings,
		clock:        clock,
		start:        clock.Now().UTC(),
		amd:          map[string]*fakeAmdPki{},
		tdxPlatforms: map[string]*fakeTdxPlatform{},
		snpChips:     map[string]*fakeSnpChip{},
		gpus:         map[string]*fakeGpu{},
	}
	intel, err := self.newIntelPki()
	if err != nil {
		return nil, err
	}
	self.intel = intel
	roots := &FakeTeeRoots{IntelSgx: intel.root.certificate, AmdArks: map[string]*x509.Certificate{}}
	for _, family := range []string{sidecar.ComputePolicyAmdMilan, sidecar.ComputePolicyAmdGenoa, sidecar.ComputePolicyAmdTurin} {
		amd, err := self.newAmdPki(family)
		if err != nil {
			return nil, err
		}
		self.amd[family] = amd
		roots.AmdArks[family] = amd.ark
	}
	nvidia, err := self.newNvidiaPki()
	if err != nil {
		return nil, err
	}
	self.nvidia = nvidia
	roots.NvidiaDevice, roots.NvidiaNras = nvidia.deviceRoot.certificate, nvidia.nrasRoot.certificate
	self.roots = roots
	if self.beacon, err = newFakeBeacon(seed, settings.Attest.BeaconPeriod, self.start, clock); err != nil {
		return nil, err
	}
	// a device's own TLS meets this chain inside the evidence tunnel
	authority, err := newFakeTlsAuthorityP384(seed + " tee")
	if err != nil {
		return nil, err
	}
	server, err := newFakeHttpsServerWithAuthority(authority)
	if err != nil {
		return nil, err
	}
	self.server = server
	server.handle(settings.CollateralHost, http.HandlerFunc(self.serveCache))
	for _, host := range []string{settings.IntelPcsHost, settings.IntelCertificatesHost, settings.AmdKdsHost} {
		server.handle(host, http.HandlerFunc(self.serveVendor))
	}
	server.handle(settings.NrasHost, http.HandlerFunc(self.serveNras))
	return self, nil
}

// Ends the listener.
func (self *FakeTeeEvidence) Close() {
	self.server.close()
}

// The fake's settings, read-only.
func (self *FakeTeeEvidence) Settings() *FakeTeeEvidenceSettings {
	return self.settings
}

// The fake's clock.
func (self *FakeTeeEvidence) Clock() sidecar.Clock {
	return self.clock
}

// The test roots.
func (self *FakeTeeEvidence) Roots() *FakeTeeRoots {
	return self.roots
}

// Pins the fake's roots in policy's roots line, in place of what it held for Intel and AMD, and gives it each vendor's
// maximum ages where it names none: the edit that makes a test policy trust this fake's evidence. NVIDIA's lines are
// left as they were (ApplyGpuPolicy).
func (self *FakeTeeEvidence) ApplyPolicy(policy *sidecar.ComputePolicy) {
	// Apply the synthetic microcode floors only to this test issuer.
	// A generic policy still has the legacy representation.
	for _, minimum := range policy.Tcb.Snp.MinFirmware {
		if tcb, ok := self.settings.SnpTcbs[minimum.Family]; ok {
			minimum.Microcode = uint32(tcb.UcodeSpl)
		}
	}
	roots := self.roots.PolicyRoots()
	policy.Roots.IntelSgx = roots.IntelSgx
	policy.Roots.AmdArks = roots.AmdArks
	for _, vendor := range []string{sidecar.ComputePolicyVendorIntel, sidecar.ComputePolicyVendorAmd} {
		if !slices.ContainsFunc(policy.Tcb.MaxAges, func(maxAge *sidecar.ComputePolicyMaxAge) bool { return maxAge != nil && maxAge.Vendor == vendor }) {
			days := uint32(self.settings.CrlLifetime / (24 * time.Hour))
			policy.Tcb.MaxAges = append(policy.Tcb.MaxAges, &sidecar.ComputePolicyMaxAge{Vendor: vendor, CollateralDays: days, RevocationDays: days})
		}
	}
}

// A copy of the settings' AttestSettings with its vendor urls pointed at the fake's hosts and its beacon the fake's own,
// for a broker's collateral cache or a device's own fetch that HttpClient's transport reaches.
func (self *FakeTeeEvidence) AttestSettings() *sidecar.AttestSettings {
	copied := *self.settings.Attest
	copied.CollateralIntelPcsUrl = "https://" + self.settings.IntelPcsHost
	copied.CollateralIntelCertificatesUrl = "https://" + self.settings.IntelCertificatesHost
	copied.CollateralAmdKdsUrl = "https://" + self.settings.AmdKdsHost
	copied.NrasUrl = "https://" + self.settings.NrasHost
	copied.BeaconPublicKey, copied.BeaconGenesisUnixSeconds, copied.BeaconPeriod = self.beacon.publicKey, self.beacon.genesis.Unix(), self.beacon.period
	return &copied
}

// The base url of the fake's collateral cache, the broker's /v1/collateral/ paths.
func (self *FakeTeeEvidence) CollateralUrl() string {
	return "https://" + self.settings.CollateralHost
}

// A client that reaches the fake's hosts and trusts its test authority alone, following no redirect.
func (self *FakeTeeEvidence) HttpClient() *http.Client {
	return self.server.httpClient()
}

// The pool that trusts the fake's HTTPS hosts.
func (self *FakeTeeEvidence) RootCAs() *x509.CertPool {
	return self.server.authority.rootPool
}

// A device's collateral client over the fake's cache, verifying on clock (nil: the fake's), with no egress of its own:
// an item the cache does not give fresh and verified is refused.
func (self *FakeTeeEvidence) CollateralClient(clock sidecar.Clock) (*sidecar.AttestCollateralClient, error) {
	if clock == nil {
		clock = self.clock
	}
	return sidecar.NewAttestCollateralClient(&sidecar.AttestCollateralClientArgs{
		Settings:        self.settings.Attest,
		CacheUrl:        self.CollateralUrl(),
		CacheHttpClient: self.HttpClient(),
		Clock:           clock,
	})
}

// ATTEST's front door over policy, a new collateral client of the fake's (CollateralClient) and clock (nil: the
// fake's), with no GPU verifier and no evidence tunnel: what a test verifies the fake's CPU evidence with.
func (self *FakeTeeEvidence) Verifier(policy func() (*sidecar.ComputePolicy, error), clock sidecar.Clock) (*sidecar.AttestVerifier, error) {
	if clock == nil {
		clock = self.clock
	}
	client, err := self.CollateralClient(clock)
	if err != nil {
		return nil, err
	}
	return sidecar.NewAttestVerifier(&sidecar.AttestVerifierArgs{
		Policy:     policy,
		Collateral: client,
		Name:       "ur computetest",
		Settings:   self.settings.Attest,
		Clock:      clock,
	})
}

// Every request the fake's hosts received, oldest first.
func (self *FakeTeeEvidence) Requests() []*FakeTeeRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.requests)
}

// A request's host, lowercase, without its port.
func fakeTeeRequestHost(request *http.Request) string {
	host := request.Host
	if splitHost, _, err := net.SplitHostPort(host); err == nil {
		host = splitHost
	}
	return strings.ToLower(host)
}

// Notes a request.
func (self *FakeTeeEvidence) record(request *http.Request) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.requests = append(self.requests, &FakeTeeRequest{Host: fakeTeeRequestHost(request), Path: request.URL.Path, RawQuery: request.URL.RawQuery})
	if over := len(self.requests) - self.settings.RequestKeptMaxCount; 0 < over {
		self.requests = slices.Delete(self.requests, 0, over)
	}
}

// One item of collateral as the vendor writes it: its bytes and the header its kind keeps, its issuer chain.
type fakeTeeCollateralAnswer struct {
	body   []byte
	header map[string]string
}

// GET /v1/collateral/<vendor>/<item>?<query>: the item the format names, unchanged, as the broker's cache serves it.
func (self *FakeTeeEvidence) serveCache(writer http.ResponseWriter, request *http.Request) {
	self.record(request)
	parts := strings.Split(strings.TrimPrefix(request.URL.Path, "/v1/collateral/"), "/")
	if request.Method != http.MethodGet || !strings.HasPrefix(request.URL.Path, "/v1/collateral/") || len(parts) != 2 {
		http.NotFound(writer, request)
		return
	}
	ref, err := sidecar.ParseAttestCollateralRef(parts[0], parts[1], request.URL.Query(), self.settings.Attest)
	if err != nil {
		http.Error(writer, err.Error(), http.StatusBadRequest)
		return
	}
	self.answer(writer, ref)
}

// The vendors' own paths (attest_collateral.go's requests): Intel PCS's TCB info, QE identity and PCK CRLs, Intel's
// root CA CRL, and AMD KDS's chains, VCEKs and CRLs.
func (self *FakeTeeEvidence) serveVendor(writer http.ResponseWriter, request *http.Request) {
	self.record(request)
	ref, err := self.vendorRef(request)
	if err != nil {
		http.Error(writer, err.Error(), http.StatusNotFound)
		return
	}
	self.answer(writer, ref)
}

// The item a vendor request names, by its host's paths.
func (self *FakeTeeEvidence) vendorRef(request *http.Request) (*sidecar.AttestCollateralRef, error) {
	if request.Method != http.MethodGet {
		return nil, fmt.Errorf("%w: %s", ErrFakeTeeCollateralUnknown, request.Method)
	}
	host := fakeTeeRequestHost(request)
	query := request.URL.Query()
	path := request.URL.Path
	settings := self.settings.Attest
	ref := func(vendor string, item string, params map[string]string) (*sidecar.AttestCollateralRef, error) {
		return sidecar.NewAttestCollateralRef(vendor, item, params, settings)
	}
	switch host {
	case self.settings.IntelPcsHost:
		switch path {
		case "/tdx/certification/v4/tcb":
			return ref(sidecar.ComputePolicyVendorIntel, sidecar.AttestCollateralIntelTdxTcbInfo, map[string]string{sidecar.AttestCollateralParamFmspc: query.Get(sidecar.AttestCollateralParamFmspc)})
		case "/tdx/certification/v4/qe/identity":
			return ref(sidecar.ComputePolicyVendorIntel, sidecar.AttestCollateralIntelTdxQeIdentity, nil)
		case "/sgx/certification/v4/pckcrl":
			return ref(sidecar.ComputePolicyVendorIntel, sidecar.AttestCollateralIntelPckCrl, map[string]string{sidecar.AttestCollateralParamCa: query.Get(sidecar.AttestCollateralParamCa)})
		}
	case self.settings.IntelCertificatesHost:
		if path == "/IntelSGXRootCA.der" {
			return ref(sidecar.ComputePolicyVendorIntel, sidecar.AttestCollateralIntelRootCaCrl, nil)
		}
	case self.settings.AmdKdsHost:
		// /<vcek|vlek>/v1/<Product>/<cert_chain|crl|hwid>
		parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
		if len(parts) != 4 || parts[1] != "v1" {
			break
		}
		family := ""
		for _, candidate := range []string{sidecar.ComputePolicyAmdMilan, sidecar.ComputePolicyAmdGenoa, sidecar.ComputePolicyAmdTurin} {
			if self.amd[candidate].productLine == parts[2] {
				family = candidate
			}
		}
		if family == "" {
			break
		}
		product := map[string]string{sidecar.AttestCollateralParamProduct: family}
		switch parts[0] + " " + parts[3] {
		case "vcek cert_chain":
			return ref(sidecar.ComputePolicyVendorAmd, sidecar.AttestCollateralAmdVcekCertChain, product)
		case "vcek crl":
			return ref(sidecar.ComputePolicyVendorAmd, sidecar.AttestCollateralAmdVcekCrl, product)
		case "vlek cert_chain":
			return ref(sidecar.ComputePolicyVendorAmd, sidecar.AttestCollateralAmdVlekCertChain, product)
		case "vlek crl":
			return ref(sidecar.ComputePolicyVendorAmd, sidecar.AttestCollateralAmdVlekCrl, product)
		}
		if parts[0] == "vcek" {
			params := map[string]string{sidecar.AttestCollateralParamProduct: family, sidecar.AttestCollateralParamHwid: parts[3]}
			for name := range query {
				params[name] = query.Get(name)
			}
			return ref(sidecar.ComputePolicyVendorAmd, sidecar.AttestCollateralAmdVcek, params)
		}
	}
	return nil, fmt.Errorf("%w: %s%s", ErrFakeTeeCollateralUnknown, host, path)
}

// Writes ref's item, or 404 for one the fake does not serve.
func (self *FakeTeeEvidence) answer(writer http.ResponseWriter, ref *sidecar.AttestCollateralRef) {
	answer, err := self.collateral(ref)
	if err != nil {
		http.Error(writer, err.Error(), http.StatusNotFound)
		return
	}
	for name, value := range answer.header {
		writer.Header().Set(name, value)
	}
	writer.WriteHeader(http.StatusOK)
	writer.Write(answer.body)
}

// ref's item as its vendor would write it now, from the platform's or chip's current collateral faults.
func (self *FakeTeeEvidence) collateral(ref *sidecar.AttestCollateralRef) (*fakeTeeCollateralAnswer, error) {
	switch ref.Vendor() {
	case sidecar.ComputePolicyVendorIntel:
		return self.intelCollateral(ref)
	case sidecar.ComputePolicyVendorAmd:
		return self.amdCollateral(ref)
	}
	return nil, fmt.Errorf("%w: %s", ErrFakeTeeCollateralUnknown, ref)
}

// The faults of faults that mark the collateral, as a set.
func fakeTeeCollateralFaultSet(faults []FakeTeeFault) map[FakeTeeFault]bool {
	set := map[FakeTeeFault]bool{}
	for _, fault := range faults {
		if slices.Contains(fakeTeeCollateralFaults, fault) {
			set[fault] = true
		}
	}
	return set
}

// Whether faults holds fault.
func fakeTeeHasFault(faults []FakeTeeFault, fault FakeTeeFault) bool {
	return slices.Contains(faults, fault)
}

// Refuses a fault the fake does not know, or one allowed does not hold.
func fakeTeeCheckFaults(faults []FakeTeeFault, allowed ...FakeTeeFault) error {
	for _, fault := range faults {
		if !slices.Contains(allowed, fault) {
			return fmt.Errorf("%w: no form of fault %q here", ErrFakeTeeInvalid, fault)
		}
	}
	return nil
}

// A certificate serial from seed and label: 63 bits, positive.
func fakeTeeSerial(seed string, label string) *big.Int {
	serial := new(big.Int).SetBytes(fakeBytes(seed, "serial "+label, 8))
	serial.Rsh(serial, 1)
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	return serial
}

// A certificate made from template under parent, signed by signerKey, self-signed where parent is nil.
func fakeTeeCertificate(template *x509.Certificate, parent *x509.Certificate, publicKey any, signerKey any) (*x509.Certificate, error) {
	if parent == nil {
		parent = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, publicKey, signerKey)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// A CRL by issuer from thisUpdate to nextUpdate under algorithm (zero: the key's default), listing revoked, its
// number from thisUpdate so a newer one counts higher.
func fakeTeeCrl(issuer *x509.Certificate, issuerKey crypto.Signer, thisUpdate time.Time, nextUpdate time.Time, algorithm x509.SignatureAlgorithm, revoked ...*x509.Certificate) ([]byte, error) {
	entries := []x509.RevocationListEntry{}
	for _, certificate := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: certificate.SerialNumber, RevocationTime: thisUpdate})
	}
	return x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(thisUpdate.Unix()),
		ThisUpdate:                thisUpdate,
		NextUpdate:                nextUpdate,
		SignatureAlgorithm:        algorithm,
		RevokedCertificateEntries: entries,
	}, issuer, issuerKey)
}

// The certificates in PEM, in order.
func fakeTeePem(certificates ...*x509.Certificate) []byte {
	out := []byte{}
	for _, certificate := range certificates {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})...)
	}
	return out
}

// The url-escaped PEM chain Intel's headers carry.
func fakeTeePemChain(certificates ...*x509.Certificate) string {
	return url.QueryEscape(string(fakeTeePem(certificates...)))
}
