//go:build !ios_extension && !sidecar_http

// DESIGN-COMPUTE §5's front door (R-ATTEST-2, R-ATTEST-4, R-ATTEST-5, D-ATTEST-1, D-ATTEST-3; ATTEST-M14-05): the one
// entry ENC's step 6 (§11.7), SSH's attach (§12.6) and INFER's TEE path (§6.6) call, AttestVerifier.Verify(ctx,
// evidence, scheme, expected). In order:
//
//	policy     the newest verified policy, current: the provider's entry (§5.4) lists the evidence's CPU type and the
//	           scheme; without one nothing passes
//	nonce      the device's own nonce, NonceByteCount random bytes (§5.6) and never all zeros; or, for chutes-e2e-v1
//	           alone, a drand round verified under the pinned chain and no older than BeaconMaxAge (ATTEST-M15-03),
//	           taken only for an instance the device's own read of the provider's list names
//	scheme     the scheme's inputs, every one the device's own, which the binding is recomputed from (attest_scheme.go)
//	wrapper    chutes-e2e-v1: Chutes' per-instance wrapper, the instance in the answer the device read itself, its
//	           certificate under the pinned VM root, its signature and the nonce in its signed body (attest_chutes.go)
//	cpu        TDX (attest_tdx.go) or SEV-SNP (attest_snp.go) under the policy, whose profiles, revoked profiles and
//	           chips, roots, TCB floors and collateral ages they read; REPORTDATA or REPORT_DATA equal to the scheme's,
//	           and the launch registers as the scheme says
//	gpu        where the profile matched names GPUs: every one present and passing, through NRAS (attest_nras.go) at
//	           first, a revoked GPU serial refused
//
// and then the result (§5.8): AttestationResult with the label the policy gives the provider, never the evidence's or a
// server's, the profile matched and its review, the TCB, the GPUs, the policy's version, SHA-256 of the evidence as
// received and of the key bound, the instance, the time, the verifier's name and version, and the provider model id the
// policy pins for the model. A pass is kept in the pass cache (attest_pass_cache.go) by provider, instance and key.
//
// A refusal is an *AttestVerifyError, errors.Is with ErrAttestTeeUnverified, which names every check that failed: the
// independent parts (the wrapper's checks, the CPU's) all run and each failure is named, while a part that needs one
// that failed is not run (the GPUs, which cost NVIDIA a call, wait for the CPU). Nothing is retried on a lesser
// provider (R-ATTEST-4): a refusal is the caller's to report, tee_unverified naming the checks (§6.6).
//
// Custody (§5.4's custody, A2) is ATTEST-M15-02's: until it lands a pass carries the provider's own label, A1 or AP,
// which under-claims and never over-claims.
//
// AttestVerifier is safe for concurrent use: it keeps no state of its own but the pass cache's.

package sidecar

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The checks the front door names beside the CPU verifiers' (attest_tee.go's AttestTeeCheck words): a closed set,
// which tee_unverified repeats.
const (
	// The caller's inputs: no evidence, no instance, or a scheme's input missing or of the wrong size.
	AttestCheckInput = "input"
	// The nonce: not NonceByteCount bytes, all zeros, or a beacon round that does not verify, is ahead of this
	// device's clock or older than BeaconMaxAge, or a beacon for a scheme other than chutes-e2e-v1.
	AttestCheckNonce = "nonce"
	// The model: the policy pins no provider model id for it, or the evidence was read for another.
	AttestCheckModel = "model"
	// The instance: not in the answer the device read, or not in the list its own read of the provider named.
	AttestCheckInstance = "instance"
	// Chutes' per-VM certificate: not under the VM root the policy pins, outside its validity, or its key refused.
	AttestCheckCertificate = "certificate"
	// Chutes' signature over the attested body under that certificate.
	AttestCheckBodySignature = "body_signature"
	// The attested body: not the answer's quote, or without this device's nonce.
	AttestCheckBody = "body"
	// The GPUs: one missing, a count other than the profile's, a token that does not verify, a claim that fails,
	// a revoked serial, or no GPU verifier on this build.
	AttestCheckGpu = "gpu"
	// The GPU's place, over every pass that is still current: one GPU behind two machines' chips. Each machine's own
	// evidence holds, and an admission takes neither.
	AttestCheckGpuHost = "gpu_host"
	// An enclave in the person's own cloud: no check of its release beside its evidence, a release (§11.3) whose signed
	// files are absent or refused, or one that does not hold what the evidence measured (cloud_enclave_release.go).
	AttestCheckRelease = "release"
)

// One check that refused.
type AttestFailure struct {
	// An AttestCheck or AttestTeeCheck word.
	Check string
	Err   error
}

// A refused piece of evidence, naming every check that failed. Its message names checks and causes, never a value of
// the evidence beyond what a check reads.
type AttestVerifyError struct {
	Provider   string
	InstanceId string
	Scheme     AttestScheme
	Failures   []*AttestFailure
}

// The provider, the instance and each failed check with its cause.
func (self *AttestVerifyError) Error() string {
	parts := []string{}
	for _, failure := range self.Failures {
		parts = append(parts, fmt.Sprintf("%s (%s)", failure.Check, failure.Err))
	}
	return fmt.Sprintf("%s: %s instance %q under %s: %s", ErrAttestTeeUnverified, self.Provider, self.InstanceId, self.Scheme, strings.Join(parts, "; "))
}

// ErrAttestTeeUnverified, then each failure's cause, so a CPU verifier's *AttestTeeError and a collateral refusal's
// *AttestCollateralError are found by errors.As.
func (self *AttestVerifyError) Unwrap() []error {
	errs := []error{ErrAttestTeeUnverified}
	for _, failure := range self.Failures {
		errs = append(errs, failure.Err)
	}
	return errs
}

// Every check err's evidence failed, in the order they were found; nil for an error that is no refusal.
func AttestChecksOf(err error) []string {
	if refusal := (*AttestVerifyError)(nil); errors.As(err, &refusal) {
		checks := []string{}
		for _, failure := range refusal.Failures {
			checks = append(checks, failure.Check)
		}
		return checks
	}
	if check := AttestTeeCheckOf(err); check != "" {
		return []string{check}
	}
	return nil
}

// Notes a failure.
func (self *AttestVerifyError) add(check string, err error) {
	self.Failures = append(self.Failures, &AttestFailure{Check: check, Err: err})
}

// Notes a CPU verifier's refusal under its own check.
func (self *AttestVerifyError) addTee(err error) {
	check := AttestTeeCheckOf(err)
	if check == "" {
		check = AttestTeeCheckFormat
	}
	self.add(check, err)
}

// One piece of evidence as the device received it, which Verify checks: never a verdict.
type AttestEvidence struct {
	// The TEE provider whose evidence it is, as the policy's providers line names it.
	Provider string
	// tdx or snp.
	Cpu string
	// The TDX quote or SEV-SNP report as received. For chutes-e2e-v1, the quote is the one Chutes' signed body
	// carries, which Verify takes from Chutes itself.
	Quote []byte
	// SEV-SNP's certificate table, where the host gave one.
	CertificateTable []byte
	// The provider's instance id or the enclave's VM id, which the result and the pass cache key by.
	InstanceId string
	// chutes-e2e-v1: Chutes' evidence answer the instance's entry is taken from (ATTEST-M15-01): the device's own read
	// of the chute's evidence, or, with a beacon nonce, the broker's one fetch for the instance.
	Chutes *AttestChutesEvidence
	// The GPUs' evidence, where the provider gave it outside a wrapper; Chutes' comes from its signed body.
	Gpus *AttestGpuEvidence
	// ur-enclave-v1 in the person's own cloud: what checks the CPU's evidence in the CPU verifiers' place, holding it to
	// the signed release too. Nil for all other evidence; evidence of the person's own cloud (gcp, aws) is refused
	// without it.
	cloud attestCloudVerifier
}

// What a cloud enclave's CPU evidence is checked by, for one incarnation (cloud_enclave_release.go): each method takes
// what the CPU's own verifier takes, runs that verifier among its checks and answers its claims. An interface, so that a
// build without the cloud wizard links none of it.
type attestCloudVerifier interface {
	verifyTdx(ctx context.Context, args *attestTdxArgs) (*AttestTdxClaims, error)
	verifySnp(ctx context.Context, args *attestSnpArgs) (*AttestSnpClaims, error)
	// The custodian that vouches for the machine under §4.3.1's own-cloud row, nil for none.
	custody(pass *AttestPass, policy *ComputePolicy) *inferTeeCustody
}

// What the device expects of one piece of evidence: the inputs the scheme binds, every one the device's own.
type AttestExpected struct {
	// The nonce this device drew for the request (AttestVerifier.Nonce), never a server's. Not for
	// ur-enclave-ssh-setup-v1, whose freshness is its session's exchange hash.
	Nonce []byte
	// chutes-e2e-v1 alone, in Nonce's place: a drand round the broker relayed, which Verify verifies itself and derives
	// the nonce from (§5.6's beacon nonces, ATTEST-M15-03).
	Beacon *AttestBeaconRound
	// With Beacon: the instance ids this device's own read of the provider's list for the model named, over its own
	// TLS (§5.6), which beacon evidence must be among.
	ListedInstanceIds []string

	// chutes-e2e-v1: the instance's E2E public key the broker's prepare gave, which the evidence must bind, and the
	// model part of the canonical name the call is for (§6.3), whose provider model id the policy pins.
	E2ePublicKey []byte
	Model        string

	// ur-enclave-v1 and ur-enclave-session-v1: SHA-256(B) of the incarnation (§11.7); whether the provider sets it as
	// launch data (MRCONFIGID or HOST_DATA, EPC-1's second form); whether its image extends RTMR3 with it, replayed
	// after the profile's events (EPC-1's third form).
	BootstrapSha256   []byte
	LaunchData        bool
	ReplayedBootstrap bool
	// ur-enclave-v1: the five keys the evidence binds, and under setup over SSH the 32-byte secret s.
	EnclaveKeys *AttestEnclaveKeys
	SetupSecret []byte

	// ur-enclave-session-v1 and ur-enclave-ssh-setup-v1: the SSH session's exchange hash.
	ExchangeHash []byte
	// ur-enclave-ssh-setup-v1: the SSH public keys the device had installed, each in SSH's wire form, and the
	// enclave's id.
	InstalledSshKeys [][]byte
	EnclaveId        []byte
}

// What one GPU's or NVSwitch's evidence holds, as the provider gave it: NVIDIA's SPDM evidence and the device's
// certificate chain, each in the encoding NRAS takes (base64), which attest_gpu_report.go reads too.
type AttestGpuEvidenceItem struct {
	Evidence    string
	Certificate string
}

// A machine's GPU evidence, one item per GPU, and one per NVSwitch where the machine holds its switches itself. The
// architecture its verifier names is the profile's, never the provider's word.
type AttestGpuEvidence struct {
	Items    []*AttestGpuEvidenceItem
	Switches []*AttestGpuEvidenceItem
}

// What one verified GPU says, or one verified NVSwitch, which has no model, driver or topology.
type AttestGpuClaims struct {
	// The device's index in the evidence, from 0.
	Index int
	// The profile's word for its model, such as b200: the policy's, never the evidence's.
	Model string
	// Its serial (the token's ueid), which revoked.gpu_serials names.
	Serial string
	// Its driver's and VBIOS's versions, as the verifier read them; a switch's BIOS's.
	DriverVersion string
	VbiosVersion  string
	// Its chip, by the verifier's word.
	chip string
	// The topology that all of the machine's reports show together (attestGpuTopology).
	topology string
}

// What a GPU verifier found: each device's claims, in the evidence's order, and the verifier's name (nras, local).
type attestGpuVerdict struct {
	gpus     []*AttestGpuClaims
	switches []*AttestGpuClaims
	verifier string
}

// What a GPU verifier checks one machine's GPUs against.
type attestGpuArgs struct {
	Evidence *AttestGpuEvidence
	// Whether the GPUs' reports have NVIDIA's header (attestDeviceReport.headed).
	Headed bool
	// The nonce the evidence must answer, as the scheme derives it.
	Nonce []byte
	// How many GPUs the instance must have: the profile's, or fewer where the policy says so for the model.
	Count int
	// The newest verified policy and the profile the CPU evidence matched, whose GPU model and count every GPU must
	// meet.
	Policy  *ComputePolicy
	Profile *ComputePolicyProfile
	// This device's time.
	Now time.Time
}

// What checks a machine's GPUs: ATTEST-M15-01's NRAS client, then ATTEST-M15-02's local verifier. Implementations are
// safe for concurrent use.
type attestGpuVerifier interface {
	// The devices' claims; an error names the check that failed.
	verifyGpus(ctx context.Context, args *attestGpuArgs) (*attestGpuVerdict, error)
}

// What NewAttestVerifier builds on.
type AttestVerifierArgs struct {
	// The newest verified policy while current (§5.4): a Sidecar's ComputePolicyGate.PolicyCurrent. Required.
	Policy func() (*ComputePolicy, error)
	// ATTEST-M14-04's collateral client, which the CPU verifiers read Intel's and AMD's collateral through. Required.
	Collateral attestCollateralGetter
	// The GPU verifier. nil: every profile that names GPUs is refused.
	Gpus attestGpuVerifier
	// The evidence hosts' TLS, inside the evidence tunnel (§5.7), which ReadChutesEvidence reads Chutes through. nil:
	// nothing is read.
	Dialer attestTlsDialer
	// Where passes are kept. nil: a new one, the verifier's own.
	Passes *AttestPassCache
	// The verifier's name and version, as the result records it: "ur <version>". Empty: "ur " and Version, or "ur
	// development" in a build that sets none.
	Name string
	// nil: DefaultAttestSettings.
	Settings *AttestSettings
	// nil reads real time.
	Clock Clock
	// nil logs nothing.
	Log Logger
}

// See the file header.
type AttestVerifier struct {
	// The M15 custody verifier. Nil gives anonymous holders for every chip.
	custody    func(*AttestPass, *ComputePolicy) *inferTeeCustody
	policy     func() (*ComputePolicy, error)
	collateral attestCollateralGetter
	gpus       attestGpuVerifier
	dialer     attestTlsDialer
	passes     *AttestPassCache
	name       string
	settings   *AttestSettings
	clock      Clock
	log        Logger
}

// A verifier over args.
func NewAttestVerifier(args *AttestVerifierArgs) (*AttestVerifier, error) {
	if args == nil || args.Policy == nil || args.Collateral == nil {
		return nil, errors.New("attestation verifier: a policy and a collateral client")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	clock := clockOrReal(args.Clock)
	passes := args.Passes
	if passes == nil {
		passes = NewAttestPassCache(settings, clock)
	}
	name := args.Name
	if name == "" {
		name = attestVerifierName()
	}
	return &AttestVerifier{
		policy:     args.Policy,
		collateral: args.Collateral,
		gpus:       args.Gpus,
		dialer:     args.Dialer,
		passes:     passes,
		name:       name,
		settings:   settings,
		clock:      clock,
		log:        loggerOrDefault(args.Log),
	}, nil
}

// "ur <version>", the name and version a result records.
func attestVerifierName() string {
	if Version == "" {
		return "ur development"
	}
	return "ur " + Version
}

// NonceByteCount random bytes for one evidence request (§5.6): the device's own, used once.
func (self *AttestVerifier) Nonce() ([]byte, error) {
	if self.settings.NonceByteCount <= 0 {
		return nil, fmt.Errorf("%w: the settings draw no nonce", ErrAttestSchemeInput)
	}
	nonce := make([]byte, self.settings.NonceByteCount)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return nonce, nil
}

// The pass of provider's instance for the key bound, by its SHA-256 as the scheme takes it (SHA-256 of the E2E key,
// H, SHA-256 of the exchange hash, or the installed SSH keys' hash), still current under the current policy, from the
// pass cache: nil where there is none, so the caller fetches evidence and verifies it. A one-use pass is taken.
func (self *AttestVerifier) Pass(provider string, instanceId string, keySha256 [sha256.Size]byte) *AttestPass {
	policy, err := self.policy()
	if err != nil || policy == nil {
		return nil
	}
	return self.passes.Get(provider, instanceId, keySha256, policy.Version)
}

// The pass cache, which a caller drops an instance from when a call to it refused.
func (self *AttestVerifier) Passes() *AttestPassCache {
	return self.passes
}

// What a scheme binds, recomputed from the device's own inputs.
type attestBinding struct {
	// What REPORTDATA or REPORT_DATA must equal.
	reportData [attestReportDataByteCount]byte
	// The launch registers' rule.
	launch attestLaunchRegisters
	// RTMR3's tail events, SHA-256(B) under EPC-1's third form.
	rtmr3Tail [][]byte
	// SHA-256 of the key bound.
	keySha256 [sha256.Size]byte
	// Whether the pass serves one provisioning alone.
	oneUse bool
	// The nonce GPU evidence answers, nil where the scheme derives none.
	gpuNonce []byte
	// The digests of the GPUs' reports that the CPU's report data commits to,
	// nil where the scheme commits to none, which refuses every GPU.
	gpuReports [][sha256.Size]byte
	// The GPUs of a machine that one instance of the model holds, by the
	// policy; 0 where an instance holds the whole machine.
	gpuCount int
	// The provider model id the policy pins for the model, empty for an enclave.
	providerModelId string
}

// Verifies evidence under scheme against what the device expects (the file header): the pass, kept in the pass cache,
// or an *AttestVerifyError naming every check that failed.
func (self *AttestVerifier) Verify(ctx context.Context, evidence *AttestEvidence, scheme AttestScheme, expected *AttestExpected) (*AttestPass, error) {
	refusal := &AttestVerifyError{Scheme: scheme}
	if evidence != nil {
		refusal.Provider, refusal.InstanceId = evidence.Provider, evidence.InstanceId
	}
	refuse := func(check string, format string, args ...any) (*AttestPass, error) {
		refusal.add(check, fmt.Errorf(format, args...))
		return nil, refusal
	}
	if evidence == nil || expected == nil {
		return refuse(AttestCheckInput, "no evidence or expectation")
	}
	if evidence.InstanceId == "" {
		return refuse(AttestCheckInput, "no instance or VM id")
	}

	policy, err := self.policy()
	if err != nil || policy == nil {
		return refuse(AttestTeeCheckPolicy, "no current compute policy: %v", err)
	}
	provider := policy.Provider(evidence.Provider)
	if provider == nil {
		return refuse(AttestTeeCheckPolicy, "the policy lists no TEE provider %q", evidence.Provider)
	}
	if !slices.Contains(provider.Schemes, string(scheme)) {
		return refuse(AttestTeeCheckPolicy, "the policy gives provider %s no scheme %s", provider.Id, scheme)
	}
	now := self.clock.Now()

	nonce, err := self.nonceOf(scheme, expected, now)
	if err != nil {
		return refuse(AttestCheckNonce, "%w", err)
	}

	// the scheme's binding, from the device's own inputs; chutes-e2e-v1's needs the wrapper's certificate first
	var binding *attestBinding
	evidenceSha256 := [sha256.Size]byte{}
	switch scheme {
	case AttestSchemeChutesE2e:
		instance, bodySha256, spkiSha256, failures := self.chutesWrapper(evidence, provider, expected, nonce)
		for _, failure := range failures {
			refusal.Failures = append(refusal.Failures, failure)
		}
		if instance == nil {
			return nil, refusal
		}
		// the quote verified is the one the signed body carries, whatever else the caller set
		evidence = &AttestEvidence{
			Provider:   evidence.Provider,
			Cpu:        instance.Cpu,
			Quote:      instance.Quote,
			InstanceId: evidence.InstanceId,
			Gpus:       instance.Gpus,
		}
		evidenceSha256 = bodySha256
		binding, err = attestChutesBinding(provider, expected, nonce, instance, spkiSha256)
	default:
		binding, err = attestEnclaveBinding(scheme, expected, nonce)
	}
	if err != nil {
		refusal.add(AttestCheckInput, err)
		return nil, refusal
	}
	if !slices.Contains(provider.Cpus, evidence.Cpu) {
		refusal.add(AttestTeeCheckPolicy, fmt.Errorf("the policy gives provider %s no CPU type %q", provider.Id, evidence.Cpu))
		return nil, refusal
	}

	// the CPU's evidence, which every other part's pass rests on
	pass := &AttestPass{Scheme: scheme, KeySha256: binding.keySha256, VerifiedAt: now, OneUse: binding.oneUse}
	var profile *ComputePolicyProfile
	tcb := ""
	if evidence.cloud == nil && scheme == AttestSchemeEnclave && EnclaveCloudKnown(provider.Id) {
		// an enclave in the person's own cloud: the release is part of the same check, so its evidence never passes by
		// the policy alone
		if provider.Id == EnclaveProviderGcp && evidence.Cpu == ComputePolicyCpuSnp {
			// The report covers Google's firmware alone: without the release and the Shielded VM's quote, which
			// VerifyCloudEnclaveEvidence checks, nothing measures what booted. A format refusal still lets the caller
			// try the image's TDX form (QD-2043).
			refusal.add(AttestTeeCheckFormat, errors.New("Google SEV-SNP needs the Shielded VM quote alongside the report"))
			return nil, refusal
		}
		refusal.add(AttestCheckRelease, errors.New("no release beside the evidence of an enclave in the person's own cloud"))
		return nil, refusal
	}
	switch evidence.Cpu {
	case ComputePolicyCpuTdx:
		verify := attestVerifyTdx
		if evidence.cloud != nil {
			verify = evidence.cloud.verifyTdx
		}
		claims, err := verify(ctx, &attestTdxArgs{
			Quote:    evidence.Quote,
			Policy:   policy,
			Provider: provider,
			Binding: func(claims *AttestTdxClaims) error {
				if claims.ReportData != binding.reportData {
					return fmt.Errorf("REPORTDATA is not %s's for this device's inputs", scheme)
				}
				return binding.launch.checkTdx(claims)
			},
			Rtmr3TailEvents: binding.rtmr3Tail,
			Collateral:      self.collateral,
			Now:             now,
			Settings:        self.settings,
		})
		if err != nil {
			refusal.addTee(err)
			return nil, refusal
		}
		pass.Tdx, pass.ChipKind, pass.ChipId = claims, ComputePolicyChipIntelPpid, claims.Ppid
		profile, tcb = claims.Profile, claims.TcbStatus
		if evidenceSha256 == [sha256.Size]byte{} {
			evidenceSha256 = claims.EvidenceSha256
		}
	case ComputePolicyCpuSnp:
		verify := attestVerifySnp
		if evidence.cloud != nil {
			verify = evidence.cloud.verifySnp
		}
		claims, err := verify(ctx, &attestSnpArgs{
			Enclave:          binding.oneUse,
			Report:           evidence.Quote,
			CertificateTable: evidence.CertificateTable,
			Policy:           policy,
			Provider:         provider,
			Binding: func(claims *AttestSnpClaims) error {
				if claims.ReportData != binding.reportData {
					return fmt.Errorf("REPORT_DATA is not %s's for this device's inputs", scheme)
				}
				return binding.launch.checkSnp(claims)
			},
			Collateral: self.collateral,
			Now:        now,
			Settings:   self.settings,
		})
		if err != nil {
			refusal.addTee(err)
			return nil, refusal
		}
		if 0 < len(binding.rtmr3Tail) {
			// a report shows no RTMR: EPC-1's third form on SEV-SNP is a vTPM PCR, which ENC-M14-07 checks
			refusal.add(AttestTeeCheckReplay, errors.New("SEV-SNP evidence shows no RTMR3 to replay SHA-256(B) in"))
			return nil, refusal
		}
		pass.Snp, pass.ChipKind, pass.ChipId = claims, ComputePolicyChipAmdChipId, fmt.Sprintf("%x", claims.ChipId[:])
		profile, tcb = claims.Profile, fmt.Sprintf("0x%02X", claims.Tcb.SnpSpl)
		if evidenceSha256 == [sha256.Size]byte{} {
			evidenceSha256 = claims.EvidenceSha256
		}
	default:
		refusal.add(AttestTeeCheckFormat, fmt.Errorf("evidence of CPU type %q, which this build does not verify", evidence.Cpu))
		return nil, refusal
	}
	if 0 < len(refusal.Failures) {
		// the wrapper refused though the quote passed: the quote alone binds nothing the device may use
		return nil, refusal
	}

	// the GPUs, where the profile names any
	gpuModels, gpuTopology, gpuDriverUnrepaired := []string{}, "", false
	verifierName := self.name
	if 0 < binding.gpuCountOf(profile) || (evidence.Gpus != nil && 0 < len(evidence.Gpus.Items)) {
		count := binding.gpuCountOf(profile)
		verdict, err := self.verifyGpus(ctx, evidence.Gpus, count, binding.gpuNonce, policy, profile, now)
		if err != nil {
			refusal.add(AttestCheckGpu, err)
			return nil, refusal
		}
		if err := binding.verifyGpuPlacement(provider, profile, self.settings, evidence.Gpus, verdict); err != nil {
			refusal.add(AttestCheckGpu, err)
			return nil, refusal
		}
		pass.Gpus = verdict.gpus
		for _, gpu := range verdict.gpus {
			gpuModels, gpuTopology = append(gpuModels, gpu.Model), gpu.topology
			if driver, ok := attestGpuDriver(gpu.DriverVersion); !ok || !attestGpuDriverRepaired(driver) {
				gpuDriverUnrepaired = true
			}
		}
		verifierName = verifierName + " / " + verdict.verifier
	}

	lifetime := self.settings.PassLifetime
	if binding.oneUse {
		lifetime = self.settings.EnclavePassLifetime
	}
	pass.Expires = now.Add(lifetime)
	pass.Result = &protocol.AttestationResult{
		Holder:          inferTeeAnonymous,
		Provider:        provider.Id,
		Label:           string(attestCpuLabel(provider, evidence.Cpu)),
		Scheme:          string(scheme),
		Cpu:             evidence.Cpu,
		ProfileId:       profile.Id,
		ProfileReview:   profile.Review,
		Tcb:             tcb,
		Gpus:            gpuModels,
		PolicyVersion:   policy.Version,
		EvidenceSha256:  evidenceSha256[:],
		KeySha256:       binding.keySha256[:],
		InstanceId:      evidence.InstanceId,
		VerifiedMillis:  now.UnixMilli(),
		Verifier:        verifierName,
		ProviderModelId: binding.providerModelId,
		GpuTopology:     gpuTopology,

		GpuDriverUnrepaired: gpuDriverUnrepaired,
	}
	custody := self.custody
	if evidence.cloud != nil {
		custody = evidence.cloud.custody
	}
	if custody != nil {
		if proof := custody(pass, policy); proof != nil {
			if !proof.valid(pass, policy, now) {
				// never an anonymous holder's: it may say where the machine is
				refusal.add(AttestTeeCheckCustody, errors.New(proof.unread()))
				return nil, refusal
			}
			// D-TEE-6: a custodian in an excluded place is refused by the rule, for an enclave as for inference
			if reason := proof.refusal(); reason != "" {
				refusal.add(AttestTeeCheckPolicy, inferTeePlaceError(reason))
				return nil, refusal
			}
			pass.custody = proof
			pass.Result.Holder = inferTeeCustodian
			pass.Result.Custodian = proof.name + ", " + proof.place
			pass.Expires = attestEarlier(pass.Expires, proof.expires)
		}
	}
	if pass.Snp != nil && pass.Snp.Family == ComputePolicyAmdMilan && pass.custody == nil {
		refusal.add(AttestTeeCheckPolicy, errors.New("Milan requires verified custody"))
		return nil, refusal
	}
	for _, gpu := range pass.Gpus {
		pass.Result.GpuIds = append(pass.Result.GpuIds, gpu.Serial)
	}
	self.passes.keep(pass, true)
	return pass, nil
}

// The label provider's row gives evidence of cpu: the row's, except that A1 in the person's own cloud is TDX's alone,
// whose registers measure the boot chain; on SEV-SNP Google's vTPM or AWS vouches for it, so the label is AP (§11.3's
// Label row, D-ENC-20).
func attestCpuLabel(provider *ComputePolicyProvider, cpu string) ComputeLabel {
	if EnclaveCloudKnown(provider.Id) && cpu == ComputePolicyCpuSnp && provider.Label == ComputeLabelA1 {
		return ComputeLabelAp
	}
	return provider.Label
}

// The nonce the evidence must answer: the device's own, or a verified beacon round's for chutes-e2e-v1 alone (whose
// wrapper then holds the instance to the device's own list). ur-enclave-ssh-setup-v1 takes none.
func (self *AttestVerifier) nonceOf(scheme AttestScheme, expected *AttestExpected, now time.Time) ([]byte, error) {
	if expected.Beacon != nil {
		if scheme != AttestSchemeChutesE2e {
			return nil, fmt.Errorf("a beacon nonce for %s, which keeps its own nonces (Q-ATTEST-1)", scheme)
		}
		if expected.Nonce != nil {
			return nil, errors.New("both a nonce and a beacon round")
		}
		beacon, err := NewAttestBeacon(self.settings)
		if err != nil {
			return nil, err
		}
		nonce, err := beacon.Verify(expected.Beacon, now)
		if err != nil {
			return nil, err
		}
		return nonce[:], nil
	}
	if scheme == AttestSchemeEnclaveSshSetup {
		if expected.Nonce != nil {
			return nil, errors.New("a nonce for ur-enclave-ssh-setup-v1, whose freshness is its session")
		}
		return nil, nil
	}
	if len(expected.Nonce) != self.settings.NonceByteCount || self.settings.NonceByteCount <= 0 {
		return nil, fmt.Errorf("a nonce of %d bytes, where the device draws %d", len(expected.Nonce), self.settings.NonceByteCount)
	}
	if !slices.ContainsFunc(expected.Nonce, func(value byte) bool { return value != 0 }) {
		return nil, errors.New("an all-zero nonce, which no draw makes")
	}
	return expected.Nonce, nil
}

// chutes-e2e-v1's binding (§5.5): REPORTDATA from the nonce, the E2E key, the instance's workload and the certificate's
// SPKI hash, the key bound the E2E key, the GPUs' nonce derived from the nonce and the key, and the provider model id
// the policy pins. REPORTDATA covers the text that the GPUs' reports were read from, and so each of them.
func attestChutesBinding(provider *ComputePolicyProvider, expected *AttestExpected, nonce []byte, instance *AttestChutesInstance, spkiSha256 [sha256.Size]byte) (*attestBinding, error) {
	reportData, err := AttestReportDataChutesE2e(nonce, expected.E2ePublicKey, instance.Workload, spkiSha256[:])
	if err != nil {
		return nil, err
	}
	gpuNonce := attestChutesGpuNonce(nonce, expected.E2ePublicKey)
	binding := &attestBinding{
		reportData:      reportData,
		keySha256:       sha256.Sum256(expected.E2ePublicKey),
		gpuNonce:        gpuNonce[:],
		providerModelId: provider.ProviderModelId(expected.Model),
	}
	if model := provider.Model(expected.Model); model != nil {
		binding.gpuCount = int(model.GpuCount)
	}
	if instance.Gpus != nil {
		for _, item := range instance.Gpus.Items {
			report, err := base64.StdEncoding.Strict().DecodeString(item.Evidence)
			if err != nil {
				return nil, errors.New("a GPU's report is not base64")
			}
			binding.gpuReports = append(binding.gpuReports, sha256.Sum256(report))
		}
	}
	return binding, nil
}

// The enclave schemes' bindings (§5.5): each recomputed from the device's own inputs, each pass one use. Their GPU
// evidence's nonce is not one §11.7 derives yet, so a GPU enclave's evidence is refused until it does.
func attestEnclaveBinding(scheme AttestScheme, expected *AttestExpected, nonce []byte) (*attestBinding, error) {
	launch := func() (attestLaunchRegisters, [][]byte, error) {
		if len(expected.BootstrapSha256) != sha256.Size {
			return attestLaunchRegisters{}, nil, fmt.Errorf("%w: SHA-256(B) not 32 bytes", ErrAttestSchemeInput)
		}
		registers := attestLaunchRegisters{}
		if expected.LaunchData {
			registers.launchData = expected.BootstrapSha256
		}
		tail := [][]byte{}
		if expected.ReplayedBootstrap {
			tail = append(tail, expected.BootstrapSha256)
		}
		return registers, tail, nil
	}
	switch scheme {
	case AttestSchemeEnclave:
		registers, tail, err := launch()
		if err != nil {
			return nil, err
		}
		keysSha256, err := AttestEnclaveKeysSha256(expected.EnclaveKeys)
		if err != nil {
			return nil, err
		}
		reportData, err := AttestReportDataEnclave(nonce, expected.BootstrapSha256, keysSha256[:], expected.SetupSecret)
		if err != nil {
			return nil, err
		}
		return &attestBinding{reportData: reportData, launch: registers, rtmr3Tail: tail, keySha256: keysSha256, oneUse: true}, nil
	case AttestSchemeEnclaveSession:
		registers, tail, err := launch()
		if err != nil {
			return nil, err
		}
		reportData, err := AttestReportDataEnclaveSession(nonce, expected.ExchangeHash)
		if err != nil {
			return nil, err
		}
		return &attestBinding{reportData: reportData, launch: registers, rtmr3Tail: tail, keySha256: sha256.Sum256(expected.ExchangeHash), oneUse: true}, nil
	case AttestSchemeEnclaveSshSetup:
		// the provider's own image, before any B exists: no launch data, no tail
		installedSha256, err := AttestSshInstalledKeysSha256(expected.InstalledSshKeys)
		if err != nil {
			return nil, err
		}
		reportData, err := AttestReportDataEnclaveSshSetup(installedSha256[:], expected.EnclaveId, expected.ExchangeHash)
		if err != nil {
			return nil, err
		}
		return &attestBinding{reportData: reportData, keySha256: installedSha256, oneUse: true}, nil
	}
	return nil, fmt.Errorf("%w: a scheme this build does not bind", ErrAttestSchemeInput)
}

// The GPUs' checks, where the profile or the model's line names GPUs or the evidence carries any: refused without a GPU verifier, without
// a nonce the scheme derives, or without evidence for a profile that names GPUs; and a profile that names none takes no
// GPU evidence, since nothing would say what it must match. What the devices signed is read here first
// (attest_gpu_report.go); then the verifier judges the same evidence, and each of its claims must be of the device whose
// report was read.
func (self *AttestVerifier) verifyGpus(ctx context.Context, evidence *AttestGpuEvidence, count int, nonce []byte, policy *ComputePolicy, profile *ComputePolicyProfile, now time.Time) (*attestGpuVerdict, error) {
	if profile.GpuCount == 0 {
		return nil, fmt.Errorf("profile %s names no GPU, where the model uses %d or the evidence carries some", profile.Id, count)
	}
	if evidence == nil || len(evidence.Items) == 0 {
		return nil, fmt.Errorf("the policy names %d GPUs for profile %s and the evidence carries none", count, profile.Id)
	}
	if nonce == nil {
		return nil, errors.New("the scheme derives no nonce for GPU evidence")
	}
	if self.gpus == nil {
		return nil, errors.New("this build has no GPU verifier")
	}
	if self.settings.GpuMaxCount < len(evidence.Items) || self.settings.GpuMaxCount < len(evidence.Switches) {
		return nil, fmt.Errorf("evidence of %d GPUs and %d NVSwitches, where at most %d of each are read", len(evidence.Items), len(evidence.Switches), self.settings.GpuMaxCount)
	}
	gpus, err := attestReadDevices("GPU", evidence.Items, nonce)
	if err != nil {
		return nil, err
	}
	switches, err := attestReadDevices("NVSwitch", evidence.Switches, nonce)
	if err != nil {
		return nil, err
	}
	topology, err := attestGpuTopology(gpus, switches)
	if err != nil {
		return nil, err
	}
	if chip, ok := attestGpuChips[profile.GpuModel]; !ok || gpus[0].chip != chip {
		return nil, fmt.Errorf("the GPUs are not profile %s's %s", profile.Id, profile.GpuModel)
	}
	headed := gpus[0].headed
	if slices.ContainsFunc(gpus, func(gpu *attestDeviceReport) bool { return gpu.headed != headed }) {
		return nil, errors.New("the GPUs' reports have different layouts")
	}
	verdict, err := self.gpus.verifyGpus(ctx, &attestGpuArgs{Evidence: evidence, Headed: headed, Count: count, Nonce: nonce, Policy: policy, Profile: profile, Now: now})
	if err != nil {
		return nil, err
	}
	if err := errors.Join(attestDevicesJudged("GPU", gpus, verdict.gpus), attestDevicesJudged("NVSwitch", switches, verdict.switches)); err != nil {
		return nil, err
	}
	for _, gpu := range verdict.gpus {
		gpu.topology = topology
	}
	return verdict, nil
}

// chutes-e2e-v1's wrapper (ATTEST-M15-01): the instance's entry, the SHA-256 of its signed body as received, and its
// certificate's SPKI hash, or the failures that refused it; a nil instance means nothing further can be checked.
func (self *AttestVerifier) chutesWrapper(evidence *AttestEvidence, provider *ComputePolicyProvider, expected *AttestExpected, nonce []byte) (*AttestChutesInstance, [sha256.Size]byte, [sha256.Size]byte, []*AttestFailure) {
	failed := func(check string, format string, args ...any) []*AttestFailure {
		return []*AttestFailure{{Check: check, Err: fmt.Errorf(format, args...)}}
	}
	if len(expected.E2ePublicKey) == 0 {
		return nil, [sha256.Size]byte{}, [sha256.Size]byte{}, failed(AttestCheckInput, "no E2E key to bind")
	}
	chuteId := provider.ProviderModelId(expected.Model)
	if chuteId == "" {
		return nil, [sha256.Size]byte{}, [sha256.Size]byte{}, failed(AttestCheckModel, "the policy pins no %s id for model %q", provider.Id, expected.Model)
	}
	if evidence.Chutes == nil {
		return nil, [sha256.Size]byte{}, [sha256.Size]byte{}, failed(AttestCheckInput, "no Chutes evidence answer")
	}
	// the device's own read names its chute; the broker's beacon fetch names none, and its list does the naming
	if expected.Beacon == nil && evidence.Chutes.ChuteId != chuteId {
		return nil, [sha256.Size]byte{}, [sha256.Size]byte{}, failed(AttestCheckModel, "the evidence was read for another chute than the policy's for %q", expected.Model)
	}
	instance := evidence.Chutes.Instance(evidence.InstanceId)
	if instance == nil {
		return nil, [sha256.Size]byte{}, [sha256.Size]byte{}, failed(AttestCheckInstance, "the instance is not in the evidence answer")
	}
	if expected.Beacon != nil && !slices.Contains(expected.ListedInstanceIds, evidence.InstanceId) {
		// an instance that the provider no longer lists for the model takes no request (§5.6)
		return nil, [sha256.Size]byte{}, [sha256.Size]byte{}, failed(AttestCheckInstance, "beacon evidence for an instance this device's own list does not name")
	}
	if instance.Workload.ChuteId != chuteId {
		return nil, [sha256.Size]byte{}, [sha256.Size]byte{}, failed(AttestCheckModel, "the machine runs another chute than the policy's for %q", expected.Model)
	}
	spkiSha256, failures := attestVerifyChutesInstance(&attestChutesArgs{
		Instance: instance,
		Nonce:    nonce,
		Settings: self.settings,
	})
	return instance, sha256.Sum256(instance.AttestedBody), spkiSha256, failures
}

// The name the verifier registers its component under.
const attestVerifierComponentName = "attest-verifier"

// Registers the verifier, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(attestVerifierComponentName, newSidecarAttestVerifier, nil)
}

// The verifier on sidecar: the newest verified policy through its gate, its collateral client, its evidence tunnel
// for Chutes' evidence and NRAS, and a pass cache of its own, each part resolved at its use, since a Sidecar constructs
// its components before any of them can be looked up.
func newSidecarAttestVerifier(sidecar *Sidecar) (*AttestVerifier, error) {
	settings := sidecar.settings.Attest
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	dialer := &attestSidecarDialer{sidecar: sidecar}
	nras, err := NewAttestNrasClient(&AttestNrasClientArgs{Dialer: dialer, Settings: settings, Clock: sidecar.inferClock()})
	if err != nil {
		return nil, err
	}
	return NewAttestVerifier(&AttestVerifierArgs{
		Policy: func() (*ComputePolicy, error) {
			gate, err := sidecar.ComputePolicyGate()
			if err != nil {
				return nil, err
			}
			return gate.PolicyCurrent()
		},
		Collateral: &attestSidecarCollateral{sidecar: sidecar},
		Gpus:       nras,
		Dialer:     dialer,
		Settings:   settings,
		Clock:      sidecar.inferClock(),
		Log:        sidecar.log,
	})
}

// This Sidecar's verifier, or an error wrapping ErrComputeComponentUnavailable that says why there is none: with none,
// no evidence passes.
func (self *Sidecar) AttestVerifier() (*AttestVerifier, error) {
	return sidecarComputeComponent[AttestVerifier](self, attestVerifierComponentName)
}

// The Sidecar's collateral client, looked up at each call.
type attestSidecarCollateral struct {
	sidecar *Sidecar
}

// See AttestCollateralClient.Get.
func (self *attestSidecarCollateral) Get(ctx context.Context, ref *AttestCollateralRef, policy *ComputePolicy) (*AttestCollateralItem, error) {
	client, err := self.sidecar.AttestCollateralClient()
	if err != nil {
		return nil, err
	}
	return client.Get(ctx, ref, policy)
}

// The Sidecar's evidence tunnel, looked up at each dial.
type attestSidecarDialer struct {
	sidecar *Sidecar
}

// See AttestTunnel.DialTls.
func (self *attestSidecarDialer) DialTls(ctx context.Context, address string) (*tls.Conn, error) {
	tunnel, err := self.sidecar.AttestTunnel()
	if err != nil {
		return nil, err
	}
	return tunnel.DialTls(ctx, address)
}
