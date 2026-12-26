//go:build !ios_extension && !sidecar_http

// §11.7's step 6 for one incarnation (DESIGN-COMPUTE §11.7, §5.3, §5.5, §5.8; R-ENC-6, R-ENC-8, R-ENC-10, D-ENC-2, IC-3;
// ENC-M14-07), EPC-1's first form alone (the owner's simplification of 2026-12-02: QD-1634, S-TRUST-1; QD-1665): the
// device takes an incarnation's keys only from evidence that proves it booted URnetwork's image untouched, for this B,
// on the provider its sponsor approved. EnclaveVerifier.Verify checks, in order:
//
//	approval   the provider the evidence is said to come from is the one the approval named (CanonicalAction field
//	           42's EnclaveFields), and so is the enclave where the approval names one, so no broker places an
//	           enclave where its sponsor has not read the provider's disclosure (CO-33); Cathedral as offered answers
//	           ErrEnclaveUnattested here, before any evidence is read
//	bootstrap  B is the one encoding of its fields (ParseEnclaveBootstrap), hashed over its bytes as the device made it
//	nonce      the device's own NonceByteCount random bytes, never all zeros, and not one this verifier already passed
//	           evidence for: each is used once
//	answer     the evidence present and in bounds, its five keys in their form (CheckEnclaveEvidenceAnswer); a GPU
//	           evidence (M15), an event log (EPC-1's third form) or a setup statement (the fourth) is a held form's
//	provider   the newest verified policy lists the provider for ur-enclave-v1 (EnclaveProviderRules)
//	image      a current first-form profile of the provider pins B's image version with B's payload root hash
//	attest     ATTEST's front door (AttestVerifier.Verify, ur-enclave-v1): roots, TCB and collateral, the profile the
//	           measurements match, the launch registers all zeros (no launch data, the first form), RTMR3 the
//	           profile's own (no replay), and the report data SHA-512("urnetwork-sidecar-v1/enclave-attest" ‖ 0x00 ‖
//	           nonce ‖ SHA-256(B) ‖ H) recomputed from the device's own inputs; then the profile matched must be
//	           ur-enclave's for B's image version and pin B's root, read from the policy snapshot ATTEST used
//
// and answers EnclaveVerified: the AttestationResult the record's enclave entry carries (§11.12), with the label the
// policy gives the provider; the five keys the evidence binds and H; the chip identity (Intel PPID, AMD chip id), which
// §5.8's result does not carry and the keeper's rule and the indexer's Where row read; and the one-use pass. Nothing is
// taken from the broker but the bytes it relays: the nonce, B, the keys' binding and the profile are the device's and
// the policy's.
//
// The pass. ATTEST keeps every pass in its verifier's cache before it returns, and this file's last check runs after
// that, so the verifier an EnclaveVerifier is given must be its own, its pass cache shared with no other reader: the
// Sidecar's EnclaveVerifier makes one. Every pass is dropped from that cache before Verify returns, a refused one at once
// and a passing one handed to the caller, whose provisioning (ENC-M14-08's step 7) is its one use.
//
// CPU types: an answer does not say which TEE made it, so each CPU type the provider lists for B's image is tried in the
// policy's order, and only a format refusal, evidence that is no such quote or report, moves on to the next.
//
// Held until a provider needs one (QD-1634), each refused by name: launch data (MRCONFIGID, HOST_DATA = SHA-256(B)), the
// replayed register and its event log, an SVSM vTPM's quote and credential activation (go-tpm), and setup over SSH's
// secret s; GPU evidence waits for M15.
//
// The person's own cloud: evidence of gcp or aws is judged beside its release and, on Google Cloud, its firmware's
// endorsement (EnclaveVerifyArgs.Cloud, attest_verifier.go), and is refused where the caller brings none. Google Cloud's
// SEV-SNP needs the Shielded VM quote too (QD-1667), which no guest sends yet.
//
// Safe for concurrent use: stateLock guards the spent nonces alone, and no lock is held across a call out.

package sidecar

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// The checks a refusal names, in the order Verify runs them: identifiers, which the support log's enclave_verify_check
// enum repeats.
const (
	EnclaveVerifyCheckApproval  = "approval"
	EnclaveVerifyCheckBootstrap = "bootstrap"
	EnclaveVerifyCheckNonce     = "nonce"
	EnclaveVerifyCheckAnswer    = "answer"
	EnclaveVerifyCheckForm      = "form"
	EnclaveVerifyCheckProvider  = "provider"
	EnclaveVerifyCheckImage     = "image"
	EnclaveVerifyCheckAttest    = "attest"
)

// What a step 6 refusal wraps: the VM is destroyed and the state is failed (§11.6), never retried on the same machine.
var ErrEnclaveEvidenceRefused = errors.New("enclave: the incarnation's evidence is refused")

// One refused piece of evidence: the check that refused it and why. errors.Is with ErrEnclaveEvidenceRefused and with
// the cause, so ATTEST's *AttestVerifyError is found by errors.As where the CPU's evidence refused. Its message names
// checks and causes, never a value of the evidence.
type EnclaveVerifyError struct {
	Check string
	Err   error
}

// The check and the cause.
func (self *EnclaveVerifyError) Error() string {
	return fmt.Sprintf("%s: %s: %v", ErrEnclaveEvidenceRefused, self.Check, self.Err)
}

// ErrEnclaveEvidenceRefused, then the cause.
func (self *EnclaveVerifyError) Unwrap() []error {
	return []error{ErrEnclaveEvidenceRefused, self.Err}
}

// The check err names, empty for an error that is no step 6 refusal.
func EnclaveVerifyCheckOf(err error) string {
	if refusal := (*EnclaveVerifyError)(nil); errors.As(err, &refusal) {
		return refusal.Check
	}
	return ""
}

// The verifier's settings (QD-702).
type EnclaveVerifySettings struct {
	// The nonces whose evidence passed that this verifier remembers, so a second verification of one is refused: 256,
	// past the incarnations one device verifies between restarts. Each nonce is the device's own and drawn per request,
	// so a nonce seen again is a caller's reuse; the oldest is forgotten past the count.
	SpentNonceMaxCount int
}

// The verifier's defaults, the only place one is set.
func DefaultEnclaveVerifySettings() *EnclaveVerifySettings {
	return &EnclaveVerifySettings{
		SpentNonceMaxCount: 256,
	}
}

// What NewEnclaveVerifier builds on.
type EnclaveVerifierArgs struct {
	// ATTEST's front door, this verifier's own: its pass cache shared with no other reader (the file header). Required.
	Attest *AttestVerifier
	// The newest verified policy while current, the one Attest reads: a Sidecar's ComputePolicyGate.PolicyCurrent.
	// Required.
	Policy func() (*ComputePolicy, error)
	// The enclave formats' limits, which B, the nonce and the answer are read under. Nil takes
	// DefaultEnclaveFormatSettings.
	Formats *EnclaveFormatSettings
	// Nil takes DefaultEnclaveVerifySettings.
	Settings *EnclaveVerifySettings
	// Nil reads real time; the clock Attest reads.
	Clock Clock
	// Where each verification's outcome is written: enclave.evidence_verified, evidence_refused naming its check, and
	// evidence_unattested. Nil writes none.
	SupportLog SupportLogWriter
}

// See the file header.
type EnclaveVerifier struct {
	attest     *AttestVerifier
	policy     func() (*ComputePolicy, error)
	formats    *EnclaveFormatSettings
	settings   *EnclaveVerifySettings
	clock      Clock
	supportLog SupportLogWriter

	stateLock sync.Mutex
	// the nonces whose evidence passed, oldest first
	spentNonces [][]byte
}

// A verifier over args.
func NewEnclaveVerifier(args *EnclaveVerifierArgs) (*EnclaveVerifier, error) {
	if args == nil || args.Attest == nil || args.Policy == nil {
		return nil, errors.New("enclave verifier: an attestation verifier and a policy")
	}
	formats := args.Formats
	if formats == nil {
		formats = DefaultEnclaveFormatSettings()
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultEnclaveVerifySettings()
	}
	return &EnclaveVerifier{
		attest:     args.Attest,
		policy:     args.Policy,
		formats:    formats,
		settings:   settings,
		clock:      clockOrReal(args.Clock),
		supportLog: SupportLogOrNone(args.SupportLog),
	}, nil
}

// NonceByteCount random bytes for one evidence request (§11.7's step 5): the device's own, drawn here and used once.
func (self *EnclaveVerifier) Nonce() ([]byte, error) {
	if self.formats.NonceByteCount <= 0 {
		return nil, fmt.Errorf("%w: the settings draw no nonce", ErrEnclaveEvidenceInvalid)
	}
	nonce := make([]byte, self.formats.NonceByteCount)
	if _, err := cryptorand.Read(nonce); err != nil {
		return nil, err
	}
	return nonce, nil
}

// One incarnation's evidence as the device received it, and what it expects of it.
type EnclaveVerifyArgs struct {
	// The approved action's enclave fields (CanonicalAction field 42): the provider its sponsor acknowledged, and the
	// enclave where it names one. Required.
	Approved *protocol.EnclaveFields
	// The provider the evidence is said to come from: the broker's view of the enclave (EnclaveView.provider), or the
	// adapter that made the VM.
	Provider string
	// B as the device encoded it (step 2): hashed over these bytes, never a re-encoding.
	Bootstrap []byte
	// The nonce the device drew for this request (Nonce).
	Nonce []byte
	// Step 5's answer, as the broker relayed it (EnclaveClient.Evidence) or an EVIDENCE result carries it.
	Answer *protocol.EnclaveEvidenceAnswer
	// For an enclave in the person's own cloud: what its evidence is held to beside the policy. The release's version
	// and the answer are taken from B and Answer, never from here. Nil refuses every gcp or aws incarnation.
	Cloud *AttestCloudEnclave
}

// What step 6 passed (the file header). Read-only once returned.
type EnclaveVerified struct {
	// What the record's enclave entry carries (§5.8, §11.12): the provider, the policy's label for it, the profile and
	// its review, the TCB, the policy's version, SHA-256 of the evidence as received and of the keys bound (H), the
	// incarnation's instance id, the time and the verifier.
	Result *protocol.AttestationResult
	// The five public keys the evidence binds, in H's order, and H.
	Keys       *protocol.EnclavePublicKeys
	KeysSha256 [sha256.Size]byte
	// The chip's identity: intel_ppid or amd_chip_id, and the id in lowercase hex.
	ChipKind string
	ChipId   string
	// B as verified, and SHA-256 of its bytes.
	Bootstrap       *protocol.EnclaveBootstrap
	BootstrapSha256 [sha256.Size]byte
	// The one-use pass, for the provisioning that follows (step 7): ATTEST's claims beside the result.
	Pass *AttestPass
}

// The instance id an incarnation's pass and result are kept under: its enclave id in 32 lowercase hex digits, a hyphen
// and its incarnation number, so two incarnations of one enclave never share a pass.
func EnclaveIncarnationInstanceId(bootstrap *protocol.EnclaveBootstrap) string {
	return hex.EncodeToString(bootstrap.GetEnclaveId()) + "-" + strconv.FormatUint(bootstrap.GetIncarnation(), 10)
}

// §11.7's step 6 (the file header): what passed, or an *EnclaveVerifyError naming the check that refused, or for
// Cathedral as offered an error wrapping ErrEnclaveUnattested. Each outcome is written to the support log.
func (self *EnclaveVerifier) Verify(ctx context.Context, args *EnclaveVerifyArgs) (*EnclaveVerified, error) {
	verified, err := self.verify(ctx, args)
	switch {
	case err == nil:
		self.supportLog.Event(SupportLogCodeEnclaveEvidenceVerified)
	case errors.Is(err, ErrEnclaveUnattested):
		self.supportLog.Event(SupportLogCodeEnclaveEvidenceUnattested)
	default:
		self.supportLog.Event(SupportLogCodeEnclaveEvidenceRefused, SupportLogFieldEnclaveVerifyCheck(enclaveVerifySupportCheck(EnclaveVerifyCheckOf(err))))
	}
	return verified, err
}

// The support log's word for check.
func enclaveVerifySupportCheck(check string) SupportLogEnclaveVerifyCheck {
	switch check {
	case EnclaveVerifyCheckApproval:
		return SupportLogEnclaveVerifyCheckApproval
	case EnclaveVerifyCheckBootstrap:
		return SupportLogEnclaveVerifyCheckBootstrap
	case EnclaveVerifyCheckNonce:
		return SupportLogEnclaveVerifyCheckNonce
	case EnclaveVerifyCheckAnswer:
		return SupportLogEnclaveVerifyCheckAnswer
	case EnclaveVerifyCheckForm:
		return SupportLogEnclaveVerifyCheckForm
	case EnclaveVerifyCheckProvider:
		return SupportLogEnclaveVerifyCheckProvider
	case EnclaveVerifyCheckImage:
		return SupportLogEnclaveVerifyCheckImage
	}
	return SupportLogEnclaveVerifyCheckAttest
}

// Verify's checks, in the file header's order.
func (self *EnclaveVerifier) verify(ctx context.Context, args *EnclaveVerifyArgs) (*EnclaveVerified, error) {
	refuse := func(check string, err error) (*EnclaveVerified, error) {
		return nil, &EnclaveVerifyError{Check: check, Err: err}
	}

	// approval
	if args == nil || args.Approved == nil {
		return refuse(EnclaveVerifyCheckApproval, errors.New("no approved enclave fields"))
	}
	providerId := args.Approved.GetProvider()
	if providerId == "" {
		return refuse(EnclaveVerifyCheckApproval, errors.New("the approval names no provider"))
	}
	if args.Provider != providerId {
		return refuse(EnclaveVerifyCheckApproval, fmt.Errorf("evidence from provider %q, where the approval named %q", args.Provider, providerId))
	}
	if providerId == EnclaveProviderCathedral {
		return nil, fmt.Errorf("%w: %s's rooms carry no TEE label and no evidence of their own", ErrEnclaveUnattested, providerId)
	}

	// bootstrap
	bootstrap, err := ParseEnclaveBootstrap(args.Bootstrap, self.formats)
	if err != nil {
		return refuse(EnclaveVerifyCheckBootstrap, err)
	}
	if approvedId := args.Approved.GetEnclaveId(); 0 < len(approvedId) && !bytes.Equal(approvedId, bootstrap.GetEnclaveId()) {
		return refuse(EnclaveVerifyCheckApproval, errors.New("B names another enclave than the approval"))
	}
	bootstrapSha256 := EnclaveBootstrapSha256(args.Bootstrap)

	// nonce
	if err := CheckEnclaveEvidenceRequest(&protocol.EnclaveEvidenceRequest{Nonce: args.Nonce}, self.formats); err != nil {
		return refuse(EnclaveVerifyCheckNonce, err)
	}
	if self.spent(args.Nonce) {
		return refuse(EnclaveVerifyCheckNonce, errors.New("a nonce whose evidence already passed: each is used once"))
	}

	// answer, and the held forms' inputs
	answer := args.Answer
	if err := CheckEnclaveEvidenceAnswer(answer, self.formats); err != nil {
		return refuse(EnclaveVerifyCheckAnswer, err)
	}
	switch {
	case 0 < len(answer.GetGpuEvidence()):
		return refuse(EnclaveVerifyCheckForm, fmt.Errorf("%w: GPU evidence, which GPU enclaves (M15) read", ErrEnclaveFormHeld))
	case 0 < len(answer.GetEventLog()):
		return refuse(EnclaveVerifyCheckForm, fmt.Errorf("%w: an event log, which EPC-1's third form replays", ErrEnclaveFormHeld))
	case answer.GetSetupStatement() != nil:
		return refuse(EnclaveVerifyCheckForm, fmt.Errorf("%w: a setup statement, which setup over SSH signs", ErrEnclaveFormHeld))
	}
	keysSha256, err := EnclavePublicKeysSha256(answer.GetKeys())
	if err != nil {
		return refuse(EnclaveVerifyCheckAnswer, err)
	}

	// provider and image
	policy, err := self.policy()
	if err != nil || policy == nil {
		return refuse(EnclaveVerifyCheckProvider, fmt.Errorf("%w: no current compute policy: %w", ErrEnclaveProviderRefused, err))
	}
	rules, err := NewEnclaveProviderRules(policy, providerId, self.clock.Now())
	if err != nil {
		return refuse(EnclaveVerifyCheckProvider, err)
	}
	image, err := rules.Image(bootstrap.GetImageVersion())
	if err != nil {
		return refuse(EnclaveVerifyCheckImage, err)
	}
	if !bytes.Equal(image.PayloadRootSha256, bootstrap.GetPayloadRootSha256()) {
		return refuse(EnclaveVerifyCheckImage, fmt.Errorf("%w: B's payload root hash is not the one the policy pins for ur-enclave %s", ErrEnclaveProviderRefused, image.Version))
	}

	// attest: the CPU's evidence under ur-enclave-v1, the first form's registers, each CPU type the image is measured for
	keys := answer.GetKeys()
	instanceId := EnclaveIncarnationInstanceId(bootstrap)
	expected := &AttestExpected{
		Nonce:           bytes.Clone(args.Nonce),
		BootstrapSha256: bootstrapSha256[:],
		EnclaveKeys: &AttestEnclaveKeys{
			Provisioning: keys.GetProvisioningPublicKey(),
			SshHost:      keys.GetSshHostPublicKey(),
			Identity:     keys.GetIdentityPublicKey(),
			Client:       keys.GetClientPublicKey(),
			Reader:       keys.GetReaderPublicKey(),
		},
	}
	var cloud *AttestCloudEnclave
	if args.Cloud != nil {
		// an ur-enclave release is versioned with ur, so B's image version names the release that must hold it (§11.5)
		copied := *args.Cloud
		copied.ReleaseVersion, copied.Answer = bootstrap.GetImageVersion(), answer
		cloud = &copied
	}
	var pass *AttestPass
	var attestErr error
	for _, cpu := range image.Cpus {
		pass, attestErr = self.attest.Verify(ctx, &AttestEvidence{
			Provider:         providerId,
			Cpu:              cpu,
			Quote:            answer.GetEvidence(),
			CertificateTable: answer.GetCertificateTable(),
			InstanceId:       instanceId,
			Cloud:            cloud,
		}, AttestSchemeEnclave, expected)
		if attestErr == nil || !slices.Equal(AttestChecksOf(attestErr), []string{AttestTeeCheckFormat}) {
			break
		}
	}
	if pass == nil {
		if attestErr == nil {
			attestErr = fmt.Errorf("provider %s measures ur-enclave %s for no CPU type", providerId, image.Version)
		}
		return refuse(EnclaveVerifyCheckAttest, attestErr)
	}
	// the pass sits in the verifier's own cache from here: it leaves it before Verify returns, whatever happens
	self.attest.Passes().Forget(providerId, instanceId)

	// the profile ATTEST matched, from its own policy snapshot, is ur-enclave's for B in the first form
	var profile *ComputePolicyProfile
	switch {
	case pass.Tdx != nil:
		profile = pass.Tdx.Profile
	case pass.Snp != nil:
		profile = pass.Snp.Profile
	}
	if err := rules.CheckProfile(profile, bootstrap); err != nil {
		return refuse(EnclaveVerifyCheckImage, err)
	}
	if pass.Result == nil || pass.Result.GetProvider() != providerId || pass.Scheme != AttestSchemeEnclave || !pass.OneUse ||
		pass.KeySha256 != keysSha256 || pass.Result.GetInstanceId() != instanceId {
		return refuse(EnclaveVerifyCheckAttest, errors.New("the pass is not the one this verification asked for"))
	}
	if pass.ChipKind == "" || pass.ChipId == "" {
		return refuse(EnclaveVerifyCheckAttest, errors.New("the evidence names no chip"))
	}
	if !self.spend(args.Nonce) {
		return refuse(EnclaveVerifyCheckNonce, errors.New("a nonce whose evidence already passed: each is used once"))
	}
	return &EnclaveVerified{
		Result:          pass.ResultCopy(),
		Keys:            keys,
		KeysSha256:      keysSha256,
		ChipKind:        pass.ChipKind,
		ChipId:          pass.ChipId,
		Bootstrap:       bootstrap,
		BootstrapSha256: bootstrapSha256,
		Pass:            pass,
	}, nil
}

// Whether evidence for nonce already passed here.
func (self *EnclaveVerifier) spent(nonce []byte) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.spentNonces, func(spent []byte) bool { return bytes.Equal(spent, nonce) })
}

// Notes nonce as passed, forgetting the oldest past SpentNonceMaxCount; false where it already was, so of two
// verifications of one nonce racing, one passes.
func (self *EnclaveVerifier) spend(nonce []byte) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if slices.ContainsFunc(self.spentNonces, func(spent []byte) bool { return bytes.Equal(spent, nonce) }) {
		return false
	}
	self.spentNonces = append(self.spentNonces, bytes.Clone(nonce))
	if excess := len(self.spentNonces) - max(self.settings.SpentNonceMaxCount, 1); 0 < excess {
		self.spentNonces = slices.Delete(self.spentNonces, 0, excess)
	}
	return true
}

// The name the verifier registers its component under.
const enclaveVerifierComponentName = "enclave-verifier"

// Registers the verifier, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(enclaveVerifierComponentName, newSidecarEnclaveVerifier, nil)
}

// The verifier on sidecar: an attestation verifier of its own over the Sidecar's policy gate and collateral client,
// with a pass cache no other reader shares and no GPU verifier or evidence tunnel, which a first-form CPU enclave needs
// neither of; each part resolved at its use, since a Sidecar constructs its components before any can be looked up.
func newSidecarEnclaveVerifier(sidecar *Sidecar) (*EnclaveVerifier, error) {
	attestSettings := sidecar.settings.Attest
	if attestSettings == nil {
		attestSettings = DefaultAttestSettings()
	}
	policy := func() (*ComputePolicy, error) {
		gate, err := sidecar.ComputePolicyGate()
		if err != nil {
			return nil, err
		}
		return gate.PolicyCurrent()
	}
	attest, err := NewAttestVerifier(&AttestVerifierArgs{
		Policy:     policy,
		Collateral: &attestSidecarCollateral{sidecar: sidecar},
		Settings:   attestSettings,
		Clock:      sidecar.clock,
		Log:        sidecar.log,
	})
	if err != nil {
		return nil, err
	}
	enclaveSettings := sidecar.settings.Enclave
	if enclaveSettings == nil {
		enclaveSettings = DefaultEnclaveSettings()
	}
	return NewEnclaveVerifier(&EnclaveVerifierArgs{
		Attest:     attest,
		Policy:     policy,
		Formats:    enclaveSettings.Formats,
		Settings:   enclaveSettings.Verify,
		Clock:      sidecar.clock,
		SupportLog: sidecar.settings.SupportLog,
	})
}

// This Sidecar's enclave verifier, or an error wrapping ErrComputeComponentUnavailable that says why there is none:
// with none, no incarnation's evidence passes.
func (self *Sidecar) EnclaveVerifier() (*EnclaveVerifier, error) {
	return sidecarComputeComponent[EnclaveVerifier](self, enclaveVerifierComponentName)
}
