//go:build !ios_extension && !sidecar_http

// Google's Shielded VM vTPM on its SEV-SNP Confidential VMs (DESIGN-COMPUTE §11.3's Evidence row, QD-1667; STORAGE-814
// T70): the boot chain's measurements, which the SEV-SNP report on Google's n2d does not cover, quoted with the
// device's nonce under an attestation key Google's CA certifies. Google's hypervisor runs the vTPM, outside the TEE,
// which is why these enclaves are labeled AP (§4.3).
//
//	chain      the AK's certificate, through the certificates the evidence carries, to the provider's gce-vtpm-ak
//	           root the policy pins by SHA-256, each valid now; its key RSA of GceRsaMinBitCount bits at least, or
//	           ECDSA P-256
//	quote      TPMS_ATTEST of type quote, TPM_GENERATED_VALUE, its qualifying data the device's nonce exactly, its
//	           selection the SHA-256 bank alone and exactly the PCRs the evidence gives, its digest SHA-256 of their
//	           values in ascending order; re-encoded byte for byte, so nothing trails it
//	signature  TPMT_SIGNATURE over SHA-256 of TPMS_ATTEST by the AK: RSASSA-PKCS1-v1_5 or ECDSA, SHA-256 alone
//	replay     each PCR the profile replays, from zeros, extended by its events in order. PCR 15 must be replayed
//	           and quoted, with the answer's public key hash H as the sole final event after those in the profile.
//	           The SHA-256 bank extends SHA-256(H) once (QD-2043).
//
// Every structure is TPM 2.0's, decoded by go-tpm (QD-1254). The AK certificate's instance identity extension is not
// read: nothing here checks that the vTPM is the VM's the wizard created, beyond the keys H binds into the PCR and the
// report alike.

package sidecar

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-tpm/tpm2"

	"github.com/urnetwork/sidecar/protocol"
)

// The binding PCR of the vTPM's SHA-256 bank (QD-2043).
const attestGceVtpmBindingPcr = 15

// One quoted PCR of the SHA-256 bank.
type AttestVtpmPcr struct {
	Index uint32
	Value [sha256.Size]byte
}

// What a Google Shielded VM vTPM answers for a nonce: its attestation key's certificate and chain, and TPM2_Quote's
// answer over the SHA-256 bank's PCRs.
type AttestGceVtpmEvidence struct {
	// The AK's certificate, DER, as the vTPM's NV index holds it, and the certificates between it and Google's root,
	// DER, the root among them or not.
	AkCertificate []byte
	AkChain       [][]byte
	// TPMS_ATTEST, the bytes signed, and TPMT_SIGNATURE over them by the AK.
	Attest    []byte
	Signature []byte
	// The quoted PCRs' values, by index.
	Pcrs []*AttestVtpmPcr
}

// The evidence an answer's quote carries (EnclaveEvidenceAnswer.vtpm_quote), in the form CheckEnclaveEvidenceAnswer
// holds it to; nil for an answer with none, which attestVerifyGceVtpm refuses.
func attestGceVtpmEvidenceOf(quote *protocol.EnclaveVtpmQuote) (*AttestGceVtpmEvidence, error) {
	if quote == nil {
		return nil, nil
	}
	evidence := &AttestGceVtpmEvidence{
		AkCertificate: quote.GetAkCertificate(), AkChain: quote.GetAkChain(), Attest: quote.GetAttest(), Signature: quote.GetSignature(),
	}
	for _, pcr := range quote.GetPcrs() {
		if len(pcr.GetValue()) != sha256.Size {
			return nil, fmt.Errorf("%w: a PCR of %d bytes", ErrEnclaveEvidenceInvalid, len(pcr.GetValue()))
		}
		evidence.Pcrs = append(evidence.Pcrs, &AttestVtpmPcr{Index: pcr.GetIndex(), Value: [sha256.Size]byte(pcr.GetValue())})
	}
	return evidence, nil
}

// What a verified quote says. Read-only once returned.
type AttestGceVtpmClaims struct {
	// The SHA-256 of the AK's certificate and of TPMS_ATTEST.
	AkCertificateSha256 [sha256.Size]byte
	AttestSha256        [sha256.Size]byte
	// The vTPM's firmware version, as the quote names it.
	FirmwareVersion uint64
	// The quoted PCRs, ascending.
	Pcrs []*AttestVtpmPcr
}

// What attestVerifyGceVtpm checks a quote against.
type attestGceVtpmArgs struct {
	Evidence *AttestGceVtpmEvidence
	// The provider whose gce-vtpm-ak root the AK must chain to, and the profile whose replayed PCRs the quote must hold.
	Provider *ComputePolicyProvider
	Profile  *ComputePolicyProfile
	// The device's nonce, which the quote's qualifying data must equal.
	Nonce []byte
	// H, computed from the public fields and verified against the SEV-SNP report by attestVerifyGceSnp.
	KeysSha256 [sha256.Size]byte
	// Certificates the device holds for Google's root, DER.
	Roots [][]byte
	// This device's time.
	Now time.Time
	// nil: DefaultAttestSettings.
	Settings *AttestSettings
}

// Verifies args' quote, per the file header. Every refusal is an *AttestTeeError of the snp CPU type.
func attestVerifyGceVtpm(args *attestGceVtpmArgs) (*AttestGceVtpmClaims, error) {
	refuse := func(check string, format string, values ...any) (*AttestGceVtpmClaims, error) {
		return nil, attestTeeRefusal(ComputePolicyCpuSnp, check, "the vTPM: "+format, values...)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	evidence := args.Evidence
	if evidence == nil {
		return refuse(AttestTeeCheckFormat, "no quote: a VM offering no vTPM evidence is refused")
	}
	if args.Provider == nil || args.Profile == nil {
		return refuse(AttestTeeCheckPolicy, "no provider or profile")
	}
	root := args.Provider.Root(ComputePolicyRootGceVtpmAk)
	if root == nil {
		return refuse(AttestTeeCheckPolicy, "provider %s pins no %s root", args.Provider.Id, ComputePolicyRootGceVtpmAk)
	}
	for _, piece := range slices.Concat([][]byte{evidence.AkCertificate, evidence.Attest, evidence.Signature}, evidence.AkChain, args.Roots) {
		if len(piece) == 0 || settings.GceVtpmMaxByteCount < len(piece) {
			return refuse(AttestTeeCheckFormat, "a piece of %d bytes, outside 1 to %d", len(piece), settings.GceVtpmMaxByteCount)
		}
	}
	if settings.GceCertificateMaxCount < len(evidence.AkChain)+len(args.Roots) || settings.GceVtpmPcrMaxCount < len(evidence.Pcrs) {
		return refuse(AttestTeeCheckFormat, "more certificates than %d or PCRs than %d", settings.GceCertificateMaxCount, settings.GceVtpmPcrMaxCount)
	}

	akCertificate, err := x509.ParseCertificate(evidence.AkCertificate)
	if err != nil {
		return refuse(AttestTeeCheckFormat, "the AK certificate: %w", err)
	}
	candidates := []*x509.Certificate{}
	for _, der := range slices.Concat(evidence.AkChain, args.Roots) {
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return refuse(AttestTeeCheckFormat, "a certificate of the AK's chain: %w", err)
		}
		candidates = append(candidates, certificate)
	}
	if check, err := attestGceVerifyChain(akCertificate, candidates, root.Sha256, args.Now); err != nil {
		return refuse(check, "the AK: %w", err)
	}

	attest, err := tpm2.Unmarshal[tpm2.TPMSAttest](evidence.Attest)
	if err != nil || !bytes.Equal(tpm2.Marshal(*attest), evidence.Attest) {
		return refuse(AttestTeeCheckFormat, "TPMS_ATTEST does not parse whole")
	}
	if attest.Magic != tpm2.TPMGeneratedValue || attest.Type != tpm2.TPMSTAttestQuote {
		return refuse(AttestTeeCheckFormat, "TPMS_ATTEST is not a TPM's quote")
	}
	if len(args.Nonce) == 0 || !bytes.Equal(attest.ExtraData.Buffer, args.Nonce) {
		return refuse(AttestTeeCheckBinding, "the quote's qualifying data is not the device's nonce")
	}
	quote, err := attest.Attested.Quote()
	if err != nil {
		return refuse(AttestTeeCheckFormat, "no quote info")
	}
	if slices.Contains(evidence.Pcrs, nil) {
		return refuse(AttestTeeCheckFormat, "a PCR given as nothing")
	}
	pcrs := slices.Clone(evidence.Pcrs)
	slices.SortFunc(pcrs, func(a *AttestVtpmPcr, b *AttestVtpmPcr) int { return int(a.Index) - int(b.Index) })
	indexes := []uint{}
	values := sha256.New()
	for i, pcr := range pcrs {
		if (0 < i && pcrs[i-1].Index == pcr.Index) || settings.GceVtpmPcrMaxCount <= int(pcr.Index) {
			return refuse(AttestTeeCheckFormat, "a PCR given twice or past PCR %d", settings.GceVtpmPcrMaxCount-1)
		}
		indexes = append(indexes, uint(pcr.Index))
		values.Write(pcr.Value[:])
	}
	if len(indexes) == 0 {
		return refuse(AttestTeeCheckFormat, "the quote covers no PCR")
	}
	selections := quote.PCRSelect.PCRSelections
	if len(selections) != 1 || selections[0].Hash != tpm2.TPMAlgSHA256 {
		return refuse(AttestTeeCheckFormat, "the quote selects other than the SHA-256 bank alone")
	}
	if !bytes.Equal(attestVtpmSelection(selections[0].PCRSelect), attestVtpmSelection(tpm2.PCClientCompatible.PCRs(indexes...))) {
		return refuse(AttestTeeCheckFormat, "the quote selects other PCRs than the evidence gives")
	}
	if !bytes.Equal(quote.PCRDigest.Buffer, values.Sum(nil)) {
		return refuse(AttestTeeCheckSignature, "the PCR values are not the ones quoted")
	}

	signature, err := tpm2.Unmarshal[tpm2.TPMTSignature](evidence.Signature)
	if err != nil || !bytes.Equal(tpm2.Marshal(*signature), evidence.Signature) {
		return refuse(AttestTeeCheckFormat, "TPMT_SIGNATURE does not parse whole")
	}
	attestSha256 := sha256.Sum256(evidence.Attest)
	if err := attestVtpmCheckSignature(akCertificate, signature, attestSha256[:], settings); err != nil {
		return refuse(AttestTeeCheckSignature, "%w", err)
	}

	quoted := map[string][sha256.Size]byte{}
	for _, pcr := range pcrs {
		quoted["pcr"+strconv.FormatUint(uint64(pcr.Index), 10)] = pcr.Value
	}
	bindingRegister := "pcr" + strconv.Itoa(attestGceVtpmBindingPcr)
	bindingReplayed := false
	for _, replayed := range args.Profile.Replayed {
		if !strings.HasPrefix(replayed.Register, "pcr") {
			return refuse(AttestTeeCheckReplay, "profile %s replays %s, which a vTPM does not show", args.Profile.Id, replayed.Register)
		}
		value, ok := quoted[replayed.Register]
		if !ok {
			return refuse(AttestTeeCheckReplay, "profile %s replays %s, which the quote leaves out", args.Profile.Id, replayed.Register)
		}
		var binding *[sha256.Size]byte
		if replayed.Register == bindingRegister {
			bindingReplayed = true
			binding = &args.KeysSha256
		}
		replay, err := attestVtpmReplay(replayed.Events, binding)
		if err != nil {
			return refuse(AttestTeeCheckReplay, "profile %s: %w", args.Profile.Id, err)
		}
		if replay != value {
			return refuse(AttestTeeCheckReplay, "%s is not profile %s's replay", replayed.Register, args.Profile.Id)
		}
	}
	if !bindingReplayed {
		return refuse(AttestTeeCheckReplay, "the scheme binds H into %s, which profile %s does not replay", bindingRegister, args.Profile.Id)
	}
	return &AttestGceVtpmClaims{
		AkCertificateSha256: sha256.Sum256(evidence.AkCertificate),
		AttestSha256:        attestSha256,
		FirmwareVersion:     attest.FirmwareVersion,
		Pcrs:                pcrs,
	}, nil
}

// A PCR selection bitmap without trailing zero bytes, so two encodings of one set compare equal.
func attestVtpmSelection(selection []byte) []byte {
	trimmed := slices.Clone(selection)
	for 0 < len(trimmed) && trimmed[len(trimmed)-1] == 0 {
		trimmed = trimmed[:len(trimmed)-1]
	}
	return trimmed
}

// Replay a SHA-256 PCR from zeros using the profile's hex digests, then SHA-256(H) for the binding PCR alone.
func attestVtpmReplay(events []string, binding *[sha256.Size]byte) ([sha256.Size]byte, error) {
	register := [sha256.Size]byte{}
	extend := func(digest []byte) {
		register = sha256.Sum256(slices.Concat(register[:], digest))
	}
	for _, event := range events {
		digest, err := hex.DecodeString(event)
		if err != nil || len(digest) != sha256.Size {
			return register, fmt.Errorf("an event that is not a SHA-256 digest")
		}
		extend(digest)
	}
	if binding != nil {
		digest := sha256.Sum256(binding[:])
		extend(digest[:])
	}
	return register, nil
}

// Nil only where signature is certificate's key's over digest, SHA-256 of TPMS_ATTEST: RSASSA-PKCS1-v1_5 under an
// RSA key of settings' least size, or ECDSA under a P-256 key, each with SHA-256.
func attestVtpmCheckSignature(certificate *x509.Certificate, signature *tpm2.TPMTSignature, digest []byte, settings *AttestSettings) error {
	switch key := certificate.PublicKey.(type) {
	case *rsa.PublicKey:
		if key.N.BitLen() < settings.GceRsaMinBitCount || signature.SigAlg != tpm2.TPMAlgRSASSA {
			return fmt.Errorf("the AK is RSA of fewer than %d bits, or signed by another scheme", settings.GceRsaMinBitCount)
		}
		rsassa, err := signature.Signature.RSASSA()
		if err != nil || rsassa.Hash != tpm2.TPMAlgSHA256 {
			return fmt.Errorf("not an RSASSA signature over SHA-256")
		}
		if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest, rsassa.Sig.Buffer); err != nil {
			return fmt.Errorf("the AK's signature does not verify")
		}
		return nil
	case *ecdsa.PublicKey:
		if key.Curve != elliptic.P256() || signature.SigAlg != tpm2.TPMAlgECDSA {
			return fmt.Errorf("the AK is not P-256, or signed by another scheme")
		}
		ecc, err := signature.Signature.ECDSA()
		if err != nil || ecc.Hash != tpm2.TPMAlgSHA256 {
			return fmt.Errorf("not an ECDSA signature over SHA-256")
		}
		r := new(big.Int).SetBytes(ecc.SignatureR.Buffer)
		s := new(big.Int).SetBytes(ecc.SignatureS.Buffer)
		if !ecdsa.Verify(key, digest, r, s) {
			return fmt.Errorf("the AK's signature does not verify")
		}
		return nil
	}
	return fmt.Errorf("the AK's key is neither RSA nor ECDSA")
}
