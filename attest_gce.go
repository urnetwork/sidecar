//go:build !ios_extension && !sidecar_http

// Google Cloud's Confidential VM evidence (DESIGN-COMPUTE §11.3's Evidence row, D-ENC-20, FS-145; STORAGE-814 T70;
// QD-1538, QD-1667): what a member device checks of an enclave incarnation in the person's own Google Cloud project,
// beside ATTEST's TDX and SEV-SNP verifiers (attest_tdx.go, attest_snp.go), which do the vendors' part unchanged.
//
//	endorsement  Google's signed launch endorsement of the firmware its Confidential VMs boot (gce-tcb-verifier's
//	             VMLaunchEndorsement): the serialized golden measurement and Google's signature over it, RSASSA-PSS
//	             with SHA-256, by the certificate the golden measurement carries, which chains, through the CA bundle
//	             beside it, to the provider's gce-endorsement root the policy pins by SHA-256. The golden measurement
//	             lists the firmware's MRTD for each guest memory size on TDX, and its SEV-SNP launch measurement for
//	             each vCPU count. It is read with protowire, field by field (no generated code, no new module)
//	tdx          on Intel TDX (c3, c4): the quote verified as any TDX quote, its MRTD any the endorsement lists where
//	             the matching profile takes Google's endorsement (QD-1538), its RTMRs pinned or replayed as the profile
//	             says, so the quote alone covers what booted: A1
//	snp          on AMD SEV-SNP (n2d): the report verified as any SEV-SNP report, its MEASUREMENT the one the
//	             endorsement lists for the VM's vCPU count, which covers Google's firmware alone; the boot chain then
//	             from the Shielded VM vTPM's quote (attest_gce_vtpm.go), with the profile's PCRs replayed. The final
//	             event in PCR 15 is H, the same key hash the report binds beside SHA-256(B) and the nonce (QD-2043): AP
//
// The endorsement is located by the measurement it vouches for (AttestGceEndorsementUrl) and fetched through the
// device's own egress, never the broker, which would learn the enclave exists (QD-1536); the AMD and Intel collateral
// likewise, through a collateral client with no cache (NewCloudAttestCollateralClient), which fetches both
// (attest_collateral.go's gceEndorsement): these checks take the endorsement's bytes.
//
// The endorsement's field numbers are those of Google's own file, proto/endorsement.proto of
// github.com/google/gce-tcb-verifier, as read on 2026-12-26 (testdata/attest/gce/README.md). No live endorsement was
// ever read here; a format that differs fails closed, as every
// refusal here does. A profile taking Google's endorsement matches nothing under the plain verifiers, its MRTD or
// MEASUREMENT empty, so evidence from these VMs passes nowhere but here.

package sidecar

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	sevabi "github.com/google/go-sev-guest/abi"
	tdxabi "github.com/google/go-tdx-guest/abi"
	tdxpb "github.com/google/go-tdx-guest/proto/tdx"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/urnetwork/sidecar/protocol"
)

// The protobuf fields of Google's launch endorsement that the checks read, numbered as in proto/endorsement.proto of
// github.com/google/gce-tcb-verifier, read on 2026-12-26 at its commit d0864f6603502d33983436707757e11c4d98b412 of
// 2024-10-16: identifiers. Fields not named here are skipped whole.
const (
	// VMLaunchEndorsement.
	attestGceFieldGolden    protowire.Number = 1
	attestGceFieldSignature protowire.Number = 2
	// VMGoldenMeasurement.
	attestGceFieldTimestamp protowire.Number = 1
	attestGceFieldCert      protowire.Number = 4
	attestGceFieldDigest    protowire.Number = 5
	attestGceFieldCaBundle  protowire.Number = 6
	attestGceFieldSevSnp    protowire.Number = 7
	attestGceFieldTdx       protowire.Number = 8
	// google.protobuf.Timestamp.
	attestGceFieldSeconds protowire.Number = 1
	// VMSevSnp's map<uint32, bytes> measurements, keyed by vCPU count, each entry a key and a value.
	attestGceFieldSnpMeasurements protowire.Number = 2
	attestGceFieldMapKey          protowire.Number = 1
	attestGceFieldMapValue        protowire.Number = 2
	// VMTdx's repeated Measurement, each a guest memory size and an MRTD.
	attestGceFieldTdxMeasurements protowire.Number = 2
	attestGceFieldTdxRamGib       protowire.Number = 1
	attestGceFieldTdxMrtd         protowire.Number = 3
)

// The object names Google publishes endorsements under, by the measurement each vouches for: identifiers.
const (
	attestGceEndorsementTdxPath = "ovmf_x64_csm/tdx/"
	attestGceEndorsementSnpPath = "ovmf_x64_csm/sevsnp/"
	attestGceEndorsementSuffix  = ".binarypb"
)

// What a verified launch endorsement vouches for (QD-1538). Read-only once returned.
type AttestGceEndorsed struct {
	// The SHA-256 of the endorsement as received.
	EndorsementSha256 [sha256.Size]byte
	// The firmware binary's SHA-384, as the golden measurement names it.
	FirmwareSha384 [sha512.Size384]byte
	// When Google signed it, zero where the golden measurement gives no time.
	SignedAt time.Time
	// TDX: every MRTD it lists, one per guest memory size the firmware was measured at, in its order.
	TdxMrtds [][attestRtmrByteCount]byte
	// SEV-SNP: the launch measurement per vCPU count.
	SnpMeasurements map[uint32][attestRtmrByteCount]byte
}

// Where Google publishes the endorsement of the firmware whose MRTD (tdx) or SEV-SNP launch measurement (snp) is
// measurement, under settings' GceEndorsementUrl.
func AttestGceEndorsementUrl(cpu string, measurement []byte, settings *AttestSettings) (string, error) {
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	if len(measurement) != attestRtmrByteCount {
		return "", fmt.Errorf("%w: a measurement of %d bytes", ErrAttestTeeUnverified, len(measurement))
	}
	switch cpu {
	case ComputePolicyCpuTdx:
		return settings.GceEndorsementUrl + "/" + attestGceEndorsementTdxPath + hex.EncodeToString(measurement) + attestGceEndorsementSuffix, nil
	case ComputePolicyCpuSnp:
		return settings.GceEndorsementUrl + "/" + attestGceEndorsementSnpPath + hex.EncodeToString(measurement) + attestGceEndorsementSuffix, nil
	}
	return "", fmt.Errorf("%w: no endorsement for cpu %q", ErrAttestTeeUnverified, cpu)
}

// The MRTD quote carries, checked by nothing: only what Google's endorsement of it is looked up by. Bytes that are no TD
// quote are refused by their format.
func attestTdxMrtdOf(quote []byte, settings *AttestSettings) ([]byte, error) {
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	if len(quote) == 0 || settings.TdxQuoteMaxByteCount < len(quote) {
		return nil, attestTeeRefusal(ComputePolicyCpuTdx, AttestTeeCheckFormat, "a quote of %d bytes, where at most %d are read", len(quote), settings.TdxQuoteMaxByteCount)
	}
	parsed, err := tdxabi.QuoteToProto(quote)
	if err != nil {
		return nil, attestTeeRefusal(ComputePolicyCpuTdx, AttestTeeCheckFormat, "not a TD quote: %w", err)
	}
	switch quote := parsed.(type) {
	case *tdxpb.QuoteV4:
		return quote.GetTdQuoteBody().GetMrTd(), nil
	case *tdxpb.QuoteV5:
		return quote.GetTdQuoteBodyDescriptor().GetTdQuoteBodyV5().GetMrTd(), nil
	}
	return nil, attestTeeRefusal(ComputePolicyCpuTdx, AttestTeeCheckFormat, "a quote of a version this build does not read")
}

// The MEASUREMENT report carries, checked by nothing, as attestTdxMrtdOf's MRTD.
func attestSnpMeasurementOf(report []byte) ([]byte, error) {
	if len(report) != sevabi.ReportSize {
		return nil, attestTeeRefusal(ComputePolicyCpuSnp, AttestTeeCheckFormat, "a report of %d bytes, where the ABI's is %d", len(report), sevabi.ReportSize)
	}
	parsed, err := sevabi.ReportToProto(report)
	if err != nil {
		return nil, attestTeeRefusal(ComputePolicyCpuSnp, AttestTeeCheckFormat, "not an attestation report: %w", err)
	}
	return parsed.GetMeasurement(), nil
}

// One field's value: its wire type and its bytes or varint.
type attestGceProtoValue struct {
	wireType protowire.Type
	bytes    []byte
	varint   uint64
}

// A message's fields by number, each occurrence in order. Every field is consumed whole; one that does not parse
// refuses the message.
type attestGceProtoFields map[protowire.Number][]*attestGceProtoValue

// Parses message's fields.
func attestGceProtoParse(message []byte) (attestGceProtoFields, error) {
	fields := attestGceProtoFields{}
	for 0 < len(message) {
		number, wireType, n := protowire.ConsumeTag(message)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		message = message[n:]
		value := &attestGceProtoValue{wireType: wireType}
		switch wireType {
		case protowire.BytesType:
			value.bytes, n = protowire.ConsumeBytes(message)
		case protowire.VarintType:
			value.varint, n = protowire.ConsumeVarint(message)
		default:
			n = protowire.ConsumeFieldValue(number, wireType, message)
		}
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		message = message[n:]
		fields[number] = append(fields[number], value)
	}
	return fields, nil
}

// The bytes of field number, which must be written at most once and length-delimited; nil where it is absent.
func (self attestGceProtoFields) bytesOnce(number protowire.Number) ([]byte, error) {
	values := self[number]
	switch {
	case len(values) == 0:
		return nil, nil
	case 1 < len(values):
		return nil, fmt.Errorf("field %d is written %d times", number, len(values))
	case values[0].wireType != protowire.BytesType:
		return nil, fmt.Errorf("field %d is not length-delimited", number)
	}
	return values[0].bytes, nil
}

// The varint of field number, written at most once; 0 where it is absent.
func (self attestGceProtoFields) varintOnce(number protowire.Number) (uint64, error) {
	values := self[number]
	switch {
	case len(values) == 0:
		return 0, nil
	case 1 < len(values):
		return 0, fmt.Errorf("field %d is written %d times", number, len(values))
	case values[0].wireType != protowire.VarintType:
		return 0, fmt.Errorf("field %d is not a varint", number)
	}
	return values[0].varint, nil
}

// The bytes of every occurrence of field number, each length-delimited.
func (self attestGceProtoFields) bytesAll(number protowire.Number) ([][]byte, error) {
	all := [][]byte{}
	for _, value := range self[number] {
		if value.wireType != protowire.BytesType {
			return nil, fmt.Errorf("field %d is not length-delimited", number)
		}
		all = append(all, value.bytes)
	}
	return all, nil
}

// What attestVerifyGceEndorsement checks an endorsement against.
type attestGceEndorsementArgs struct {
	// The CPU type whose evidence the endorsement is for, which refusals name.
	Cpu string
	// VMLaunchEndorsement's bytes as fetched.
	Endorsement []byte
	// The provider whose gce-endorsement root it must chain to.
	Provider *ComputePolicyProvider
	// Certificates the device holds for Google's root, DER, beside those the endorsement carries: the root is whichever
	// of them the policy pins by SHA-256.
	Roots [][]byte
	// This device's time.
	Now time.Time
	// nil: DefaultAttestSettings.
	Settings *AttestSettings
}

// Verifies args' endorsement and reads what it vouches for. Every refusal is an *AttestTeeError naming its check.
func attestVerifyGceEndorsement(args *attestGceEndorsementArgs) (*AttestGceEndorsed, error) {
	cpu := args.Cpu
	refuse := func(check string, format string, values ...any) (*AttestGceEndorsed, error) {
		return nil, attestTeeRefusal(cpu, check, "google's launch endorsement: "+format, values...)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	if args.Provider == nil {
		return refuse(AttestTeeCheckPolicy, "no provider")
	}
	root := args.Provider.Root(ComputePolicyRootGceEndorsement)
	if root == nil {
		return refuse(AttestTeeCheckPolicy, "provider %s pins no %s root", args.Provider.Id, ComputePolicyRootGceEndorsement)
	}
	if len(args.Endorsement) == 0 || settings.GceEndorsementMaxByteCount < len(args.Endorsement) {
		return refuse(AttestTeeCheckFormat, "%d bytes, outside 1 to %d", len(args.Endorsement), settings.GceEndorsementMaxByteCount)
	}
	envelope, err := attestGceProtoParse(args.Endorsement)
	if err != nil {
		return refuse(AttestTeeCheckFormat, "%w", err)
	}
	golden, err := envelope.bytesOnce(attestGceFieldGolden)
	if err != nil || len(golden) == 0 {
		return refuse(AttestTeeCheckFormat, "no golden measurement")
	}
	signature, err := envelope.bytesOnce(attestGceFieldSignature)
	if err != nil || len(signature) == 0 {
		return refuse(AttestTeeCheckFormat, "no signature")
	}
	fields, err := attestGceProtoParse(golden)
	if err != nil {
		return refuse(AttestTeeCheckFormat, "the golden measurement: %w", err)
	}
	signerDer, err := fields.bytesOnce(attestGceFieldCert)
	if err != nil || len(signerDer) == 0 {
		return refuse(AttestTeeCheckFormat, "no signing certificate")
	}
	signer, err := x509.ParseCertificate(signerDer)
	if err != nil {
		return refuse(AttestTeeCheckFormat, "the signing certificate: %w", err)
	}
	bundleBytes, err := fields.bytesOnce(attestGceFieldCaBundle)
	if err != nil {
		return refuse(AttestTeeCheckFormat, "the CA bundle: %w", err)
	}
	bundle := []*x509.Certificate{}
	if 0 < len(bundleBytes) {
		if bundle, err = attestGceParseCertificates(bundleBytes); err != nil {
			return refuse(AttestTeeCheckFormat, "the CA bundle: %w", err)
		}
	}
	extraRoots := []*x509.Certificate{}
	for _, der := range args.Roots {
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return refuse(AttestTeeCheckFormat, "a root the device holds: %w", err)
		}
		extraRoots = append(extraRoots, certificate)
	}
	if settings.GceCertificateMaxCount < len(bundle)+len(extraRoots) {
		return refuse(AttestTeeCheckFormat, "more than %d certificates", settings.GceCertificateMaxCount)
	}
	if check, err := attestGceVerifyChain(signer, slices.Concat(bundle, extraRoots), root.Sha256, args.Now); err != nil {
		return refuse(check, "the signer: %w", err)
	}
	publicKey, ok := signer.PublicKey.(*rsa.PublicKey)
	if !ok || publicKey.N.BitLen() < settings.GceRsaMinBitCount {
		return refuse(AttestTeeCheckSignature, "the signing key is not RSA of at least %d bits", settings.GceRsaMinBitCount)
	}
	if err := signer.CheckSignature(x509.SHA256WithRSAPSS, golden, signature); err != nil {
		return refuse(AttestTeeCheckSignature, "the signature does not verify")
	}

	endorsed := &AttestGceEndorsed{
		EndorsementSha256: sha256.Sum256(args.Endorsement),
		SnpMeasurements:   map[uint32][attestRtmrByteCount]byte{},
	}
	digest, err := fields.bytesOnce(attestGceFieldDigest)
	if err != nil || len(digest) != sha512.Size384 {
		return refuse(AttestTeeCheckFormat, "the firmware digest is not a SHA-384")
	}
	copy(endorsed.FirmwareSha384[:], digest)
	timestamp, err := fields.bytesOnce(attestGceFieldTimestamp)
	if err != nil {
		return refuse(AttestTeeCheckFormat, "the timestamp: %w", err)
	}
	if timestamp != nil {
		timestampFields, err := attestGceProtoParse(timestamp)
		if err != nil {
			return refuse(AttestTeeCheckFormat, "the timestamp: %w", err)
		}
		seconds, err := timestampFields.varintOnce(attestGceFieldSeconds)
		if err != nil {
			return refuse(AttestTeeCheckFormat, "the timestamp: %w", err)
		}
		endorsed.SignedAt = time.Unix(int64(seconds), 0).UTC()
	}
	snp, err := fields.bytesOnce(attestGceFieldSevSnp)
	if err != nil {
		return refuse(AttestTeeCheckFormat, "the SEV-SNP measurements: %w", err)
	}
	if snp != nil {
		if err := attestGceReadSnp(snp, endorsed); err != nil {
			return refuse(AttestTeeCheckFormat, "the SEV-SNP measurements: %w", err)
		}
	}
	tdx, err := fields.bytesOnce(attestGceFieldTdx)
	if err != nil {
		return refuse(AttestTeeCheckFormat, "the TDX measurements: %w", err)
	}
	if tdx != nil {
		if err := attestGceReadTdx(tdx, endorsed); err != nil {
			return refuse(AttestTeeCheckFormat, "the TDX measurements: %w", err)
		}
	}
	if len(endorsed.TdxMrtds) == 0 && len(endorsed.SnpMeasurements) == 0 {
		return refuse(AttestTeeCheckFormat, "it lists no measurement")
	}
	return endorsed, nil
}

// Reads VMSevSnp's measurements into endorsed: each vCPU count once, each measurement 48 bytes.
func attestGceReadSnp(message []byte, endorsed *AttestGceEndorsed) error {
	fields, err := attestGceProtoParse(message)
	if err != nil {
		return err
	}
	entries, err := fields.bytesAll(attestGceFieldSnpMeasurements)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		entryFields, err := attestGceProtoParse(entry)
		if err != nil {
			return err
		}
		vcpus, err := entryFields.varintOnce(attestGceFieldMapKey)
		if err != nil {
			return err
		}
		measurement, err := entryFields.bytesOnce(attestGceFieldMapValue)
		if err != nil {
			return err
		}
		if vcpus == 0 || 1<<32 <= vcpus || len(measurement) != attestRtmrByteCount {
			return fmt.Errorf("an entry that is not a vCPU count and a 48-byte measurement")
		}
		if _, seen := endorsed.SnpMeasurements[uint32(vcpus)]; seen {
			return fmt.Errorf("%d vCPUs listed twice", vcpus)
		}
		endorsed.SnpMeasurements[uint32(vcpus)] = [attestRtmrByteCount]byte(measurement)
	}
	return nil
}

// Reads VMTdx's measurements into endorsed: each MRTD 48 bytes.
func attestGceReadTdx(message []byte, endorsed *AttestGceEndorsed) error {
	fields, err := attestGceProtoParse(message)
	if err != nil {
		return err
	}
	measurements, err := fields.bytesAll(attestGceFieldTdxMeasurements)
	if err != nil {
		return err
	}
	for _, measurement := range measurements {
		measurementFields, err := attestGceProtoParse(measurement)
		if err != nil {
			return err
		}
		if _, err := measurementFields.varintOnce(attestGceFieldTdxRamGib); err != nil {
			return err
		}
		mrtd, err := measurementFields.bytesOnce(attestGceFieldTdxMrtd)
		if err != nil {
			return err
		}
		if len(mrtd) != attestRtmrByteCount {
			return fmt.Errorf("an MRTD of %d bytes", len(mrtd))
		}
		endorsed.TdxMrtds = append(endorsed.TdxMrtds, [attestRtmrByteCount]byte(mrtd))
	}
	return nil
}

// Verifies leaf's chain through candidates to the root among them whose SHA-256 is rootSha256, at now. Where it does
// not hold, the check that refuses it and why: root where no certificate is the pinned root or the chain ends
// elsewhere, signature where a link or a validity window fails.
func attestGceVerifyChain(leaf *x509.Certificate, candidates []*x509.Certificate, rootSha256 string, now time.Time) (string, error) {
	roots := x509.NewCertPool()
	intermediates := x509.NewCertPool()
	pinned := false
	for _, candidate := range candidates {
		sum := sha256.Sum256(candidate.Raw)
		if hex.EncodeToString(sum[:]) == rootSha256 {
			roots.AddCert(candidate)
			pinned = true
			continue
		}
		intermediates.AddCert(candidate)
	}
	if !pinned {
		return AttestTeeCheckRoot, errors.New("no certificate is the root the policy pins")
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if unknown := (x509.UnknownAuthorityError{}); errors.As(err, &unknown) {
		return AttestTeeCheckRoot, errors.New("the chain ends at a root the policy does not pin")
	}
	if err != nil {
		return AttestTeeCheckSignature, fmt.Errorf("the certificate chain: %w", err)
	}
	return "", nil
}

// A copy of provider for the CPU verifiers, its profiles for cpu that take Google's endorsement filled from endorsed:
// on tdx one copy of each such profile per MRTD the endorsement lists; on snp one copy with the measurement listed for
// vcpus, its replayed vTPM registers left to the vTPM's check (attest_gce_vtpm.go). Profiles that pin their own
// measurement stay as they are. The map takes each copy back to the policy's profile.
func attestGceEndorsedProvider(provider *ComputePolicyProvider, endorsed *AttestGceEndorsed, cpu string, vcpus uint32) (*ComputePolicyProvider, map[*ComputePolicyProfile]*ComputePolicyProfile) {
	derived := *provider
	derived.Profiles = []*ComputePolicyProfile{}
	originals := map[*ComputePolicyProfile]*ComputePolicyProfile{}
	for _, profile := range provider.Profiles {
		if profile.Cpu != cpu || profile.Endorsement != ComputePolicyEndorsementGce {
			derived.Profiles = append(derived.Profiles, profile)
			originals[profile] = profile
			continue
		}
		switch cpu {
		case ComputePolicyCpuTdx:
			for _, mrtd := range endorsed.TdxMrtds {
				copied := *profile
				copied.Mrtd = hex.EncodeToString(mrtd[:])
				derived.Profiles = append(derived.Profiles, &copied)
				originals[&copied] = profile
			}
		case ComputePolicyCpuSnp:
			if measurement, listed := endorsed.SnpMeasurements[vcpus]; listed {
				copied := *profile
				copied.Measurement = hex.EncodeToString(measurement[:])
				copied.Replayed = nil
				derived.Profiles = append(derived.Profiles, &copied)
				originals[&copied] = profile
			}
		}
	}
	return &derived, originals
}

// What attestVerifyGceTdx checks a quote from a Google Cloud TDX VM against.
type attestGceTdxArgs struct {
	// The quote and what the TDX verifier checks it against; its Provider the policy's line for the person's cloud.
	Tdx *attestTdxArgs
	// Google's launch endorsement of the firmware, as the device fetched it, and certificates it holds for its root.
	Endorsement      []byte
	EndorsementRoots [][]byte
}

// Verifies a TD quote from a Google Cloud Confidential VM: the endorsement, then the quote under a profile that takes
// an endorsed MRTD (or pins its own), with every TDX check of attestVerifyTdx. The claims name the policy's profile.
func attestVerifyGceTdx(ctx context.Context, args *attestGceTdxArgs) (*AttestTdxClaims, *AttestGceEndorsed, error) {
	if args == nil || args.Tdx == nil || args.Tdx.Provider == nil {
		return nil, nil, attestTeeRefusal(ComputePolicyCpuTdx, AttestTeeCheckPolicy, "no provider")
	}
	endorsed, err := attestVerifyGceEndorsement(&attestGceEndorsementArgs{
		Cpu:         ComputePolicyCpuTdx,
		Endorsement: args.Endorsement,
		Provider:    args.Tdx.Provider,
		Roots:       args.EndorsementRoots,
		Now:         args.Tdx.Now,
		Settings:    args.Tdx.Settings,
	})
	if err != nil {
		return nil, nil, err
	}
	derived, originals := attestGceEndorsedProvider(args.Tdx.Provider, endorsed, ComputePolicyCpuTdx, 0)
	tdxArgs := *args.Tdx
	tdxArgs.Provider = derived
	claims, err := attestVerifyTdx(ctx, &tdxArgs)
	if err != nil {
		return nil, nil, err
	}
	claims.Profile = originals[claims.Profile]
	if claims.Profile == nil {
		return nil, nil, attestTeeRefusal(ComputePolicyCpuTdx, AttestTeeCheckMeasurement, "the profile matched is not the policy's")
	}
	return claims, endorsed, nil
}

// What attestVerifyGceSnp checks a report from a Google Cloud SEV-SNP VM against.
type attestGceSnpArgs struct {
	// The report and what the SEV-SNP verifier checks it against; its Provider the policy's line for the person's
	// cloud.
	Snp *attestSnpArgs
	// The VM's vCPU count, by its machine type, which selects the endorsed launch measurement.
	Vcpus uint32
	// Google's launch endorsement of the firmware, as the device fetched it, and certificates it holds for its root.
	Endorsement      []byte
	EndorsementRoots [][]byte
	// The Shielded VM vTPM's quote of the boot chain, under the device's nonce.
	Vtpm *AttestGceVtpmEvidence
	// The nonce the quote must carry as its qualifying data.
	Nonce []byte
	// The public fields of the answer carrying the report, and the device's SHA-256(B).
	Keys            *protocol.EnclavePublicKeys
	BootstrapSha256 []byte
	// Certificates the device holds for the vTPM AK's root, DER, beside those the evidence carries.
	VtpmRoots [][]byte
}

// Verifies an SEV-SNP report from a Google Cloud Confidential VM and the vTPM quote beside it: the endorsement, the
// report under a profile that takes the measurement endorsed for its vCPU count, every SEV-SNP check of
// attestVerifySnp, then the quote under the matched profile's replayed PCRs. The claims name the policy's profile.
func attestVerifyGceSnp(ctx context.Context, args *attestGceSnpArgs) (*AttestSnpClaims, *AttestGceVtpmClaims, error) {
	if args == nil || args.Snp == nil || args.Snp.Provider == nil {
		return nil, nil, attestTeeRefusal(ComputePolicyCpuSnp, AttestTeeCheckPolicy, "no provider")
	}
	if err := CheckEnclaveEvidenceRequest(&protocol.EnclaveEvidenceRequest{Nonce: args.Nonce}, DefaultEnclaveFormatSettings()); err != nil {
		return nil, nil, attestTeeRefusal(ComputePolicyCpuSnp, AttestTeeCheckBinding, "%w", err)
	}
	keysSha256, err := EnclavePublicKeysSha256(args.Keys)
	if err != nil {
		return nil, nil, attestTeeRefusal(ComputePolicyCpuSnp, AttestTeeCheckBinding, "%w", err)
	}
	if 0 < len(args.Keys.ProtoReflect().GetUnknown()) {
		return nil, nil, attestTeeRefusal(ComputePolicyCpuSnp, AttestTeeCheckBinding, "unknown public key fields")
	}
	reportData, err := AttestReportDataEnclave(args.Nonce, args.BootstrapSha256, keysSha256[:], nil)
	if err != nil {
		return nil, nil, attestTeeRefusal(ComputePolicyCpuSnp, AttestTeeCheckBinding, "%w", err)
	}
	endorsed, err := attestVerifyGceEndorsement(&attestGceEndorsementArgs{
		Cpu:         ComputePolicyCpuSnp,
		Endorsement: args.Endorsement,
		Provider:    args.Snp.Provider,
		Roots:       args.EndorsementRoots,
		Now:         args.Snp.Now,
		Settings:    args.Snp.Settings,
	})
	if err != nil {
		return nil, nil, err
	}
	if _, listed := endorsed.SnpMeasurements[args.Vcpus]; !listed {
		return nil, nil, attestTeeRefusal(ComputePolicyCpuSnp, AttestTeeCheckMeasurement, "the endorsement lists no measurement for %d vCPUs", args.Vcpus)
	}
	derived, originals := attestGceEndorsedProvider(args.Snp.Provider, endorsed, ComputePolicyCpuSnp, args.Vcpus)
	snpArgs := *args.Snp
	snpArgs.Provider = derived
	if args.Snp.Binding != nil {
		snpArgs.Binding = func(claims *AttestSnpClaims) error {
			if claims.ReportData != reportData {
				return errors.New("the report does not bind this nonce, bootstrap and key set")
			}
			return args.Snp.Binding(claims)
		}
	}
	claims, err := attestVerifySnp(ctx, &snpArgs)
	if err != nil {
		return nil, nil, err
	}
	original := originals[claims.Profile]
	if original == nil {
		return nil, nil, attestTeeRefusal(ComputePolicyCpuSnp, AttestTeeCheckMeasurement, "the profile matched is not the policy's")
	}
	claims.Profile = original
	if original.Endorsement != ComputePolicyEndorsementGce {
		return nil, nil, attestTeeRefusal(ComputePolicyCpuSnp, AttestTeeCheckReplay, "profile %s does not bind a Shielded VM quote", original.Id)
	}
	if len(original.Replayed) == 0 {
		// the report covers Google's firmware alone; with no PCR replayed nothing would vouch for the boot chain
		return nil, nil, attestTeeRefusal(ComputePolicyCpuSnp, AttestTeeCheckReplay, "profile %s replays no vTPM register, so nothing measures the boot chain", original.Id)
	}
	vtpmClaims, err := attestVerifyGceVtpm(&attestGceVtpmArgs{
		Evidence:   args.Vtpm,
		Provider:   args.Snp.Provider,
		Profile:    original,
		Nonce:      args.Nonce,
		KeysSha256: keysSha256,
		Roots:      args.VtpmRoots,
		Now:        args.Snp.Now,
		Settings:   args.Snp.Settings,
	})
	if err != nil {
		return nil, nil, err
	}
	return claims, vtpmClaims, nil
}
