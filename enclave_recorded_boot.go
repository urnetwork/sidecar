//go:build !ios_extension && !sidecar_http

// A boot of the enclave image that the release's builder records, before the release is signed (DESIGN-COMPUTE §11.3,
// §11.7; cmd/ur-enclave-record). A policy's profile must hold what the image measures to on a machine of Google's, and
// only a machine of Google's says what its own firmware measured. So the builder starts the image once on each machine
// type offered, with a launch of nobody's network (NewEnclaveRecordedLaunch): the guest measures itself, binds its keys,
// writes its evidence to the console, and then ends, since no control plane knows the invite. ReadEnclaveRecordedBoot
// reads the registers from that console.
//
// Nothing here admits anything. The record is unverified input of the release's tool, which writes a row only where the
// registers follow from the image itself (build's cloud/gcpmeasure), and every device verifies the evidence of its own
// computer as before.

package sidecar

import (
	"bytes"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"

	sevabi "github.com/google/go-sev-guest/abi"
	tdxabi "github.com/google/go-tdx-guest/abi"
	tdxpb "github.com/google/go-tdx-guest/proto/tdx"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A recorded console that holds no whole answer, or one that is not this launch's.
var ErrEnclaveRecordedBoot = errors.New("the recorded boot of an enclave image")

// The metadata a recorded boot starts with: B of nobody's network, a fresh nonce, and an invite that no control plane
// ever made.
type EnclaveRecordedLaunch struct {
	Cloud     string
	Bootstrap []byte
	Nonce     []byte
	// The metadata's values by their names, as the wizard writes them.
	Metadata map[string]string
}

// What a recorded boot measured.
type EnclaveRecordedBoot struct {
	Cloud string `json:"cloud"`
	// tdx or snp.
	Cpu string `json:"cpu"`
	// MRTD on TDX, the launch MEASUREMENT on SEV-SNP: 48 bytes in hex, which the cloud's own endorsement vouches for.
	Firmware string `json:"firmware"`
	// TDX: RTMR0 to RTMR3, 48 bytes each in hex.
	Rtmrs []string `json:"rtmrs,omitempty"`
	// Google's SEV-SNP: the Shielded VM vTPM's SHA-256 bank by register, pcr0 to pcr15, 32 bytes each in hex.
	Pcrs map[string]string `json:"pcrs,omitempty"`
	// Google's SEV-SNP: the certificate of the vTPM's attestation key and those the guest holds above it, DER.
	Certificates [][]byte `json:"certificates,omitempty"`
}

// A launch for one recorded boot of the image of imageVersion and payloadRootSha256 in cloud.
func NewEnclaveRecordedLaunch(cloud string, imageVersion string, payloadRootSha256 []byte) (*EnclaveRecordedLaunch, error) {
	if !EnclaveCloudKnown(cloud) {
		return nil, fmt.Errorf("%w: no cloud %q", ErrEnclaveRecordedBoot, cloud)
	}
	formats := DefaultEnclaveFormatSettings()
	bootstrap, err := NewEnclaveBootstrap(&EnclaveBootstrapArgs{
		EnclaveId: NewEnclaveId(), Incarnation: 1, NetworkId: NewId(), SidecarId: NewId(), Cloud: cloud,
		Role:         protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS,
		ImageVersion: imageVersion, PayloadRootSha256: payloadRootSha256,
	}, formats)
	if err != nil {
		return nil, err
	}
	random := func(byteCount int) []byte {
		drawn := make([]byte, byteCount)
		// never fails: since Go 1.24 a broken system generator crashes the program instead
		cryptorand.Read(drawn)
		return drawn
	}
	bundle, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.AuthKeyBundle{
		Version: authKeyBundleVersion, GenesisSha256: random(sha256.Size),
		Head: &bridge.AuthPin{Version: 1, Chain: random(sha256.Size)},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveRecordedBoot, err)
	}
	invite := authKeyPrefix + authKeyEncoding.EncodeToString(random(authKeyIdByteCount)) + "-" +
		authKeyEncoding.EncodeToString(random(authKeySecretByteCount)) + authKeyBundleSeparator + base64.RawURLEncoding.EncodeToString(bundle)
	nonce := random(formats.NonceByteCount)
	return &EnclaveRecordedLaunch{Cloud: cloud, Bootstrap: bootstrap, Nonce: nonce, Metadata: map[string]string{
		EnclaveCloudMetadataBootstrap: base64.RawURLEncoding.EncodeToString(bootstrap),
		EnclaveCloudMetadataNonce:     base64.RawURLEncoding.EncodeToString(nonce),
		EnclaveCloudMetadataInvite:    invite,
	}}, nil
}

// The launch that metadata's values are, as NewEnclaveRecordedLaunch wrote them for cloud.
func ParseEnclaveRecordedLaunch(cloud string, metadata map[string]string) (*EnclaveRecordedLaunch, error) {
	bootstrap, err := base64.RawURLEncoding.Strict().DecodeString(metadata[EnclaveCloudMetadataBootstrap])
	if err != nil {
		return nil, fmt.Errorf("%w: B is not base64url", ErrEnclaveRecordedBoot)
	}
	nonce, err := base64.RawURLEncoding.Strict().DecodeString(metadata[EnclaveCloudMetadataNonce])
	if err != nil {
		return nil, fmt.Errorf("%w: the nonce is not base64url", ErrEnclaveRecordedBoot)
	}
	formats := DefaultEnclaveFormatSettings()
	parsed, err := ParseEnclaveBootstrap(bootstrap, formats)
	if err != nil {
		return nil, err
	}
	if err := CheckEnclaveEvidenceRequest(&protocol.EnclaveEvidenceRequest{Nonce: nonce}, formats); err != nil {
		return nil, err
	}
	if parsed.GetCloud() != cloud {
		return nil, fmt.Errorf("%w: B is of cloud %q, not %q", ErrEnclaveRecordedBoot, parsed.GetCloud(), cloud)
	}
	return &EnclaveRecordedLaunch{Cloud: cloud, Bootstrap: bootstrap, Nonce: nonce, Metadata: maps.Clone(metadata)}, nil
}

// What the boot of launch measured, from the VM's whole console. Refuses a console without a whole answer, an answer to
// another launch or of other keys than its report binds, and one whose registers hold more than the image's boot and the
// keys: the binding is PCR 15's one event on Google's SEV-SNP, and RTMR3 has none.
func ReadEnclaveRecordedBoot(launch *EnclaveRecordedLaunch, console []byte) (*EnclaveRecordedBoot, error) {
	refuse := func(format string, values ...any) (*EnclaveRecordedBoot, error) {
		return nil, fmt.Errorf("%w: "+format, append([]any{ErrEnclaveRecordedBoot}, values...)...)
	}
	if launch == nil {
		return refuse("no launch")
	}
	framing, ok := DefaultEnclaveGuestCloudSettings().evidenceSettings(launch.Cloud)
	if !ok {
		return refuse("no cloud %q", launch.Cloud)
	}
	// the last bytes hold the answer: the console keeps what came before the boot too
	if framing.ConsoleMaxByteCount < len(console) {
		console = console[len(console)-framing.ConsoleMaxByteCount:]
	}
	encoded, whole, err := ParseCloudEnclaveEvidenceConsole(console, framing)
	if err != nil {
		return refuse("%w", err)
	}
	if !whole {
		return refuse("the console holds no whole answer")
	}
	answer := &protocol.EnclaveEvidenceAnswer{}
	if err := proto.Unmarshal(encoded, answer); err != nil {
		return refuse("the answer does not decode: %w", err)
	}
	keysSha256, err := EnclavePublicKeysSha256(answer.GetKeys())
	if err != nil {
		return refuse("%w", err)
	}
	bootstrapSha256 := EnclaveBootstrapSha256(launch.Bootstrap)
	want, err := AttestReportDataEnclave(launch.Nonce, bootstrapSha256[:], keysSha256[:], nil)
	if err != nil {
		return refuse("%w", err)
	}

	boot := &EnclaveRecordedBoot{Cloud: launch.Cloud}
	var reportData []byte
	if evidence := answer.GetEvidence(); len(evidence) == sevabi.ReportSize {
		report, err := sevabi.ReportToProto(evidence)
		if err != nil {
			return refuse("not an attestation report: %w", err)
		}
		boot.Cpu, boot.Firmware, reportData = ComputePolicyCpuSnp, hex.EncodeToString(report.GetMeasurement()), report.GetReportData()
	} else {
		body, err := enclaveRecordedTdxBody(evidence)
		if err != nil {
			return refuse("%w", err)
		}
		boot.Cpu, boot.Firmware, reportData = ComputePolicyCpuTdx, hex.EncodeToString(body.GetMrTd()), body.GetReportData()
		for _, rtmr := range body.GetRtmrs() {
			boot.Rtmrs = append(boot.Rtmrs, hex.EncodeToString(rtmr))
		}
		if len(body.GetRtmrs()) != 4 || slices.ContainsFunc(body.GetRtmrs()[3], func(b byte) bool { return b != 0 }) {
			return refuse("RTMR3 is not empty")
		}
	}
	if !bytes.Equal(reportData, want[:]) {
		return refuse("the report does not bind this launch and the answer's keys")
	}
	if launch.Cloud != EnclaveProviderGcp || boot.Cpu != ComputePolicyCpuSnp {
		return boot, nil
	}
	if boot.Pcrs, boot.Certificates, err = enclaveRecordedVtpm(encoded); err != nil {
		return refuse("%w", err)
	}
	event := sha256.Sum256(keysSha256[:])
	bound := sha256.Sum256(append(make([]byte, sha256.Size), event[:]...))
	if boot.Pcrs["pcr15"] != hex.EncodeToString(bound[:]) {
		return refuse("PCR 15 holds something else than the binding of the answer's keys")
	}
	return boot, nil
}

// The TD body of a quote.
func enclaveRecordedTdxBody(quote []byte) (attestTdxQuoteBody, error) {
	parsed, err := tdxabi.QuoteToProto(quote)
	if err != nil {
		return nil, fmt.Errorf("neither a report nor a TD quote: %w", err)
	}
	switch quote := parsed.(type) {
	case *tdxpb.QuoteV4:
		return quote.GetTdQuoteBody(), nil
	case *tdxpb.QuoteV5:
		return quote.GetTdQuoteBodyDescriptor().GetTdQuoteBodyV5(), nil
	}
	return nil, errors.New("a TD quote of a version this build does not read")
}

// EnclaveEvidenceAnswer.vtpm_quote and its fields (protocol/enclave.proto): identifiers of the wire.
const (
	enclaveRecordedAnswerVtpmQuote   = protowire.Number(8)
	enclaveRecordedVtpmAkCertificate = protowire.Number(1)
	enclaveRecordedVtpmAkChain       = protowire.Number(2)
	enclaveRecordedVtpmPcrs          = protowire.Number(5)
	enclaveRecordedPcrIndex          = protowire.Number(1)
	enclaveRecordedPcrValue          = protowire.Number(2)
)

// The vTPM's PCRs by name, and its attestation key's certificate with those above it, from an answer's bytes.
func enclaveRecordedVtpm(answer []byte) (map[string]string, [][]byte, error) {
	var quote []byte
	if err := enclaveRecordedFields(answer, func(number protowire.Number, value []byte, _ uint64) {
		if number == enclaveRecordedAnswerVtpmQuote {
			quote = value
		}
	}); err != nil {
		return nil, nil, err
	}
	if len(quote) == 0 {
		return nil, nil, errors.New("the answer carries no quote of the Shielded VM's vTPM")
	}
	pcrs, certificates := map[string]string{}, [][]byte{}
	var inner error
	err := enclaveRecordedFields(quote, func(number protowire.Number, value []byte, _ uint64) {
		switch number {
		case enclaveRecordedVtpmAkCertificate, enclaveRecordedVtpmAkChain:
			certificates = append(certificates, bytes.Clone(value))
		case enclaveRecordedVtpmPcrs:
			index, digest := uint64(0), []byte(nil)
			inner = errors.Join(inner, enclaveRecordedFields(value, func(number protowire.Number, value []byte, varint uint64) {
				switch number {
				case enclaveRecordedPcrIndex:
					index = varint
				case enclaveRecordedPcrValue:
					digest = value
				}
			}))
			name := fmt.Sprintf("pcr%d", index)
			if _, twice := pcrs[name]; twice || len(digest) != sha256.Size {
				inner = errors.Join(inner, fmt.Errorf("%s twice, or of %d bytes", name, len(digest)))
			}
			pcrs[name] = hex.EncodeToString(digest)
		}
	})
	return pcrs, certificates, errors.Join(err, inner)
}

// Calls field for each field of message in order: a length-delimited one's bytes or a varint's value. Refuses a group.
func enclaveRecordedFields(message []byte, field func(number protowire.Number, value []byte, varint uint64)) error {
	for 0 < len(message) {
		number, kind, count := protowire.ConsumeTag(message)
		if count < 0 {
			return protowire.ParseError(count)
		}
		message = message[count:]
		switch kind {
		case protowire.BytesType:
			value, count := protowire.ConsumeBytes(message)
			if count < 0 {
				return protowire.ParseError(count)
			}
			field(number, value, 0)
			message = message[count:]
		case protowire.VarintType:
			value, count := protowire.ConsumeVarint(message)
			if count < 0 {
				return protowire.ParseError(count)
			}
			field(number, nil, value)
			message = message[count:]
		default:
			return fmt.Errorf("field %d has a form the answer does not use", number)
		}
	}
	return nil
}
