//go:build !js

// FakeTeeEvidence's NVIDIA half (CTEST-M15-01; DESIGN-COMPUTE §5.3's GPU rows, §5.7, §18): a machine's GPU evidence as
// its guest collects it, and an NRAS that verifies it and answers as NVIDIA's service does, both under test roots.
//
//	gpu       one per name, from the seed: a P-384 device key, a serial, and its certificate under a test device root
//	evidence  GpuEvidence: per GPU, SPDM 1.1's GET_MEASUREMENTS request holding the verifier's nonce and the
//	          MEASUREMENTS answer over it, signed ES384 by the device key, with the chain in PEM, both in base64 as
//	          nvtrust_evidence carries them. The message layout is SPDM's; the opaque data's field ids are this fake's
//	          own, since no NVIDIA document here gives theirs
//	nras      on NrasHost: POST /v3/attest/gpu verifies each item for real (parse, chain, signature, nonce,
//	          measurement, mode) and answers [["JWT", platform], {"GPU-0": token, ...}] in claims version 3.0's names,
//	          each token ES384 under NRAS's current key; GET /.well-known/jwks.json serves that key with its x5c chain to
//	          the test NRAS root. A GPU claim is false because the evidence earned it, never because a test wrote it
//	faults    FakeGpuFault, of one GPU's evidence or its certificate's standing; FakeNrasFault, of one NRAS answer
//	          (ScriptNras), each taken by one attestation in order and noted in the call it acted on (NrasCalls)
//
// A genuine pass here says a token verifies under the pinned test root and nothing about the machine: no Chutes quote
// commits to its GPUs' reports, which the device says beside the model and no longer refuses (owner decision 1684). A
// remote TEE instance with one GPU passes once its profile names the shape and the driver and VBIOS floors
// (GpuFloor); with several it doesn't, since nothing here or in NRAS's claims proves their mode (QD-2142).

package computetest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// An attestation request NRAS cannot read: its method, path, JSON, nonce or evidence count.
var ErrFakeNrasRequest = errors.New("computetest: not a request the fake NRAS reads")

// One negative vector of a GPU's evidence.
type FakeGpuFault string

const (
	// Confidential computing in DevTools mode: debug is enabled and the token warns.
	FakeGpuFaultDevTools FakeGpuFault = "devtools"
	// Confidential computing off: no production measurement to match.
	FakeGpuFaultCcOff FakeGpuFault = "cc_off"
	// A measurement off the driver's and VBIOS's reference.
	FakeGpuFaultMeasurement FakeGpuFault = "measurement"
	// The report's signature broken after signing.
	FakeGpuFaultSignature FakeGpuFault = "signature"
	// The report answers another nonce than the caller's, as a replayed one would.
	FakeGpuFaultNonce FakeGpuFault = "nonce"
	// The device's certificate chains to another root.
	FakeGpuFaultRoot FakeGpuFault = "root"
	// The device's certificate is revoked: OCSP answers revoked for it until evidence without the fault is made.
	FakeGpuFaultOcspRevoked FakeGpuFault = "ocsp_revoked"
	// Secure boot off.
	FakeGpuFaultSecureBoot FakeGpuFault = "secure_boot"
	// The certificate that signed the VBIOS's reference values is on hold: OCSP answers so until evidence without the
	// fault is made.
	FakeGpuFaultRimHold FakeGpuFault = "rim_hold"
	// DevTools mode in the legacy report, which signs no mode, beside an unsigned flag that says "on": the measurements
	// alone tell.
	FakeGpuFaultModeFlag FakeGpuFault = "mode_flag"
	// Debug enabled on a GPU that measures as in production.
	FakeGpuFaultDebug FakeGpuFault = "debug"
)

// Every GPU fault.
var FakeGpuFaults = []FakeGpuFault{
	FakeGpuFaultDevTools,
	FakeGpuFaultCcOff,
	FakeGpuFaultMeasurement,
	FakeGpuFaultSignature,
	FakeGpuFaultNonce,
	FakeGpuFaultRoot,
	FakeGpuFaultOcspRevoked,
	FakeGpuFaultSecureBoot,
	FakeGpuFaultRimHold,
	FakeGpuFaultModeFlag,
	FakeGpuFaultDebug,
}

// One negative vector of NRAS's own answer, over whatever the evidence earned.
type FakeNrasFault string

const (
	// Tokens signed under a key whose chain ends at a root no policy pins.
	FakeNrasFaultRoot FakeNrasFault = "root"
	// A token's signature broken.
	FakeNrasFaultSignature FakeNrasFault = "signature"
	// Tokens already expired.
	FakeNrasFaultExpired FakeNrasFault = "expired"
	// Tokens over another nonce, as an earlier answer replayed.
	FakeNrasFaultNonce FakeNrasFault = "nonce"
	// Tokens of another issuer.
	FakeNrasFaultIssuer FakeNrasFault = "issuer"
	// The platform token names another GPU token than the one the answer carries.
	FakeNrasFaultSubmodule FakeNrasFault = "submodule"
	// 503 and no answer.
	FakeNrasFaultUnavailable FakeNrasFault = "unavailable"
)

// Every NRAS fault.
var FakeNrasFaults = []FakeNrasFault{
	FakeNrasFaultRoot,
	FakeNrasFaultSignature,
	FakeNrasFaultExpired,
	FakeNrasFaultNonce,
	FakeNrasFaultIssuer,
	FakeNrasFaultSubmodule,
	FakeNrasFaultUnavailable,
}

// SPDM 1.1's codes and sizes, identifiers of the format.
const (
	fakeSpdmVersion             = 0x11
	fakeSpdmGetMeasurements     = 0xe0
	fakeSpdmMeasurements        = 0x60
	fakeSpdmNonceSize           = 32
	fakeSpdmRequestSize         = 4 + fakeSpdmNonceSize + 1
	fakeSpdmMeasurementSize     = sha512.Size384
	fakeSpdmBlockSize           = 4 + 3 + fakeSpdmMeasurementSize
	fakeEs384CoordinateSize     = 48
	fakeSpdmSignatureSize       = 2 * fakeEs384CoordinateSize
	fakeSpdmDmtfSpecification   = 1
	fakeSpdmAnswerHeaderSize    = 8
	fakeSpdmOpaqueFieldOverhead = 4
)

// The opaque data's fields, this fake's own ids.
const (
	fakeGpuOpaqueDriver uint16 = iota + 1
	fakeGpuOpaqueVbios
	fakeGpuOpaqueMode
	fakeGpuOpaqueSecureBoot
	fakeGpuOpaqueDebug
)

// The modes a report names.
const (
	fakeGpuModeProduction = "production"
	fakeGpuModeDevTools   = "devtools"
	fakeGpuModeOff        = "off"
	fakeGpuModeUnsigned   = ""
)

// NRAS's paths and the arch words it takes.
const (
	fakeNrasAttestPath    = "/v3/attest/gpu"
	fakeNrasKeysPath      = "/.well-known/jwks.json"
	fakeNrasClaimsVersion = "3.0"
)

var fakeNrasArchitectures = []string{"HOPPER", "BLACKWELL"}

// The claims a passing GPU's token holds true, by claims version 3.0's names.
var fakeNrasTrueClaims = []string{
	"x-nvidia-gpu-arch-check",
	"x-nvidia-gpu-attestation-report-parsed",
	"x-nvidia-gpu-attestation-report-nonce-match",
	"x-nvidia-gpu-attestation-report-signature-verified",
	"x-nvidia-gpu-attestation-report-cert-chain-fwid-match",
	"x-nvidia-gpu-driver-rim-fetched",
	"x-nvidia-gpu-driver-rim-schema-validated",
	"x-nvidia-gpu-driver-rim-signature-verified",
	"x-nvidia-gpu-driver-rim-version-match",
	"x-nvidia-gpu-driver-rim-measurements-available",
	"x-nvidia-gpu-vbios-rim-fetched",
	"x-nvidia-gpu-vbios-rim-schema-validated",
	"x-nvidia-gpu-vbios-rim-signature-verified",
	"x-nvidia-gpu-vbios-rim-version-match",
	"x-nvidia-gpu-vbios-rim-measurements-available",
	"secboot",
}

// NVIDIA's test PKI: the device root and a second no NRAS here trusts, NRAS's root and a second no policy pins.
type fakeNvidiaPki struct {
	deviceRoot      *fakeTeeKeyed
	otherDeviceRoot *fakeTeeKeyed
	nrasRoot        *fakeTeeKeyed
	otherNrasRoot   *fakeTeeKeyed
}

// One GPU: its device key and certificates, its serial, and whether OCSP answers revoked for it, or on hold for the
// signer of its VBIOS's reference values.
type fakeGpu struct {
	name        string
	serial      string
	key         *ecdsa.PrivateKey
	certificate *x509.Certificate
	other       *x509.Certificate
	revoked     bool
	rimHeld     bool
}

// A P-384 certificate of name under parent, nil for a root.
func (self *FakeTeeEvidence) nvidiaCertificate(label string, name string, serialNumber string, parent *fakeTeeKeyed) (*fakeTeeKeyed, error) {
	key, err := fakeP384Key(self.seed, "tee nvidia "+label)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: fakeTeeSerial(self.seed, "tee nvidia "+label),
		Subject:      pkix.Name{CommonName: name, SerialNumber: serialNumber, Organization: []string{"urnetwork sidecar test, not NVIDIA"}},
		NotBefore:    self.start.Add(-self.settings.CertificateBackdate),
		NotAfter:     self.start.Add(self.settings.CertificateLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	parentCertificate, signerKey := (*x509.Certificate)(nil), key
	if parent == nil {
		template.IsCA = true
		template.BasicConstraintsValid = true
		template.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		parentCertificate, signerKey = parent.certificate, parent.key
	}
	certificate, err := fakeTeeCertificate(template, parentCertificate, &key.PublicKey, signerKey)
	if err != nil {
		return nil, err
	}
	return &fakeTeeKeyed{certificate: certificate, key: key}, nil
}

func (self *FakeTeeEvidence) newNvidiaPki() (*fakeNvidiaPki, error) {
	pki := &fakeNvidiaPki{}
	for _, root := range []struct {
		target **fakeTeeKeyed
		label  string
		name   string
	}{
		{&pki.deviceRoot, "device root", "Test GPU device identity root"},
		{&pki.otherDeviceRoot, "other device root", "Test GPU device identity root"},
		{&pki.nrasRoot, "nras root", "Test NRAS root"},
		{&pki.otherNrasRoot, "other nras root", "Test NRAS root"},
	} {
		made, err := self.nvidiaCertificate(root.label, root.name, "", nil)
		if err != nil {
			return nil, err
		}
		*root.target = made
	}
	return pki, nil
}

// The GPU of name, made on first use.
func (self *FakeTeeEvidence) gpu(name string) (*fakeGpu, error) {
	if name == "" {
		return nil, fmt.Errorf("%w: a GPU with no name", ErrFakeTeeInvalid)
	}
	self.stateLock.Lock()
	existing := self.gpus[name]
	self.stateLock.Unlock()
	if existing != nil {
		return existing, nil
	}
	// thirteen digits, as a board's serial is written
	digits := binary.BigEndian.Uint64(fakeBytes(self.seed, "gpu "+name+" serial", 8)) % 10_000_000_000
	serial := fmt.Sprintf("165%010d", digits)
	keyed, err := self.nvidiaCertificate("gpu "+name, "Test GPU "+name, serial, self.nvidia.deviceRoot)
	if err != nil {
		return nil, err
	}
	other, err := self.nvidiaCertificate("gpu "+name, "Test GPU "+name, serial, self.nvidia.otherDeviceRoot)
	if err != nil {
		return nil, err
	}
	made := &fakeGpu{name: name, serial: serial, key: keyed.key, certificate: keyed.certificate, other: other.certificate}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if existing := self.gpus[name]; existing != nil {
		return existing, nil
	}
	self.gpus[name] = made
	return made, nil
}

// The serial of the GPU of name, which a token's ueid carries and a policy revokes.
func (self *FakeTeeEvidence) GpuSerial(name string) (string, error) {
	gpu, err := self.gpu(name)
	if err != nil {
		return "", err
	}
	return gpu.serial, nil
}

// Pins the fake's NVIDIA roots in policy's roots line, in place of what it held for them.
func (self *FakeTeeEvidence) ApplyGpuPolicy(policy *sidecar.ComputePolicy) {
	roots := self.roots.PolicyRoots()
	policy.Roots.NvidiaDevice = roots.NvidiaDevice
	policy.Roots.NvidiaNras = roots.NvidiaNras
}

// Pins in profile, which names the GPUs' model and count, what a GPU policy asks of them: the shape that the count has,
// and floors that the driver and VBIOS of the evidence stand at.
func (self *FakeTeeEvidence) GpuFloor(profile *sidecar.ComputePolicyProfile) {
	release := "1.8.0"
	if self.settings.Attest.GpuArchitectures[profile.GpuModel] == "BLACKWELL" {
		release = "1.2.1"
	}
	profile.GpuTopology = "single"
	if 1 < profile.GpuCount {
		profile.GpuTopology = "ppcie"
	}
	profile.GpuDriverMin = self.settings.GpuDriverVersion
	profile.GpuVbiosReleases = []*sidecar.ComputePolicyGpuVbiosRelease{{Version: self.settings.GpuVbiosVersion, Release: release}}
}

// What one machine's GPU evidence says.
type FakeGpuEvidenceArgs struct {
	// The GPUs by name, in the machine's order. A name given twice is one GPU's evidence sent as two; the same name in
	// two machines' evidence is one GPU behind two hosts.
	Gpus []string
	// The 32 bytes each report answers: for chutes-e2e-v1, FakeChutesGpuNonce of the device's nonce and the E2E key.
	Nonce []byte
	// The versions the reports name; empty takes the settings'.
	DriverVersion string
	VbiosVersion  string
	// Each faulty GPU's faults, by its name.
	Faults map[string][]FakeGpuFault
}

// The evidence of args' GPUs, one item each. Missing evidence is an args with fewer GPUs than the profile names.
func (self *FakeTeeEvidence) GpuEvidence(args *FakeGpuEvidenceArgs) (*sidecar.AttestGpuEvidence, error) {
	if args == nil || len(args.Nonce) != fakeSpdmNonceSize {
		return nil, fmt.Errorf("%w: GPU evidence answers a nonce of %d bytes", ErrFakeTeeInvalid, fakeSpdmNonceSize)
	}
	for name, faults := range args.Faults {
		if !slices.Contains(args.Gpus, name) {
			return nil, fmt.Errorf("%w: faults for GPU %q, which the machine does not hold", ErrFakeTeeInvalid, name)
		}
		for _, fault := range faults {
			if !slices.Contains(FakeGpuFaults, fault) {
				return nil, fmt.Errorf("%w: no GPU fault %q", ErrFakeTeeInvalid, fault)
			}
		}
	}
	evidence := &sidecar.AttestGpuEvidence{}
	for _, name := range args.Gpus {
		gpu, err := self.gpu(name)
		if err != nil {
			return nil, err
		}
		item, err := self.gpuItem(gpu, args, args.Faults[name])
		if err != nil {
			return nil, err
		}
		evidence.Items = append(evidence.Items, item)
	}
	return evidence, nil
}

// The measurement a GPU of driver and vbios reports in production mode: the value its reference holds.
func fakeGpuReference(driver string, vbios string) []byte {
	sum := sha512.Sum384([]byte("computetest gpu reference " + driver + " " + vbios))
	return sum[:]
}

// One GPU's report and chain.
func (self *FakeTeeEvidence) gpuItem(gpu *fakeGpu, args *FakeGpuEvidenceArgs, faults []FakeGpuFault) (*sidecar.AttestGpuEvidenceItem, error) {
	has := func(fault FakeGpuFault) bool { return slices.Contains(faults, fault) }
	report := &fakeGpuReport{
		nonce:       slices.Clone(args.Nonce),
		driver:      args.DriverVersion,
		vbios:       args.VbiosVersion,
		mode:        fakeGpuModeProduction,
		secureBoot:  !has(FakeGpuFaultSecureBoot),
		debug:       has(FakeGpuFaultDebug),
		answerNonce: fakeBytes(self.seed, "gpu "+gpu.name+" answer nonce "+hex.EncodeToString(args.Nonce), fakeSpdmNonceSize),
	}
	if report.driver == "" {
		report.driver = self.settings.GpuDriverVersion
	}
	if report.vbios == "" {
		report.vbios = self.settings.GpuVbiosVersion
	}
	report.measurement = fakeGpuReference(report.driver, report.vbios)
	switch {
	case has(FakeGpuFaultDevTools):
		report.mode = fakeGpuModeDevTools
	case has(FakeGpuFaultCcOff):
		report.mode = fakeGpuModeOff
	case has(FakeGpuFaultModeFlag):
		report.mode = fakeGpuModeUnsigned
	}
	if report.mode != fakeGpuModeProduction || has(FakeGpuFaultMeasurement) {
		report.measurement[0] ^= 0xff
	}
	if has(FakeGpuFaultNonce) {
		report.nonce[0] ^= 0xff
	}
	message := report.encode()
	signature, err := fakeEs384(gpu.key, message)
	if err != nil {
		return nil, err
	}
	if has(FakeGpuFaultSignature) {
		signature[len(signature)-1] ^= 0x01
	}
	chain := fakeTeePem(gpu.certificate, self.nvidia.deviceRoot.certificate)
	if has(FakeGpuFaultRoot) {
		chain = fakeTeePem(gpu.other, self.nvidia.otherDeviceRoot.certificate)
	}
	self.stateLock.Lock()
	gpu.revoked, gpu.rimHeld = has(FakeGpuFaultOcspRevoked), has(FakeGpuFaultRimHold)
	self.stateLock.Unlock()
	return &sidecar.AttestGpuEvidenceItem{
		Evidence:    base64.StdEncoding.EncodeToString(append(message, signature...)),
		Certificate: base64.StdEncoding.EncodeToString(chain),
	}, nil
}

// message's ES384 signature, r then s, 48 bytes each.
func fakeEs384(key *ecdsa.PrivateKey, message []byte) ([]byte, error) {
	digest := sha512.Sum384(message)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	signature := make([]byte, 2*fakeEs384CoordinateSize)
	r.FillBytes(signature[:fakeEs384CoordinateSize])
	s.FillBytes(signature[fakeEs384CoordinateSize:])
	return signature, nil
}

// Whether signature is message's ES384 signature under key.
func fakeEs384Verifies(key *ecdsa.PublicKey, message []byte, signature []byte) bool {
	if len(signature) != 2*fakeEs384CoordinateSize {
		return false
	}
	digest := sha512.Sum384(message)
	return ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(signature[:fakeEs384CoordinateSize]), new(big.Int).SetBytes(signature[fakeEs384CoordinateSize:]))
}

// A GPU's report as its SPDM messages say it.
type fakeGpuReport struct {
	// the verifier's, from the request
	nonce []byte
	// the GPU's own, from the answer
	answerNonce []byte
	measurement []byte
	driver      string
	vbios       string
	mode        string
	secureBoot  bool
	debug       bool
	// the bytes signed and the signature, as parsed
	message   []byte
	signature []byte
}

// The request and the answer up to its signature, the bytes the device key signs.
func (self *fakeGpuReport) encode() []byte {
	out := []byte{fakeSpdmVersion, fakeSpdmGetMeasurements, 0x01, 0xff}
	out = append(out, self.nonce...)
	out = append(out, 0)

	out = append(out, fakeSpdmVersion, fakeSpdmMeasurements, 0, 0, 1)
	out = append(out, byte(fakeSpdmBlockSize), byte(fakeSpdmBlockSize>>8), 0)
	out = append(out, 1, fakeSpdmDmtfSpecification)
	out = binary.LittleEndian.AppendUint16(out, 3+fakeSpdmMeasurementSize)
	out = append(out, 0)
	out = binary.LittleEndian.AppendUint16(out, fakeSpdmMeasurementSize)
	out = append(out, self.measurement...)
	out = append(out, self.answerNonce...)

	flag := func(set bool) []byte {
		if set {
			return []byte{1}
		}
		return []byte{0}
	}
	opaque := []byte{}
	for _, field := range []struct {
		id    uint16
		value []byte
	}{
		{fakeGpuOpaqueDriver, []byte(self.driver)},
		{fakeGpuOpaqueVbios, []byte(self.vbios)},
		{fakeGpuOpaqueMode, []byte(self.mode)},
		{fakeGpuOpaqueSecureBoot, flag(self.secureBoot)},
		{fakeGpuOpaqueDebug, flag(self.debug)},
	} {
		opaque = binary.LittleEndian.AppendUint16(opaque, field.id)
		opaque = binary.LittleEndian.AppendUint16(opaque, uint16(len(field.value)))
		opaque = append(opaque, field.value...)
	}
	out = binary.LittleEndian.AppendUint16(out, uint16(len(opaque)))
	return append(out, opaque...)
}

// evidence read back, every length checked.
func parseFakeGpuReport(evidence []byte) (*fakeGpuReport, error) {
	malformed := fmt.Errorf("%w: not a GPU report the fake made", ErrFakeTeeInvalid)
	prefix := fakeSpdmRequestSize + fakeSpdmAnswerHeaderSize + fakeSpdmBlockSize + fakeSpdmNonceSize + 2
	if len(evidence) < prefix+fakeSpdmSignatureSize || evidence[0] != fakeSpdmVersion || evidence[1] != fakeSpdmGetMeasurements {
		return nil, malformed
	}
	report := &fakeGpuReport{nonce: evidence[4 : 4+fakeSpdmNonceSize]}
	answer := evidence[fakeSpdmRequestSize:]
	if answer[0] != fakeSpdmVersion || answer[1] != fakeSpdmMeasurements || answer[4] != 1 || int(answer[5])|int(answer[6])<<8|int(answer[7])<<16 != fakeSpdmBlockSize {
		return nil, malformed
	}
	block := answer[fakeSpdmAnswerHeaderSize : fakeSpdmAnswerHeaderSize+fakeSpdmBlockSize]
	report.measurement = block[fakeSpdmBlockSize-fakeSpdmMeasurementSize:]
	rest := answer[fakeSpdmAnswerHeaderSize+fakeSpdmBlockSize:]
	report.answerNonce = rest[:fakeSpdmNonceSize]
	opaqueSize := int(binary.LittleEndian.Uint16(rest[fakeSpdmNonceSize:]))
	rest = rest[fakeSpdmNonceSize+2:]
	if len(rest) != opaqueSize+fakeSpdmSignatureSize {
		return nil, malformed
	}
	opaque := rest[:opaqueSize]
	report.signature = rest[opaqueSize:]
	report.message = evidence[:len(evidence)-fakeSpdmSignatureSize]
	for 0 < len(opaque) {
		if len(opaque) < fakeSpdmOpaqueFieldOverhead {
			return nil, malformed
		}
		id, size := binary.LittleEndian.Uint16(opaque), int(binary.LittleEndian.Uint16(opaque[2:]))
		opaque = opaque[fakeSpdmOpaqueFieldOverhead:]
		if len(opaque) < size {
			return nil, malformed
		}
		value := opaque[:size]
		opaque = opaque[size:]
		switch id {
		case fakeGpuOpaqueDriver:
			report.driver = string(value)
		case fakeGpuOpaqueVbios:
			report.vbios = string(value)
		case fakeGpuOpaqueMode:
			report.mode = string(value)
		case fakeGpuOpaqueSecureBoot:
			report.secureBoot = bytes.Equal(value, []byte{1})
		case fakeGpuOpaqueDebug:
			report.debug = bytes.Equal(value, []byte{1})
		}
	}
	return report, nil
}

// One attestation NRAS answered or refused.
type FakeNrasCall struct {
	// As the request named them.
	Nonce        string
	Architecture string
	GpuCount     int
	// Each item's serial, empty where its certificate did not read.
	Serials []string
	// Whether every GPU passed, and the claims that did not hold, by NRAS's names, sorted.
	Passed bool
	Failed []string
	// The scripted fault it acted under, empty for none.
	Fault FakeNrasFault
	// Why the request was refused, nil where it was answered.
	Err error
}

// Every attestation, oldest first.
func (self *FakeTeeEvidence) NrasCalls() []*FakeNrasCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := []*FakeNrasCall{}
	for _, call := range self.nrasCalls {
		copied := *call
		copied.Serials = slices.Clone(call.Serials)
		copied.Failed = slices.Clone(call.Failed)
		calls = append(calls, &copied)
	}
	return calls
}

// Appends faults to NRAS's script: each acts on one attestation, in order; an empty fault answers one normally.
func (self *FakeTeeEvidence) ScriptNras(faults ...FakeNrasFault) error {
	for _, fault := range faults {
		if fault != "" && !slices.Contains(FakeNrasFaults, fault) {
			return fmt.Errorf("%w: no NRAS fault %q", ErrFakeTeeInvalid, fault)
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.nrasFaults = append(self.nrasFaults, faults...)
	return nil
}

// Gives NRAS its next signing key, under the same root: tokens and the key set carry it from now on, and a device that
// kept the last set must read it again.
func (self *FakeTeeEvidence) RotateNrasKey() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.nrasKeyIndex += 1
}

// NRAS's signing key of index under root's label, its id naming both.
func (self *FakeTeeEvidence) nrasKey(index int, otherRoot bool) (string, *fakeTeeKeyed, *fakeTeeKeyed, error) {
	root, label := self.nvidia.nrasRoot, "nras key "+strconv.Itoa(index)
	if otherRoot {
		root, label = self.nvidia.otherNrasRoot, "other nras key "+strconv.Itoa(index)
	}
	key, err := self.nvidiaCertificate(label, "Test NRAS signer", "", root)
	return "computetest-" + strings.ReplaceAll(label, " ", "-"), key, root, err
}

// NRAS's two routes.
func (self *FakeTeeEvidence) serveNras(writer http.ResponseWriter, request *http.Request) {
	self.record(request)
	switch {
	case request.Method == http.MethodGet && request.URL.Path == fakeNrasKeysPath:
		self.serveNrasKeys(writer)
	case request.Method == http.MethodPost && request.URL.Path == fakeNrasAttestPath:
		self.serveNrasAttest(writer, request)
	default:
		http.Error(writer, ErrFakeNrasRequest.Error(), http.StatusNotFound)
	}
}

// The key set: the current key, and the key off every pinned root beside it, so a token under that one is refused for
// its chain and not for being unknown.
func (self *FakeTeeEvidence) serveNrasKeys(writer http.ResponseWriter) {
	self.stateLock.Lock()
	index := self.nrasKeyIndex
	self.stateLock.Unlock()
	keys := []map[string]any{}
	for _, otherRoot := range []bool{false, true} {
		id, key, root, err := self.nrasKey(index, otherRoot)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusInternalServerError)
			return
		}
		x, y := make([]byte, fakeEs384CoordinateSize), make([]byte, fakeEs384CoordinateSize)
		key.key.PublicKey.X.FillBytes(x)
		key.key.PublicKey.Y.FillBytes(y)
		keys = append(keys, map[string]any{
			"kty": "EC", "crv": "P-384", "use": "sig", "alg": "ES384", "kid": id,
			"x":   base64.RawURLEncoding.EncodeToString(x),
			"y":   base64.RawURLEncoding.EncodeToString(y),
			"x5c": []string{base64.StdEncoding.EncodeToString(key.certificate.Raw), base64.StdEncoding.EncodeToString(root.certificate.Raw)},
		})
	}
	fakeTeeWriteJson(writer, http.StatusOK, map[string]any{"keys": keys})
}

// value as JSON under status.
func fakeTeeWriteJson(writer http.ResponseWriter, status int, value any) {
	body, err := json.Marshal(value)
	if err != nil {
		http.Error(writer, err.Error(), http.StatusInternalServerError)
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	writer.Write(body)
}

// One attestation: the request read, each item verified, and the tokens signed.
func (self *FakeTeeEvidence) serveNrasAttest(writer http.ResponseWriter, request *http.Request) {
	call := &FakeNrasCall{}
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.nrasCalls = append(self.nrasCalls, call)
	}()
	refuse := func(format string, args ...any) {
		call.Err = fmt.Errorf("%w: %s", ErrFakeNrasRequest, fmt.Sprintf(format, args...))
		fakeTeeWriteJson(writer, http.StatusBadRequest, map[string]string{"error": call.Err.Error()})
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, int64(self.settings.Attest.ChutesEvidenceMaxByteCount)))
	if err != nil {
		refuse("%s", err)
		return
	}
	asked := &struct {
		Nonce         string `json:"nonce"`
		Arch          string `json:"arch"`
		ClaimsVersion string `json:"claims_version"`
		EvidenceList  []*struct {
			Evidence    string `json:"evidence"`
			Certificate string `json:"certificate"`
		} `json:"evidence_list"`
	}{}
	if err := json.Unmarshal(body, asked); err != nil {
		refuse("%s", err)
		return
	}
	call.Nonce, call.Architecture, call.GpuCount = asked.Nonce, asked.Arch, len(asked.EvidenceList)
	nonce, err := hex.DecodeString(asked.Nonce)
	switch {
	case err != nil || len(nonce) != fakeSpdmNonceSize:
		refuse("a nonce that is not %d bytes of hex", fakeSpdmNonceSize)
		return
	case asked.ClaimsVersion != fakeNrasClaimsVersion || !slices.Contains(fakeNrasArchitectures, asked.Arch):
		refuse("claims version %q, architecture %q", asked.ClaimsVersion, asked.Arch)
		return
	case len(asked.EvidenceList) == 0 || self.settings.Attest.GpuMaxCount < len(asked.EvidenceList) || slices.Contains(asked.EvidenceList, nil):
		refuse("%d items", len(asked.EvidenceList))
		return
	}
	self.stateLock.Lock()
	if 0 < len(self.nrasFaults) {
		call.Fault = self.nrasFaults[0]
		self.nrasFaults = self.nrasFaults[1:]
	}
	keyIndex := self.nrasKeyIndex
	self.stateLock.Unlock()
	if call.Fault == FakeNrasFaultUnavailable {
		http.Error(writer, "unavailable", http.StatusServiceUnavailable)
		return
	}

	keyId, key, _, err := self.nrasKey(keyIndex, call.Fault == FakeNrasFaultRoot)
	if err != nil {
		http.Error(writer, err.Error(), http.StatusInternalServerError)
		return
	}
	now := self.clock.Now()
	times := func(claims map[string]any) map[string]any {
		claims["iss"] = self.settings.Attest.NrasIssuer
		claims["eat_nonce"] = asked.Nonce
		claims["iat"] = now.Unix()
		claims["nbf"] = now.Unix()
		claims["exp"] = now.Add(self.settings.NrasTokenLifetime).Unix()
		switch call.Fault {
		case FakeNrasFaultIssuer:
			claims["iss"] = "https://" + self.settings.CollateralHost
		case FakeNrasFaultNonce:
			claims["eat_nonce"] = hex.EncodeToString(fakeBytes(self.seed, "another nonce", fakeSpdmNonceSize))
		case FakeNrasFaultExpired:
			claims["exp"] = now.Add(-self.settings.NrasTokenLifetime).Unix()
		}
		return claims
	}
	tokens := map[string]string{}
	submodules := map[string]any{}
	call.Passed = true
	for index, item := range asked.EvidenceList {
		claims, serial, passed := self.nrasClaims(item.Evidence, item.Certificate, nonce, now)
		call.Serials = append(call.Serials, serial)
		call.Passed = call.Passed && passed
		call.Failed = append(call.Failed, fakeNrasFailed(claims)...)
		token, err := fakeNrasToken(keyId, key.key, times(claims))
		if err != nil {
			http.Error(writer, err.Error(), http.StatusInternalServerError)
			return
		}
		name := "GPU-" + strconv.Itoa(index)
		digest := sha256.Sum256([]byte(token))
		if call.Fault == FakeNrasFaultSubmodule {
			digest[0] ^= 0x01
		}
		tokens[name] = token
		submodules[name] = []any{"DIGEST", []string{"SHA256", hex.EncodeToString(digest[:])}}
	}
	slices.Sort(call.Failed)
	call.Failed = slices.Compact(call.Failed)
	platform, err := fakeNrasToken(keyId, key.key, times(map[string]any{
		"x-nvidia-overall-att-result": call.Passed,
		"x-nvidia-ver":                fakeNrasClaimsVersion,
		"submods":                     submodules,
	}))
	if err != nil {
		http.Error(writer, err.Error(), http.StatusInternalServerError)
		return
	}
	if call.Fault == FakeNrasFaultSignature {
		// an earlier byte of the signature, whose every bit counts
		at := len(platform) - 8
		flipped := byte('A')
		if platform[at] == flipped {
			flipped = 'B'
		}
		platform = platform[:at] + string(flipped) + platform[at+1:]
	}
	fakeTeeWriteJson(writer, http.StatusOK, []any{[]string{"JWT", platform}, tokens})
}

// claims as a compact ES384 JWS under key.
func fakeNrasToken(keyId string, key *ecdsa.PrivateKey, claims map[string]any) (string, error) {
	header, err := json.Marshal(map[string]string{"alg": "ES384", "typ": "JWT", "kid": keyId})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signed := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	signature, err := fakeEs384(key, []byte(signed))
	if err != nil {
		return "", err
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// One item's claims, what its evidence and certificate earn against nonce at now; its serial; and whether it passed.
func (self *FakeTeeEvidence) nrasClaims(evidence string, certificate string, nonce []byte, now time.Time) (map[string]any, string, bool) {
	claims := map[string]any{}
	for _, name := range fakeNrasTrueClaims {
		claims[name] = false
	}
	chain := func(status string, ocsp string) map[string]any {
		return map[string]any{"x-nvidia-cert-status": status, "x-nvidia-cert-ocsp-status": ocsp}
	}
	claims["measres"] = "fail"
	claims["dbgstat"] = "enabled"
	claims["x-nvidia-gpu-attestation-report-cert-chain"] = chain("invalid", "unknown")
	claims["x-nvidia-gpu-driver-rim-cert-chain"] = chain("valid", "good")
	claims["x-nvidia-gpu-vbios-rim-cert-chain"] = chain("valid", "good")

	leaf, serial, chained := self.nrasDevice(certificate, now)
	if leaf == nil {
		return claims, "", false
	}
	claims["ueid"] = serial
	claims["hwmodel"] = leaf.Subject.CommonName
	self.stateLock.Lock()
	revoked := slices.ContainsFunc(slices.Collect(maps.Values(self.gpus)), func(gpu *fakeGpu) bool { return gpu.serial == serial && gpu.revoked })
	held := slices.ContainsFunc(slices.Collect(maps.Values(self.gpus)), func(gpu *fakeGpu) bool { return gpu.serial == serial && gpu.rimHeld })
	self.stateLock.Unlock()
	if held {
		claims["x-nvidia-gpu-vbios-rim-cert-chain"] = chain("valid", "revoked")
	}
	switch {
	case revoked:
		claims["x-nvidia-gpu-attestation-report-cert-chain"] = chain("valid", "revoked")
	case chained:
		claims["x-nvidia-gpu-attestation-report-cert-chain"] = chain("valid", "good")
	}

	raw, err := base64.StdEncoding.DecodeString(evidence)
	if err != nil {
		return claims, serial, false
	}
	report, err := parseFakeGpuReport(raw)
	if err != nil {
		return claims, serial, false
	}
	key, _ := leaf.PublicKey.(*ecdsa.PublicKey)
	signed := key != nil && fakeEs384Verifies(key, report.message, report.signature)
	production := report.mode == fakeGpuModeProduction
	measured := bytes.Equal(report.measurement, fakeGpuReference(report.driver, report.vbios))
	for _, name := range fakeNrasTrueClaims {
		claims[name] = true
	}
	claims["x-nvidia-gpu-attestation-report-nonce-match"] = bytes.Equal(report.nonce, nonce)
	claims["x-nvidia-gpu-attestation-report-signature-verified"] = signed
	claims["x-nvidia-gpu-attestation-report-cert-chain-fwid-match"] = chained
	claims["x-nvidia-gpu-vbios-rim-fetched"] = production
	claims["x-nvidia-gpu-vbios-rim-measurements-available"] = production
	claims["secboot"] = report.secureBoot
	claims["x-nvidia-gpu-driver-version"] = report.driver
	claims["x-nvidia-gpu-vbios-version"] = report.vbios
	claims["x-nvidia-attestation-warning"] = nil
	if production && measured {
		claims["measres"] = "success"
	}
	if report.mode == fakeGpuModeDevTools {
		claims["x-nvidia-attestation-warning"] = "the GPU runs in DevTools mode"
	} else if !report.debug {
		claims["dbgstat"] = "disabled"
	}
	passed := chained && !revoked && !held && signed && production && measured && report.secureBoot && !report.debug && bytes.Equal(report.nonce, nonce)
	return claims, serial, passed
}

// The names of one item's claims that did not hold.
func fakeNrasFailed(claims map[string]any) []string {
	failed := []string{}
	for name, value := range claims {
		switch value := value.(type) {
		case bool:
			if !value {
				failed = append(failed, name)
			}
		case map[string]any:
			if value["x-nvidia-cert-status"] != "valid" || value["x-nvidia-cert-ocsp-status"] != "good" {
				failed = append(failed, name)
			}
		}
	}
	if claims["measres"] != "success" {
		failed = append(failed, "measres")
	}
	if claims["dbgstat"] != "disabled" {
		failed = append(failed, "dbgstat")
	}
	return failed
}

// A device certificate chain as an item carries it: its leaf, the serial it names, and whether it verifies to the
// device root at now. Nil where it does not read.
func (self *FakeTeeEvidence) nrasDevice(certificate string, now time.Time) (*x509.Certificate, string, bool) {
	rest, err := base64.StdEncoding.DecodeString(certificate)
	if err != nil {
		return nil, "", false
	}
	var leaf *x509.Certificate
	intermediates := x509.NewCertPool()
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, "", false
		}
		if leaf == nil {
			leaf = parsed
			continue
		}
		intermediates.AddCert(parsed)
	}
	if leaf == nil {
		return nil, "", false
	}
	roots := x509.NewCertPool()
	roots.AddCert(self.nvidia.deviceRoot.certificate)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return leaf, leaf.Subject.SerialNumber, err == nil
}
