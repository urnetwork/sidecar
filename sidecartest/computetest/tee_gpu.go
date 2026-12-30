//go:build !js

// FakeTeeEvidence's NVIDIA half (CTEST-M15-01; DESIGN-COMPUTE §5.3's GPU rows, §5.7, §18): a machine's GPU evidence as
// its guest collects it, and an NRAS that verifies it and answers as NVIDIA's service does, both under test roots.
//
//	gpu       one per name, from the seed: a P-384 key of its own, a serial, and its certificates under a test device root,
//	          the one that signs its reports under the one that names its chip
//	switch    four per whole board of Hopper cards, made the same way from the cards' names
//	evidence  GpuEvidence: per device, SPDM 1.1's GET_MEASUREMENTS request holding the verifier's nonce and the
//	          MEASUREMENTS answer over it, signed ES384 by the device's key, with the chain in PEM, both in base64. The
//	          layout and the opaque data's fields that a device reads are NVIDIA's (attest_gpu_report.go): the mode, the
//	          links of a board's cards and switches, the lock. What a real report shows by its measurements alone, secure
//	          boot, debug and DevTools mode, stands in fields of this fake's own beside them
//	nras      on NrasHost: POST /v4/attest/gpu and /v4/attest/switch verify each item for real (parse, chain, signature,
//	          nonce, measurement, mode) and answer [["JWT", platform], {"GPU-0": token, ...}] in claims version 3.0's
//	          names, each token ES384 under NRAS's current key; GET /.well-known/jwks.json serves that key with its x5c
//	          chain to the test NRAS root. A claim is false because the evidence earned it, never because a test wrote it
//	faults    FakeGpuFault, of one GPU's evidence or its certificate's standing; FakeNrasFault, of one NRAS answer
//	          (ScriptNras), each taken by one attestation in order and noted in the call it acted on (NrasCalls)
//
// A machine's cards run as NVIDIA's do: a Blackwell card by itself, several of them, or some of a machine's, with
// encrypted links; a Hopper card by itself, or eight of them with their switches as one board. GpuFloor gives a profile
// the shape and the driver, VBIOS and switch BIOS that this evidence stands at.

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
	// The report's signature broken after signing, which the device sees itself and asks NRAS nothing.
	FakeGpuFaultSignature FakeGpuFault = "signature"
	// The report answers another nonce than the caller's, as a replayed one would; the device sees that itself too.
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
	// DevTools mode in a report that signs no mode, beside an unsigned flag that says "on": the device takes no flag for
	// a mode.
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

// NVIDIA's numbers of the opaque data's fields that a device or NRAS reads.
const (
	fakeGpuOpaqueDriver        uint16 = 3
	fakeGpuOpaqueVbios         uint16 = 6
	fakeGpuOpaqueProtectedPcie uint16 = 21
	fakeGpuOpaqueLinks         uint16 = 22
	fakeGpuOpaqueLock          uint16 = 25
	fakeGpuOpaqueCards         uint16 = 26
	fakeGpuOpaqueVersion       uint16 = 34
	fakeGpuOpaqueRunMode       uint16 = 36
)

// What those fields say, and the numbers of a whole board.
const (
	fakeGpuRunsAlone       = 0
	fakeGpuRunsEncrypted   = 1
	fakeGpuRunsOnBoard     = 2
	fakeGpuProtectedPcieOn = 0xaa
	fakeGpuLocked          = 1
	fakeGpuBoardCount      = 8
	fakeGpuSwitchCount     = 4
	fakeGpuLinkSize        = 8
	fakeGpuSwitchChip      = "LS_10"
)

// The fields that are this fake's own, past NVIDIA's numbers.
const (
	fakeGpuOpaqueMode uint16 = iota + 0xff00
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
	fakeNrasAttestPath    = "/v4/attest/gpu"
	fakeNrasSwitchPath    = "/v4/attest/switch"
	fakeNrasKeysPath      = "/.well-known/jwks.json"
	fakeNrasClaimsVersion = "3.0"
)

// One of NRAS's routes: the arch words it takes, its devices' name in an answer, the claims a passing device's token
// holds true and its certificate chains, by claims version 3.0's names, and where it says the VBIOS's or BIOS's version.
type fakeNrasRoute struct {
	architectures []string
	device        string
	trueClaims    []string
	reportChain   string
	biosChain     string
	biosVersion   string
}

var fakeNrasRoutes = map[string]*fakeNrasRoute{
	fakeNrasAttestPath: {architectures: []string{"HOPPER", "BLACKWELL"}, device: "GPU", trueClaims: fakeNrasTrueClaims,
		reportChain: "x-nvidia-gpu-attestation-report-cert-chain", biosChain: "x-nvidia-gpu-vbios-rim-cert-chain", biosVersion: "x-nvidia-gpu-vbios-version"},
	fakeNrasSwitchPath: {architectures: []string{"LS10"}, device: "SWITCH", trueClaims: fakeNrasSwitchTrueClaims,
		reportChain: "x-nvidia-switch-attestation-report-cert-chain", biosChain: "x-nvidia-switch-bios-rim-cert-chain", biosVersion: "x-nvidia-switch-bios-version"},
}

// The claims a passing NVSwitch's token holds true.
var fakeNrasSwitchTrueClaims = []string{
	"x-nvidia-switch-arch-check",
	"x-nvidia-switch-attestation-report-parsed",
	"x-nvidia-switch-attestation-report-nonce-match",
	"x-nvidia-switch-attestation-report-signature-verified",
	"x-nvidia-switch-attestation-report-cert-chain-fwid-match",
	"x-nvidia-switch-bios-rim-fetched",
	"x-nvidia-switch-bios-rim-schema-validated",
	"x-nvidia-switch-bios-rim-signature-verified",
	"x-nvidia-switch-bios-rim-version-match",
	"x-nvidia-switch-bios-rim-measurements-available",
	"secboot",
}

// The claims a passing GPU's token holds true.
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

// One GPU or NVSwitch: its serial, the key and the certificate that sign its reports, the certificate above it, which
// names its chip, under the device root and under another, what its links name it by, and whether OCSP answers revoked
// for it, or on hold for the signer of its VBIOS's reference values.
type fakeGpu struct {
	name        string
	chip        string
	serial      string
	key         *ecdsa.PrivateKey
	certificate *x509.Certificate
	identity    *x509.Certificate
	other       *x509.Certificate
	link        []byte
	revoked     bool
	rimHeld     bool
}

// A P-384 certificate of name under parent, nil for a root; serial nil takes one from the label.
func (self *FakeTeeEvidence) nvidiaCertificate(label string, name string, serial *big.Int, parent *fakeTeeKeyed, isCa bool) (*fakeTeeKeyed, error) {
	key, err := fakeP384Key(self.seed, "tee nvidia "+label)
	if err != nil {
		return nil, err
	}
	if serial == nil {
		serial = fakeTeeSerial(self.seed, "tee nvidia "+label)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name, Organization: []string{"urnetwork sidecar test, not NVIDIA"}},
		NotBefore:    self.start.Add(-self.settings.CertificateBackdate),
		NotAfter:     self.start.Add(self.settings.CertificateLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if isCa {
		template.IsCA = true
		template.BasicConstraintsValid = true
		template.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	parentCertificate, signerKey := (*x509.Certificate)(nil), key
	if parent != nil {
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
		made, err := self.nvidiaCertificate(root.label, root.name, nil, nil, true)
		if err != nil {
			return nil, err
		}
		*root.target = made
	}
	return pki, nil
}

// The chip on a card of model, by the name its certificate gives it, and whether several of model on one board run under
// NVSwitches of the board's own.
func (self *FakeTeeEvidence) chip(model string) (string, bool) {
	switch {
	case self.settings.Attest.GpuArchitectures[model] == "HOPPER":
		return "GH100", true
	case model == "b300":
		return "GB110", false
	case model == "rtx-pro-6000":
		return "GB20X", false
	}
	return "GB100", false
}

// The GPU or NVSwitch of name with chip, made on first use.
func (self *FakeTeeEvidence) gpu(name string, chip string) (*fakeGpu, error) {
	if name == "" {
		return nil, fmt.Errorf("%w: a GPU with no name", ErrFakeTeeInvalid)
	}
	label := "gpu " + name + " " + chip
	self.stateLock.Lock()
	existing := self.gpus[label]
	self.stateLock.Unlock()
	if existing != nil {
		return existing, nil
	}
	serial := self.gpuSerial(name)
	number, _ := new(big.Int).SetString(serial, 10)
	identity, err := self.nvidiaCertificate(label+" identity", chip+" A01 GSP BROM", nil, self.nvidia.deviceRoot, true)
	if err != nil {
		return nil, err
	}
	other, err := self.nvidiaCertificate(label+" identity", chip+" A01 GSP BROM", nil, self.nvidia.otherDeviceRoot, true)
	if err != nil {
		return nil, err
	}
	keyed, err := self.nvidiaCertificate(label, chip+" A01 GSP FMC LF", number, identity, false)
	if err != nil {
		return nil, err
	}
	made := &fakeGpu{name: name, chip: chip, serial: serial, key: keyed.key, certificate: keyed.certificate, identity: identity.certificate,
		other: other.certificate, link: fakeBytes(self.seed, "link of "+label, fakeGpuLinkSize)}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if existing := self.gpus[label]; existing != nil {
		return existing, nil
	}
	self.gpus[label] = made
	return made, nil
}

// Thirteen digits, as a board's serial is written.
func (self *FakeTeeEvidence) gpuSerial(name string) string {
	return fmt.Sprintf("165%010d", binary.BigEndian.Uint64(fakeBytes(self.seed, "gpu "+name+" serial", 8))%10_000_000_000)
}

// The serial of the GPU of name, which a token's ueid carries and a policy revokes.
func (self *FakeTeeEvidence) GpuSerial(name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("%w: a GPU with no name", ErrFakeTeeInvalid)
	}
	return self.gpuSerial(name), nil
}

// Pins the fake's NVIDIA roots in policy's roots line, in place of what it held for them.
func (self *FakeTeeEvidence) ApplyGpuPolicy(policy *sidecar.ComputePolicy) {
	roots := self.roots.PolicyRoots()
	policy.Roots.NvidiaDevice = roots.NvidiaDevice
	policy.Roots.NvidiaNras = roots.NvidiaNras
}

// Pins in profile, which names the GPUs' model and the machine's count, what a GPU policy asks of them: the shape that
// such a machine has, and floors that the driver, VBIOS and switch BIOS of the evidence stand at.
func (self *FakeTeeEvidence) GpuFloor(profile *sidecar.ComputePolicyProfile) {
	chip, boards := self.chip(profile.GpuModel)
	release := "1.2.1"
	switch {
	case boards:
		release = "1.8.0"
	case chip == "GB20X":
		// no floor is published for it, so its versions are named one by one
		release = ""
	}
	profile.GpuTopology, profile.GpuSwitchBiosReleases = "single", nil
	if 1 < profile.GpuCount && boards {
		profile.GpuTopology = "ppcie"
		profile.GpuSwitchBiosReleases = []*sidecar.ComputePolicyGpuVbiosRelease{{Version: self.settings.GpuSwitchBiosVersion, Release: release}}
	} else if 1 < profile.GpuCount && chip != "GB20X" {
		profile.GpuTopology = "mpt"
	}
	profile.GpuDriverMin = self.settings.GpuDriverVersion
	profile.GpuVbiosReleases = []*sidecar.ComputePolicyGpuVbiosRelease{{Version: self.settings.GpuVbiosVersion, Release: release}}
}

// What one machine's GPU evidence says.
type FakeGpuEvidenceArgs struct {
	// The cards' model, by a policy's word; empty takes b200.
	Model string
	// The GPUs by name, in the machine's order. A name given twice is one GPU's evidence sent as two; the same name in
	// two machines' evidence is one GPU behind two hosts.
	Gpus []string
	// How many cards the machine has, where Gpus are some of them; 0 for a machine that has these alone.
	MachineGpuCount int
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
	chip, boards := self.chip(args.Model)
	gpus, switches := []*fakeGpu{}, []*fakeGpu{}
	for _, name := range args.Gpus {
		gpu, err := self.gpu(name, chip)
		if err != nil {
			return nil, err
		}
		gpus = append(gpus, gpu)
	}
	runs := byte(fakeGpuRunsAlone)
	switch {
	case boards && len(gpus) == fakeGpuBoardCount:
		runs = fakeGpuRunsOnBoard
		for index := range fakeGpuSwitchCount {
			device, err := self.gpu(fmt.Sprintf("switch %d of %s", index, strings.Join(args.Gpus, ", ")), fakeGpuSwitchChip)
			if err != nil {
				return nil, err
			}
			switches = append(switches, device)
		}
	case !boards && chip != "GB20X" && 1 < max(len(gpus), args.MachineGpuCount):
		runs = fakeGpuRunsEncrypted
	}
	// each card names the switches, their ids from the last byte to the first, and each switch the cards
	cardLinks, switchLinks := []byte{}, []byte{}
	for _, device := range switches {
		backwards := slices.Clone(device.link)
		slices.Reverse(backwards)
		cardLinks = append(cardLinks, backwards...)
	}
	for _, gpu := range gpus {
		switchLinks = append(switchLinks, gpu.link...)
	}
	evidence := &sidecar.AttestGpuEvidence{}
	for _, gpu := range gpus {
		report := &fakeGpuReport{driver: args.DriverVersion, vbios: args.VbiosVersion, version: 1, runs: runs, links: cardLinks}
		if report.driver == "" {
			report.driver = self.settings.GpuDriverVersion
		}
		if report.vbios == "" {
			report.vbios = self.settings.GpuVbiosVersion
		}
		item, err := self.gpuItem(gpu, report, args.Nonce, args.Faults[gpu.name])
		if err != nil {
			return nil, err
		}
		evidence.Items = append(evidence.Items, item)
	}
	for _, device := range switches {
		item, err := self.gpuItem(device, &fakeGpuReport{vbios: self.settings.GpuSwitchBiosVersion, links: device.link, cards: switchLinks}, args.Nonce, nil)
		if err != nil {
			return nil, err
		}
		evidence.Switches = append(evidence.Switches, item)
	}
	return evidence, nil
}

// The measurement a GPU of driver and vbios reports in production mode: the value its reference holds.
func fakeGpuReference(driver string, vbios string) []byte {
	sum := sha512.Sum384([]byte("computetest gpu reference " + driver + " " + vbios))
	return sum[:]
}

// One device's evidence: report, which holds what its machine makes it say, completed, signed and with its chain.
func (self *FakeTeeEvidence) gpuItem(gpu *fakeGpu, report *fakeGpuReport, nonce []byte, faults []FakeGpuFault) (*sidecar.AttestGpuEvidenceItem, error) {
	has := func(fault FakeGpuFault) bool { return slices.Contains(faults, fault) }
	report.nonce = slices.Clone(nonce)
	report.answerNonce = fakeBytes(self.seed, "gpu "+gpu.name+" answer nonce "+hex.EncodeToString(nonce), fakeSpdmNonceSize)
	report.mode = fakeGpuModeProduction
	report.secureBoot = !has(FakeGpuFaultSecureBoot)
	report.debug = has(FakeGpuFaultDebug)
	report.measurement = fakeGpuReference(report.driver, report.vbios)
	switch {
	case has(FakeGpuFaultDevTools):
		report.mode = fakeGpuModeDevTools
	case has(FakeGpuFaultCcOff):
		report.mode = fakeGpuModeOff
	case has(FakeGpuFaultModeFlag):
		report.mode, report.version = fakeGpuModeUnsigned, 0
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
	chain := fakeTeePem(gpu.certificate, gpu.identity, self.nvidia.deviceRoot.certificate)
	if has(FakeGpuFaultRoot) {
		chain = fakeTeePem(gpu.certificate, gpu.other, self.nvidia.otherDeviceRoot.certificate)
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

// A device's report as its SPDM messages say it.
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
	// the version of the fields that say how a card runs, 0 for a card that says nothing of it, and how it does
	version byte
	runs    byte
	// the devices its links go to, for a switch its own id and the cards'
	links []byte
	cards []byte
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
	type field struct {
		id    uint16
		value []byte
	}
	fields := []*field{
		{fakeGpuOpaqueDriver, []byte(self.driver)},
		{fakeGpuOpaqueVbios, []byte(self.vbios)},
		{fakeGpuOpaqueMode, []byte(self.mode)},
		{fakeGpuOpaqueSecureBoot, flag(self.secureBoot)},
		{fakeGpuOpaqueDebug, flag(self.debug)},
	}
	if self.version != 0 {
		fields = append(fields, &field{fakeGpuOpaqueVersion, []byte{self.version}}, &field{fakeGpuOpaqueRunMode, []byte{self.runs, 0, 0, 0}})
		if self.runs == fakeGpuRunsOnBoard {
			fields = append(fields, &field{fakeGpuOpaqueProtectedPcie, []byte{fakeGpuProtectedPcieOn}})
		}
	}
	if self.cards != nil {
		fields = append(fields, &field{fakeGpuOpaqueLock, []byte{fakeGpuLocked}}, &field{fakeGpuOpaqueCards, self.cards})
	}
	if 0 < len(self.links) {
		fields = append(fields, &field{fakeGpuOpaqueLinks, self.links})
	}
	opaque := []byte{}
	for _, field := range fields {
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
	// As the request named them; the architecture of the NVSwitches' route is LS10, and the count is of its devices.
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

// Answers every attestation the script leaves with fault from now on; empty answers them normally again.
func (self *FakeTeeEvidence) HoldNras(fault FakeNrasFault) error {
	if fault != "" && !slices.Contains(FakeNrasFaults, fault) {
		return fmt.Errorf("%w: no NRAS fault %q", ErrFakeTeeInvalid, fault)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.nrasHeld = fault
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
	key, err := self.nvidiaCertificate(label, "Test NRAS signer", nil, root, false)
	return "computetest-" + strings.ReplaceAll(label, " ", "-"), key, root, err
}

// NRAS's routes.
func (self *FakeTeeEvidence) serveNras(writer http.ResponseWriter, request *http.Request) {
	self.record(request)
	switch {
	case request.Method == http.MethodGet && request.URL.Path == fakeNrasKeysPath:
		self.serveNrasKeys(writer)
	case request.Method == http.MethodPost && fakeNrasRoutes[request.URL.Path] != nil:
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
	route, call := fakeNrasRoutes[request.URL.Path], &FakeNrasCall{}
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
	case asked.ClaimsVersion != fakeNrasClaimsVersion || !slices.Contains(route.architectures, asked.Arch):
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
	} else {
		call.Fault = self.nrasHeld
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
		claims, serial, passed := self.nrasClaims(route, item.Evidence, item.Certificate, nonce, now)
		call.Serials = append(call.Serials, serial)
		call.Passed = call.Passed && passed
		call.Failed = append(call.Failed, fakeNrasFailed(claims)...)
		token, err := fakeNrasToken(keyId, key.key, times(claims))
		if err != nil {
			http.Error(writer, err.Error(), http.StatusInternalServerError)
			return
		}
		name := route.device + "-" + strconv.Itoa(index)
		digest := sha256.Sum256([]byte(token))
		if call.Fault == FakeNrasFaultSubmodule {
			digest[0] ^= 0x01
		}
		tokens[name] = token
		submodules[name] = []any{"DIGEST", []string{"SHA-256", hex.EncodeToString(digest[:])}}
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
func (self *FakeTeeEvidence) nrasClaims(route *fakeNrasRoute, evidence string, certificate string, nonce []byte, now time.Time) (map[string]any, string, bool) {
	claims := map[string]any{}
	for _, name := range route.trueClaims {
		claims[name] = false
	}
	chain := func(status string, ocsp string) map[string]any {
		return map[string]any{"x-nvidia-cert-status": status, "x-nvidia-cert-ocsp-status": ocsp}
	}
	claims["measres"] = "fail"
	claims["dbgstat"] = "enabled"
	claims[route.reportChain] = chain("invalid", "unknown")
	claims[route.biosChain] = chain("valid", "good")
	if route.device == "GPU" {
		claims["x-nvidia-gpu-driver-rim-cert-chain"] = chain("valid", "good")
	}

	leaf, chip, chained := self.nrasDevice(certificate, now)
	if leaf == nil {
		return claims, "", false
	}
	serial := leaf.SerialNumber.String()
	claims["ueid"] = serial
	claims["hwmodel"] = chip
	self.stateLock.Lock()
	revoked := slices.ContainsFunc(slices.Collect(maps.Values(self.gpus)), func(gpu *fakeGpu) bool { return gpu.serial == serial && gpu.revoked })
	held := slices.ContainsFunc(slices.Collect(maps.Values(self.gpus)), func(gpu *fakeGpu) bool { return gpu.serial == serial && gpu.rimHeld })
	self.stateLock.Unlock()
	if held {
		claims[route.biosChain] = chain("valid", "revoked")
	}
	switch {
	case revoked:
		claims[route.reportChain] = chain("valid", "revoked")
	case chained:
		claims[route.reportChain] = chain("valid", "good")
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
	for _, name := range route.trueClaims {
		claims[name] = true
	}
	reported := strings.TrimSuffix(route.reportChain, "cert-chain")
	claims[reported+"nonce-match"] = bytes.Equal(report.nonce, nonce)
	claims[reported+"signature-verified"] = signed
	claims[route.reportChain+"-fwid-match"] = chained
	rim := strings.TrimSuffix(route.biosChain, "cert-chain")
	claims[rim+"fetched"] = production
	claims[rim+"measurements-available"] = production
	fits := (chip == fakeGpuSwitchChip) == (route.device == "SWITCH")
	claims[route.trueClaims[0]] = fits
	claims["secboot"] = report.secureBoot
	if route.device == "GPU" {
		claims["x-nvidia-gpu-driver-version"] = report.driver
	}
	claims[route.biosVersion] = report.vbios
	claims["x-nvidia-attestation-warning"] = nil
	if production && measured {
		claims["measres"] = "success"
	}
	if report.mode == fakeGpuModeDevTools {
		claims["x-nvidia-attestation-warning"] = "the GPU runs in DevTools mode"
	} else if !report.debug {
		claims["dbgstat"] = "disabled"
	}
	passed := fits && chained && !revoked && !held && signed && production && measured && report.secureBoot && !report.debug && bytes.Equal(report.nonce, nonce)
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

// A device certificate chain as an item carries it: its leaf, the chip that the certificate above it names, and whether
// it verifies to the device root at now. Nil where it does not read.
func (self *FakeTeeEvidence) nrasDevice(certificate string, now time.Time) (*x509.Certificate, string, bool) {
	rest, err := base64.StdEncoding.DecodeString(certificate)
	if err != nil {
		return nil, "", false
	}
	var leaf *x509.Certificate
	chip := ""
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
		if chip == "" {
			chip, _, _ = strings.Cut(parsed.Subject.CommonName, " ")
		}
		intermediates.AddCert(parsed)
	}
	if leaf == nil {
		return nil, "", false
	}
	roots := x509.NewCertPool()
	roots.AddCert(self.nvidia.deviceRoot.certificate)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return leaf, chip, err == nil
}
