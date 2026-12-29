//go:build !ios_extension && !sidecar_http

// What a machine's cards and NVSwitches signed about themselves (DESIGN-COMPUTE §5.3's GPU rows, D-TEE-14, CO-116,
// Q-TEE-11): the device reads it from the same evidence that NVIDIA's service judges (attest_nras.go), and from nothing
// else. No flag that a provider writes beside a report is read, and no claim of a provider's list.
//
// One item is a report and the chain of the certificate that signed it, both in base64. A report is SPDM's
// GET_MEASUREMENTS request, which holds the verifier's nonce, and the MEASUREMENTS answer: its record, the device's own
// nonce, NVIDIA's opaque data and an ECDSA P-384 signature over all of it. The opaque data is a list of fields in one of
// NVIDIA's two layouts (docs.nvidia.com/attestation, "Opaque data format"): type, size and value; or, after a header that
// begins with NVDAOD, type, value type, size and value. The fields read here:
//
//	                      a card                               an NVSwitch
//	protected PCIe (21)   0xaa in PPCIE mode                   0xaa where it is there
//	links (22)            the switches its links end at        the switch's own id
//	lock (25)                                                  1: no card can be added or taken away
//	cards (26)                                                 the cards its links end at
//	version (34)          1 or more: the mode is signed
//	mode (36)             0 one card alone, 1 MPT, 2 PPCIE
//
// The topology that the reports of one instance show together, a word of the signed list:
//
//	single   one card that runs alone, or several of a kind that has no links between cards (RTX Pro 6000), each alone
//	mpt      Blackwell cards whose links are encrypted; their switches stay with the host, which gives no report of them
//	ppcie    a whole board of Hopper cards, 8 cards and 4 NVSwitches: every card names the same 4 switches, those are the
//	         4 whose reports are here, each is locked, and all name the same 8 cards. Its links are not encrypted
//	         (attest_gpu_notes.go)
//
// Everything else is refused: a device twice, cards of two chips or two modes, a card or a switch missing or from
// another board, a report without a signed mode. NVIDIA's own reference (nvtrust, validate_topology.py) asks only that
// each name is among the others; here the sets are equal, so nothing on a link goes without its report.
//
// Every function here is pure and safe for concurrent use.

package sidecar

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// The report's sizes, identifiers of SPDM's and NVIDIA's formats.
const (
	attestDeviceRequestByteCount      = 37
	attestDeviceNonceAt               = 4
	attestDeviceNonceByteCount        = 32
	attestDeviceAnswerHeaderByteCount = 8
	attestDeviceRecordLengthAt        = 5
	attestDeviceCoordinateByteCount   = 48
	attestDeviceSignatureByteCount    = 2 * attestDeviceCoordinateByteCount
	attestDeviceLinkByteCount         = 8
)

// The opaque data's header and the version of its layout that this file reads.
const (
	attestDeviceHeaderByteCount = 12
	attestDeviceHeaderProfile   = 0
	attestDeviceHeaderVersion   = 2
)

var attestDeviceHeaderWord = []byte("NVDAOD")

// The opaque data's fields that are read, by NVIDIA's numbers (the file header).
const (
	attestDeviceFieldProtectedPcie = 21
	attestDeviceFieldLinks         = 22
	attestDeviceFieldLock          = 25
	attestDeviceFieldCards         = 26
	attestDeviceFieldVersion       = 34
	attestDeviceFieldMode          = 36
)

var attestDeviceFields = []uint16{
	attestDeviceFieldProtectedPcie, attestDeviceFieldLinks, attestDeviceFieldLock,
	attestDeviceFieldCards, attestDeviceFieldVersion, attestDeviceFieldMode,
}

// The values that a field must have or must not.
const (
	attestDeviceModeSingle      = 0
	attestDeviceModeMpt         = 1
	attestDeviceModePpcie       = 2
	attestDeviceProtectedPcieOn = 0xaa
	attestDeviceLocked          = 1
)

// The cards on one board, and a Hopper board's NVSwitches.
const (
	attestGpuBoardCount       = 8
	attestGpuBoardSwitchCount = 4
)

// The chips, as the device's own certificate and NVIDIA's token name them.
const (
	attestChipHopper        = "GH100"
	attestChipBlackwell     = "GB100"
	attestChipBlackwellB300 = "GB110"
	attestChipBlackwellRtx  = "GB20X"
	attestChipSwitch        = "LS_10"
)

// The chip on each card of a policy's profile. A card that is not here is refused.
var attestGpuChips = map[string]string{
	"h100": attestChipHopper,
	"h200": attestChipHopper,
	"h800": attestChipHopper,
	"b100": attestChipBlackwell,
	"b200": attestChipBlackwell,
	"b300": attestChipBlackwellB300,

	"rtx-pro-6000": attestChipBlackwellRtx,
}

// One device's evidence, its signature and its nonce already checked. Whether NVIDIA made the device, whether its
// certificate stands and whether it measures as it should is the token's to say (attest_nras.go).
type attestDeviceReport struct {
	// The serial of the certificate that signed the report, in decimal, which NVIDIA's token names (ueid).
	serial string
	// The SHA-256 of the certificate of the device itself, which it keeps when it starts again.
	identity [sha256.Size]byte
	// The chip by that certificate.
	chip string
	// Whether the opaque data has NVIDIA's header.
	headed bool
	// The fields that this file reads, by number.
	fields map[uint16][]byte
}

// Reads item and holds it to its own signature and to nonce.
func attestReadDevice(item *AttestGpuEvidenceItem, nonce []byte) (*attestDeviceReport, error) {
	if item == nil {
		return nil, errors.New("no evidence")
	}
	certificates, err := attestDeviceCertificates(item.Certificate)
	if err != nil {
		return nil, err
	}
	leaf, identity := certificates[0], certificates[1]
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P384() {
		return nil, errors.New("its certificate holds no P-384 key")
	}
	report, err := base64.StdEncoding.Strict().DecodeString(item.Evidence)
	if err != nil {
		return nil, errors.New("its report is not base64")
	}

	// request, answer header, record, the device's nonce, the opaque data's length
	recordAt := attestDeviceRequestByteCount + attestDeviceAnswerHeaderByteCount
	if len(report) < recordAt {
		return nil, errors.New("its report is cut off")
	}
	length := report[attestDeviceRequestByteCount+attestDeviceRecordLengthAt:]
	recordByteCount := int(length[0]) | int(length[1])<<8 | int(length[2])<<16
	opaqueAt := recordAt + recordByteCount + attestDeviceNonceByteCount + 2
	if len(report) < opaqueAt {
		return nil, errors.New("its report is cut off")
	}
	signatureAt := opaqueAt + int(binary.LittleEndian.Uint16(report[opaqueAt-2:]))
	if len(report) != signatureAt+attestDeviceSignatureByteCount {
		return nil, errors.New("its report is not as long as it says")
	}
	digest := sha512.Sum384(report[:signatureAt])
	r := new(big.Int).SetBytes(report[signatureAt : signatureAt+attestDeviceCoordinateByteCount])
	s := new(big.Int).SetBytes(report[signatureAt+attestDeviceCoordinateByteCount:])
	if !ecdsa.Verify(key, digest[:], r, s) {
		return nil, errors.New("its report is not signed under its certificate")
	}
	if len(nonce) != attestDeviceNonceByteCount || !bytes.Equal(report[attestDeviceNonceAt:attestDeviceNonceAt+attestDeviceNonceByteCount], nonce) {
		return nil, errors.New("its report answers another nonce")
	}

	device := &attestDeviceReport{serial: leaf.SerialNumber.String(), identity: sha256.Sum256(identity.Raw)}
	device.chip, _, _ = strings.Cut(identity.Subject.CommonName, " ")
	if device.fields, device.headed, err = attestDeviceOpaque(report[opaqueAt:signatureAt]); err != nil {
		return nil, err
	}
	return device, nil
}

// Reads each of items, devices of kind, a word for the refusal.
func attestReadDevices(kind string, items []*AttestGpuEvidenceItem, nonce []byte) ([]*attestDeviceReport, error) {
	devices := []*attestDeviceReport{}
	for i, item := range items {
		device, err := attestReadDevice(item, nonce)
		if err != nil {
			return nil, fmt.Errorf("%s %d: %w", kind, i, err)
		}
		devices = append(devices, device)
	}
	return devices, nil
}

// Whether the verifier judged the devices read, each at its place: its certificate's serial and its chip.
func attestDevicesJudged(kind string, devices []*attestDeviceReport, judged []*AttestGpuClaims) error {
	if len(devices) != len(judged) {
		return fmt.Errorf("the verifier judged %d of %d %s reports", len(judged), len(devices), kind)
	}
	for i, device := range devices {
		if claims := judged[i]; claims == nil || claims.Index != i || claims.Serial != device.serial || claims.chip != device.chip {
			return fmt.Errorf("the verifier judged another device than %s %d", kind, i)
		}
	}
	return nil
}

// The chain, leaf first: PEM certificates and nothing else, the leaf's and the device's own at the least.
func attestDeviceCertificates(chain string) ([]*x509.Certificate, error) {
	rest, err := base64.StdEncoding.Strict().DecodeString(chain)
	if err != nil {
		return nil, errors.New("its certificate chain is not base64")
	}
	certificates := []*x509.Certificate{}
	for 0 < len(bytes.TrimSpace(rest)) {
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || !bytes.HasPrefix(bytes.TrimSpace(rest), []byte("-----BEGIN ")) {
			return nil, errors.New("its certificate chain is not PEM certificates alone")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("a certificate of its chain does not parse")
		}
		certificates, rest = append(certificates, certificate), next
	}
	if len(certificates) < 2 {
		return nil, errors.New("its certificate chain lacks the device's own certificate")
	}
	return certificates, nil
}

// The fields of the opaque data that this file reads, and whether it has NVIDIA's header, whose version then stands for
// the version field. A field cut off, a field read here twice and a header of another version are refused.
func attestDeviceOpaque(opaque []byte) (map[uint16][]byte, bool, error) {
	fields, headed, sizeAt := map[uint16][]byte{}, bytes.HasPrefix(opaque, attestDeviceHeaderWord), 2
	if headed {
		if len(opaque) < attestDeviceHeaderByteCount || binary.LittleEndian.Uint16(opaque[len(attestDeviceHeaderWord):]) != attestDeviceHeaderProfile ||
			opaque[len(attestDeviceHeaderWord)+2] != attestDeviceHeaderVersion {
			return nil, false, errors.New("its report has a layout that this version doesn't read")
		}
		opaque, sizeAt = opaque[attestDeviceHeaderByteCount:], 4
	}
	for 0 < len(opaque) {
		valueAt := sizeAt + 2
		if len(opaque) < valueAt || len(opaque) < valueAt+int(binary.LittleEndian.Uint16(opaque[sizeAt:])) {
			return nil, false, errors.New("a field of its report is cut off")
		}
		field, end := binary.LittleEndian.Uint16(opaque), valueAt+int(binary.LittleEndian.Uint16(opaque[sizeAt:]))
		if slices.Contains(attestDeviceFields, field) {
			if _, twice := fields[field]; twice {
				return nil, false, fmt.Errorf("its report has field %d twice", field)
			}
			fields[field] = opaque[valueAt:end]
		}
		opaque = opaque[end:]
	}
	if headed {
		fields[attestDeviceFieldVersion] = []byte{attestDeviceHeaderVersion}
	}
	return fields, headed, nil
}

// Field as a little-endian number of 1 to 8 bytes.
func (self *attestDeviceReport) number(field uint16) (uint64, bool) {
	value, ok := self.fields[field]
	if !ok || len(value) == 0 || 8 < len(value) {
		return 0, false
	}
	padded := [8]byte{}
	copy(padded[:], value)
	return binary.LittleEndian.Uint64(padded[:]), true
}

// Whether field is there and is want.
func (self *attestDeviceReport) is(field uint16, want uint64) bool {
	value, ok := self.number(field)
	return ok && value == want
}

// The devices at the other end of the links that data names, in order, each once. A link that is off is all zeros.
// backwards: a card writes a switch's id from its last byte to its first.
func attestDeviceLinks(data []byte, backwards bool) ([]string, error) {
	if len(data)%attestDeviceLinkByteCount != 0 {
		return nil, errors.New("its report's links are cut off")
	}
	names := []string{}
	for link := range slices.Chunk(data, attestDeviceLinkByteCount) {
		id := slices.Clone(link)
		if backwards {
			slices.Reverse(id)
		}
		if slices.ContainsFunc(id, func(value byte) bool { return value != 0 }) {
			names = append(names, string(id))
		}
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

// The mode that a card signed, as the word the topology takes from it.
func (self *attestDeviceReport) mode() (string, error) {
	if version, ok := self.number(attestDeviceFieldVersion); !ok || version < 1 {
		return "", errors.New("its report signs no mode")
	}
	protected := self.is(attestDeviceFieldProtectedPcie, attestDeviceProtectedPcieOn)
	switch {
	case self.is(attestDeviceFieldMode, attestDeviceModeSingle) && !protected:
		return attestGpuTopologySingle, nil
	case self.is(attestDeviceFieldMode, attestDeviceModeMpt) && !protected:
		return attestGpuTopologyMpt, nil
	case self.is(attestDeviceFieldMode, attestDeviceModePpcie) && protected:
		return attestGpuTopologyPpcie, nil
	}
	return "", errors.New("its report signs no mode that this version knows, or two")
}

// The topology that the reports of one instance's cards and NVSwitches show together (the file header), or why none.
func attestGpuTopology(gpus []*attestDeviceReport, switches []*attestDeviceReport) (string, error) {
	if len(gpus) == 0 {
		return "", errors.New("no GPU report")
	}
	devices := append(slices.Clone(gpus), switches...)
	for i, device := range devices {
		if slices.ContainsFunc(devices[:i], func(other *attestDeviceReport) bool {
			return other.identity == device.identity || other.serial == device.serial
		}) {
			return "", errors.New("one device's report stands there twice")
		}
	}
	topology := ""
	for i, gpu := range gpus {
		mode, err := gpu.mode()
		switch {
		case err != nil:
			return "", fmt.Errorf("GPU %d: %w", i, err)
		case gpu.chip != gpus[0].chip:
			return "", errors.New("the GPUs have different chips")
		case 0 < i && mode != topology:
			return "", errors.New("the GPUs run in different modes")
		}
		topology = mode
	}
	if topology == attestGpuTopologyPpcie {
		return topology, attestPpcieBoard(gpus, switches)
	}
	switch {
	case 0 < len(switches):
		return "", errors.New("NVSwitch reports beside GPUs that use none of ours")
	case topology == attestGpuTopologySingle && len(gpus) != 1 && gpus[0].chip != attestChipBlackwellRtx:
		return "", errors.New("several GPUs that each run alone, so nothing shows that they belong together")
	case topology == attestGpuTopologyMpt && gpus[0].chip != attestChipBlackwell && gpus[0].chip != attestChipBlackwellB300:
		return "", errors.New("only Blackwell encrypts the links between several GPUs")
	}
	return topology, nil
}

// Refuses gpus and switches that are not one whole board of Hopper cards (the file header's ppcie).
func attestPpcieBoard(gpus []*attestDeviceReport, switches []*attestDeviceReport) error {
	if len(gpus) != attestGpuBoardCount || len(switches) != attestGpuBoardSwitchCount || gpus[0].chip != attestChipHopper {
		return fmt.Errorf("reports of %d GPUs and %d NVSwitches, where Hopper's protected mode takes a whole board of %d and %d",
			len(gpus), len(switches), attestGpuBoardCount, attestGpuBoardSwitchCount)
	}
	present := []string{}
	var cards []string
	for i, device := range switches {
		protected, stated := device.fields[attestDeviceFieldProtectedPcie]
		named := device.fields[attestDeviceFieldCards]
		switch {
		case device.chip != attestChipSwitch:
			return fmt.Errorf("NVSwitch %d is another device", i)
		case !device.is(attestDeviceFieldLock, attestDeviceLocked):
			return fmt.Errorf("NVSwitch %d is not locked", i)
		case stated && !device.is(attestDeviceFieldProtectedPcie, attestDeviceProtectedPcieOn):
			return fmt.Errorf("NVSwitch %d signs that protected PCIe is off (%x)", i, protected)
		case len(device.fields[attestDeviceFieldLinks]) != attestDeviceLinkByteCount || len(named) < attestGpuBoardCount*attestDeviceLinkByteCount:
			return fmt.Errorf("NVSwitch %d does not say which it is or which GPUs it links", i)
		}
		present = append(present, string(device.fields[attestDeviceFieldLinks]))
		// the ports after the cards say nothing more
		links, err := attestDeviceLinks(named[:attestGpuBoardCount*attestDeviceLinkByteCount], false)
		if err != nil {
			return err
		}
		if len(links) != len(gpus) || 0 < i && !slices.Equal(links, cards) {
			return fmt.Errorf("NVSwitch %d links other GPUs than those checked", i)
		}
		cards = links
	}
	slices.Sort(present)
	for i, gpu := range gpus {
		links, err := attestDeviceLinks(gpu.fields[attestDeviceFieldLinks], true)
		if err != nil {
			return fmt.Errorf("GPU %d: %w", i, err)
		}
		if !slices.Equal(links, present) {
			return fmt.Errorf("GPU %d links other NVSwitches than those checked", i)
		}
	}
	return nil
}
