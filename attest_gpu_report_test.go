//go:build !ios_extension && !sidecar_http && !js

// What the device reads from the reports of a machine's cards and NVSwitches (attest_gpu_report.go), on made-up devices:
// each signs its report with a key of its own under a chain of its own, in NVIDIA's layout. Real reports were read with
// the same code by hand (chutesai/chutes-attest's recordings of 2026-12-18); they are not in this repository, since their
// serial numbers are those of someone's cards.

package sidecar

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

// One made-up card or NVSwitch: a test edits what it signs before item().
type testDevice struct {
	t      *testing.T
	chip   string
	serial string
	key    *ecdsa.PrivateKey
	// its certificates in PEM, leaf first
	chain []byte
	// whether NVIDIA's header stands before the fields
	headed bool
	fields []*testDeviceField
}

type testDeviceField struct {
	number uint16
	value  []byte
}

func newTestDevice(t *testing.T, chip string, serial string) *testDevice {
	t.Helper()
	device := &testDevice{t: t, chip: chip, serial: serial}
	number, ok := new(big.Int).SetString(serial, 10)
	if !ok {
		t.Fatalf("the serial %q", serial)
	}
	names := []string{chip + " A01 GSP FMC LF", chip + " A01 GSP BROM", "not NVIDIA's " + chip + " root"}
	keys := []*ecdsa.PrivateKey{}
	for range names {
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	templates := []*x509.Certificate{}
	for i, name := range names {
		templates = append(templates, &x509.Certificate{
			SerialNumber: new(big.Int).Add(number, big.NewInt(int64(i)<<40)),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    testAttestNow.Add(-24 * time.Hour), NotAfter: testAttestNow.Add(365 * 24 * time.Hour),
			IsCA: 0 < i, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		})
	}
	for i := range names {
		issuer := min(i+1, len(names)-1)
		der, err := x509.CreateCertificate(rand.Reader, templates[i], templates[issuer], keys[i].Public(), keys[issuer])
		if err != nil {
			t.Fatal(err)
		}
		device.chain = append(device.chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	device.key = keys[0]
	return device
}

// Signs number as value, or not at all where value is nil.
func (self *testDevice) sign(number uint16, value []byte) {
	self.fields = slices.DeleteFunc(self.fields, func(field *testDeviceField) bool { return field.number == number })
	if value != nil {
		self.fields = append(self.fields, &testDeviceField{number: number, value: value})
	}
}

// Signs the mode, as a card of that mode does.
func (self *testDevice) signMode(mode byte) {
	self.sign(attestDeviceFieldVersion, []byte{1})
	self.sign(attestDeviceFieldMode, []byte{mode, 0, 0, 0})
	self.sign(attestDeviceFieldProtectedPcie, nil)
	if mode == attestDeviceModePpcie {
		self.sign(attestDeviceFieldProtectedPcie, []byte{attestDeviceProtectedPcieOn})
	}
}

// The same device under the same key, whose edits leave the first as it is.
func (self *testDevice) clone() *testDevice {
	device := *self
	device.fields = slices.Clone(self.fields)
	return &device
}

// The device's report over nonce.
func (self *testDevice) report(nonce []byte) []byte {
	self.t.Helper()
	opaque := []byte{}
	if self.headed {
		opaque = append([]byte("NVDAOD"), 0, 0, 2, 0, 0, 0)
	}
	// a field that the device does not read stands before the others
	for _, field := range append([]*testDeviceField{{number: 3, value: []byte("a field of no use here")}}, self.fields...) {
		opaque = binary.LittleEndian.AppendUint16(opaque, field.number)
		if self.headed {
			opaque = append(opaque, 1, 0)
		}
		opaque = append(binary.LittleEndian.AppendUint16(opaque, uint16(len(field.value))), field.value...)
	}
	record := []byte("a record of measurements, which NVIDIA's service judges")
	report := append([]byte{0x11, 0xe0, 0x01, 0xff}, nonce...)
	report = append(report, 0)
	report = append(report, 0x11, 0x60, 0, 0, 1, byte(len(record)), 0, 0)
	report = append(report, record...)
	report = append(report, bytes.Repeat([]byte{0x5a}, attestDeviceNonceByteCount)...)
	report = append(binary.LittleEndian.AppendUint16(report, uint16(len(opaque))), opaque...)
	digest := sha512.Sum384(report)
	r, s, err := ecdsa.Sign(rand.Reader, self.key, digest[:])
	if err != nil {
		self.t.Fatal(err)
	}
	signature := make([]byte, attestDeviceSignatureByteCount)
	r.FillBytes(signature[:attestDeviceCoordinateByteCount])
	s.FillBytes(signature[attestDeviceCoordinateByteCount:])
	return append(report, signature...)
}

// The device's evidence over nonce, as a machine gives it.
func (self *testDevice) item(nonce []byte) *AttestGpuEvidenceItem {
	self.t.Helper()
	return &AttestGpuEvidenceItem{Evidence: base64.StdEncoding.EncodeToString(self.report(nonce)), Certificate: base64.StdEncoding.EncodeToString(self.chain)}
}

// Every device's evidence over nonce.
func testDeviceItems(devices []*testDevice, nonce []byte) []*AttestGpuEvidenceItem {
	items := []*AttestGpuEvidenceItem{}
	for _, device := range devices {
		items = append(items, device.item(nonce))
	}
	return items
}

// The machines that the tests' hosts have: count cards of chip, one that runs alone, or several whose links are
// encrypted.
func newTestCards(t *testing.T, chip string, count int) []*testDevice {
	t.Helper()
	cards := []*testDevice{}
	for i := range count {
		card := newTestDevice(t, chip, fmt.Sprintf("165003500%04d", i))
		card.signMode(attestDeviceModeSingle)
		if count != 1 {
			card.signMode(attestDeviceModeMpt)
		}
		cards = append(cards, card)
	}
	return cards
}

// A whole board of Hopper cards and its NVSwitches, each naming the others by ids made from board.
func newTestBoard(t *testing.T, board byte) ([]*testDevice, []*testDevice) {
	t.Helper()
	id := func(kind byte, index int) []byte { return []byte{0x48, board, kind, 0, 0, 0, 0, byte(index + 1)} }
	cards, switches := []*testDevice{}, []*testDevice{}
	links, named := []byte{}, []byte{}
	for i := range attestGpuBoardSwitchCount {
		device := newTestDevice(t, attestChipSwitch, fmt.Sprintf("26%03d3500%04d", board, i))
		device.sign(attestDeviceFieldLinks, id('s', i))
		device.sign(attestDeviceFieldLock, []byte{attestDeviceLocked})
		switches = append(switches, device)
		// a card has several links to each switch and writes its id backwards; one link of it is off
		backwards := id('s', i)
		slices.Reverse(backwards)
		links = append(append(links, backwards...), backwards...)
	}
	links = append(links, make([]byte, attestDeviceLinkByteCount)...)
	for i := range attestGpuBoardCount {
		card := newTestDevice(t, attestChipHopper, fmt.Sprintf("16%03d3500%04d", board, i))
		card.signMode(attestDeviceModePpcie)
		card.sign(attestDeviceFieldLinks, links)
		cards = append(cards, card)
		named = append(named, id('g', i)...)
	}
	for _, device := range switches {
		device.sign(attestDeviceFieldCards, append(slices.Clone(named), []byte("the ports they are at")...))
	}
	return cards, switches
}

// The topology that the machine's evidence over nonce shows, as the front door reads it.
func testDevicesTopology(cards []*testDevice, switches []*testDevice, nonce []byte) (string, error) {
	gpus, err := attestReadDevices("GPU", testDeviceItems(cards, nonce), nonce)
	if err != nil {
		return "", err
	}
	others, err := attestReadDevices("NVSwitch", testDeviceItems(switches, nonce), nonce)
	if err != nil {
		return "", err
	}
	return attestGpuTopology(gpus, others)
}

var testDeviceNonce = bytes.Repeat([]byte{0x3c}, attestDeviceNonceByteCount)

// Each machine shows its topology by what its devices signed, in both of NVIDIA's layouts.
func TestAttestGpuTopologyFromReports(t *testing.T) {
	board, switches := newTestBoard(t, 1)
	headed := newTestCards(t, attestChipBlackwellB300, 8)
	for _, card := range headed {
		card.headed = true
		card.sign(attestDeviceFieldVersion, nil)
	}
	for _, test := range []struct {
		name     string
		cards    []*testDevice
		switches []*testDevice
		want     string
	}{
		{name: "one Hopper card", cards: newTestCards(t, attestChipHopper, 1), want: attestGpuTopologySingle},
		{name: "one Blackwell card", cards: newTestCards(t, attestChipBlackwell, 1), want: attestGpuTopologySingle},
		{name: "two of a Blackwell board's cards", cards: newTestCards(t, attestChipBlackwell, 2), want: attestGpuTopologyMpt},
		{name: "a Blackwell board under NVIDIA's header", cards: headed, want: attestGpuTopologyMpt},
		{name: "a Hopper board", cards: board, switches: switches, want: attestGpuTopologyPpcie},
	} {
		if got, err := testDevicesTopology(test.cards, test.switches, testDeviceNonce); err != nil || got != test.want {
			t.Errorf("%s: %q, %v, want %q", test.name, got, err, test.want)
		}
	}
	card := board[0]
	device, err := attestReadDevice(card.item(testDeviceNonce), testDeviceNonce)
	if err != nil || device.serial != card.serial || device.chip != attestChipHopper || device.headed {
		t.Errorf("a card is read as %+v, %v", device, err)
	}
}

// A machine that does not show one whole topology is refused, and each refusal says why.
func TestAttestGpuTopologyRefused(t *testing.T) {
	board, switches := newTestBoard(t, 1)
	otherBoard, otherSwitches := newTestBoard(t, 2)
	blackwell := newTestCards(t, attestChipBlackwell, 8)
	// devices with the one at index replaced by its copy, edited
	edited := func(devices []*testDevice, index int, edit func(device *testDevice)) []*testDevice {
		devices = slices.Clone(devices)
		devices[index] = devices[index].clone()
		edit(devices[index])
		return devices
	}
	with := func(devices []*testDevice, index int, device *testDevice) []*testDevice {
		devices = slices.Clone(devices)
		devices[index] = device
		return devices
	}
	alone := newTestCards(t, attestChipHopper, 8)
	for _, card := range alone {
		card.signMode(attestDeviceModeSingle)
	}
	for _, test := range []struct {
		name     string
		cards    []*testDevice
		switches []*testDevice
		says     string
	}{
		{name: "no card", says: "no GPU report"},
		{name: "a card missing", cards: board[:7], switches: switches, says: "reports of 7 GPUs and 4 NVSwitches"},
		{name: "a card twice", cards: with(board, 7, board[0]), switches: switches, says: "twice"},
		{name: "a card twice under NVIDIA's encryption", cards: with(blackwell, 7, blackwell[0]), says: "twice"},
		{name: "a card from another machine", cards: with(board, 7, otherBoard[7]), switches: switches, says: "GPU 7 links other NVSwitches"},
		{name: "a switch missing", cards: board, switches: switches[:3], says: "reports of 8 GPUs and 3 NVSwitches"},
		{name: "no switch", cards: board, says: "reports of 8 GPUs and 0 NVSwitches"},
		{name: "a switch twice", cards: board, switches: with(switches, 3, switches[0]), says: "twice"},
		{name: "a switch from another machine", cards: board, switches: with(switches, 3, otherSwitches[3]), says: "NVSwitch 3 links other GPUs"},
		{name: "a card in a switch's place", cards: board, switches: with(switches, 3, otherBoard[0]), says: "NVSwitch 3 is another device"},
		{name: "a switch that another card can join", cards: board, switches: edited(switches, 2, func(device *testDevice) {
			device.sign(attestDeviceFieldLock, []byte{0})
		}), says: "NVSwitch 2 is not locked"},
		{name: "a switch that signs no lock", cards: board, switches: edited(switches, 2, func(device *testDevice) {
			device.sign(attestDeviceFieldLock, nil)
		}), says: "NVSwitch 2 is not locked"},
		{name: "a switch out of protected mode", cards: board, switches: edited(switches, 2, func(device *testDevice) {
			device.sign(attestDeviceFieldProtectedPcie, []byte{0x55})
		}), says: "protected PCIe is off"},
		{name: "a switch that names a ninth card in another's place", cards: board, switches: edited(switches, 0, func(device *testDevice) {
			named := slices.Clone(device.fields[len(device.fields)-1].value)
			named[7] = 99
			device.sign(attestDeviceFieldCards, named)
		}), says: "links other GPUs"},
		{name: "a switch that names seven cards", cards: board, switches: edited(switches, 0, func(device *testDevice) {
			named := slices.Clone(device.fields[len(device.fields)-1].value)
			copy(named, make([]byte, attestDeviceLinkByteCount))
			device.sign(attestDeviceFieldCards, named)
		}), says: "links other GPUs"},
		{name: "mixed chips", cards: with(blackwell, 7, newTestCards(t, attestChipBlackwellB300, 8)[7]), says: "different chips"},
		{name: "mixed modes", cards: edited(blackwell, 7, func(device *testDevice) { device.signMode(attestDeviceModeSingle) }), says: "different modes"},
		{name: "one Blackwell card in Hopper's mode", cards: edited(blackwell[:1], 0, func(device *testDevice) { device.signMode(attestDeviceModePpcie) }), says: "whole board"},
		{name: "Hopper cards that say their links are encrypted", cards: newTestCards(t, attestChipHopper, 2), says: "only Blackwell"},
		{name: "eight cards that each run alone", cards: alone, says: "several GPUs that each run alone"},
		{name: "a Blackwell board with switches", cards: blackwell, switches: switches, says: "NVSwitch reports beside GPUs"},
		{name: "no mode signed", cards: edited(blackwell, 0, func(device *testDevice) { device.sign(attestDeviceFieldMode, nil) }), says: "signs no mode"},
		{name: "no version signed", cards: edited(blackwell, 0, func(device *testDevice) { device.sign(attestDeviceFieldVersion, nil) }), says: "signs no mode"},
		{name: "version zero", cards: edited(blackwell, 0, func(device *testDevice) { device.sign(attestDeviceFieldVersion, []byte{0}) }), says: "signs no mode"},
		{name: "an unknown mode", cards: edited(blackwell, 0, func(device *testDevice) { device.signMode(3) }), says: "signs no mode"},
		{name: "protected PCIe without its mode", cards: edited(board, 0, func(device *testDevice) {
			device.sign(attestDeviceFieldMode, []byte{attestDeviceModeMpt})
		}), switches: switches, says: "signs no mode"},
		{name: "the mode without protected PCIe", cards: edited(board, 0, func(device *testDevice) {
			device.sign(attestDeviceFieldProtectedPcie, []byte{0x55})
		}), switches: switches, says: "signs no mode"},
		{name: "a mode twice", cards: edited(blackwell, 0, func(device *testDevice) {
			device.fields = append(device.fields, &testDeviceField{number: attestDeviceFieldMode, value: []byte{attestDeviceModeMpt}})
		}), says: "twice"},
		{name: "links cut off", cards: edited(board, 0, func(device *testDevice) { device.sign(attestDeviceFieldLinks, []byte{1, 2, 3}) }), switches: switches, says: "cut off"},
	} {
		topology, err := testDevicesTopology(test.cards, test.switches, testDeviceNonce)
		if err == nil || !strings.Contains(err.Error(), test.says) {
			t.Errorf("%s: %q, %v, want a refusal that says %q", test.name, topology, err, test.says)
		}
	}
}

// A report that is not wholly the device's own over this nonce is refused, and no cut of one makes the reader stumble.
func TestAttestDeviceReportRefused(t *testing.T) {
	card, other := newTestCards(t, attestChipBlackwell, 1)[0], newTestDevice(t, attestChipBlackwell, "7")
	report := card.report(testDeviceNonce)
	encode := base64.StdEncoding.EncodeToString
	item := func(report []byte, chain []byte) *AttestGpuEvidenceItem {
		return &AttestGpuEvidenceItem{Evidence: encode(report), Certificate: encode(chain)}
	}
	if _, err := attestReadDevice(item(report, card.chain), testDeviceNonce); err != nil {
		t.Fatal(err)
	}
	leaf := card.chain[:bytes.Index(card.chain, []byte("-----END CERTIFICATE-----"))+len("-----END CERTIFICATE-----\n")]
	changed := bytes.Clone(report)
	changed[60] ^= 1
	version := card.clone()
	version.headed = true
	unread := bytes.Replace(version.report(testDeviceNonce), []byte("NVDAOD\x00\x00\x02"), []byte("NVDAOD\x00\x00\x03"), 1)
	for name, evidence := range map[string]*AttestGpuEvidenceItem{
		"nothing":                     nil,
		"another nonce":               card.item(bytes.Repeat([]byte{0x3d}, attestDeviceNonceByteCount)),
		"a changed measurement":       item(changed, card.chain),
		"another device's chain":      item(report, other.chain),
		"a leaf alone":                item(report, leaf),
		"no certificate":              item(report, nil),
		"text before the certificate": item(report, append([]byte("a note\n"), card.chain...)),
		"text after the certificates": item(report, append(bytes.Clone(card.chain), []byte("a note")...)),
		"a byte more":                 item(append(bytes.Clone(report), 0), card.chain),
		"a report not in base64":      {Evidence: "not base64", Certificate: encode(card.chain)},
		"a chain not in base64":       {Evidence: encode(report), Certificate: "not base64"},
		"a header of another version": item(unread, card.chain),
	} {
		if device, err := attestReadDevice(evidence, testDeviceNonce); err == nil {
			t.Errorf("%s was read as %+v", name, device)
		}
	}
	for length := range len(report) {
		if _, err := attestReadDevice(item(report[:length], card.chain), testDeviceNonce); err == nil {
			t.Fatalf("a report cut to %d bytes was read", length)
		}
	}
	if _, err := attestReadDevice(card.item(testDeviceNonce[:16]), testDeviceNonce[:16]); err == nil {
		t.Error("a nonce of half its size was taken")
	}
	// the opaque data's reader alone, on every cut, since a cut report ends at its signature
	for _, headed := range []bool{false, true} {
		opaque := []byte{}
		if headed {
			opaque = []byte("NVDAOD\x00\x00\x02\x00\x00\x00")
		}
		whole := append(bytes.Clone(opaque), 36, 0)
		if headed {
			whole = append(whole, 1, 0)
		}
		whole = append(whole, 4, 0, 1, 0, 0, 0)
		fields, seen, err := attestDeviceOpaque(whole)
		if err != nil || seen != headed || !bytes.Equal(fields[attestDeviceFieldMode], []byte{1, 0, 0, 0}) {
			t.Fatalf("headed %t: %v, %v", headed, fields, err)
		}
		for length := len(opaque) + 1; length < len(whole); length += 1 {
			if _, _, err := attestDeviceOpaque(whole[:length]); err == nil {
				t.Errorf("headed %t: opaque data cut to %d bytes was read", headed, length)
			}
		}
	}
}

// The verifier's word counts only for the devices that were read, each at its place.
func TestAttestDevicesJudged(t *testing.T) {
	devices, err := attestReadDevices("GPU", testDeviceItems(newTestCards(t, attestChipBlackwell, 2), testDeviceNonce), testDeviceNonce)
	if err != nil {
		t.Fatal(err)
	}
	judged := func() []*AttestGpuClaims {
		return []*AttestGpuClaims{{Index: 0, Serial: devices[0].serial, chip: devices[0].chip}, {Index: 1, Serial: devices[1].serial, chip: devices[1].chip}}
	}
	if err := attestDevicesJudged("GPU", devices, judged()); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(claims []*AttestGpuClaims) []*AttestGpuClaims{
		"one too few":     func(claims []*AttestGpuClaims) []*AttestGpuClaims { return claims[:1] },
		"one too many":    func(claims []*AttestGpuClaims) []*AttestGpuClaims { return append(claims, claims[1]) },
		"none for one":    func(claims []*AttestGpuClaims) []*AttestGpuClaims { claims[1] = nil; return claims },
		"another serial":  func(claims []*AttestGpuClaims) []*AttestGpuClaims { claims[1].Serial = "9"; return claims },
		"another chip":    func(claims []*AttestGpuClaims) []*AttestGpuClaims { claims[1].chip = attestChipHopper; return claims },
		"another's place": func(claims []*AttestGpuClaims) []*AttestGpuClaims { slices.Reverse(claims); return claims },
	} {
		if err := attestDevicesJudged("GPU", devices, edit(judged())); err == nil {
			t.Errorf("%s stood for the devices read", name)
		}
	}
}
