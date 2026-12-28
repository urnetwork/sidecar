//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	sevpb "github.com/google/go-sev-guest/proto/sevsnp"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// A quoter of real-shaped evidence: quote answers the report data's bytes.
type testEnclaveRecordedQuoter struct {
	provider string
	quote    func(reportData [attestReportDataByteCount]byte) ([]byte, error)
}

func (self *testEnclaveRecordedQuoter) Quote(ctx context.Context, reportData [attestReportDataByteCount]byte) (*EnclaveGuestQuote, error) {
	evidence, err := self.quote(reportData)
	return &EnclaveGuestQuote{Provider: self.provider, Evidence: evidence}, err
}

// The console of a guest that booted on launch as far as its enrollment, which no control plane answers.
func testEnclaveRecordedConsole(t *testing.T, launch *EnclaveRecordedLaunch, quoter EnclaveGuestQuoter) []byte {
	t.Helper()
	metadata := testEnclaveCloudGcpMetadata
	if launch.Cloud == EnclaveProviderAws {
		metadata = func(values map[string]string) *testEnclaveCloudMetadata {
			return testEnclaveCloudAwsMetadata(testEnclaveCloudUserData(values))
		}
	}
	world := newTestEnclaveGuestCloudWorld(t, launch.Bootstrap, metadata, launch.Cloud)
	refused := errors.New("no control plane knows this invite")
	world.guest.args.Launch = &EnclaveCloudMetadata{Cloud: launch.Cloud, Client: &http.Client{Transport: metadata(launch.Metadata)}}
	world.guest.args.Quoter, world.guest.guest.args.Quoter = quoter, quoter
	world.guest.args.Enroll = func(ctx context.Context, credential *SidecarEnrollCredential) error { return refused }
	if err := world.guest.Boot(context.Background()); !errors.Is(err, refused) {
		t.Fatalf("the recorded boot ended with %v", err)
	}
	return append([]byte("[    0.000000] Linux version synthetic\r\n"), world.console...)
}

// The answer on console with the vTPM's quote that values are, framed again, edited first where edit is set.
func testEnclaveRecordedQuoted(t *testing.T, launch *EnclaveRecordedLaunch, console []byte, values map[uint64][]byte, edit func(answer *protocol.EnclaveEvidenceAnswer)) []byte {
	t.Helper()
	framing, _ := DefaultEnclaveGuestCloudSettings().evidenceSettings(launch.Cloud)
	encoded, whole, err := ParseCloudEnclaveEvidenceConsole(console, framing)
	if err != nil || !whole {
		t.Fatalf("no answer on the console: %v", err)
	}
	if edit != nil {
		answer := &protocol.EnclaveEvidenceAnswer{}
		if err := proto.Unmarshal(encoded, answer); err != nil {
			t.Fatal(err)
		}
		edit(answer)
		if encoded, err = proto.Marshal(answer); err != nil {
			t.Fatal(err)
		}
	}
	quote := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), []byte("synthetic ak"))
	quote = protowire.AppendBytes(protowire.AppendTag(quote, 2, protowire.BytesType), []byte("synthetic intermediate"))
	for index := range uint64(16) {
		value := values[index]
		if value == nil {
			value = bytes.Repeat([]byte{byte(index)}, sha256.Size)
		}
		pcr := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), index)
		pcr = protowire.AppendBytes(protowire.AppendTag(pcr, 2, protowire.BytesType), value)
		quote = protowire.AppendBytes(protowire.AppendTag(quote, 5, protowire.BytesType), pcr)
	}
	framed, err := FrameCloudEnclaveEvidence(protowire.AppendBytes(protowire.AppendTag(encoded, 8, protowire.BytesType), quote), framing)
	if err != nil {
		t.Fatal(err)
	}
	return framed
}

func testEnclaveRecordedSnpQuoter(t *testing.T) *testEnclaveRecordedQuoter {
	world := newTestSnpWorld(t)
	return &testEnclaveRecordedQuoter{provider: enclaveGuestProviderSnp, quote: func(reportData [attestReportDataByteCount]byte) ([]byte, error) {
		report := proto.Clone(world.report).(*sevpb.Report)
		report.ReportData = reportData[:]
		return testSnpSigned(report)
	}}
}

// The guest takes a recorded launch as it takes the wizard's, writes its evidence and ends at the enrollment, and the
// registers come back from its console: on Google's SEV-SNP with the vTPM's PCRs, whose fifteenth holds the keys'
// binding alone.
func TestEnclaveRecordedBootSnp(t *testing.T) {
	root := sha256.Sum256([]byte("synthetic payload root"))
	launch, err := NewEnclaveRecordedLaunch(EnclaveProviderGcp, "2026.12.27-1", root[:])
	connect.AssertEqual(t, err, nil)
	parsed, err := ParseEnclaveRecordedLaunch(EnclaveProviderGcp, launch.Metadata)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, []any{parsed.Bootstrap, parsed.Nonce}, []any{launch.Bootstrap, launch.Nonce})
	console := testEnclaveRecordedConsole(t, launch, testEnclaveRecordedSnpQuoter(t))

	framing := DefaultEnclaveGuestCloudSettings().GcpEvidence
	encoded, _, err := ParseCloudEnclaveEvidenceConsole(console, framing)
	connect.AssertEqual(t, err, nil)
	answer := &protocol.EnclaveEvidenceAnswer{}
	connect.AssertEqual(t, proto.Unmarshal(encoded, answer), nil)
	keysSha256, err := EnclavePublicKeysSha256(answer.GetKeys())
	connect.AssertEqual(t, err, nil)
	event := sha256.Sum256(keysSha256[:])
	bound := sha256.Sum256(append(make([]byte, sha256.Size), event[:]...))
	good := map[uint64][]byte{15: bound[:]}

	boot, err := ReadEnclaveRecordedBoot(parsed, testEnclaveRecordedQuoted(t, launch, console, good, nil))
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, []any{boot.Cloud, boot.Cpu, boot.Firmware}, []any{EnclaveProviderGcp, ComputePolicyCpuSnp, strings.Repeat("55", 48)})
	connect.AssertEqual(t, []any{len(boot.Pcrs), boot.Pcrs["pcr4"], len(boot.Rtmrs)}, []any{16, strings.Repeat("04", 32), 0})
	connect.AssertEqual(t, boot.Certificates, [][]byte{[]byte("synthetic ak"), []byte("synthetic intermediate")})

	// another launch, another report data, a PCR 15 with more in it, half a console
	other, err := NewEnclaveRecordedLaunch(EnclaveProviderGcp, "2026.12.27-1", root[:])
	connect.AssertEqual(t, err, nil)
	for name, read := range map[string]func() (*EnclaveRecordedBoot, error){
		"another launch": func() (*EnclaveRecordedBoot, error) {
			return ReadEnclaveRecordedBoot(other, testEnclaveRecordedQuoted(t, launch, console, good, nil))
		},
		"other keys": func() (*EnclaveRecordedBoot, error) {
			return ReadEnclaveRecordedBoot(launch, testEnclaveRecordedQuoted(t, launch, console, good, func(answer *protocol.EnclaveEvidenceAnswer) {
				answer.Keys.IdentityPublicKey[0] ^= 1
			}))
		},
		"pcr15": func() (*EnclaveRecordedBoot, error) {
			return ReadEnclaveRecordedBoot(launch, testEnclaveRecordedQuoted(t, launch, console, map[uint64][]byte{15: keysSha256[:]}, nil))
		},
		"half": func() (*EnclaveRecordedBoot, error) {
			framed := testEnclaveRecordedQuoted(t, launch, console, good, nil)
			return ReadEnclaveRecordedBoot(launch, framed[:len(framed)/2])
		},
	} {
		if boot, err := read(); boot != nil || !errors.Is(err, ErrEnclaveRecordedBoot) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A TD's four registers, of which the last stays empty, and AWS's report, whose launch measurement is all it says.
func TestEnclaveRecordedBootTdxAndAws(t *testing.T) {
	root := sha256.Sum256([]byte("synthetic payload root"))
	world := newTestTdxWorld(t)
	quoter := &testEnclaveRecordedQuoter{provider: "tdx_guest", quote: func(reportData [attestReportDataByteCount]byte) ([]byte, error) {
		copy(world.body.reportData[:], reportData[:])
		return world.quote(4), nil
	}}
	launch, err := NewEnclaveRecordedLaunch(EnclaveProviderGcp, "2026.12.27-1", root[:])
	connect.AssertEqual(t, err, nil)
	console := testEnclaveRecordedConsole(t, launch, quoter)
	_, err = ReadEnclaveRecordedBoot(launch, console)
	connect.AssertEqual(t, err != nil && strings.Contains(err.Error(), "RTMR3"), true)

	clear(world.body.rtmrs[3][:])
	console = testEnclaveRecordedConsole(t, launch, quoter)
	boot, err := ReadEnclaveRecordedBoot(launch, console)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, []any{boot.Cpu, boot.Firmware, len(boot.Pcrs)}, []any{ComputePolicyCpuTdx, hex.EncodeToString(world.body.mrTd[:]), 0})
	connect.AssertEqual(t, boot.Rtmrs, []string{strings.Repeat("21", 48), strings.Repeat("22", 48), strings.Repeat("23", 48), strings.Repeat("00", 48)})

	launch, err = NewEnclaveRecordedLaunch(EnclaveProviderAws, "2026.12.27-1", root[:])
	connect.AssertEqual(t, err, nil)
	boot, err = ReadEnclaveRecordedBoot(launch, testEnclaveRecordedConsole(t, launch, testEnclaveRecordedSnpQuoter(t)))
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, []any{boot.Cloud, boot.Cpu, boot.Firmware, len(boot.Pcrs)}, []any{EnclaveProviderAws, ComputePolicyCpuSnp, strings.Repeat("55", 48), 0})
}

// A launch is for a known cloud and a whole payload root, never the same twice, and read back only as itself.
func TestEnclaveRecordedLaunchForm(t *testing.T) {
	root := sha256.Sum256([]byte("synthetic payload root"))
	for _, refused := range []func() (*EnclaveRecordedLaunch, error){
		func() (*EnclaveRecordedLaunch, error) { return NewEnclaveRecordedLaunch("azure", "1", root[:]) },
		func() (*EnclaveRecordedLaunch, error) {
			return NewEnclaveRecordedLaunch(EnclaveProviderGcp, "", root[:])
		},
		func() (*EnclaveRecordedLaunch, error) {
			return NewEnclaveRecordedLaunch(EnclaveProviderGcp, "1", root[:31])
		},
	} {
		if launch, err := refused(); launch != nil || err == nil {
			t.Errorf("a launch out of its form was made")
		}
	}
	launches := []string{}
	for range 2 {
		launch, err := NewEnclaveRecordedLaunch(EnclaveProviderGcp, "1", root[:])
		connect.AssertEqual(t, err, nil)
		credential, err := parseEnclaveCloudInvite(launch.Metadata[EnclaveCloudMetadataInvite])
		connect.AssertEqual(t, err, nil)
		credential.Erase()
		_, err = ParseEnclaveRecordedLaunch(EnclaveProviderAws, launch.Metadata)
		connect.AssertEqual(t, errors.Is(err, ErrEnclaveRecordedBoot), true)
		launches = append(launches, fmt.Sprint(launch.Metadata))
	}
	connect.AssertEqual(t, len(slices.Compact(launches)), 2)
}
