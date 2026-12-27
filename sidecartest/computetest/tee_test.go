//go:build !js

package computetest

// CTEST-M14-01's tests (DESIGN-COMPUTE §18's Attestation row, §5.3, §5.7): the fake's TDX quotes and SEV-SNP reports pass
// ATTEST's own front door under a policy pinning the fake's roots, each through the collateral client's checks of the
// fake's collateral; every negative vector is refused at the check it names, beside the same evidence without it; and
// an SVSM vTPM's quote, its report and its credential verify with go-tpm's own structures.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sevabi "github.com/google/go-sev-guest/abi"
	tdxabi "github.com/google/go-tdx-guest/abi"
	tdxpb "github.com/google/go-tdx-guest/proto/tdx"
	"github.com/google/go-tpm/tpm2"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The provider a test policy lists for the fake's evidence.
const testTeeProvider = "testtee"

// The fake, a policy pinning its roots with one provider of one TDX and one SEV-SNP profile, and one enclave's inputs as
// a device holds them: its nonce, B's hash and the five keys its evidence binds.
type testTeeWorld struct {
	t               *testing.T
	clock           *sidecartest.FakeClock
	tee             *FakeTeeEvidence
	policies        *FakeComputePolicy
	policy          *sidecar.ComputePolicy
	provider        *sidecar.ComputePolicyProvider
	tdxImage        *FakeTdxMeasurements
	snpImage        [sevabi.MeasurementSize]byte
	nonce           []byte
	bootstrapSha256 [sha256.Size]byte
	keys            *sidecar.AttestEnclaveKeys
}

func newTestTeeWorld(t *testing.T) *testTeeWorld {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	tee, err := NewFakeTeeEvidence(&FakeTeeEvidenceArgs{Seed: "tee test", Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tee.Close)
	policies, err := NewFakeComputePolicy(&FakeComputePolicyArgs{Seed: "tee test", Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	world := &testTeeWorld{
		t:               t,
		clock:           clock,
		tee:             tee,
		policies:        policies,
		policy:          policies.NewPolicy(1),
		tdxImage:        tee.TdxImage("enclave"),
		snpImage:        tee.SnpImage("enclave"),
		nonce:           fakeBytes("tee test", "nonce", 32),
		bootstrapSha256: sha256.Sum256([]byte("a test enclave's bootstrap bundle")),
		keys:            testTeeKeys("enclave"),
	}
	tee.ApplyPolicy(world.policy)
	world.provider = &sidecar.ComputePolicyProvider{
		Id:      testTeeProvider,
		Cpus:    []string{sidecar.ComputePolicyCpuTdx, sidecar.ComputePolicyCpuSnp},
		Schemes: []string{sidecar.ComputePolicySchemeEnclave, sidecar.ComputePolicySchemeEnclaveSession, sidecar.ComputePolicySchemeEnclaveSshSetup},
		Label:   sidecar.ComputeLabelAp,
		Profiles: []*sidecar.ComputePolicyProfile{
			tee.TdxProfile("testtee-tdx-1", world.tdxImage, false),
			tee.SnpProfile("testtee-snp-1", world.snpImage),
		},
	}
	world.policy.Providers = append(world.policy.Providers, world.provider)
	return world
}

// Five enclave keys from label's stream, each at its size.
func testTeeKeys(label string) *sidecar.AttestEnclaveKeys {
	return &sidecar.AttestEnclaveKeys{
		Provisioning: fakeBytes("tee test", label+" provisioning", 1216),
		SshHost:      fakeBytes("tee test", label+" ssh host", 32),
		Identity:     fakeBytes("tee test", label+" identity", 32),
		Client:       fakeBytes("tee test", label+" client", 32),
		Reader:       fakeBytes("tee test", label+" reader", 1216),
	}
}

// ur-enclave-v1's report data for nonce and the world's B and keys, as an incarnation's init writes it.
func (self *testTeeWorld) reportData(nonce []byte) [64]byte {
	self.t.Helper()
	keysSha256, err := sidecar.AttestEnclaveKeysSha256(self.keys)
	if err != nil {
		self.t.Fatal(err)
	}
	reportData, err := sidecar.AttestReportDataEnclave(nonce, self.bootstrapSha256[:], keysSha256[:], nil)
	if err != nil {
		self.t.Fatal(err)
	}
	return reportData
}

// What the world's device expects, with launch data where asked.
func (self *testTeeWorld) expected(launchData bool) *sidecar.AttestExpected {
	return &sidecar.AttestExpected{
		Nonce:           self.nonce,
		BootstrapSha256: self.bootstrapSha256[:],
		LaunchData:      launchData,
		EnclaveKeys:     self.keys,
	}
}

// Verifies evidence of cpu through ATTEST's front door over a new collateral client, so nothing one verification kept
// passes another.
func (self *testTeeWorld) verify(cpu string, quote []byte, table []byte, expected *sidecar.AttestExpected) (*sidecar.AttestPass, error) {
	self.t.Helper()
	verifier, err := self.tee.Verifier(func() (*sidecar.ComputePolicy, error) { return self.policy, nil }, nil)
	if err != nil {
		self.t.Fatal(err)
	}
	return verifier.Verify(context.Background(), &sidecar.AttestEvidence{
		Provider:         testTeeProvider,
		Cpu:              cpu,
		Quote:            quote,
		CertificateTable: table,
		InstanceId:       "vm-1",
	}, sidecar.AttestSchemeEnclave, expected)
}

// A quote over args, which must be made.
func (self *testTeeWorld) tdxQuote(args *FakeTdxQuoteArgs) []byte {
	self.t.Helper()
	quote, err := self.tee.TdxQuote(args)
	if err != nil {
		self.t.Fatal(err)
	}
	return quote
}

// A report over args, which must be made.
func (self *testTeeWorld) snpReport(args *FakeSnpReportArgs) *FakeSnpReport {
	self.t.Helper()
	report, err := self.tee.SnpReport(args)
	if err != nil {
		self.t.Fatal(err)
	}
	return report
}

// Fails unless err refuses at check alone, and, for a collateral refusal, at the client's collateralCheck.
func requireTeeRefusal(t *testing.T, err error, check string, collateralCheck string) {
	t.Helper()
	if !errors.Is(err, sidecar.ErrAttestTeeUnverified) {
		t.Fatalf("err %v, want a refusal", err)
	}
	if checks := sidecar.AttestChecksOf(err); !slices.Equal(checks, []string{check}) {
		t.Fatalf("checks %v (%v), want %s", checks, err, check)
	}
	if got := sidecar.AttestCollateralCheckOf(err); got != collateralCheck {
		t.Fatalf("the collateral client's check %q (%v), want %q", got, err, collateralCheck)
	}
}

// A TD quote of version 4 and one of version 5 pass ATTEST's front door under a policy pinning the fake's root, with
// launch data bound in MRCONFIGID, the PPID the platform's, and Intel's four items asked of the fake's cache alone; a
// platform of another name is another machine, and two fakes of one seed make one root and platform.
func TestFakeTdxQuoteVerifiesUnderTheTestRoot(t *testing.T) {
	world := newTestTeeWorld(t)
	for _, version := range []uint32{4, 5} {
		args := &FakeTdxQuoteArgs{
			Platform:     "machine-a",
			Version:      version,
			Measurements: world.tdxImage,
			ReportData:   world.reportData(world.nonce),
		}
		copy(args.MrConfigId[:], world.bootstrapSha256[:])
		pass, err := world.verify(sidecar.ComputePolicyCpuTdx, world.tdxQuote(args), nil, world.expected(true))
		if err != nil {
			t.Fatalf("version %d: %v", version, err)
		}
		ppid, err := world.tee.TdxPpid("machine-a")
		if err != nil {
			t.Fatal(err)
		}
		if pass.Tdx == nil || pass.Tdx.QuoteVersion != version || pass.Tdx.Ppid != ppid || pass.ChipId != ppid ||
			pass.Tdx.TcbStatus != sidecar.ComputePolicyTdxUpToDate || pass.Tdx.TcbEvaluationDataNumber != world.tee.Settings().TcbEvaluationDataNumber ||
			pass.Tdx.Profile.Id != "testtee-tdx-1" || pass.Result.GetCpu() != sidecar.ComputePolicyCpuTdx {
			t.Fatalf("version %d: the pass %+v", version, pass.Tdx)
		}
	}
	// every item came from the fake's cache, at the paths a device asks
	asked := map[string]bool{}
	for _, request := range world.tee.Requests() {
		if request.Host != world.tee.Settings().CollateralHost {
			t.Fatalf("asked %s%s", request.Host, request.Path)
		}
		asked[request.Path] = true
	}
	for _, item := range []string{"tdx-tcb-info", "tdx-qe-identity", "pck-crl", "root-ca-crl"} {
		if !asked["/v1/collateral/intel/"+item] {
			t.Errorf("%s was never asked of the cache", item)
		}
	}

	other, err := world.tee.TdxPpid("machine-b")
	if err != nil {
		t.Fatal(err)
	}
	same, err := world.tee.TdxPpid("machine-a")
	if err != nil {
		t.Fatal(err)
	}
	if other == same {
		t.Fatal("two platforms of one PPID")
	}
	twin, err := NewFakeTeeEvidence(&FakeTeeEvidenceArgs{Seed: "tee test", Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	defer twin.Close()
	twinPpid, err := twin.TdxPpid("machine-a")
	if err != nil {
		t.Fatal(err)
	}
	if twinPpid != same || twin.TdxImage("enclave").Mrtd != world.tdxImage.Mrtd || twin.SnpImage("enclave") != world.snpImage ||
		!twin.Roots().IntelSgx.PublicKey.(*ecdsa.PublicKey).Equal(world.tee.Roots().IntelSgx.PublicKey) {
		t.Fatal("two fakes of one seed differ")
	}
}

// RTMR3 extended with SHA-256(B) as an event's data after the image's own replays under EPC-1's third form, and a
// register extended with another B, or not at all, does not.
func TestFakeTdxRtmr3ReplaysTheBootstrap(t *testing.T) {
	world := newTestTeeWorld(t)
	world.provider.Profiles = []*sidecar.ComputePolicyProfile{world.tee.TdxProfile("testtee-tdx-replayed", world.tdxImage, true)}
	expected := world.expected(false)
	expected.ReplayedBootstrap = true
	verify := func(edit func(measurements *FakeTdxMeasurements)) error {
		t.Helper()
		measurements := world.tdxImage.Clone()
		edit(measurements)
		quote := world.tdxQuote(&FakeTdxQuoteArgs{Measurements: measurements, ReportData: world.reportData(world.nonce)})
		_, err := world.verify(sidecar.ComputePolicyCpuTdx, quote, nil, expected)
		return err
	}
	if err := verify(func(measurements *FakeTdxMeasurements) {
		measurements.ExtendRtmr3Event(world.bootstrapSha256[:])
	}); err != nil {
		t.Fatal(err)
	}
	requireTeeRefusal(t, verify(func(measurements *FakeTdxMeasurements) {}), sidecar.AttestTeeCheckReplay, "")
	requireTeeRefusal(t, verify(func(measurements *FakeTdxMeasurements) {
		other := sha256.Sum256([]byte("another bootstrap bundle"))
		measurements.ExtendRtmr3Event(other[:])
	}), sidecar.AttestTeeCheckReplay, "")
}

// A Genoa report passes with either signer and each accepted report version.
// Even the same binding and a trusted chain leave anonymous Milan refused.
func TestFakeSevReportVerifiesUnderTheTestRoot(t *testing.T) {
	world := newTestTeeWorld(t)
	for _, c := range []struct {
		family string
		signer string
	}{
		{family: sidecar.ComputePolicyAmdMilan, signer: sidecar.AttestSnpSignerVcek},
		{family: sidecar.ComputePolicyAmdMilan, signer: sidecar.AttestSnpSignerVlek},
		{family: sidecar.ComputePolicyAmdGenoa, signer: sidecar.AttestSnpSignerVcek},
		{family: sidecar.ComputePolicyAmdGenoa, signer: sidecar.AttestSnpSignerVlek},
	} {
		chip := "chip-" + c.family
		for _, version := range []uint32{3, 4, 5} {
			report := world.snpReport(&FakeSnpReportArgs{
				Chip:        chip,
				Family:      c.family,
				Version:     version,
				Signer:      c.signer,
				Measurement: &world.snpImage,
				HostData:    world.bootstrapSha256,
				ReportData:  world.reportData(world.nonce),
			})
			pass, err := world.verify(sidecar.ComputePolicyCpuSnp, report.Report, report.CertificateTable, world.expected(true))
			if c.family == sidecar.ComputePolicyAmdMilan {
				// Even an authentic table and a good floor cannot substitute for custody on Milan.
				requireTeeRefusal(t, err, sidecar.AttestTeeCheckPolicy, "")
				continue
			}
			if err != nil {
				t.Fatalf("%s %s version %d: %v", c.family, c.signer, version, err)
			}
			chipId, err := world.tee.SnpChipId(chip, "")
			if err != nil {
				t.Fatal(err)
			}
			claims := pass.Snp
			if claims == nil || claims.Family != c.family || claims.Signer != c.signer || claims.ReportVersion != version ||
				pass.ChipId != chipId || claims.Tcb != world.tee.Settings().SnpTcbs[c.family] || claims.HostData != world.bootstrapSha256 ||
				claims.Measurement != world.snpImage || claims.Vmpl != 0 {
				t.Fatalf("%s %s version %d: the pass %+v", c.family, c.signer, version, claims)
			}
		}
	}

	// another VMPL than 0 is refused, and so is a VLEK-signed report without its table
	report := world.snpReport(&FakeSnpReportArgs{Measurement: &world.snpImage, ReportData: world.reportData(world.nonce), Vmpl: 2})
	_, err := world.verify(sidecar.ComputePolicyCpuSnp, report.Report, report.CertificateTable, world.expected(false))
	requireTeeRefusal(t, err, sidecar.AttestTeeCheckVmpl, "")
	report = world.snpReport(&FakeSnpReportArgs{Measurement: &world.snpImage, ReportData: world.reportData(world.nonce), Signer: sidecar.AttestSnpSignerVlek})
	_, err = world.verify(sidecar.ComputePolicyCpuSnp, report.Report, nil, world.expected(false))
	requireTeeRefusal(t, err, sidecar.AttestTeeCheckFormat, "")

	world.provider.Profiles[1].SingleSocket = true
	report = world.snpReport(&FakeSnpReportArgs{Measurement: &world.snpImage, ReportData: world.reportData(world.nonce)})
	_, err = world.verify(sidecar.ComputePolicyCpuSnp, report.Report, nil, world.expected(false))
	requireTeeRefusal(t, err, sidecar.AttestTeeCheckGuestPolicy, "")
	report = world.snpReport(&FakeSnpReportArgs{Measurement: &world.snpImage, ReportData: world.reportData(world.nonce), SingleSocket: true})
	if _, err := world.verify(sidecar.ComputePolicyCpuSnp, report.Report, nil, world.expected(false)); err != nil {
		t.Fatal(err)
	}
}

// Every negative vector, on a TDX platform and on SEV-SNP chips under a VCEK and a VLEK, is refused at the check its
// word names, where the same evidence without it passes on a machine of its own; a vector with no form on a CPU type
// is no evidence the fake makes.
func TestFakeEvidenceNegativeCasesAreRefused(t *testing.T) {
	world := newTestTeeWorld(t)
	earlier := fakeBytes("tee test", "an earlier nonce", 32)
	type vector struct {
		cpu    string
		signer string
		fault  FakeTeeFault
		// the check that refuses, and the collateral client's for a collateral refusal; empty for a fault with no form
		check           string
		collateralCheck string
	}
	vectors := []*vector{
		{cpu: sidecar.ComputePolicyCpuTdx, fault: FakeTeeFaultDebug, check: sidecar.AttestTeeCheckDebug},
		{cpu: sidecar.ComputePolicyCpuTdx, fault: FakeTeeFaultMeasurement, check: sidecar.AttestTeeCheckMeasurement},
		{cpu: sidecar.ComputePolicyCpuTdx, fault: FakeTeeFaultRtmr, check: sidecar.AttestTeeCheckMeasurement},
		{cpu: sidecar.ComputePolicyCpuTdx, fault: FakeTeeFaultTcbStale, check: sidecar.AttestTeeCheckTcb},
		{cpu: sidecar.ComputePolicyCpuTdx, fault: FakeTeeFaultTcbRevoked, check: sidecar.AttestTeeCheckTcb},
		{cpu: sidecar.ComputePolicyCpuTdx, fault: FakeTeeFaultPckRevoked, check: sidecar.AttestTeeCheckRevocation},
		{cpu: sidecar.ComputePolicyCpuTdx, fault: FakeTeeFaultCollateralExpired, check: sidecar.AttestTeeCheckCollateral, collateralCheck: sidecar.AttestCollateralCheckValidity},
		{cpu: sidecar.ComputePolicyCpuTdx, fault: FakeTeeFaultCollateralAged, check: sidecar.AttestTeeCheckCollateral, collateralCheck: sidecar.AttestCollateralCheckAge},
		{cpu: sidecar.ComputePolicyCpuTdx, fault: FakeTeeFaultTcbEvaluationLow, check: sidecar.AttestTeeCheckCollateral, collateralCheck: sidecar.AttestCollateralCheckTcbEvaluation},
		{cpu: sidecar.ComputePolicyCpuTdx, fault: FakeTeeFaultReportData, check: sidecar.AttestTeeCheckBinding},
		{cpu: sidecar.ComputePolicyCpuTdx, fault: FakeTeeFaultReplayedNonce, check: sidecar.AttestTeeCheckBinding},
		{cpu: sidecar.ComputePolicyCpuTdx, fault: FakeTeeFaultConfigurationAndSwHardening, check: sidecar.AttestTeeCheckTcb},
		{cpu: sidecar.ComputePolicyCpuTdx, fault: FakeTeeFaultOutOfDateConfiguration, check: sidecar.AttestTeeCheckTcb},
		{cpu: sidecar.ComputePolicyCpuTdx, fault: FakeTeeFaultSwHardening, check: sidecar.AttestTeeCheckTcb},
		{cpu: sidecar.ComputePolicyCpuTdx, fault: FakeTeeFaultTdRelaunchAdvised, check: sidecar.AttestTeeCheckTcb},
		{cpu: sidecar.ComputePolicyCpuTdx, fault: FakeTeeFaultTdProfiling, check: sidecar.AttestTeeCheckTdAttributes},
		{cpu: sidecar.ComputePolicyCpuTdx, fault: FakeTeeFaultTdMigratable, check: sidecar.AttestTeeCheckTdAttributes},
		{cpu: sidecar.ComputePolicyCpuTdx, fault: FakeTeeFaultServiceTd, check: sidecar.AttestTeeCheckMeasurement},
		{cpu: sidecar.ComputePolicyCpuTdx, fault: FakeTeeFaultPageSwap},
		{cpu: sidecar.ComputePolicyCpuTdx, fault: FakeTeeFaultSmt},
	}
	for _, signer := range []string{sidecar.AttestSnpSignerVcek, sidecar.AttestSnpSignerVlek} {
		rollback := &vector{cpu: sidecar.ComputePolicyCpuSnp, signer: signer, fault: FakeTeeFaultTcbRevoked, check: sidecar.AttestTeeCheckTcb}
		if signer == sidecar.AttestSnpSignerVcek {
			// the device asks KDS for a VCEK at the TCB the report claims, and the chip has none there
			rollback.check, rollback.collateralCheck = sidecar.AttestTeeCheckCollateral, sidecar.AttestCollateralCheckBinding
		}
		vectors = append(vectors, rollback,
			&vector{cpu: sidecar.ComputePolicyCpuSnp, signer: signer, fault: FakeTeeFaultDebug, check: sidecar.AttestTeeCheckDebug},
			&vector{cpu: sidecar.ComputePolicyCpuSnp, signer: signer, fault: FakeTeeFaultMeasurement, check: sidecar.AttestTeeCheckMeasurement},
			&vector{cpu: sidecar.ComputePolicyCpuSnp, signer: signer, fault: FakeTeeFaultRtmr},
			&vector{cpu: sidecar.ComputePolicyCpuSnp, signer: signer, fault: FakeTeeFaultTcbStale, check: sidecar.AttestTeeCheckFirmware},
			&vector{cpu: sidecar.ComputePolicyCpuSnp, signer: signer, fault: FakeTeeFaultPckRevoked, check: sidecar.AttestTeeCheckRevocation},
			&vector{cpu: sidecar.ComputePolicyCpuSnp, signer: signer, fault: FakeTeeFaultCollateralExpired, check: sidecar.AttestTeeCheckCollateral, collateralCheck: sidecar.AttestCollateralCheckValidity},
			&vector{cpu: sidecar.ComputePolicyCpuSnp, signer: signer, fault: FakeTeeFaultCollateralAged, check: sidecar.AttestTeeCheckCollateral, collateralCheck: sidecar.AttestCollateralCheckAge},
			&vector{cpu: sidecar.ComputePolicyCpuSnp, signer: signer, fault: FakeTeeFaultTcbEvaluationLow},
			&vector{cpu: sidecar.ComputePolicyCpuSnp, signer: signer, fault: FakeTeeFaultReportData, check: sidecar.AttestTeeCheckBinding},
			&vector{cpu: sidecar.ComputePolicyCpuSnp, signer: signer, fault: FakeTeeFaultReplayedNonce, check: sidecar.AttestTeeCheckBinding},
			&vector{cpu: sidecar.ComputePolicyCpuSnp, signer: signer, fault: FakeTeeFaultServiceTd},
			&vector{cpu: sidecar.ComputePolicyCpuSnp, signer: signer, fault: FakeTeeFaultPageSwap, check: sidecar.AttestTeeCheckGuestPolicy},
			&vector{cpu: sidecar.ComputePolicyCpuSnp, signer: signer, fault: FakeTeeFaultAliasCheck, check: sidecar.AttestTeeCheckPlatformInfo},
			&vector{cpu: sidecar.ComputePolicyCpuSnp, signer: signer, fault: FakeTeeFaultMicrocodeLow, check: sidecar.AttestTeeCheckFirmware},
			&vector{cpu: sidecar.ComputePolicyCpuSnp, signer: signer, fault: FakeTeeFaultMitigationMissing, check: sidecar.AttestTeeCheckFirmware},
			&vector{cpu: sidecar.ComputePolicyCpuSnp, signer: signer, fault: FakeTeeFaultHostRequested, check: sidecar.AttestTeeCheckVmpl},
			&vector{cpu: sidecar.ComputePolicyCpuSnp, signer: signer, fault: FakeTeeFaultSmt, check: sidecar.AttestTeeCheckPlatformInfo},
		)
	}
	// the evidence of one machine for nonce, with faults
	machineEvidence := func(each *vector, machine string, nonce []byte, faults ...FakeTeeFault) ([]byte, []byte, error) {
		if each.cpu == sidecar.ComputePolicyCpuTdx {
			quote, err := world.tee.TdxQuote(&FakeTdxQuoteArgs{Platform: machine, Measurements: world.tdxImage, ReportData: world.reportData(nonce), Faults: faults})
			return quote, nil, err
		}
		report, err := world.tee.SnpReport(&FakeSnpReportArgs{Chip: machine, Signer: each.signer, Measurement: &world.snpImage, ReportData: world.reportData(nonce), Faults: faults})
		if err != nil {
			return nil, nil, err
		}
		return report.Report, report.CertificateTable, nil
	}
	covered := map[FakeTeeFault]bool{}
	for _, each := range vectors {
		label := each.cpu + " " + each.signer + " " + string(each.fault)
		machine := label
		covered[each.fault] = true
		if each.check == "" {
			if _, _, err := machineEvidence(each, machine, world.nonce, each.fault); !errors.Is(err, ErrFakeTeeInvalid) {
				t.Errorf("%s: %v, want no such evidence", label, err)
			}
			continue
		}
		if each.fault == FakeTeeFaultReplayedNonce {
			if _, _, err := machineEvidence(each, machine, world.nonce, each.fault); !errors.Is(err, ErrFakeTeeInvalid) {
				t.Errorf("%s: a replay with nothing made before it: %v", label, err)
			}
		}
		// the machine's own evidence, which passes: for the replay's, an earlier nonce's, which a device that asked it takes
		clean, cleanTable, err := machineEvidence(each, machine, earlier)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		cleanExpected := world.expected(false)
		cleanExpected.Nonce = earlier
		if _, err := world.verify(each.cpu, clean, cleanTable, cleanExpected); err != nil {
			t.Fatalf("%s: without the fault: %v", label, err)
		}
		evidence, table, err := machineEvidence(each, machine, world.nonce, each.fault)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if each.fault == FakeTeeFaultReplayedNonce && !bytes.Equal(evidence, clean) {
			t.Fatalf("%s: not the earlier evidence byte for byte", label)
		}
		_, err = world.verify(each.cpu, evidence, table, world.expected(false))
		if err == nil {
			t.Fatalf("%s: passed", label)
		}
		if checks := sidecar.AttestChecksOf(err); !slices.Equal(checks, []string{each.check}) || sidecar.AttestCollateralCheckOf(err) != each.collateralCheck {
			t.Errorf("%s: %v %s (%v), want %s %s", label, checks, sidecar.AttestCollateralCheckOf(err), err, each.check, each.collateralCheck)
		}
		// the machine's next evidence has no fault, and passes: the family's revocation lists are the next vectors' too
		next, nextTable, err := machineEvidence(each, machine, world.nonce)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if _, err := world.verify(each.cpu, next, nextTable, world.expected(false)); err != nil {
			t.Fatalf("%s: after the fault: %v", label, err)
		}
	}
	for _, fault := range FakeTeeFaults {
		if !covered[fault] {
			t.Errorf("no vector of %s", fault)
		}
	}

	// a fault the fake does not know is refused, as is a quote or report of a version or signer the library does not
	// write, and a chip of a family no chip is made of
	for label, err := range map[string]error{
		"an unknown fault": func() error {
			_, err := world.tee.TdxQuote(&FakeTdxQuoteArgs{Faults: []FakeTeeFault{"unknown"}})
			return err
		}(),
		"a quote version": func() error { _, err := world.tee.TdxQuote(&FakeTdxQuoteArgs{Version: 3}); return err }(),
		"a report version": func() error {
			_, err := world.tee.SnpReport(&FakeSnpReportArgs{Version: 2})
			return err
		}(),
		"a signer": func() error { _, err := world.tee.SnpReport(&FakeSnpReportArgs{Signer: "ask"}); return err }(),
		"a Turin chip": func() error {
			_, err := world.tee.SnpReport(&FakeSnpReportArgs{Chip: "turin", Family: sidecar.ComputePolicyAmdTurin})
			return err
		}(),
		"a chip of two families": func() error {
			if _, err := world.tee.SnpReport(&FakeSnpReportArgs{Chip: "one"}); err != nil {
				return err
			}
			_, err := world.tee.SnpReport(&FakeSnpReportArgs{Chip: "one", Family: sidecar.ComputePolicyAmdMilan})
			return err
		}(),
	} {
		if !errors.Is(err, ErrFakeTeeInvalid) {
			t.Errorf("%s: %v", label, err)
		}
	}
}

// Evidence binding other keys, as a relay that swaps the key would have a device take, is refused at the binding; a
// machine the policy revokes by PPID or CHIP_ID is refused whatever its evidence says; and evidence under roots the
// policy does not pin, another fake's, is refused at the root.
func TestFakeEvidenceRelayedRevokedOrUnpinnedIsRefused(t *testing.T) {
	world := newTestTeeWorld(t)
	quote := world.tdxQuote(&FakeTdxQuoteArgs{Platform: "machine-a", Measurements: world.tdxImage, ReportData: world.reportData(world.nonce)})
	report := world.snpReport(&FakeSnpReportArgs{Chip: "chip-a", Measurement: &world.snpImage, ReportData: world.reportData(world.nonce)})
	swapped := world.expected(false)
	swapped.EnclaveKeys = testTeeKeys("the relay's")
	_, err := world.verify(sidecar.ComputePolicyCpuTdx, quote, nil, swapped)
	requireTeeRefusal(t, err, sidecar.AttestTeeCheckBinding, "")
	_, err = world.verify(sidecar.ComputePolicyCpuSnp, report.Report, nil, swapped)
	requireTeeRefusal(t, err, sidecar.AttestTeeCheckBinding, "")

	ppid, err := world.tee.TdxPpid("machine-a")
	if err != nil {
		t.Fatal(err)
	}
	chipId, err := world.tee.SnpChipId("chip-a", "")
	if err != nil {
		t.Fatal(err)
	}
	world.policy.Revoked.Chips = []*sidecar.ComputePolicyChip{
		{Kind: sidecar.ComputePolicyChipIntelPpid, Id: ppid},
		{Kind: sidecar.ComputePolicyChipAmdChipId, Id: chipId},
	}
	_, err = world.verify(sidecar.ComputePolicyCpuTdx, quote, nil, world.expected(false))
	requireTeeRefusal(t, err, sidecar.AttestTeeCheckChipRevoked, "")
	_, err = world.verify(sidecar.ComputePolicyCpuSnp, report.Report, nil, world.expected(false))
	requireTeeRefusal(t, err, sidecar.AttestTeeCheckChipRevoked, "")
	world.policy.Revoked.Chips = nil

	other, err := NewFakeTeeEvidence(&FakeTeeEvidenceArgs{Seed: "another tee test", Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	otherQuote, err := other.TdxQuote(&FakeTdxQuoteArgs{Measurements: world.tdxImage, ReportData: world.reportData(world.nonce)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = world.verify(sidecar.ComputePolicyCpuTdx, otherQuote, nil, world.expected(false))
	requireTeeRefusal(t, err, sidecar.AttestTeeCheckRoot, "")
	// an AMD root is judged at the chain the cache serves, the policy here pinning the other fake's
	other.ApplyPolicy(world.policy)
	_, err = world.verify(sidecar.ComputePolicyCpuSnp, report.Report, nil, world.expected(false))
	requireTeeRefusal(t, err, sidecar.AttestTeeCheckCollateral, sidecar.AttestCollateralCheckRoot)
}

// A genuine quote changed in any one byte of what its signature covers, its header and TD body, is refused, as is a
// genuine report, so nothing the fake signs passes unread.
func TestFakeEvidenceChangedBytesAreRefused(t *testing.T) {
	world := newTestTeeWorld(t)
	// one device's client, which keeps the collateral it verified
	verifier, err := world.tee.Verifier(func() (*sidecar.ComputePolicy, error) { return world.policy, nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(cpu string, evidence []byte) error {
		_, err := verifier.Verify(context.Background(), &sidecar.AttestEvidence{Provider: testTeeProvider, Cpu: cpu, Quote: evidence, InstanceId: "vm-1"},
			sidecar.AttestSchemeEnclave, world.expected(false))
		return err
	}
	requireEachRefused := func(cpu string, evidence []byte, signedByteCount int) {
		t.Helper()
		if err := verify(cpu, evidence); err != nil {
			t.Fatalf("%s: unchanged: %v", cpu, err)
		}
		for offset := range signedByteCount {
			changed := slices.Clone(evidence)
			changed[offset] ^= 0x01
			if err := verify(cpu, changed); !errors.Is(err, sidecar.ErrAttestTeeUnverified) {
				t.Errorf("%s: changed at byte %#x: %v", cpu, offset, err)
			}
		}
	}

	quote := world.tdxQuote(&FakeTdxQuoteArgs{Measurements: world.tdxImage, ReportData: world.reportData(world.nonce)})
	parsed, err := tdxabi.QuoteToProto(quote)
	if err != nil {
		t.Fatal(err)
	}
	rewritten, err := tdxabi.QuoteToAbiBytes(parsed)
	if err != nil || !bytes.Equal(rewritten, quote) {
		t.Fatalf("the vendored encoder writes the quote back otherwise: %v", err)
	}
	// what the attestation key signs: a version 4 quote's header and TD body
	header, err := tdxabi.HeaderToAbiBytes(parsed.(*tdxpb.QuoteV4).GetHeader())
	if err != nil {
		t.Fatal(err)
	}
	body, err := tdxabi.TdQuoteBodyToAbiBytes(parsed.(*tdxpb.QuoteV4).GetTdQuoteBody())
	if err != nil {
		t.Fatal(err)
	}
	requireEachRefused(sidecar.ComputePolicyCpuTdx, quote, len(header)+len(body))

	report := world.snpReport(&FakeSnpReportArgs{Measurement: &world.snpImage, ReportData: world.reportData(world.nonce)})
	reportProto, err := sevabi.ReportToProto(report.Report)
	if err != nil {
		t.Fatal(err)
	}
	rewritten, err = sevabi.ReportToAbiBytes(reportProto)
	if err != nil || !bytes.Equal(rewritten, report.Report) {
		t.Fatalf("the vendored encoder writes the report back otherwise: %v", err)
	}
	requireEachRefused(sidecar.ComputePolicyCpuSnp, report.Report, len(sevabi.SignedComponent(report.Report)))
	// a changed REPORT_DATA or HOST_DATA is refused at the signature, before what either binds is read
	for _, offset := range []int{0x50, 0xc0} {
		changed := slices.Clone(report.Report)
		changed[offset] ^= 0x01
		requireTeeRefusal(t, verify(sidecar.ComputePolicyCpuSnp, changed), sidecar.AttestTeeCheckSignature, "")
	}
}

// Machines' evidence made, and verified through one device's collateral client, at once: each passes, and a machine's
// fault is its own.
func TestFakeTeeEvidenceAtOnce(t *testing.T) {
	world := newTestTeeWorld(t)
	verifier, err := world.tee.Verifier(func() (*sidecar.ComputePolicy, error) { return world.policy, nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	reportData := world.reportData(world.nonce)
	expected := world.expected(false)
	var wait sync.WaitGroup
	for i := range 6 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			evidence := &sidecar.AttestEvidence{Provider: testTeeProvider, InstanceId: fmt.Sprintf("vm-%d", i)}
			want := ""
			if i%2 == 0 {
				args := &FakeTdxQuoteArgs{Platform: fmt.Sprintf("machine-%d", i), Measurements: world.tdxImage, ReportData: reportData}
				if i == 4 {
					args.Faults, want = []FakeTeeFault{FakeTeeFaultTcbRevoked}, sidecar.AttestTeeCheckTcb
				}
				quote, err := world.tee.TdxQuote(args)
				if err != nil {
					t.Error(err)
					return
				}
				evidence.Cpu, evidence.Quote = sidecar.ComputePolicyCpuTdx, quote
			} else {
				args := &FakeSnpReportArgs{Chip: fmt.Sprintf("chip-%d", i), Measurement: &world.snpImage, ReportData: reportData}
				if i == 5 {
					args.Faults, want = []FakeTeeFault{FakeTeeFaultDebug}, sidecar.AttestTeeCheckDebug
				}
				report, err := world.tee.SnpReport(args)
				if err != nil {
					t.Error(err)
					return
				}
				evidence.Cpu, evidence.Quote, evidence.CertificateTable = sidecar.ComputePolicyCpuSnp, report.Report, report.CertificateTable
			}
			_, err := verifier.Verify(context.Background(), evidence, sidecar.AttestSchemeEnclave, expected)
			if checks := sidecar.AttestChecksOf(err); (want == "" && err != nil) || (want != "" && !slices.Equal(checks, []string{want})) {
				t.Errorf("machine %d: %v", i, err)
			}
		}()
	}
	wait.Wait()
}

// Each item of collateral carries its own issue and next-update times from the fake's clock and moves with it, the
// broker's cache paths and the vendors' own answer the same item, and what the fake has no copy of, another platform's
// TCB info, another chip's VCEK, a host it does not serve, is refused by name.
func TestFakeCollateralIsServedAsTheVendorsServeIt(t *testing.T) {
	world := newTestTeeWorld(t)
	settings := world.tee.AttestSettings()
	world.tdxQuote(&FakeTdxQuoteArgs{Platform: "machine-a"})
	world.snpReport(&FakeSnpReportArgs{Chip: "chip-a", Family: sidecar.ComputePolicyAmdMilan})
	tcbRef, err := sidecar.NewAttestCollateralRef(sidecar.ComputePolicyVendorIntel, sidecar.AttestCollateralIntelTdxTcbInfo,
		map[string]string{sidecar.AttestCollateralParamFmspc: testTeeFmspc(t, world)}, settings)
	if err != nil {
		t.Fatal(err)
	}
	crlRef, err := sidecar.NewAttestCollateralRef(sidecar.ComputePolicyVendorAmd, sidecar.AttestCollateralAmdVcekCrl,
		map[string]string{sidecar.AttestCollateralParamProduct: sidecar.ComputePolicyAmdMilan}, settings)
	if err != nil {
		t.Fatal(err)
	}
	client, err := world.tee.CollateralClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	times := func(ref *sidecar.AttestCollateralRef) (time.Time, time.Time) {
		t.Helper()
		item, err := client.Get(context.Background(), ref, world.policy)
		if err != nil {
			t.Fatal(err)
		}
		return item.IssuedAt, item.NextUpdate
	}
	fakeSettings := world.tee.Settings()
	for _, ref := range []*sidecar.AttestCollateralRef{tcbRef, crlRef} {
		issued, nextUpdate := times(ref)
		lifetime := fakeSettings.IntelCollateralLifetime
		if ref == crlRef {
			lifetime = fakeSettings.CrlLifetime
		}
		if !issued.Equal(world.clock.Now().Add(-fakeSettings.CollateralAge)) || !nextUpdate.Equal(issued.Add(lifetime)) {
			t.Fatalf("%s issued %s to %s at %s", ref, issued, nextUpdate, world.clock.Now())
		}
	}
	world.clock.Advance(48 * time.Hour)
	if issued, _ := times(tcbRef); !issued.Equal(world.clock.Now().Add(-fakeSettings.CollateralAge)) {
		t.Fatalf("after two days TCB info reads issued %s", issued)
	}

	// the vendor's own path answers the same kind of item, at the url ATTEST's format writes
	http200 := func(request *http.Request) []byte {
		t.Helper()
		response, err := world.tee.HttpClient().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body := new(bytes.Buffer)
		body.ReadFrom(response.Body)
		if response.StatusCode != http.StatusOK {
			t.Fatalf("%s answered %d %s", request.URL, response.StatusCode, body)
		}
		return body.Bytes()
	}
	for _, c := range []struct {
		vendor string
		item   string
		params map[string]string
	}{
		{vendor: sidecar.ComputePolicyVendorIntel, item: sidecar.AttestCollateralIntelTdxTcbInfo, params: map[string]string{sidecar.AttestCollateralParamFmspc: testTeeFmspc(t, world)}},
		{vendor: sidecar.ComputePolicyVendorIntel, item: sidecar.AttestCollateralIntelTdxQeIdentity},
		{vendor: sidecar.ComputePolicyVendorIntel, item: sidecar.AttestCollateralIntelPckCrl, params: map[string]string{sidecar.AttestCollateralParamCa: sidecar.AttestCollateralIntelCaPlatform}},
		{vendor: sidecar.ComputePolicyVendorIntel, item: sidecar.AttestCollateralIntelRootCaCrl},
		{vendor: sidecar.ComputePolicyVendorAmd, item: sidecar.AttestCollateralAmdVcekCertChain, params: map[string]string{sidecar.AttestCollateralParamProduct: sidecar.ComputePolicyAmdMilan}},
		{vendor: sidecar.ComputePolicyVendorAmd, item: sidecar.AttestCollateralAmdVlekCertChain, params: map[string]string{sidecar.AttestCollateralParamProduct: sidecar.ComputePolicyAmdGenoa}},
		{vendor: sidecar.ComputePolicyVendorAmd, item: sidecar.AttestCollateralAmdVcekCrl, params: map[string]string{sidecar.AttestCollateralParamProduct: sidecar.ComputePolicyAmdTurin}},
		{vendor: sidecar.ComputePolicyVendorAmd, item: sidecar.AttestCollateralAmdVlekCrl, params: map[string]string{sidecar.AttestCollateralParamProduct: sidecar.ComputePolicyAmdMilan}},
		{vendor: sidecar.ComputePolicyVendorAmd, item: sidecar.AttestCollateralAmdVcek, params: testTeeVcekParams(t, world)},
	} {
		ref, err := sidecar.NewAttestCollateralRef(c.vendor, c.item, c.params, settings)
		if err != nil {
			t.Fatal(err)
		}
		request, err := ref.VendorRequest(settings)
		if err != nil {
			t.Fatal(err)
		}
		fromVendor := http200(request)
		cacheRequest, err := http.NewRequest(http.MethodGet, world.tee.CollateralUrl()+ref.Path()+"?"+ref.RawQuery(), nil)
		if err != nil {
			t.Fatal(err)
		}
		fromCache := http200(cacheRequest)
		for source, body := range map[string][]byte{"the vendor": fromVendor, "the cache": fromCache} {
			if _, _, err := ref.Expiry(body); err != nil {
				t.Errorf("%s's %s is no item of its kind: %v", source, ref, err)
			}
		}
		if c.item == sidecar.AttestCollateralAmdVcek && !bytes.Equal(fromVendor, fromCache) {
			t.Errorf("the vendor's VCEK is not the cache's")
		}
	}

	// what it has no copy of
	unknown := func(rawUrl string) {
		t.Helper()
		request, err := http.NewRequest(http.MethodGet, rawUrl, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := world.tee.HttpClient().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode == http.StatusOK {
			t.Errorf("%s answered", rawUrl)
		}
	}
	unknown(settings.CollateralIntelPcsUrl + "/tdx/certification/v4/tcb?fmspc=" + strings.Repeat("0", 12))
	unknown(settings.CollateralIntelPcsUrl + "/sgx/certification/v4/pckcrl?ca=processor&encoding=der")
	unknown(settings.CollateralAmdKdsUrl + "/vcek/v1/Milan/" + strings.Repeat("ab", 64) + "?blSPL=3&teeSPL=0&snpSPL=32&ucodeSPL=213")
	unknown(settings.CollateralAmdKdsUrl + "/vcek/v1/Naples/cert_chain")
	unknown(world.tee.CollateralUrl() + "/v1/collateral/nvidia/rim?id=unknown")
	if _, err := world.tee.HttpClient().Get("https://elsewhere.example/"); !errors.Is(err, ErrFakeHostUnserved) {
		t.Errorf("a host the fake does not serve: %v", err)
	}
}

// The broker's own cache, pointed at the fake's vendor hosts, fetches each item once and serves it unchanged, and a
// device that asks the cache alone takes both CPU types' evidence through it.
func TestFakeCollateralThroughTheBrokersCache(t *testing.T) {
	world := newTestTeeWorld(t)
	settings := DefaultBrokerSettings()
	settings.Engine.Collateral = computeservice.DefaultComputeCollateralSettings()
	settings.Engine.Collateral.Attest = world.tee.AttestSettings()
	broker, err := NewBroker(&BrokerArgs{
		Settings:             settings,
		Clock:                world.clock,
		CollateralHttpClient: world.tee.HttpClient(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Stop()
	// the route takes no caller, and answers once the compute gate is open to any network
	if _, err := broker.AddNetwork("home", 0); err != nil {
		t.Fatal(err)
	}
	// a device reaches its broker over TLS alone
	server := httptest.NewTLSServer(broker.Engine().Handler())
	defer server.Close()
	client, err := sidecar.NewAttestCollateralClient(&sidecar.AttestCollateralClientArgs{
		CacheUrl:        server.URL,
		CacheHttpClient: server.Client(),
		Clock:           world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := sidecar.NewAttestVerifier(&sidecar.AttestVerifierArgs{
		Policy:     func() (*sidecar.ComputePolicy, error) { return world.policy, nil },
		Collateral: client,
		Clock:      world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	quote := world.tdxQuote(&FakeTdxQuoteArgs{Measurements: world.tdxImage, ReportData: world.reportData(world.nonce)})
	report := world.snpReport(&FakeSnpReportArgs{Measurement: &world.snpImage, ReportData: world.reportData(world.nonce)})
	for _, evidence := range []*sidecar.AttestEvidence{
		{Provider: testTeeProvider, Cpu: sidecar.ComputePolicyCpuTdx, Quote: quote, InstanceId: "vm-1"},
		{Provider: testTeeProvider, Cpu: sidecar.ComputePolicyCpuSnp, Quote: report.Report, InstanceId: "vm-2"},
	} {
		if _, err := verifier.Verify(context.Background(), evidence, sidecar.AttestSchemeEnclave, world.expected(false)); err != nil {
			t.Fatalf("%s: %v", evidence.Cpu, err)
		}
	}
	fetched := len(world.tee.Requests())
	for _, request := range world.tee.Requests() {
		if request.Host == world.tee.Settings().CollateralHost {
			t.Fatalf("the broker asked the fake's own cache for %s", request.Path)
		}
	}
	for range 2 {
		response, err := broker.Do(context.Background(), http.MethodGet, "/v1/collateral/intel/tdx-qe-identity", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if response.Status != http.StatusOK || !bytes.Contains(response.Body, []byte(`"id":"TD_QE"`)) || response.Header.Get("SGX-Enclave-Identity-Issuer-Chain") == "" {
			t.Fatalf("the cache answered %d %s", response.Status, response.Body)
		}
	}
	if len(world.tee.Requests()) != fetched {
		t.Fatalf("the cache fetched again: %d requests of %d", len(world.tee.Requests()), fetched)
	}
	response, err := broker.Do(context.Background(), http.MethodGet, "/v1/collateral/intel/tdx-tcb-info?fmspc="+strings.Repeat("0", 12), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if response.Status == http.StatusOK {
		t.Fatal("the cache answered TCB info of an FMSPC the fake has none of")
	}
}

// The FMSPC of the world's machine-a, read off its TCB info by its quote's own PCK certificate.
func testTeeFmspc(t *testing.T, world *testTeeWorld) string {
	t.Helper()
	platform, err := world.tee.tdxPlatform("machine-a")
	if err != nil {
		t.Fatal(err)
	}
	return platform.fmspc
}

// The VCEK's parameters of the world's chip-a at its TCB.
func testTeeVcekParams(t *testing.T, world *testTeeWorld) map[string]string {
	t.Helper()
	chipId, err := world.tee.SnpChipId("chip-a", "")
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		sidecar.AttestCollateralParamProduct:  sidecar.ComputePolicyAmdMilan,
		sidecar.AttestCollateralParamHwid:     chipId,
		sidecar.AttestCollateralParamBlSpl:    "3",
		sidecar.AttestCollateralParamTeeSpl:   "0",
		sidecar.AttestCollateralParamSnpSpl:   "32",
		sidecar.AttestCollateralParamUcodeSpl: "213",
	}
}

// ApplyPolicy pins the fake's roots in place of a policy's own for Intel and AMD, leaves NVIDIA's, and gives each
// vendor a maximum age only where the policy names none; the policy still signs and reads as ATTEST's format.
func TestFakeTeeRootsApplyToAPolicy(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	tee, err := NewFakeTeeEvidence(&FakeTeeEvidenceArgs{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	defer tee.Close()
	policies, err := NewFakeComputePolicy(&FakeComputePolicyArgs{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	policy := policies.NewPolicy(1)
	nvidia := slices.Clone(policy.Roots.NvidiaDevice)
	tee.ApplyPolicy(policy)
	intelSha256 := sha256.Sum256(tee.Roots().IntelSgx.Raw)
	if !slices.Equal(policy.Roots.IntelSgx, []string{hex.EncodeToString(intelSha256[:])}) || !slices.Equal(policy.Roots.NvidiaDevice, nvidia) || len(policy.Roots.AmdArks) != 3 {
		t.Fatalf("the roots line %+v", policy.Roots)
	}
	for _, pinned := range policy.Roots.AmdArks {
		arkSha256 := sha256.Sum256(tee.Roots().AmdArks[pinned.Family].Raw)
		if pinned.Sha256 != hex.EncodeToString(arkSha256[:]) {
			t.Errorf("%s pins %s", pinned.Family, pinned.Sha256)
		}
	}
	ages := len(policy.Tcb.MaxAges)
	tee.ApplyPolicy(policy)
	if len(policy.Tcb.MaxAges) != ages {
		t.Fatal("a second apply added a maximum age")
	}
	policy.Tcb.MaxAges = nil
	tee.ApplyPolicy(policy)
	for _, vendor := range []string{sidecar.ComputePolicyVendorIntel, sidecar.ComputePolicyVendorAmd} {
		if !slices.ContainsFunc(policy.Tcb.MaxAges, func(maxAge *sidecar.ComputePolicyMaxAge) bool {
			return maxAge.Vendor == vendor && maxAge.CollateralDays == 7 && maxAge.RevocationDays == 7
		}) {
			t.Errorf("no maximum age for %s", vendor)
		}
	}
	signed, err := policies.Sign(policy, FakePolicySignerPolicy)
	if err != nil {
		t.Fatal(err)
	}
	written := &sidecar.ComputePolicy{}
	if err := json.Unmarshal(signed.Document, written); err != nil || !slices.Equal(written.Roots.IntelSgx, policy.Roots.IntelSgx) {
		t.Fatalf("the signed policy's roots %+v: %v", written.Roots, err)
	}
	// nothing the fake holds is a vendor's: every name says so
	for _, certificate := range []string{tee.Roots().IntelSgx.Subject.String(), tee.Roots().AmdArks[sidecar.ComputePolicyAmdMilan].Subject.String()} {
		if !strings.Contains(certificate, "urnetwork sidecar test") {
			t.Errorf("a root named %s", certificate)
		}
	}
}

// An SVSM vTPM: its SVSM's report passes ATTEST's checks up to the binding, at VMPL 0, its REPORT_DATA SHA-512 of the
// nonce and the manifest, which is the EK; its quote's PCR digest replays the events extended, its qualifying data is
// the nonce and its signature the AK's; and a credential sealed to the EK for the AK's name activates on it alone.
func TestFakeVtpmQuoteIsBoundToTheSvsmReport(t *testing.T) {
	world := newTestTeeWorld(t)
	vtpm, err := world.tee.NewVtpm(&FakeVtpmArgs{Name: "vm-1", Chip: "chip-a", Measurement: &world.snpImage})
	if err != nil {
		t.Fatal(err)
	}
	imageEvent := sha256.Sum256([]byte("the image's own event"))
	if err := vtpm.ExtendPcr(15, imageEvent); err != nil {
		t.Fatal(err)
	}
	if err := vtpm.ExtendPcr(15, world.bootstrapSha256); err != nil {
		t.Fatal(err)
	}
	if err := vtpm.ExtendPcrEvent(8, []byte("an event's data")); err != nil {
		t.Fatal(err)
	}

	report, manifest, err := vtpm.SvsmReport(world.nonce)
	if err != nil {
		t.Fatal(err)
	}
	// its report data is the SVSM's own and no scheme's, so the binding, the last check, is all that refuses it
	_, err = world.verify(sidecar.ComputePolicyCpuSnp, report.Report, report.CertificateTable, world.expected(false))
	requireTeeRefusal(t, err, sidecar.AttestTeeCheckBinding, "")
	parsed, err := sevabi.ReportToProto(report.Report)
	if err != nil {
		t.Fatal(err)
	}
	want := sha512.Sum512(append(slices.Clone(world.nonce), manifest...))
	if !bytes.Equal(parsed.GetReportData(), want[:]) || parsed.GetVmpl() != 0 || !bytes.Equal(manifest, vtpm.EndorsementPublic()) {
		t.Fatal("the SVSM's report binds something else")
	}

	quote, err := vtpm.Quote(world.nonce, 15, 8, 15)
	if err != nil {
		t.Fatal(err)
	}
	attest, err := tpm2.Unmarshal[tpm2.TPMSAttest](quote.Attest)
	if err != nil {
		t.Fatal(err)
	}
	info, err := attest.Attested.Quote()
	if err != nil {
		t.Fatal(err)
	}
	replay := sha256.Sum256(append(make([]byte, 32), imageEvent[:]...))
	replay = sha256.Sum256(append(slices.Clone(replay[:]), world.bootstrapSha256[:]...))
	event := sha256.Sum256([]byte("an event's data"))
	eight := sha256.Sum256(append(make([]byte, 32), event[:]...))
	pcrDigest := sha256.Sum256(append(slices.Clone(eight[:]), replay[:]...))
	if attest.Magic != tpm2.TPMGeneratedValue || attest.Type != tpm2.TPMSTAttestQuote || !bytes.Equal(attest.ExtraData.Buffer, world.nonce) ||
		!bytes.Equal(info.PCRDigest.Buffer, pcrDigest[:]) || len(info.PCRSelect.PCRSelections) != 1 ||
		!bytes.Equal(info.PCRSelect.PCRSelections[0].PCRSelect, tpm2.PCClientCompatible.PCRs(8, 15)) {
		t.Fatalf("the quote attests %+v", info)
	}
	if len(quote.Pcrs) != 2 || quote.Pcrs[0].Index != 8 || quote.Pcrs[0].Value != eight || quote.Pcrs[1].Index != 15 || quote.Pcrs[1].Value != replay {
		t.Fatalf("the quote's PCRs %+v", quote.Pcrs)
	}
	akPublic, err := tpm2.Unmarshal[tpm2.TPMTPublic](quote.AttestationPublic)
	if err != nil {
		t.Fatal(err)
	}
	akKey, err := tpm2.Pub(*akPublic)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := tpm2.Unmarshal[tpm2.TPMTSignature](quote.Signature)
	if err != nil {
		t.Fatal(err)
	}
	ecc, err := signature.Signature.ECDSA()
	if err != nil {
		t.Fatal(err)
	}
	attestSha256 := sha256.Sum256(quote.Attest)
	if !ecdsa.Verify(akKey.(*ecdsa.PublicKey), attestSha256[:], new(big.Int).SetBytes(ecc.SignatureR.Buffer), new(big.Int).SetBytes(ecc.SignatureS.Buffer)) {
		t.Fatal("the quote's signature is not its AK's")
	}

	// credential activation ties the AK to the EK the SVSM's report binds
	ekPublic, err := tpm2.Unmarshal[tpm2.TPMTPublic](manifest)
	if err != nil {
		t.Fatal(err)
	}
	ekKey, err := tpm2.ImportEncapsulationKey(ekPublic)
	if err != nil {
		t.Fatal(err)
	}
	akName, err := tpm2.ObjectName(akPublic)
	if err != nil {
		t.Fatal(err)
	}
	secret := fakeBytes("tee test", "credential", 32)
	idObject, encryptedSecret, err := tpm2.CreateCredential(rand.Reader, ekKey, akName.Buffer, secret)
	if err != nil {
		t.Fatal(err)
	}
	activated, err := vtpm.ActivateCredential(idObject, encryptedSecret)
	if err != nil || !bytes.Equal(activated, secret) {
		t.Fatalf("the credential activates to %x: %v", activated, err)
	}
	restarted, err := world.tee.NewVtpm(&FakeVtpmArgs{Name: "vm-1", Chip: "chip-a", Measurement: &world.snpImage})
	if err != nil {
		t.Fatal(err)
	}
	if activated, err := restarted.ActivateCredential(idObject, encryptedSecret); err != nil || !bytes.Equal(activated, secret) {
		t.Fatalf("the same vTPM restarted: %v", err)
	}
	if value, err := restarted.Pcr(15); err != nil || value != [32]byte{} {
		t.Fatalf("a restarted vTPM's PCR 15 is %x: %v", value, err)
	}
	other, err := world.tee.NewVtpm(&FakeVtpmArgs{Name: "vm-2", Chip: "chip-a", Measurement: &world.snpImage})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.ActivateCredential(idObject, encryptedSecret); !errors.Is(err, ErrFakeVtpmCredential) {
		t.Fatalf("another vTPM activated it: %v", err)
	}
	// an AK that is not this vTPM's: a credential for another's name does not activate here
	otherName, err := other.AttestationName()
	if err != nil {
		t.Fatal(err)
	}
	idObject, encryptedSecret, err = tpm2.CreateCredential(rand.Reader, ekKey, otherName, secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vtpm.ActivateCredential(idObject, encryptedSecret); !errors.Is(err, ErrFakeVtpmCredential) {
		t.Fatalf("a credential for another AK activated: %v", err)
	}
	for label, parts := range map[string][2][]byte{
		"changed bytes":      {append(slices.Clone(idObject[:len(idObject)-1]), idObject[len(idObject)-1]^0x01), encryptedSecret},
		"no id object":       {nil, encryptedSecret},
		"a short id object":  {{0x00, 0x20, 0x01}, encryptedSecret},
		"no ephemeral point": {idObject, nil},
		"a point off P-256":  {idObject, tpm2.Marshal(tpm2.TPMSECCPoint{X: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)}, Y: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)}})},
	} {
		if _, err := vtpm.ActivateCredential(parts[0], parts[1]); !errors.Is(err, ErrFakeVtpmCredential) {
			t.Errorf("%s: %v", label, err)
		}
	}
	if err := vtpm.ExtendPcr(24, imageEvent); !errors.Is(err, ErrFakeTeeInvalid) {
		t.Errorf("PCR 24: %v", err)
	}
	if _, err := vtpm.Quote(world.nonce); !errors.Is(err, ErrFakeTeeInvalid) {
		t.Errorf("a quote over no PCR: %v", err)
	}
}
