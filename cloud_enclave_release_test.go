//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// What a cloud enclave's evidence is held to beside the policy (cloud_enclave_release.go, cloud_release_measurements.go;
// DESIGN-COMPUTE §4.3.1, §5.3, §11.3, §11.7, D-ENC-20, D-ENC-22, FS-145; QD-2043; STORAGE-814 T70 and T71). The daemon's
// cloud.create on the cloud enclave world, with one thing wrong at a time in the release, the policy's pins or Google's
// endorsement; AWS's report through the device's own verifier; the device's source over a test egress; and the wizard a
// Sidecar makes itself. Then a Google Cloud incarnation from the provider's entry to its admission: the SEV-SNP world as
// an n2d Shielded VM on an EPYC 7003 (Milan), its image in the vTPM the guest quotes, and the TDX world as a c3 VM.
// Google's endorser, its certificates and the release's keys are the tests' own; nothing here comes from Google.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	sevabi "github.com/google/go-sev-guest/abi"

	"github.com/urnetwork/connect/releasesig"

	"github.com/urnetwork/sidecar/protocol"
)

// What the device reads beside a gcp TDX world's evidence: the release of B's image, measured with exactly the registers
// the world's profile pins, and the endorsement of the world's firmware, whose root the world's policy pins. A test edits
// it before the create.
type testCloudEnclaveRelease struct {
	t        *testing.T
	version  string
	release  *testCloudRelease
	endorser *testGceEndorser
	// the world's provider, whose other pinned images have releases too
	provider    *ComputePolicyProvider
	mrtd        []byte
	endorsement []byte
	collateral  cloudAttestCollateralGetter

	stateLock sync.Mutex
	// the versions and the cpus read for
	reads []string
}

// The machine type of the world's VM and its vCPU count, as its release lists them.
const (
	testCloudEnclaveMachineType = "c3-standard-4"
	testCloudEnclaveVcpus       = 4
)

// The release of world's image, and world's policy taking its firmware from Google's endorsement.
func newTestCloudEnclaveRelease(t *testing.T, world *testEnclaveVerifyWorld) *testCloudEnclaveRelease {
	t.Helper()
	testStandInsOnly(t)
	self := &testCloudEnclaveRelease{
		t:        t,
		version:  world.parsed.GetImageVersion(),
		endorser: newTestGceEndorser(t),
		provider: world.provider,
		mrtd:     bytes.Clone(world.tdx.body.mrTd[:]),
	}
	self.collateral = &testCloudEnclaveCollateral{
		testCloudEgressCollateral: testCloudEgressCollateral{AttestCollateralClient: world.tdx.client}, release: self,
	}
	world.profile.Endorsement, world.profile.Mrtd = ComputePolicyEndorsementGce, ""
	world.provider.Roots = self.endorser.provider().Roots
	self.release = newTestCloudReleaseOf(t, self.version, testCloudReleaseManifestOf(self.version, strings.Repeat("55", 48)))
	self.measure(t, world.profile)
	self.endorsement = self.endorse(t, self.endorser, self.mrtd)
	return self
}

// Signs the release again, measured with what profile pins, or with no measurements where it is nil.
func (self *testCloudEnclaveRelease) measure(t testing.TB, profile *ComputePolicyProfile) {
	t.Helper()
	if profile == nil {
		self.release.sign(t, self.release.files.Manifest)
		return
	}
	self.release.signWith(t, self.release.files.Manifest,
		testCloudReleaseMeasurements(t, self.version, profile, testCloudEnclaveMachineType, testCloudEnclaveVcpus))
}

// The world's collateral with the release's endorsement in Google's place.
type testCloudEnclaveCollateral struct {
	testCloudEgressCollateral
	release *testCloudEnclaveRelease
}

// See cloudAttestCollateralGetter.
func (self *testCloudEnclaveCollateral) gceEndorsement(ctx context.Context, cpu string, measurement []byte) ([]byte, error) {
	self.release.note(cpu)
	if cpu != ComputePolicyCpuTdx || !bytes.Equal(measurement, self.release.mrtd) || self.release.endorsement == nil {
		return nil, attestTeeRefusal(cpu, AttestTeeCheckCollateral, "no endorsement of the measurement is published")
	}
	return self.release.endorsement, nil
}

// endorser's endorsement of a firmware measuring mrtd.
func (self *testCloudEnclaveRelease) endorse(t *testing.T, endorser *testGceEndorser, mrtd []byte) []byte {
	t.Helper()
	golden := endorser.golden()
	golden.tdxMrtds = [][]byte{mrtd}
	return endorser.endorse(t, golden)
}

func (self *testCloudEnclaveRelease) note(read string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.reads = append(self.reads, read)
}

// See CloudEnclaveReleaseSource. Each other image the world's policy pins for a TDX machine has its release too, under the
// same keys.
func (self *testCloudEnclaveRelease) ReleaseFiles(ctx context.Context, version string) (*CloudReleaseFiles, error) {
	self.note(version)
	if self.release.files == nil {
		return nil, errors.New("status 404")
	}
	if version == self.version {
		copied := *self.release.files
		return &copied, nil
	}
	for _, profile := range self.provider.Profiles {
		if profile.GuestVersion == version && profile.Cpu == ComputePolicyCpuTdx {
			return self.release.filesOf(self.t, profile, testCloudEnclaveMachineType, testCloudEnclaveVcpus), nil
		}
	}
	return nil, errors.New("status 404")
}

// What a caller of the enclave verifier brings beside args' answer, as the wizard's provider does for a VM of
// machineType.
func (self *testCloudEnclaveRelease) beside(t *testing.T, args *EnclaveVerifyArgs, machineType string) attestCloudVerifier {
	t.Helper()
	return testCloudReleaseBeside(t, args, machineType, &CloudEnclaveProviderArgs{
		Release: self, ReleaseKeys: self.release.keys, Collateral: self.collateral,
	})
}

// The release check a provider over provides makes beside args' answer.
func testCloudReleaseBeside(t *testing.T, args *EnclaveVerifyArgs, machineType string, provides *CloudEnclaveProviderArgs) attestCloudVerifier {
	t.Helper()
	bootstrap, err := ParseEnclaveBootstrap(args.Bootstrap, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	provider := &CloudEnclaveProvider{args: provides, settings: DefaultCloudEnclaveSettings()}
	region := map[string]string{EnclaveProviderGcp: "us-central1", EnclaveProviderAws: "us-east-2"}[bootstrap.GetCloud()]
	return provider.releaseOf(&CloudEnclaveVerifyArgs{
		Bootstrap: args.Bootstrap, Nonce: args.Nonce, MachineType: machineType, Region: region,
	}, bootstrap, args.Answer)
}

// A source of one release's files, nil for a release that does not read.
type testCloudReleaseFiles struct {
	files *CloudReleaseFiles
}

// See CloudEnclaveReleaseSource.
func (self testCloudReleaseFiles) ReleaseFiles(ctx context.Context, version string) (*CloudReleaseFiles, error) {
	if self.files == nil {
		return nil, errors.New("status 404")
	}
	return self.files, nil
}

// The daemon's cloud.create of an enclave admits it only while its image's signed release, the policy's pins and Google's
// endorsement all hold: with everything sound the create reaches its admission; with one thing of the release or the
// pins wrong it is refused CLOUD_EVIDENCE with no invite and nothing made in the cloud; and with the endorsement wrong,
// which only the VM's evidence names, the VM is deleted and nothing is admitted.
func TestCloudEnclaveCreateHoldsTheImageToItsRelease(t *testing.T) {
	type fault struct {
		name string
		edit func(t *testing.T, world *testCloudEnclaveDaemonWorld)
		// whether the VM is made before the fault shows
		made bool
	}
	files := func(edit func(files *CloudReleaseFiles)) func(t *testing.T, world *testCloudEnclaveDaemonWorld) {
		return func(t *testing.T, world *testCloudEnclaveDaemonWorld) { edit(world.release.release.files) }
	}
	measured := func(edit func(profile *ComputePolicyProfile)) func(t *testing.T, world *testCloudEnclaveDaemonWorld) {
		return func(t *testing.T, world *testCloudEnclaveDaemonWorld) {
			profile := *world.verify.profile
			edit(&profile)
			world.release.measure(t, &profile)
		}
	}
	faults := []fault{
		{name: "nothing reads a release", edit: func(t *testing.T, world *testCloudEnclaveDaemonWorld) { world.provider.args.Release = nil }},
		{name: "no collateral client", edit: func(t *testing.T, world *testCloudEnclaveDaemonWorld) { world.provider.args.Collateral = nil }},
		{name: "collateral through the broker's cache", edit: func(t *testing.T, world *testCloudEnclaveDaemonWorld) {
			world.provider.args.Collateral = world.verify.tdx.client
		}},
		{name: "the release does not read", edit: func(t *testing.T, world *testCloudEnclaveDaemonWorld) { world.release.release.files = nil }},
		{name: "no sums", edit: files(func(files *CloudReleaseFiles) { files.Sums = nil })},
		{name: "no Ed25519 signature", edit: files(func(files *CloudReleaseFiles) { files.Signature = nil })},
		{name: "no file of both signatures", edit: files(func(files *CloudReleaseFiles) { files.Signatures = nil })},
		{name: "no manifest", edit: files(func(files *CloudReleaseFiles) { files.Manifest = nil })},
		{name: "a manifest the sums do not list", edit: files(func(files *CloudReleaseFiles) { files.Manifest = append(files.Manifest, '\n') })},
		{name: "one kind of key alone", edit: func(t *testing.T, world *testCloudEnclaveDaemonWorld) {
			release := world.release.release
			release.files.Signatures = testCloudReleaseSigs(t, release.ed25519Key, nil, releasesig.ReleaseContext, release.files.Sums)
		}},
		{name: "keys that are not this build's", edit: func(t *testing.T, world *testCloudEnclaveDaemonWorld) { world.provider.args.ReleaseKeys = nil }},
		{name: "another release's files", edit: func(t *testing.T, world *testCloudEnclaveDaemonWorld) {
			release := world.release
			other := newTestCloudReleaseOf(t, "2027.1.4", testCloudReleaseManifestOf("2027.1.4", strings.Repeat("55", 48)))
			other.signWith(t, other.files.Manifest, testCloudReleaseMeasurements(t, "2027.1.4", world.verify.profile, testCloudEnclaveMachineType, testCloudEnclaveVcpus))
			release.release, world.provider.args.ReleaseKeys = other, other.keys
		}},
		{name: "no registers in the release", edit: func(t *testing.T, world *testCloudEnclaveDaemonWorld) { world.release.measure(t, nil) }},
		{name: "another RTMR1 in the release", edit: measured(func(profile *ComputePolicyProfile) { profile.Rtmr1 = strings.Repeat("66", 48) })},
		{name: "another RTMR2 in the release", edit: measured(func(profile *ComputePolicyProfile) { profile.Rtmr2 = strings.Repeat("66", 48) })},
		{name: "another payload in the release", edit: measured(func(profile *ComputePolicyProfile) { profile.PayloadRootSha256 = strings.Repeat("6", 64) })},
		{name: "measurements the sums do not list", edit: files(func(files *CloudReleaseFiles) { files.Measurements = append(files.Measurements, '\n') })},
		{name: "another RTMR2 in the policy", edit: func(t *testing.T, world *testCloudEnclaveDaemonWorld) {
			world.verify.profile.Rtmr2 = strings.Repeat("66", 48)
		}},
		{name: "a policy that pins no root of Google's", edit: func(t *testing.T, world *testCloudEnclaveDaemonWorld) { world.verify.provider.Roots = nil }},

		{name: "no endorsement", made: true, edit: func(t *testing.T, world *testCloudEnclaveDaemonWorld) { world.release.endorsement = nil }},
		{name: "an endorsement of another firmware", made: true, edit: func(t *testing.T, world *testCloudEnclaveDaemonWorld) {
			world.release.endorsement = world.release.endorse(t, world.release.endorser, bytes.Repeat([]byte{0x66}, 48))
		}},
		{name: "an endorsement changed after it was signed", made: true, edit: func(t *testing.T, world *testCloudEnclaveDaemonWorld) {
			world.release.endorsement[len(world.release.endorsement)-1] ^= 1
		}},
		{name: "an endorsement under another root", made: true, edit: func(t *testing.T, world *testCloudEnclaveDaemonWorld) {
			forger := newTestGceEndorser(t)
			forger.root = newTestGcePki(t, "another root", testGceRsaKey(t, 3), nil, true, 24*time.Hour)
			forger.signer = newTestGcePki(t, "another signer", testGceRsaKey(t, 4), forger.root, false, 24*time.Hour)
			forger.intermediate = forger.root
			world.release.endorsement = world.release.endorse(t, forger, world.release.mrtd)
		}},
	}
	for _, fault := range append([]fault{{name: ""}}, faults...) {
		world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
		if fault.edit != nil {
			fault.edit(t, world)
		}
		created := &CloudCreateResult{}
		rpcErr := world.rpc.call(t, DaemonModeControl, DaemonMethodCloudCreate, testCloudEnclaveCreateParams(CloudKindIndexerEnclave), true, created)
		if fault.name == "" {
			if rpcErr != nil || created.Pending != "admission" || len(world.posted(t)) != 1 {
				t.Fatalf("with everything sound: %+v, %+v", created, rpcErr)
			}
			if want := []string{world.release.version, ComputePolicyCpuTdx}; !slices.Equal(world.release.reads, want) {
				t.Fatalf("the device read %v, not %v", world.release.reads, want)
			}
			continue
		}
		if rpcErr == nil || !strings.Contains(rpcErr.Message, CloudCodeEvidence) {
			t.Errorf("%s: %+v, %+v", fault.name, created, rpcErr)
		}
		made := 0
		if fault.made {
			made = 1
		}
		if world.adapter.count("create") != made || world.minter.count() != made || world.adapter.count("delete_vm") != made {
			t.Errorf("%s: %d VMs made, %d invites, %d VMs deleted", fault.name, world.adapter.count("create"), world.minter.count(), world.adapter.count("delete_vm"))
		}
		if len(world.posted(t)) != 0 || len(world.takes.seen()) != 0 {
			t.Errorf("%s: something was admitted or provisioned", fault.name)
		}
	}
}

// What the check lacks before an enclave can be offered (CloudEnclaveProviderArgs.ReleaseMissing): with a machine that can
// prove its boot, the release is read in the background, once, and only one that verifies and lists the image the policy
// pins opens the cloud. Each fault keeps it closed, and a release that didn't read is tried again after the interval.
func TestCloudEnclaveReleaseMissing(t *testing.T) {
	shapes := map[string]string{"cpu-2": "n2d-standard-2", "cpu-4": "c3-standard-4"}
	reads := func(release *testCloudEnclaveRelease) int {
		release.stateLock.Lock()
		defer release.stateLock.Unlock()
		return len(release.reads)
	}
	// the answer once no read runs
	settled := func(t *testing.T, provider *CloudEnclaveProvider) string {
		t.Helper()
		provider.releaseMissing(CloudGcp, shapes)
		evsTestAwait(t, "the end of the release's reading", func() bool {
			provider.stateLock.Lock()
			defer provider.stateLock.Unlock()
			return !provider.readsRelease
		})
		return provider.releaseMissing(CloudGcp, shapes)
	}
	world := newTestCloudEnclaveWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	if world.provider.releaseMissing(CloudGcp, shapes) == "" {
		t.Fatal("open before a release was read")
	}
	if missing := settled(t, world.provider); missing != "" {
		t.Fatalf("with everything sound: %s", missing)
	}
	if count := reads(world.release); count != 1 {
		t.Errorf("the release was read %d times", count)
	}
	for cloud, machineTypes := range map[string]map[string]string{
		CloudGcp: {"cpu-2": "n2d-standard-2"}, CloudAws: {"cpu-2": "m6a.large"}, "azure": shapes,
	} {
		if world.provider.releaseMissing(cloud, machineTypes) == "" {
			t.Errorf("%s is open on %v", cloud, machineTypes)
		}
	}
	if world.provider.releaseMissing(CloudGcp, nil) == "" {
		t.Error("open with no machine offered")
	}
	// the kept release doesn't hold for a policy that pins another image, nor for one that no longer reads
	world.verify.profile.Rtmr2 = strings.Repeat("66", 48)
	if world.provider.releaseMissing(CloudGcp, shapes) == "" {
		t.Error("open with another image in the policy")
	}
	world.provider.args.Policy = func() (*ComputePolicy, error) { return nil, ErrCloudEnclaveEvidence }
	if world.provider.releaseMissing(CloudGcp, shapes) == "" {
		t.Error("open with no policy")
	}

	for name, edit := range map[string]func(world *testCloudEnclaveWorld){
		"nothing reads a release": func(world *testCloudEnclaveWorld) { world.provider.args.Release = nil },
		"one kind of key": func(world *testCloudEnclaveWorld) {
			world.provider.args.ReleaseKeys = &releasesig.Keys{Ed25519: world.release.release.keys.Ed25519}
		},
		"collateral through the broker's cache": func(world *testCloudEnclaveWorld) { world.provider.args.Collateral = world.verify.tdx.client },
		"keys that are not this build's":        func(world *testCloudEnclaveWorld) { world.provider.args.ReleaseKeys = nil },
		"no signature":                          func(world *testCloudEnclaveWorld) { world.release.release.files.Signatures = nil },
		"no registers in the release":           func(world *testCloudEnclaveWorld) { world.release.measure(t, nil) },
		"no root of Google's in the policy":     func(world *testCloudEnclaveWorld) { world.verify.provider.Roots = nil },
	} {
		world := newTestCloudEnclaveWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
		edit(world)
		if settled(t, world.provider) == "" {
			t.Errorf("%s: open", name)
		}
	}

	// a page that is opened often asks once in the interval, and again after it
	world = newTestCloudEnclaveWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	files := world.release.release.files
	world.release.release.files = nil
	for range 3 {
		if settled(t, world.provider) == "" {
			t.Fatal("open with a release that doesn't read")
		}
	}
	if count := reads(world.release); count != 1 {
		t.Errorf("asked %d times within the interval", count)
	}
	world.release.release.files = files
	world.clock.After(DefaultAttestSettings().FetchMinInterval)
	if missing := settled(t, world.provider); missing != "" {
		t.Errorf("after the interval: %s", missing)
	}
}

// An AWS incarnation through the device's own enclave verifier: a report AWS's VLEK signed, of the measurement the release
// lists for the VM's machine type and the policy pins, passes; the same report without a release, for a machine type the
// release lists another measurement or none for, under a release that lists another, and one its chip's VCEK signed are
// refused.
func TestEnclaveVerifyAwsHoldsTheReportToTheRelease(t *testing.T) {
	bootstrap := testEnclaveCloudBootstrap(t, EnclaveProviderAws, testConfigId("an AWS maker"))
	type beside struct {
		provides    *CloudEnclaveProviderArgs
		machineType string
	}
	newWorld := func() (*testEnclaveVerifyWorld, *EnclaveVerifyArgs, *beside) {
		world := newTestEnclaveVerifyWorldOf(t, ComputePolicyCpuSnp, bootstrap)
		world.provider.Id, world.provider.Label = EnclaveProviderAws, ComputeLabelA1
		world.snp.signWithVlek()
		args := world.args(world.evidence(world.nonce, bootstrap, world.keys, nil))
		args.Answer.CertificateTable = world.snp.table()
		version := world.parsed.GetImageVersion()
		release := newTestCloudReleaseOf(t, version, testCloudReleaseManifestOf(version, hex.EncodeToString(world.snp.report.Measurement)))
		return world, args, &beside{machineType: "m6a.large", provides: &CloudEnclaveProviderArgs{
			Release: testCloudReleaseFiles{files: release.files}, ReleaseKeys: release.keys,
			Collateral: testCloudEgressCollateral{AttestCollateralClient: world.snp.client},
		}}
	}
	world, args, sound := newWorld()
	args.cloud = testCloudReleaseBeside(t, args, sound.machineType, sound.provides)
	verified, err := world.verifier.Verify(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	// SEV-SNP measures the firmware alone, so the label is AP whatever the policy's line says (D-ENC-20)
	if verified.Result.GetProvider() != EnclaveProviderAws || verified.Result.GetLabel() != string(ComputeLabelAp) || verified.Pass.Snp.Signer != AttestSnpSignerVlek {
		t.Fatalf("the result %v", verified.Result)
	}
	for _, refusal := range []struct {
		name  string
		edit  func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs, beside *beside)
		check string
		// whether nothing at all is brought beside the evidence
		alone bool
	}{
		{name: "nothing beside the evidence", check: AttestCheckRelease, alone: true},
		{name: "no release", check: AttestCheckRelease, edit: func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs, beside *beside) {
			beside.provides.Release = nil
		}},
		{name: "a release that does not read", check: AttestCheckRelease, edit: func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs, beside *beside) {
			beside.provides.Release = testCloudReleaseFiles{}
		}},
		{name: "no keys", check: AttestCheckRelease, edit: func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs, beside *beside) {
			beside.provides.ReleaseKeys = &releasesig.Keys{}
		}},
		{name: "no collateral client", check: AttestCheckRelease, edit: func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs, beside *beside) {
			beside.provides.Collateral = nil
		}},
		{name: "a machine type listed with another measurement", check: AttestCheckRelease, edit: func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs, beside *beside) {
			beside.machineType = "m6a.xlarge"
		}},
		{name: "a machine type the release does not list", check: AttestCheckRelease, edit: func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs, beside *beside) {
			beside.machineType = "m6a.2xlarge"
		}},
		{name: "a release that lists another measurement", check: AttestCheckRelease, edit: func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs, beside *beside) {
			version := world.parsed.GetImageVersion()
			other := newTestCloudReleaseOf(t, version, testCloudReleaseManifestOf(version, strings.Repeat("66", 48)))
			beside.provides.Release, beside.provides.ReleaseKeys = testCloudReleaseFiles{files: other.files}, other.keys
		}},
		{name: "a report the chip's own key signed", check: AttestTeeCheckSignature, edit: func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs, beside *beside) {
			world.snp.report.SignerInfo = 0
			world.snp.serve()
			args.Answer.Evidence, args.Answer.CertificateTable = world.evidence(world.nonce, world.bootstrap, world.keys, nil), nil
		}},
		{name: "a report for another nonce", check: AttestTeeCheckBinding, edit: func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs, beside *beside) {
			args.Nonce = bytes.Repeat([]byte{0x42}, 32)
		}},
	} {
		world, args, beside := newWorld()
		if refusal.edit != nil {
			refusal.edit(world, args, beside)
		}
		if !refusal.alone {
			args.cloud = testCloudReleaseBeside(t, args, beside.machineType, beside.provides)
		}
		verified, err := world.verifier.Verify(t.Context(), args)
		if verified != nil || EnclaveVerifyCheckOf(err) != EnclaveVerifyCheckAttest || !slices.Equal(AttestChecksOf(err), []string{refusal.check}) {
			t.Errorf("%s: admitted %t, %v", refusal.name, verified != nil, err)
		}
		if world.attest.Passes().Len() != 0 {
			t.Errorf("%s: a refused report left a pass", refusal.name)
		}
	}
}

// Google's SEV-SNP stays refused with a sound release and endorsement beside it where the answer has no Shielded VM quote.
func TestEnclaveVerifyGcpSnpRefusedWithoutTheVmsQuote(t *testing.T) {
	bootstrap := testEnclaveCloudBootstrap(t, EnclaveProviderGcp, testConfigId("a Google maker"))
	world := newTestEnclaveVerifyWorldOf(t, ComputePolicyCpuSnp, bootstrap)
	endorser := newTestGceEndorser(t)
	world.provider.Id, world.provider.Roots = EnclaveProviderGcp, endorser.provider().Roots
	golden := endorser.golden()
	golden.snp = map[uint32][]byte{2: world.snp.report.Measurement}
	endorsement := endorser.endorse(t, golden)
	version := world.parsed.GetImageVersion()
	release := newTestCloudReleaseOf(t, version, testCloudReleaseManifestOf(version, strings.Repeat("55", 48)))
	args := world.args(world.evidence(world.nonce, bootstrap, world.keys, nil))
	args.cloud = testCloudReleaseBeside(t, args, "n2d-standard-2", &CloudEnclaveProviderArgs{
		Release: testCloudReleaseFiles{files: release.files}, ReleaseKeys: release.keys,
		Collateral: &testCloudGceCollateral{
			testCloudEgressCollateral: testCloudEgressCollateral{AttestCollateralClient: world.snp.client},
			endorsements:              map[string][]byte{ComputePolicyCpuSnp + " " + hex.EncodeToString(world.snp.report.Measurement): endorsement},
		},
	})
	if verified, err := world.verifier.Verify(t.Context(), args); verified != nil || EnclaveVerifyCheckOf(err) != EnclaveVerifyCheckAttest {
		t.Fatalf("admitted %t, %v", verified != nil, err)
	}
	if world.attest.Passes().Len() != 0 {
		t.Fatal("a refused report left a pass")
	}
}

// The hosts of the source's test: the release's page, its object store and Google's bucket.
const (
	testCloudReleasePage   = "releases.example"
	testCloudReleaseStore  = "objects.example"
	testCloudReleaseGoogle = "endorsements.example"
)

// An egress to one TLS server that holds the test's hosts, and the names it was asked for.
type testCloudReleaseEgress struct {
	server *httptest.Server

	stateLock sync.Mutex
	sessions  []AclComputeEgress
	hosts     []string
}

// See ServiceEgressDialer.
func (self *testCloudReleaseEgress) Session(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sessions = append(self.sessions, args.Egress)
	return self, nil
}

// See ServiceEgressDialSession.
func (self *testCloudReleaseEgress) Exit() (Id, string) {
	return Id{}, ""
}

// See ServiceEgressDialSession.
func (self *testCloudReleaseEgress) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.hosts = append(self.hosts, host)
	return []netip.Addr{netip.MustParseAddr("192.0.2.30")}, nil
}

// See ServiceEgressDialSession.
func (self *testCloudReleaseEgress) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	if len(addrs) != 1 || port != 443 {
		return nil, fmt.Errorf("dialed %v at port %d", addrs, port)
	}
	dialer := &net.Dialer{}
	return dialer.DialContext(ctx, "tcp", self.server.Listener.Addr().String())
}

// See ServiceEgressDialSession.
func (self *testCloudReleaseEgress) Close() error {
	return nil
}

// The device's source reads the four files of the release B names through its own egress, and its measurements where the
// sums list them, following the page's redirect to its store; the collateral client on that egress reads an endorsement by
// its measurement; a file that is missing, too large or behind a redirect to plain http
// or without end is an error, and a version no release has asks nothing.
func TestCloudEnclaveReleaseSourceReadsThroughOwnEgress(t *testing.T) {
	files := map[string]string{
		"SHA256SUMS": strings.Repeat("0", 64) + "  " + cloudReleaseMeasurementsName + "\n", releasesig.SigName: "one signature",
		releasesig.SigsName: "both signatures", cloudReleaseManifestName: "the manifest", cloudReleaseMeasurementsName: "the measurements",
	}
	// how the page answers the manifest: "" as the other files
	manifestFault := atomic.Value{}
	manifestFault.Store("")
	authority := newTestCollateralPki(t, "Test web root", nil, true, nil)
	leaf := newTestCollateralPki(t, testCloudReleasePage, authority, false, func(template *x509.Certificate) {
		template.DNSNames = []string{testCloudReleasePage, testCloudReleaseStore, testCloudReleaseGoogle}
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		name, ofRelease := strings.CutPrefix(request.URL.Path, "/download/v2027.1.3/")
		fault := manifestFault.Load().(string)
		switch {
		case request.Host == testCloudReleaseGoogle:
			fmt.Fprint(writer, request.URL.Path)
		case !ofRelease || files[name] == "" || (name == cloudReleaseManifestName && fault == "missing"):
			http.NotFound(writer, request)
		case name == cloudReleaseManifestName && fault == "large":
			writer.Write(make([]byte, DefaultAttestSettings().CloudReleaseManifestMaxByteCount+1))
		case name == cloudReleaseManifestName && fault == "plain":
			http.Redirect(writer, request, "http://"+testCloudReleaseStore+request.URL.Path, http.StatusFound)
		case name == cloudReleaseManifestName && fault == "endless", request.Host == testCloudReleasePage:
			http.Redirect(writer, request, "https://"+testCloudReleaseStore+request.URL.Path, http.StatusFound)
		default:
			fmt.Fprint(writer, files[name])
		}
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.certificate.Raw}, PrivateKey: leaf.key}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	pool := x509.NewCertPool()
	pool.AddCert(authority.certificate)
	settings := DefaultAttestSettings()
	settings.CloudReleaseUrl, settings.GceEndorsementUrl = "https://"+testCloudReleasePage+"/download", "https://"+testCloudReleaseGoogle
	egress := &testCloudReleaseEgress{server: server}
	source, err := NewCloudEnclaveReleaseSource(&CloudEnclaveReleaseSourceArgs{Egress: egress, RootCAs: pool, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}

	read, err := source.ReleaseFiles(t.Context(), "2027.1.3")
	if err != nil {
		t.Fatal(err)
	}
	if string(read.Sums) != files["SHA256SUMS"] || string(read.Signature) != "one signature" || string(read.Signatures) != "both signatures" ||
		string(read.Manifest) != "the manifest" || string(read.Measurements) != "the measurements" {
		t.Fatalf("read %+v", read)
	}
	if !slices.Equal(egress.sessions, []AclComputeEgress{AclComputeEgressAuto}) || !slices.Contains(egress.hosts, testCloudReleaseStore) {
		t.Fatalf("the files left by %v to %v", egress.sessions, egress.hosts)
	}
	measurement := bytes.Repeat([]byte{0x0a}, 48)
	collateral, err := NewCloudAttestCollateralClient(&AttestCollateralClientArgs{Egress: egress, VendorRootCAs: pool, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	endorsement, err := collateral.gceEndorsement(t.Context(), ComputePolicyCpuTdx, measurement)
	if err != nil || !strings.HasSuffix(string(endorsement), "/tdx/"+strings.Repeat("0a", 48)+".binarypb") {
		t.Fatalf("the endorsement %q: %v", endorsement, err)
	}
	measured := files["SHA256SUMS"]
	files["SHA256SUMS"] = "the sums"
	if read, err := source.ReleaseFiles(t.Context(), "2027.1.3"); err != nil || read.Measurements != nil {
		t.Errorf("a release without measurements: %+v, %v", read, err)
	}
	files["SHA256SUMS"], files[cloudReleaseMeasurementsName] = measured, ""
	if read, err := source.ReleaseFiles(t.Context(), "2027.1.3"); read != nil || err == nil {
		t.Errorf("measurements the sums list and the page lacks: %+v, %v", read, err)
	}
	files[cloudReleaseMeasurementsName] = "the measurements"
	for _, fault := range []string{"missing", "large", "plain", "endless"} {
		manifestFault.Store(fault)
		if read, err := source.ReleaseFiles(t.Context(), "2027.1.3"); read != nil || err == nil {
			t.Errorf("a %s manifest: %+v, %v", fault, read, err)
		}
	}
	asked := len(egress.sessions)
	for _, version := range []string{"", "latest", "../2027.1.3", "2027.1.3/..", "2027.1.3?x"} {
		if read, err := source.ReleaseFiles(t.Context(), version); read != nil || err == nil {
			t.Errorf("version %q: %+v, %v", version, read, err)
		}
	}
	if len(egress.sessions) != asked {
		t.Error("a version no release has was asked for")
	}
	if source, err := NewCloudEnclaveReleaseSource(&CloudEnclaveReleaseSourceArgs{}); source != nil || !errors.Is(err, ErrCloudReleaseRefused) {
		t.Errorf("a source with no egress: %v", err)
	}
}

// The wizard a Sidecar makes itself, as ur daemon and the apps ask it to, holds a cloud enclave to its release: its
// provider reads it through that Sidecar's own egress, under the keys built in, and its collateral never asks the
// broker's cache.
func TestSidecarCloudWizardChecksTheRelease(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	settings := testSidecarSettings(newTestSidecarPlatform())
	settings.Attest = DefaultAttestSettings()
	settings.Attest.FetchBaseUrls = []string{}
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	wizard, err := sidecar.NewCloudWizardOn(&CloudWizardHostArgs{Adapters: map[string]CloudAdapter{CloudGcp: newTestCloudAdapter(CloudGcp)}})
	if err != nil {
		t.Fatal(err)
	}
	provider := wizard.args.Enclaves
	if provider == nil {
		t.Fatal("the wizard has no enclave provider")
	}
	for _, cloud := range []string{CloudGcp, CloudAws} {
		if missing := provider.releaseCheckMissing(cloud); missing != "" {
			t.Errorf("no release is checked for %s: %s", cloud, missing)
		}
		// the check is there, and something it asks isn't: no enclave is offered. The machines of both clouds can prove their
		// boot, and this tree's policy pins no image
		if provider.args.ReleaseMissing == nil {
			t.Fatal("the wizard's provider doesn't say what its check lacks")
		}
		missing := provider.args.ReleaseMissing(cloud)
		if missing == "" {
			t.Errorf("%s is open", cloud)
		}
		for shape, machineType := range DefaultCloudSettings().Clouds[cloud].ShapeMachineTypes {
			if want := cloudEnclaveProofMissing(cloud, machineType); want != "" {
				t.Errorf("%s's %s on %s: %q, want %q", cloud, shape, machineType, missing, want)
			}
		}
	}
	for _, offer := range wizard.Clouds() {
		if slices.ContainsFunc(offer.Kinds, cloudEnclaveKind) {
			t.Errorf("%s offers %v", offer.Cloud, offer.Kinds)
		}
	}
	if provider.releaseCheckMissing("azure") == "" || provider.releaseKeys() != &releasesig.ReleaseKeys {
		t.Error("a cloud of no one's is checked, or keys that are not built in")
	}
	source, ok := provider.args.Release.(*cloudEnclaveEgressSource)
	if !ok {
		t.Fatalf("the release is read by a %T", provider.args.Release)
	}
	if dialer, ok := source.egress.(*sidecarServiceEgressDialer); !ok || dialer.sidecar != sidecar {
		t.Error("the release is not read through this Sidecar's egress")
	}
	// this tree's embedded policy pins nothing, so nothing is made
	if _, _, err := provider.NewBootstrap(&CloudEnclaveBootstrapArgs{Cloud: CloudGcp, Role: protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER, EnclaveId: NewEnclaveId()}); err == nil {
		t.Error("a policy with no image made a B")
	}
}

// A world's collateral client standing in for one with no cache, and the endorsements Google's stand-in publishes, by
// CPU type and measurement.
type testCloudGceCollateral struct {
	testCloudEgressCollateral
	endorsements map[string][]byte
	// what the next fetches of one fail with
	errs []error
}

// See cloudAttestCollateralGetter.
func (self *testCloudGceCollateral) gceEndorsement(ctx context.Context, cpu string, measurement []byte) ([]byte, error) {
	if 0 < len(self.errs) {
		err := self.errs[0]
		self.errs = self.errs[1:]
		return nil, attestTeeRefusal(cpu, AttestTeeCheckCollateral, "%w", err)
	}
	endorsement := self.endorsements[cpu+" "+hex.EncodeToString(measurement)]
	if endorsement == nil {
		return nil, attestTeeRefusal(cpu, AttestTeeCheckCollateral, "no endorsement of the measurement is published")
	}
	return endorsement, nil
}

// One Google Cloud incarnation, its release and Google's stand-in beside it.
type testCloudReleaseWorld struct {
	*testCloudEnclaveWorld
	machineType  string
	google       *testGceVtpm
	vtpm         ShieldedVtpmForTest
	release      *testCloudRelease
	measurements *CloudReleaseMeasurements
	asked        []string
	// the files of releases beside that one, by version
	others map[string]*CloudReleaseFiles
	// what the next reads of the release fail with
	releaseErrs []error
}

// A world of cpu: SEV-SNP is n2d-standard-2 on Milan, TDX c3-standard-4, each profile taking Google's endorsement and
// the release listing the registers the profile pins.
func newTestCloudReleaseWorld(t *testing.T, cpu string) *testCloudReleaseWorld {
	t.Helper()
	endorser, google := newTestGceEndorser(t), newTestGceVtpm(t, false)
	golden := endorser.golden()
	world := &testCloudReleaseWorld{google: google}
	collateral := &testCloudGceCollateral{endorsements: map[string][]byte{}}
	machine := &CloudReleaseGcpMachine{Cpu: cpu}
	world.testCloudEnclaveWorld = newTestCloudEnclaveWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	verify := world.verify
	if cpu == ComputePolicyCpuTdx {
		world.machineType, machine.Vcpus = "c3-standard-4", 4
		golden.tdxMrtds = [][]byte{verify.tdx.body.mrTd[:]}
		machine.Rtmr0, machine.Rtmr1, machine.Rtmr2, machine.Rtmr3 = verify.profile.Rtmr0, verify.profile.Rtmr1, verify.profile.Rtmr2, verify.profile.Rtmr3
		verify.profile.Mrtd = ""
		collateral.AttestCollateralClient = verify.tdx.client
		collateral.endorsements[cpu+" "+hex.EncodeToString(verify.tdx.body.mrTd[:])] = endorser.endorse(t, golden)
	} else {
		snp := newTestSnpWorld(t)
		// the guest holds keys, so neither its policy nor its platform has SMT
		snp.report.PlatformInfo &^= 1
		snp.report.Policy = sevabi.SnpPolicyToBytes(sevabi.SnpPolicy{ABIMajor: 1, ABIMinor: 58, PageSwapDisable: true})
		verify = newTestEnclaveVerifyWorldOn(t, nil, snp, world.bootstrap)
		// the same VM: the keys of the sidecar it enrolled as, and the profile's end the admission takes
		verify.keys, verify.provider.Id, verify.profile.ExpiresMs = world.verify.keys, EnclaveProviderGcp, world.expiresMs
		world.machineType, machine.Vcpus = "n2d-standard-2", 2
		golden.snp[2] = snp.report.Measurement
		verify.profile.Measurement, verify.profile.Replayed = "", google.replayed()
		machine.Replayed = google.replayed()
		collateral.AttestCollateralClient = snp.client
		collateral.endorsements[cpu+" "+hex.EncodeToString(snp.report.Measurement)] = endorser.endorse(t, golden)
	}
	verify.profile.Endorsement = ComputePolicyEndorsementGce
	verify.provider.Roots = []*ComputePolicyProviderRoot{
		{Name: ComputePolicyRootGceEndorsement, Sha256: endorser.root.sha256()},
		{Name: ComputePolicyRootGceVtpmAk, Sha256: google.root.sha256()},
	}
	args := *world.provider.args
	args.Verifier, args.Collateral, args.Release = verify.verifier, collateral, world
	world.release = newTestCloudReleaseOf(t, verify.parsed.GetImageVersion(), testCloudReleaseManifestOf(verify.parsed.GetImageVersion(), strings.Repeat("55", 48)))
	args.ReleaseKeys = world.release.keys
	provider, err := NewCloudEnclaveProvider(&args)
	if err != nil {
		t.Fatal(err)
	}
	world.verify, world.provider = verify, provider
	machine.MachineType = world.machineType
	world.vtpm = google.shielded(t)

	world.measurements = &CloudReleaseMeasurements{
		Format: cloudReleaseMeasurementsFormat, Version: world.verify.parsed.GetImageVersion(), SidecarCommit: strings.Repeat("c", 40),
		Gcp: &CloudReleaseGcpMeasurements{
			ImageSha256: strings.Repeat("2", 64), PayloadRootSha256: world.verify.profile.PayloadRootSha256,
			Certificates: [][]byte{google.intermediate.certificate.Raw, google.root.certificate.Raw}, Machines: []*CloudReleaseGcpMachine{machine},
		},
	}
	world.publish(t)
	return world
}

// See CloudEnclaveReleaseSource.
func (self *testCloudReleaseWorld) ReleaseFiles(ctx context.Context, version string) (*CloudReleaseFiles, error) {
	self.asked = append(self.asked, version)
	if 0 < len(self.releaseErrs) {
		err := self.releaseErrs[0]
		self.releaseErrs = self.releaseErrs[1:]
		return nil, err
	}
	if other := self.others[version]; other != nil {
		return other, nil
	}
	return self.release.files, nil
}

// Signs the release again with its measurements as they now stand.
func (self *testCloudReleaseWorld) publish(t *testing.T) {
	t.Helper()
	encoded, err := json.Marshal(self.measurements)
	if err != nil {
		t.Fatal(err)
	}
	self.release.signWith(t, self.release.files.Manifest, encoded)
}

// The answer the VM writes: the world's evidence and, on SEV-SNP, the vTPM's quote with H in PCR 15, as the guest's own
// quoter makes it (enclave_guest_vtpm.go).
func (self *testCloudReleaseWorld) answer(t *testing.T) *protocol.EnclaveEvidenceAnswer {
	t.Helper()
	keys := self.verify.keys
	answer := &protocol.EnclaveEvidenceAnswer{Evidence: self.verify.evidence(self.verify.nonce, self.bootstrap, keys, nil), Keys: keys}
	if self.verify.cpu == ComputePolicyCpuSnp {
		keysSha256, err := EnclavePublicKeysSha256(keys)
		if err != nil {
			t.Fatal(err)
		}
		if len(self.vtpm.GuestExtends()) == 0 {
			self.vtpm.Extend(attestGceVtpmBindingPcr, sha256.Sum256(keysSha256[:]))
		}
		answer.VtpmQuote, err = quoteEnclaveGceVtpm(self.vtpm, self.verify.nonce, DefaultEnclaveGuestCloudSettings(), DefaultEnclaveFormatSettings())
		if err != nil {
			t.Fatal(err)
		}
	}
	return answer
}

// Verify over a VM whose console holds answer, and how often the VM was deleted.
func (self *testCloudReleaseWorld) verifyAnswer(t *testing.T, answer *protocol.EnclaveEvidenceAnswer) (*CloudEnclaveVerified, int, error) {
	t.Helper()
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	vm := &testCloudEnclaveVm{consoles: [][]byte{append([]byte(self.bootLines()), self.frame(t, encoded)...)}}
	args := self.args(vm)
	args.MachineType = self.machineType
	verified, err := self.provider.Verify(context.Background(), args)
	_, deletes := vm.counts()
	return verified, deletes, err
}

// A Google Cloud enclave passes on both CPU types where its evidence, the policy's profile and the signed release agree:
// on an EPYC 7003 (Milan) machine by the custodian the own-cloud row names and at label AP, on TDX at the row's A1. The
// release is read once, for the version B names, and the incarnation is then admitted.
func TestCloudEnclaveGoogleHeldToRelease(t *testing.T) {
	for _, cpu := range []string{ComputePolicyCpuSnp, ComputePolicyCpuTdx} {
		world := newTestCloudReleaseWorld(t, cpu)
		verified, deletes, err := world.verifyAnswer(t, world.answer(t))
		if err != nil || deletes != 0 {
			t.Fatalf("%s: %v, %d deletions", cpu, err, deletes)
		}
		label := ComputeLabelAp
		if cpu == ComputePolicyCpuTdx {
			label = ComputeLabelA1
		}
		result := verified.Enclave.Result
		if result.GetCpu() != cpu || result.GetLabel() != string(label) || result.GetHolder() != inferTeeCustodian ||
			result.GetCustodian() != "Google Cloud, us-central1" || result.GetProfileId() != world.verify.profile.Id {
			t.Fatalf("%s: the result %v", cpu, result)
		}
		if !slices.Equal(world.asked, []string{world.verify.parsed.GetImageVersion()}) {
			t.Fatalf("%s: the releases read %q", cpu, world.asked)
		}
		if _, err := world.provider.Admit(context.Background(), verified, SidecarActConfirmed, nil); err != nil {
			t.Fatalf("%s: %v", cpu, err)
		}
		admit := world.admit.posted(t)
		if !bytes.Equal(admit.GetSidecarId(), world.enrolled.SidecarId.Bytes()) || admit.GetNotAfter() != world.expiresMs {
			t.Fatalf("%s: the admission %v", cpu, admit)
		}
	}
}

// Each thing that does not hold refuses the Milan VM by its check, deletes it and admits nothing: this device reads no
// release, the release is not signed, carries no measurements, measures another payload, another PCR
// event or another machine type; the answer has no vTPM quote or one for another nonce; Google publishes no endorsement;
// and a region no custodian is named for, where Milan has no one to vouch for it, or one in a country of concern, whose
// custodian's place refuses it.
func TestCloudEnclaveGoogleReleaseRefusals(t *testing.T) {
	for _, refused := range []struct {
		name  string
		edit  func(world *testCloudReleaseWorld, answer *protocol.EnclaveEvidenceAnswer)
		check string
		cause error
		// what the refusal says beside its check, empty where the check alone tells it apart
		reason string
	}{
		{name: "no release source", check: AttestCheckRelease, cause: errCloudReleaseSignature, edit: func(world *testCloudReleaseWorld, answer *protocol.EnclaveEvidenceAnswer) {
			world.provider.args.Release = nil
		}},
		{name: "a release not signed", check: AttestCheckRelease, cause: errCloudReleaseSignature, edit: func(world *testCloudReleaseWorld, answer *protocol.EnclaveEvidenceAnswer) {
			world.release.files.Signatures = nil
		}},
		{name: "a release without measurements", check: AttestCheckRelease, cause: errCloudReleaseUnlisted, edit: func(world *testCloudReleaseWorld, answer *protocol.EnclaveEvidenceAnswer) {
			world.release.sign(t, world.release.files.Manifest)
		}},
		{name: "another payload root", check: AttestCheckRelease, cause: errCloudReleaseUnlisted, edit: func(world *testCloudReleaseWorld, answer *protocol.EnclaveEvidenceAnswer) {
			world.measurements.Gcp.PayloadRootSha256 = strings.Repeat("6", 64)
			world.publish(t)
		}},
		{name: "another PCR event", check: AttestCheckRelease, cause: errCloudReleaseUnlisted, edit: func(world *testCloudReleaseWorld, answer *protocol.EnclaveEvidenceAnswer) {
			world.measurements.Gcp.Machines[0].Replayed[1].Events[0] = strings.Repeat("6", 64)
			world.publish(t)
		}},
		{name: "another machine type", check: AttestCheckRelease, cause: errCloudReleaseUnlisted, edit: func(world *testCloudReleaseWorld, answer *protocol.EnclaveEvidenceAnswer) {
			world.machineType = "n2d-standard-8"
		}},
		{name: "a vCPU count the endorsement does not list", check: AttestTeeCheckMeasurement, edit: func(world *testCloudReleaseWorld, answer *protocol.EnclaveEvidenceAnswer) {
			world.measurements.Gcp.Machines[0].Vcpus = 8
			world.publish(t)
		}},
		{name: "no vTPM quote", check: AttestTeeCheckFormat, edit: func(world *testCloudReleaseWorld, answer *protocol.EnclaveEvidenceAnswer) {
			answer.VtpmQuote = nil
		}},
		{name: "a quote for another nonce", check: AttestTeeCheckBinding, edit: func(world *testCloudReleaseWorld, answer *protocol.EnclaveEvidenceAnswer) {
			quote, err := quoteEnclaveGceVtpm(world.vtpm, bytes.Repeat([]byte{0x42}, 32), DefaultEnclaveGuestCloudSettings(), DefaultEnclaveFormatSettings())
			if err != nil {
				t.Fatal(err)
			}
			answer.VtpmQuote = quote
		}},
		{name: "no endorsement published", check: AttestTeeCheckCollateral, edit: func(world *testCloudReleaseWorld, answer *protocol.EnclaveEvidenceAnswer) {
			world.provider.args.Collateral.(*testCloudGceCollateral).endorsements = nil
		}},
		{name: "a region with no named place", check: AttestTeeCheckPolicy, edit: func(world *testCloudReleaseWorld, answer *protocol.EnclaveEvidenceAnswer) {
			world.settings.GcpRegionPlaces = nil
		}},
		{name: "a region in a country of concern", check: AttestTeeCheckPolicy, reason: "the country-of-concern rule", edit: func(world *testCloudReleaseWorld, answer *protocol.EnclaveEvidenceAnswer) {
			for region := range world.settings.GcpRegionPlaces {
				world.settings.GcpRegionPlaces[region] = CloudRegionPlace{Country: "HK"}
			}
		}},
	} {
		world := newTestCloudReleaseWorld(t, ComputePolicyCpuSnp)
		answer := world.answer(t)
		refused.edit(world, answer)
		verified, deletes, err := world.verifyAnswer(t, answer)
		if verified != nil || !errors.Is(err, ErrCloudEnclaveEvidence) || deletes != 1 || len(world.admit.delta.postsSoFar()) != 0 {
			t.Errorf("%s: %v, %d deletions", refused.name, err, deletes)
			continue
		}
		// the TDX reading of a report refuses by its format first; what refused the evidence is the last
		if checks := AttestChecksOf(err); refused.check != "" && (len(checks) == 0 || checks[len(checks)-1] != refused.check) {
			t.Errorf("%s: ATTEST's checks %q: %v", refused.name, checks, err)
		}
		if refused.cause != nil && !errors.Is(err, refused.cause) {
			t.Errorf("%s: %v is not %v", refused.name, err, refused.cause)
		}
		if !strings.Contains(err.Error(), refused.reason) {
			t.Errorf("%s: %v does not say %q", refused.name, err, refused.reason)
		}
		// what the person reads of it
		if line := cloudEvidenceChecks(err); !strings.Contains(line, refused.check) || !strings.Contains(line, refused.reason) {
			t.Errorf("%s: the person reads %q, without %q or %q", refused.name, line, refused.check, refused.reason)
		}
	}

	// a TD quote with a vTPM's quote beside it is no form of answer
	tdx := newTestCloudReleaseWorld(t, ComputePolicyCpuTdx)
	answer := tdx.answer(t)
	answer.VtpmQuote = newTestCloudReleaseWorld(t, ComputePolicyCpuSnp).answer(t).VtpmQuote
	if verified, deletes, err := tdx.verifyAnswer(t, answer); verified != nil || deletes != 1 || !slices.Contains(AttestChecksOf(err), AttestTeeCheckFormat) {
		t.Errorf("a TD quote beside a vTPM's: %v, %d deletions", err, deletes)
	}
}

// Google's endorsement or the release's files that do not answer say nothing of the VM either: they are asked again, the
// same evidence then passes, and where they never answer the VM stands, admitted by no one, until a later check passes.
func TestCloudEnclaveGoogleStandsWhileItsReleaseGetsNoAnswer(t *testing.T) {
	offline := errors.New("no route to host")
	unavailable := &AttestCollateralError{Item: "google/launch-endorsement", Check: AttestCollateralCheckUnavailable, Err: offline}
	many := 1 + int(DefaultCloudEnclaveSettings().EvidenceWaitTimeout/DefaultCloudEnclaveSettings().EvidencePollInterval)
	for _, test := range []struct {
		name            string
		releaseErrs     []error
		endorsementErrs []error
		want            error
	}{
		{name: "each for a moment", releaseErrs: []error{offline, offline}, endorsementErrs: []error{unavailable}},
		{name: "a release never read", releaseErrs: slices.Repeat([]error{offline}, many), want: ErrCloudEnclaveUnanswered},
		{name: "an endorsement never read", endorsementErrs: slices.Repeat([]error{unavailable}, many), want: ErrCloudEnclaveUnanswered},
	} {
		for _, cpu := range []string{ComputePolicyCpuSnp, ComputePolicyCpuTdx} {
			world := newTestCloudReleaseWorld(t, cpu)
			answer := world.answer(t)
			collateral := world.provider.args.Collateral.(*testCloudGceCollateral)
			world.releaseErrs, collateral.errs = test.releaseErrs, test.endorsementErrs
			verified, deletes, err := world.verifyAnswer(t, answer)
			if (verified == nil) != (test.want != nil) || !errors.Is(err, test.want) || deletes != 0 {
				t.Fatalf("%s on %s: %v, %d deletions", test.name, cpu, err, deletes)
			}
			if test.want == nil {
				continue
			}
			if len(world.admit.delta.postsSoFar()) != 0 {
				t.Errorf("%s on %s: an unanswered check admitted the VM", test.name, cpu)
			}
			world.releaseErrs, collateral.errs = nil, nil
			if verified, deletes, err := world.verifyAnswer(t, answer); verified == nil || err != nil || deletes != 0 {
				t.Errorf("%s on %s: the check made again: %v, %d deletions", test.name, cpu, err, deletes)
			}
		}
	}
}

// The policy's provider lists SEV-SNP and pins own's image on Google Cloud's machines of it too: Google's endorsement,
// and vTPM PCRs with the binding one among them. What it returns undoes that.
func testPinShielded(provider *ComputePolicyProvider, own *ComputePolicyProfile) func() {
	profiles, cpus := provider.Profiles, provider.Cpus
	shielded := *own
	shielded.Id, shielded.Cpu, shielded.Endorsement = own.Id+"-amd", ComputePolicyCpuSnp, ComputePolicyEndorsementGce
	shielded.Replayed = []*ComputePolicyReplayed{
		{Register: "pcr4", Events: []string{strings.Repeat("34", 32)}}, {Register: "pcr15", Events: []string{strings.Repeat("31", 32)}},
	}
	provider.Profiles, provider.Cpus = append(slices.Clone(profiles), &shielded), append(slices.Clone(cpus), ComputePolicyCpuSnp)
	return func() { provider.Profiles, provider.Cpus = profiles, cpus }
}

// Has provider read no signed release until the answer runs.
func testReadNoRelease(provider *CloudEnclaveProvider) func() {
	release := provider.args.Release
	provider.args.Release = nil
	return func() { provider.args.Release = release }
}

// B is made for an image the policy pins on Google Cloud's SEV-SNP machines alone only where this device reads signed
// releases, and a create goes no further without one on any machine: it is refused before any VM.
func TestCloudEnclaveShieldedImageNeedsRelease(t *testing.T) {
	world := newTestCloudReleaseWorld(t, ComputePolicyCpuSnp)
	args := &CloudEnclaveBootstrapArgs{Cloud: EnclaveProviderGcp, Role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, EnclaveId: world.enclaveId}
	bootstrap, _, err := world.provider.NewBootstrap(args)
	if err != nil {
		t.Fatal(err)
	}
	if parsed, err := ParseEnclaveBootstrap(bootstrap, DefaultEnclaveFormatSettings()); err != nil || parsed.GetImageVersion() != world.verify.profile.GuestVersion {
		t.Fatalf("B %v, %v", parsed, err)
	}
	world.provider.args.Release = nil
	if bootstrap, _, err := world.provider.NewBootstrap(args); bootstrap != nil || CloudErrorCode(err) != CloudCodeEvidence {
		t.Fatalf("no release source: %v", err)
	}
	tdx := *world.verify.profile
	tdx.Id, tdx.Cpu, tdx.Replayed, tdx.Rtmr3 = "gcp-tdx", ComputePolicyCpuTdx, nil, strings.Repeat("36", 48)
	world.verify.provider.Cpus = []string{ComputePolicyCpuTdx, ComputePolicyCpuSnp}
	world.verify.provider.Profiles = append(world.verify.provider.Profiles, &tdx)
	if _, _, err := world.provider.NewBootstrap(args); err != nil {
		t.Fatalf("an image pinned on TDX too: %v", err)
	}

	// that image still boots on no SEV-SNP machine here, so none is made for it
	run := &cloudCreateRun{wizard: &CloudWizard{args: &CloudWizardArgs{Enclaves: world.provider}}}
	record := func(machineType string) *CloudStackRecord {
		return &CloudStackRecord{Cloud: CloudGcp, Kind: CloudKindAgentsEnclave, MachineType: machineType}
	}
	amd := record("n2d-standard-2")
	if err := run.makeEnclaveBootstrap(t.Context(), amd); CloudErrorCode(err) != CloudCodeEvidence || amd.Bootstrap != nil || amd.EnclaveId != nil {
		t.Fatalf("an SEV-SNP machine with no release source: %+v, %v", amd, err)
	}
	intel := record("c3-standard-4")
	if err := run.makeEnclaveBootstrap(t.Context(), intel); CloudErrorCode(err) != CloudCodeEvidence || intel.Bootstrap != nil || intel.EnclaveId != nil {
		t.Fatalf("a TDX machine with no release source: %+v, %v", intel, err)
	}
	world.provider.args.Release = world
	if err := run.makeEnclaveBootstrap(t.Context(), amd); err != nil || amd.Bootstrap == nil {
		t.Fatalf("an SEV-SNP machine with a release source: %+v, %v", amd, err)
	}
}

// A create on a device whose policy ended is refused for that, before any VM: the policy may well pin an image, so the
// person is not told that it pins none.
func TestCloudEnclaveCreateNamesAPolicyThatEnded(t *testing.T) {
	world := newTestCloudReleaseWorld(t, ComputePolicyCpuSnp)
	refusalUnder := func(policy func() (*ComputePolicy, error)) error {
		t.Helper()
		args := *world.provider.args
		args.Policy = policy
		provider, err := NewCloudEnclaveProvider(&args)
		if err != nil {
			t.Fatal(err)
		}
		record := &CloudStackRecord{Cloud: CloudGcp, Kind: CloudKindAgentsEnclave, MachineType: world.machineType}
		run := &cloudCreateRun{wizard: &CloudWizard{args: &CloudWizardArgs{Enclaves: provider}}}
		err = run.makeEnclaveBootstrap(t.Context(), record)
		if CloudErrorCode(err) != CloudCodeEvidence || record.Bootstrap != nil || record.EnclaveId != nil {
			t.Fatalf("made %+v, %v", record, err)
		}
		return err
	}
	ended := refusalUnder(func() (*ComputePolicy, error) { return nil, ErrComputePolicyNotCurrent })
	unpinned := refusalUnder(func() (*ComputePolicy, error) {
		policy := *world.verify.policy
		policy.Providers = nil
		return &policy, nil
	})
	if !strings.Contains(ended.Error(), "holds no current policy") || strings.Contains(ended.Error(), "pins no") {
		t.Errorf("a policy that ended: %v", ended)
	}
	if !strings.Contains(unpinned.Error(), "pins no enclave image") {
		t.Errorf("a policy that pins no image: %v", unpinned)
	}
}

// B names the newest image pinned for the CPU type of its own machine, whatever the policy lists first for the other, and
// none is made for a machine the policy pins nothing for.
func TestCloudEnclaveImageIsItsMachines(t *testing.T) {
	world := newTestCloudReleaseWorld(t, ComputePolicyCpuSnp)
	amd := world.verify.profile
	intel := *amd
	intel.Id, intel.Cpu, intel.Replayed, intel.Rtmr3 = "gcp-tdx", ComputePolicyCpuTdx, nil, strings.Repeat("36", 48)
	intel.GuestVersion, intel.PayloadRootSha256 = "2027.9.9", strings.Repeat("ab", 32)
	intel.Rtmr0, intel.Rtmr1, intel.Rtmr2 = strings.Repeat("30", 48), strings.Repeat("31", 48), strings.Repeat("32", 48)
	world.others = map[string]*CloudReleaseFiles{intel.GuestVersion: world.release.filesOf(t, &intel, "c3-standard-4", 4)}
	world.verify.provider.Cpus = []string{ComputePolicyCpuTdx, ComputePolicyCpuSnp}
	world.verify.provider.Profiles = []*ComputePolicyProfile{&intel, amd}
	run := &cloudCreateRun{wizard: &CloudWizard{args: &CloudWizardArgs{Enclaves: world.provider}}}
	made := func(machineType string) (*CloudStackRecord, error) {
		record := &CloudStackRecord{Cloud: CloudGcp, Kind: CloudKindAgentsEnclave, MachineType: machineType}
		return record, run.makeEnclaveBootstrap(t.Context(), record)
	}
	for _, c := range []struct{ machineType, version string }{
		{machineType: "n2d-standard-2", version: amd.GuestVersion}, {machineType: "c3-standard-4", version: intel.GuestVersion},
	} {
		record, err := made(c.machineType)
		if err != nil {
			t.Fatalf("%s: %v", c.machineType, err)
		}
		if parsed, err := ParseEnclaveBootstrap(record.Bootstrap, DefaultEnclaveFormatSettings()); err != nil || parsed.GetImageVersion() != c.version {
			t.Errorf("%s: B %v, %v", c.machineType, parsed, err)
		}
		if newest, err := world.provider.onNewestImage(record); err != nil || !newest {
			t.Errorf("%s: an update is offered from the newest image it can boot: %v", c.machineType, err)
		}
	}
	world.verify.provider.Profiles = []*ComputePolicyProfile{&intel}
	if record, err := made("n2d-standard-2"); CloudErrorCode(err) != CloudCodeEvidence || !strings.Contains(err.Error(), "pins no enclave image") || record.Bootstrap != nil {
		t.Fatalf("a machine the policy pins no image for: %+v, %v", record, err)
	}
}

// The Shielded VM form is Google Cloud's alone, and is a profile of SEV-SNP that takes Google's endorsement and replays
// vTPM PCRs with the binding one among them; anything else that replays a register stays held.
func TestEnclaveProviderRulesShieldedVm(t *testing.T) {
	now := testAttestNow
	profile := func(edit func(profile *ComputePolicyProfile)) *ComputePolicyProfile {
		pcr := func(register string) *ComputePolicyReplayed {
			return &ComputePolicyReplayed{Register: register, Events: []string{strings.Repeat("31", 32)}}
		}
		made := &ComputePolicyProfile{
			Id: "shielded", GuestVersion: "2026.12.16-1", Cpu: ComputePolicyCpuSnp, Endorsement: ComputePolicyEndorsementGce,
			PayloadRootSha256: strings.Repeat("7", 64), Replayed: []*ComputePolicyReplayed{pcr("pcr4"), pcr("pcr15")},
			ExpiresMs: now.Add(time.Hour).UnixMilli(),
		}
		edit(made)
		return made
	}
	for _, c := range []struct {
		name     string
		provider string
		edit     func(profile *ComputePolicyProfile)
		taken    bool
	}{
		{name: "Google Cloud", provider: EnclaveProviderGcp, edit: func(profile *ComputePolicyProfile) {}, taken: true},
		{name: "another cloud", provider: EnclaveProviderAws, edit: func(profile *ComputePolicyProfile) {}},
		{name: "a broker's provider", provider: "testtee", edit: func(profile *ComputePolicyProfile) {}},
		{name: "no endorsement", provider: EnclaveProviderGcp, edit: func(profile *ComputePolicyProfile) { profile.Endorsement = "" }},
		{name: "no binding PCR", provider: EnclaveProviderGcp, edit: func(profile *ComputePolicyProfile) { profile.Replayed = profile.Replayed[:1] }},
		{name: "the binding PCR alone", provider: EnclaveProviderGcp, edit: func(profile *ComputePolicyProfile) { profile.Replayed = profile.Replayed[1:] }},
		{name: "TDX", provider: EnclaveProviderGcp, edit: func(profile *ComputePolicyProfile) { profile.Cpu = ComputePolicyCpuTdx }},
		{name: "an RTMR", provider: EnclaveProviderGcp, edit: func(profile *ComputePolicyProfile) { profile.Replayed[0].Register = "rtmr3" }},
	} {
		policy := &ComputePolicy{Providers: []*ComputePolicyProvider{{
			Id: c.provider, Cpus: []string{ComputePolicyCpuTdx, ComputePolicyCpuSnp}, Schemes: []string{ComputePolicySchemeEnclave},
			Label: ComputeLabelA1, Profiles: []*ComputePolicyProfile{profile(c.edit)},
		}}}
		rules, err := NewEnclaveProviderRules(policy, c.provider, now)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		image, err := rules.Image("2026.12.16-1")
		if c.taken && (err != nil || !image.ShieldedVm) || !c.taken && !errors.Is(err, ErrEnclaveFormHeld) {
			t.Errorf("%s: %+v, %v", c.name, image, err)
		}
	}
}

// The release's enclave measurements are read only in their own strict format, as this release's and its Google image's:
// the local build's file of the same name, format 1, another release's or image's, a field this build does not know, a
// machine type listed twice, and a row without exactly its CPU type's registers are each refused, and so are bytes the
// sums do not list.
func TestCloudReleaseMeasurementsRefused(t *testing.T) {
	world := newTestCloudReleaseWorld(t, ComputePolicyCpuTdx)
	version := world.measurements.Version
	manifest, err := VerifyCloudRelease(world.release.files, world.release.keys, version, nil)
	if err != nil || manifest.Measurements.GcpMachine("c3-standard-4") == nil || manifest.Measurements.GcpMachine("c3-standard-8") != nil {
		t.Fatalf("the release's measurements %+v, %v", manifest, err)
	}
	encoded := bytes.Clone(world.release.files.Measurements)
	for _, refused := range []struct {
		name string
		edit func(measurements *CloudReleaseMeasurements)
		text func(text string) string
	}{
		{name: "the local build's format", edit: func(measurements *CloudReleaseMeasurements) { measurements.Format = 1 }},
		{name: "another release", edit: func(measurements *CloudReleaseMeasurements) { measurements.Version = "2026.12.17-1" }},
		{name: "another commit", edit: func(measurements *CloudReleaseMeasurements) { measurements.SidecarCommit = strings.Repeat("d", 40) }},
		{name: "another image", edit: func(measurements *CloudReleaseMeasurements) { measurements.Gcp.ImageSha256 = strings.Repeat("4", 64) }},
		{name: "no Google part", edit: func(measurements *CloudReleaseMeasurements) { measurements.Gcp = nil }},
		{name: "no payload root", edit: func(measurements *CloudReleaseMeasurements) { measurements.Gcp.PayloadRootSha256 = "" }},
		{name: "a certificate that is none", edit: func(measurements *CloudReleaseMeasurements) { measurements.Gcp.Certificates[0] = []byte("none") }},
		{name: "a machine type twice", edit: func(measurements *CloudReleaseMeasurements) {
			measurements.Gcp.Machines = append(measurements.Gcp.Machines, measurements.Gcp.Machines[0])
		}},
		{name: "no vCPU count", edit: func(measurements *CloudReleaseMeasurements) { measurements.Gcp.Machines[0].Vcpus = 0 }},
		{name: "no RTMR2", edit: func(measurements *CloudReleaseMeasurements) { measurements.Gcp.Machines[0].Rtmr2 = "" }},
		{name: "TDX with PCRs", edit: func(measurements *CloudReleaseMeasurements) {
			measurements.Gcp.Machines[0].Replayed = world.google.replayed()
		}},
		{name: "SEV-SNP with the binding PCR alone", edit: func(measurements *CloudReleaseMeasurements) {
			machine := measurements.Gcp.Machines[0]
			machine.Cpu, machine.Rtmr0, machine.Rtmr1, machine.Rtmr2, machine.Rtmr3 = ComputePolicyCpuSnp, "", "", "", ""
			machine.Replayed = slices.DeleteFunc(world.google.replayed(), func(replayed *ComputePolicyReplayed) bool { return replayed.Register != "pcr15" })
		}},
		{name: "SEV-SNP with RTMRs", edit: func(measurements *CloudReleaseMeasurements) { measurements.Gcp.Machines[0].Cpu = ComputePolicyCpuSnp }},
		{name: "an unknown field", text: func(text string) string { return strings.Replace(text, `{"format"`, `{"more":1,"format"`, 1) }},
		{name: "bytes after it", text: func(text string) string { return text + "{}" }},
	} {
		text := string(encoded)
		if refused.edit != nil {
			measurements := &CloudReleaseMeasurements{}
			if err := json.Unmarshal(encoded, measurements); err != nil {
				t.Fatal(err)
			}
			refused.edit(measurements)
			edited, err := json.Marshal(measurements)
			if err != nil {
				t.Fatal(err)
			}
			text = string(edited)
		} else {
			text = refused.text(text)
		}
		world.release.signWith(t, world.release.files.Manifest, []byte(text))
		if manifest, err := VerifyCloudRelease(world.release.files, world.release.keys, version, nil); manifest != nil || !errors.Is(err, errCloudReleaseManifest) {
			t.Errorf("%s: %v", refused.name, err)
		}
	}

	world.release.signWith(t, world.release.files.Manifest, encoded)
	unlisted := *world.release.files
	unlisted.Measurements = append(bytes.Clone(encoded), '\n')
	settings := DefaultAttestSettings()
	settings.CloudReleaseMeasurementsMaxByteCount = len(encoded) - 1
	if _, err := VerifyCloudRelease(&unlisted, world.release.keys, version, nil); !errors.Is(err, errCloudReleaseSignature) {
		t.Errorf("bytes the sums do not list: %v", err)
	}
	if _, err := VerifyCloudRelease(world.release.files, world.release.keys, version, settings); !errors.Is(err, errCloudReleaseSignature) {
		t.Errorf("a file past its bound: %v", err)
	}
}

// Google's launch endorsement is fetched from where Google publishes it, by the measurement, through this device's own
// egress and never the broker's cache; an answer that is no file, is empty or is past its bound is refused, and so is a
// client with no egress.
func TestAttestCollateralFetchesGceEndorsement(t *testing.T) {
	world := newTestCollateralWorld(t, true)
	world.settings.GceEndorsementUrl = "https://" + testCollateralVendorHost + "/gce_tcb_integrity"
	world.settings.GceEndorsementMaxByteCount = 64
	measurement := bytes.Repeat([]byte{0xab}, attestRtmrByteCount)
	path := "/gce_tcb_integrity/ovmf_x64_csm/sevsnp/" + hex.EncodeToString(measurement) + ".binarypb?"
	want := bytes.Repeat([]byte{0x0e}, 64)
	world.vendor.answer(path, &testCollateralAnswer{status: http.StatusOK, body: want})
	got, err := world.client.gceEndorsement(context.Background(), ComputePolicyCpuSnp, measurement)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%x, %v", got, err)
	}
	if world.cache.requestCount() != 0 || world.egress.sessionCount() != 1 {
		t.Fatalf("%d cache requests, %d sessions", world.cache.requestCount(), world.egress.sessionCount())
	}
	// what Google answered is a refusal, and what it did not answer is unavailable
	for _, test := range []struct {
		name       string
		answer     *testCollateralAnswer
		unanswered bool
	}{
		{name: "no file", answer: &testCollateralAnswer{status: http.StatusNotFound, body: want}},
		{name: "an empty file", answer: &testCollateralAnswer{status: http.StatusOK}},
		{name: "a file too large", answer: &testCollateralAnswer{status: http.StatusOK, body: bytes.Repeat([]byte{0x0e}, 65)}},
		{name: "a server that is down", answer: &testCollateralAnswer{status: http.StatusServiceUnavailable}, unanswered: true},
		{name: "a server too busy", answer: &testCollateralAnswer{status: http.StatusTooManyRequests}, unanswered: true},
		{name: "no server", unanswered: true},
	} {
		if test.answer == nil {
			world.vendor.server.Close()
		} else {
			world.vendor.answer(path, test.answer)
		}
		_, err := world.client.gceEndorsement(context.Background(), ComputePolicyCpuSnp, measurement)
		testGceWantCheck(t, test.name, err, AttestTeeCheckCollateral)
		if unanswered := AttestCollateralCheckOf(err) == AttestCollateralCheckUnavailable; unanswered != test.unanswered {
			t.Errorf("%s: unavailable %t: %v", test.name, unanswered, err)
		}
	}
	_, err = newTestCollateralWorld(t, false).client.gceEndorsement(context.Background(), ComputePolicyCpuSnp, measurement)
	testGceWantCheck(t, "no egress of its own", err, AttestTeeCheckCollateral)
}
