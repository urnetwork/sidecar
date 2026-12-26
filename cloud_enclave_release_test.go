//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// What a cloud enclave's evidence is held to beside the policy (cloud_enclave_release.go; DESIGN-COMPUTE §11.3, §11.7,
// D-ENC-20, D-ENC-22, FS-145; STORAGE-814 T70 and T71): the daemon's cloud.create on the cloud enclave world, with one
// thing wrong at a time in the release, the policy's pins or Google's endorsement; AWS's report through the device's own
// verifier; the device's source over a test egress; and the wizard a Sidecar makes itself. The release, its keys and
// Google's stand-in are the test's.

package sidecar

import (
	"bytes"
	"context"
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

	"github.com/urnetwork/connect/releasesig"

	"github.com/urnetwork/sidecar/protocol"
)

// testCloudReleaseManifestText for version, Google's enclave image listing registers where they are given.
func testCloudReleaseManifestWith(t testing.TB, version string, measurement string, registers *CloudReleaseTdxRegisters) string {
	t.Helper()
	manifest := &CloudReleaseManifest{}
	if err := json.Unmarshal([]byte(testCloudReleaseManifestText(measurement)), manifest); err != nil {
		t.Fatal(err)
	}
	manifest.Version = version
	manifest.Image(cloudReleaseRoleEnclave, CloudReleaseCloudGcp).TdxRegisters = registers
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded) + "\n"
}

// What the device reads beside a gcp TDX world's evidence: the release of B's image listing the world's registers, and
// the endorsement of the world's firmware, whose root the world's policy pins. A test edits it before the create.
type testCloudEnclaveRelease struct {
	version     string
	release     *testCloudRelease
	endorser    *testGceEndorser
	registers   *CloudReleaseTdxRegisters
	mrtd        []byte
	endorsement []byte
	collateral  cloudAttestCollateralGetter

	stateLock sync.Mutex
	// the versions and the cpus read for
	reads []string
}

// The release of world's image, and world's policy taking its firmware from Google's endorsement.
func newTestCloudEnclaveRelease(t *testing.T, world *testEnclaveVerifyWorld) *testCloudEnclaveRelease {
	t.Helper()
	self := &testCloudEnclaveRelease{
		version:  world.parsed.GetImageVersion(),
		endorser: newTestGceEndorser(t),
		registers: &CloudReleaseTdxRegisters{
			Rtmr1: hex.EncodeToString(world.tdx.body.rtmrs[1][:]), Rtmr2: hex.EncodeToString(world.tdx.body.rtmrs[2][:]),
		},
		mrtd:       bytes.Clone(world.tdx.body.mrTd[:]),
		collateral: testCloudEgressCollateral{AttestCollateralClient: world.tdx.client},
	}
	world.profile.Endorsement, world.profile.Mrtd = ComputePolicyEndorsementGce, ""
	world.provider.Roots = self.endorser.provider().Roots
	self.release = newTestCloudReleaseOf(t, self.version, testCloudReleaseManifestWith(t, self.version, strings.Repeat("55", 48), self.registers))
	self.endorsement = self.endorse(t, self.endorser, self.mrtd)
	return self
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

// See CloudEnclaveReleaseSource.
func (self *testCloudEnclaveRelease) ReleaseFiles(ctx context.Context, version string) (*CloudReleaseFiles, error) {
	self.note(version)
	if version != self.version || self.release.files == nil {
		return nil, errors.New("status 404")
	}
	copied := *self.release.files
	return &copied, nil
}

// See CloudEnclaveReleaseSource.
func (self *testCloudEnclaveRelease) GoogleEndorsement(ctx context.Context, cpu string, measurement []byte) ([]byte, error) {
	self.note(cpu)
	if cpu != ComputePolicyCpuTdx || !bytes.Equal(measurement, self.mrtd) || self.endorsement == nil {
		return nil, errors.New("status 404")
	}
	return self.endorsement, nil
}

// What a caller of the enclave verifier brings beside the evidence.
func (self *testCloudEnclaveRelease) beside() *AttestCloudEnclave {
	return &AttestCloudEnclave{
		MachineType: "c3-standard-4", Vcpus: 4, Release: self.release.files, ReleaseKeys: self.release.keys,
		Endorsement: self.GoogleEndorsement, Collateral: self.collateral,
	}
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
	manifest := func(registers func(sound CloudReleaseTdxRegisters) *CloudReleaseTdxRegisters) func(t *testing.T, world *testCloudEnclaveDaemonWorld) {
		return func(t *testing.T, world *testCloudEnclaveDaemonWorld) {
			release := world.release
			release.release.sign(t, []byte(testCloudReleaseManifestWith(t, release.version, strings.Repeat("55", 48), registers(*release.registers))))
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
			other := newTestCloudReleaseOf(t, "2027.1.4", testCloudReleaseManifestWith(t, "2027.1.4", strings.Repeat("55", 48), release.registers))
			release.release, world.provider.args.ReleaseKeys = other, other.keys
		}},
		{name: "no registers in the release", edit: manifest(func(sound CloudReleaseTdxRegisters) *CloudReleaseTdxRegisters { return nil })},
		{name: "another RTMR1 in the release", edit: manifest(func(sound CloudReleaseTdxRegisters) *CloudReleaseTdxRegisters {
			return &CloudReleaseTdxRegisters{Rtmr1: strings.Repeat("66", 48), Rtmr2: sound.Rtmr2}
		})},
		{name: "another RTMR2 in the release", edit: manifest(func(sound CloudReleaseTdxRegisters) *CloudReleaseTdxRegisters {
			return &CloudReleaseTdxRegisters{Rtmr1: sound.Rtmr1, Rtmr2: strings.Repeat("66", 48)}
		})},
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
		for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			provider.stateLock.Lock()
			running := provider.readsRelease
			provider.stateLock.Unlock()
			if !running {
				return provider.releaseMissing(CloudGcp, shapes)
			}
		}
		t.Fatal("the release is still being read")
		return ""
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
		"no registers in the release": func(world *testCloudEnclaveWorld) {
			release := world.release
			release.release.sign(t, []byte(testCloudReleaseManifestWith(t, release.version, strings.Repeat("55", 48), nil)))
		},
		"no root of Google's in the policy": func(world *testCloudEnclaveWorld) { world.verify.provider.Roots = nil },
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
// lists for the VM's machine type and the policy pins, passes; the same report without a release, for a machine type or
// vCPU count the release lists another measurement for, under a release that lists another, and one its chip's VCEK
// signed are refused.
func TestEnclaveVerifyAwsHoldsTheReportToTheRelease(t *testing.T) {
	bootstrap := testEnclaveCloudBootstrap(t, EnclaveProviderAws, testConfigId("an AWS maker"))
	newWorld := func() (*testEnclaveVerifyWorld, *EnclaveVerifyArgs) {
		world := newTestEnclaveVerifyWorldOf(t, ComputePolicyCpuSnp, bootstrap)
		world.provider.Id, world.provider.Label = EnclaveProviderAws, ComputeLabelA1
		world.snp.signWithVlek()
		args := world.args(world.evidence(world.nonce, bootstrap, world.keys, nil))
		args.Answer.CertificateTable = world.snp.table()
		version := world.parsed.GetImageVersion()
		release := newTestCloudReleaseOf(t, version, testCloudReleaseManifestWith(t, version, hex.EncodeToString(world.snp.report.Measurement), nil))
		args.Cloud = &AttestCloudEnclave{
			MachineType: "m6a.large", Vcpus: 2, Release: release.files, ReleaseKeys: release.keys,
			Collateral: testCloudEgressCollateral{AttestCollateralClient: world.snp.client},
		}
		return world, args
	}
	world, args := newWorld()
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
		edit  func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs)
		check string
	}{
		{name: "nothing beside the evidence", check: AttestCheckRelease, edit: func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs) { args.Cloud = nil }},
		{name: "no release", check: AttestCheckRelease, edit: func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs) { args.Cloud.Release = nil }},
		{name: "no keys", check: AttestCheckRelease, edit: func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs) { args.Cloud.ReleaseKeys = nil }},
		{name: "no collateral client", check: AttestCheckRelease, edit: func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs) { args.Cloud.Collateral = nil }},
		{name: "a machine type listed with another measurement", check: AttestCheckRelease, edit: func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs) {
			args.Cloud.MachineType, args.Cloud.Vcpus = "m6a.xlarge", 4
		}},
		{name: "another vCPU count", check: AttestCheckRelease, edit: func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs) { args.Cloud.Vcpus = 4 }},
		{name: "a release that lists another measurement", check: AttestCheckRelease, edit: func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs) {
			version := world.parsed.GetImageVersion()
			other := newTestCloudReleaseOf(t, version, testCloudReleaseManifestWith(t, version, strings.Repeat("66", 48), nil))
			args.Cloud.Release, args.Cloud.ReleaseKeys = other.files, other.keys
		}},
		{name: "a report the chip's own key signed", check: AttestTeeCheckSignature, edit: func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs) {
			world.snp.report.SignerInfo = 0
			world.snp.serve()
			args.Answer.Evidence, args.Answer.CertificateTable = world.evidence(world.nonce, world.bootstrap, world.keys, nil), nil
		}},
		{name: "a report for another nonce", check: AttestTeeCheckBinding, edit: func(world *testEnclaveVerifyWorld, args *EnclaveVerifyArgs) {
			args.Nonce = bytes.Repeat([]byte{0x42}, 32)
		}},
	} {
		world, args := newWorld()
		refusal.edit(world, args)
		verified, err := world.verifier.Verify(t.Context(), args)
		if verified != nil || EnclaveVerifyCheckOf(err) != EnclaveVerifyCheckAttest || !slices.Equal(AttestChecksOf(err), []string{refusal.check}) {
			t.Errorf("%s: admitted %t, %v", refusal.name, verified != nil, err)
		}
		if world.attest.Passes().Len() != 0 {
			t.Errorf("%s: a refused report left a pass", refusal.name)
		}
	}
}

// Google's SEV-SNP stays refused with a sound release and endorsement beside it: the guest sends no Shielded VM quote.
func TestEnclaveVerifyGcpSnpRefusedWithoutTheVmsQuote(t *testing.T) {
	bootstrap := testEnclaveCloudBootstrap(t, EnclaveProviderGcp, testConfigId("a Google maker"))
	world := newTestEnclaveVerifyWorldOf(t, ComputePolicyCpuSnp, bootstrap)
	endorser := newTestGceEndorser(t)
	world.provider.Id, world.provider.Roots = EnclaveProviderGcp, endorser.provider().Roots
	golden := endorser.golden()
	golden.snp = map[uint32][]byte{2: world.snp.report.Measurement}
	endorsement := endorser.endorse(t, golden)
	version := world.parsed.GetImageVersion()
	release := newTestCloudReleaseOf(t, version, testCloudReleaseManifestWith(t, version, strings.Repeat("55", 48), nil))
	args := world.args(world.evidence(world.nonce, bootstrap, world.keys, nil))
	args.Cloud = &AttestCloudEnclave{
		MachineType: "n2d-standard-2", Vcpus: 2, Release: release.files, ReleaseKeys: release.keys,
		Endorsement: func(ctx context.Context, cpu string, measurement []byte) ([]byte, error) { return endorsement, nil },
		Collateral:  testCloudEgressCollateral{AttestCollateralClient: world.snp.client},
	}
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

// The device's source reads the four files of the release B names through its own egress, following the page's redirect to
// its store, and an endorsement by its measurement; a file that is missing, too large or behind a redirect to plain http
// or without end is an error, and a version no release has asks nothing.
func TestCloudEnclaveReleaseSourceReadsThroughOwnEgress(t *testing.T) {
	files := map[string]string{
		"SHA256SUMS": "the sums", releasesig.SigName: "one signature", releasesig.SigsName: "both signatures", cloudReleaseManifestName: "the manifest",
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
	if string(read.Sums) != "the sums" || string(read.Signature) != "one signature" || string(read.Signatures) != "both signatures" || string(read.Manifest) != "the manifest" {
		t.Fatalf("read %+v", read)
	}
	if !slices.Equal(egress.sessions, []AclComputeEgress{AclComputeEgressAuto}) || !slices.Contains(egress.hosts, testCloudReleaseStore) {
		t.Fatalf("the files left by %v to %v", egress.sessions, egress.hosts)
	}
	measurement := bytes.Repeat([]byte{0x0a}, 48)
	endorsement, err := source.GoogleEndorsement(t.Context(), ComputePolicyCpuTdx, measurement)
	if err != nil || !strings.HasSuffix(string(endorsement), "/tdx/"+strings.Repeat("0a", 48)+".binarypb") {
		t.Fatalf("the endorsement %q: %v", endorsement, err)
	}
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
		// the check is there, and no machine offered can prove what it asks yet: no enclave is offered, for that reason
		if provider.args.ReleaseMissing == nil {
			t.Fatal("the wizard's provider doesn't say what its check lacks")
		}
		for shape, machineType := range DefaultCloudSettings().Clouds[cloud].ShapeMachineTypes {
			if want := cloudEnclaveProofMissing(cloud, machineType); want == "" || provider.args.ReleaseMissing(cloud) != want {
				t.Errorf("%s's %s on %s: %q, want %q", cloud, shape, machineType, provider.args.ReleaseMissing(cloud), want)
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
