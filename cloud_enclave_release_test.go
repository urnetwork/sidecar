//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// A Google Cloud incarnation held to its signed release from the provider's entry to its admission
// (cloud_enclave_release.go, cloud_release_measurements.go; DESIGN-COMPUTE §4.3.1, §5.3, §11.3, §11.7; QD-2043): the
// SEV-SNP world as an n2d Shielded VM on an EPYC 7003 (Milan), its image in the vTPM the guest quotes, and the TDX world
// as a c3 VM. Google's endorser, its certificates and the release's keys are the tests' own; nothing here comes from
// Google.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	sevabi "github.com/google/go-sev-guest/abi"

	"github.com/urnetwork/sidecar/protocol"
)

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
	args.Verifier, args.Collateral = verify.verifier, collateral
	provider, err := NewCloudEnclaveProvider(&args)
	if err != nil {
		t.Fatal(err)
	}
	world.verify, world.provider = verify, provider
	machine.MachineType = world.machineType
	world.vtpm = google.shielded(t)

	manifest := strings.ReplaceAll(testCloudReleaseManifestText(strings.Repeat("55", 48)), testCloudReleaseVersion, world.verify.parsed.GetImageVersion())
	world.release = newTestCloudRelease(t, manifest)
	world.measurements = &CloudReleaseMeasurements{
		Format: cloudReleaseMeasurementsFormat, Version: world.verify.parsed.GetImageVersion(), SidecarCommit: strings.Repeat("c", 40),
		Gcp: &CloudReleaseGcpMeasurements{
			ImageSha256: strings.Repeat("2", 64), PayloadRootSha256: world.verify.profile.PayloadRootSha256,
			Certificates: [][]byte{google.intermediate.certificate.Raw, google.root.certificate.Raw}, Machines: []*CloudReleaseGcpMachine{machine},
		},
	}
	world.publish(t)
	world.settings.Release = func(ctx context.Context, version string) (*CloudReleaseFiles, *CloudReleaseKeys, error) {
		world.asked = append(world.asked, version)
		if 0 < len(world.releaseErrs) {
			err := world.releaseErrs[0]
			world.releaseErrs = world.releaseErrs[1:]
			return nil, nil, err
		}
		return world.release.files, world.release.keys, nil
	}
	return world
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
		step  string
		check string
		cause error
		// what the refusal says beside its check, empty where the check alone tells it apart
		reason string
	}{
		{name: "no release source", step: EnclaveVerifyCheckForm, edit: func(world *testCloudReleaseWorld, answer *protocol.EnclaveEvidenceAnswer) {
			world.settings.Release = nil
		}},
		{name: "a release not signed", check: AttestCheckRelease, cause: errCloudReleaseSignature, edit: func(world *testCloudReleaseWorld, answer *protocol.EnclaveEvidenceAnswer) {
			world.release.files.MldsaSignature = nil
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
			world.provider.collateral.(*testCloudGceCollateral).endorsements = nil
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
		if refused.step != "" && EnclaveVerifyCheckOf(err) != refused.step {
			t.Errorf("%s: refused at %q: %v", refused.name, EnclaveVerifyCheckOf(err), err)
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
			collateral := world.provider.collateral.(*testCloudGceCollateral)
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

// B is made for an image the policy pins on Google Cloud's SEV-SNP machines alone only where this device reads signed
// releases: without one it is refused before any VM, and an image the policy also pins on TDX is not.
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
	world.settings.Release = nil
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
	if err := run.makeEnclaveBootstrap(amd); CloudErrorCode(err) != CloudCodeEvidence || amd.Bootstrap != nil || amd.EnclaveId != nil {
		t.Fatalf("an SEV-SNP machine with no release source: %+v, %v", amd, err)
	}
	intel := record("c3-standard-4")
	if err := run.makeEnclaveBootstrap(intel); err != nil || intel.Bootstrap == nil {
		t.Fatalf("a TDX machine with no release source: %+v, %v", intel, err)
	}
	world.settings.Release = func(ctx context.Context, version string) (*CloudReleaseFiles, *CloudReleaseKeys, error) {
		return world.release.files, world.release.keys, nil
	}
	if err := run.makeEnclaveBootstrap(amd); err != nil || amd.Bootstrap == nil {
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
		err = run.makeEnclaveBootstrap(record)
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
	intel.GuestVersion, intel.PayloadRootSha256 = "9.9.9", strings.Repeat("ab", 32)
	world.verify.provider.Cpus = []string{ComputePolicyCpuTdx, ComputePolicyCpuSnp}
	world.verify.provider.Profiles = []*ComputePolicyProfile{&intel, amd}
	run := &cloudCreateRun{wizard: &CloudWizard{args: &CloudWizardArgs{Enclaves: world.provider}}}
	made := func(machineType string) (*CloudStackRecord, error) {
		record := &CloudStackRecord{Cloud: CloudGcp, Kind: CloudKindAgentsEnclave, MachineType: machineType}
		return record, run.makeEnclaveBootstrap(record)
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
