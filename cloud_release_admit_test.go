//go:build !ios_extension && !sidecar_http && !js

// A cloud enclave's admission (cloud_release.go's VerifyCloudEnclaveEvidence; DESIGN-COMPUTE §11.3, D-ENC-20, FS-145,
// FI-35; STORAGE-814 T70) from the device's entry to its answer, on the SEV-SNP and TDX test worlds
// (attest_snp_test.go, attest_tdx_test.go) as AWS's and Google's VMs, the release of cloud_release_test.go, and
// Google's stand-in endorser of attest_gce_test.go. Off the js leg, as those worlds are.
//
// The worlds' collateral comes from their test cache, so the admission takes it through testCloudEgressCollateral, a
// stand-in that answers as NewCloudAttestCollateralClient's client does; TestCloudReleaseCollateralThroughOwnEgress
// checks that client itself.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// The world's collateral client standing in for one with no cache (QD-1536).
type testCloudEgressCollateral struct {
	*AttestCollateralClient
}

// Always: the stand-in answers as an egress-only client does.
func (self testCloudEgressCollateral) cloudEgressOnly() bool {
	return true
}

// The SEV-SNP world as an AWS m6a.large VM: its report signed by AWS's VLEK, the policy's aws line labeled AP.
func newTestCloudAwsWorld(t *testing.T) *testSnpWorld {
	t.Helper()
	world := newTestSnpKeyHoldingWorld(t)
	world.signWithVlek()
	world.provider.Id = CloudReleaseCloudAws
	world.provider.Label = ComputeLabelAp
	world.serve()
	return world
}

// The admission's arguments for world's report under release.
func testCloudAwsArgs(world *testSnpWorld, release *testCloudRelease) *CloudEnclaveEvidenceArgs {
	return &CloudEnclaveEvidenceArgs{
		Cloud:            CloudReleaseCloudAws,
		MachineType:      "m6a.large",
		Vcpus:            2,
		Cpu:              ComputePolicyCpuSnp,
		Report:           world.raw(),
		CertificateTable: world.table(),
		ReleaseVersion:   testCloudReleaseVersion,
		Release:          release.files,
		ReleaseKeys:      release.keys,
		Policy:           world.policy,
		SnpBinding:       world.args(nil, nil).Binding,
		Collateral:       testCloudEgressCollateral{AttestCollateralClient: world.client},
		Now:              world.clock.Now(),
		Settings:         world.settings,
	}
}

// The first path of a cloud enclave's admission, AWS's SEV-SNP: the device's entry takes the VM's VLEK-signed report,
// the release's signed files and the policy, and admits the incarnation, labeled AP, only because the report's
// MEASUREMENT is held by both the release's manifest for the VM's machine type and vCPU count and the policy's profile.
// A measurement either one lacks, another machine type or vCPU count, a VCEK-signed report, a release that does not
// verify, a collateral client that asks the broker's cache, and a policy without the cloud's line each refuse, and
// nothing is admitted.
func TestCloudReleaseMeasurementInBoth(t *testing.T) {
	world := newTestCloudAwsWorld(t)
	measurement := hex.EncodeToString(world.report.Measurement)
	release := newTestCloudRelease(t, testCloudReleaseManifestText(measurement))

	verified, err := VerifyCloudEnclaveEvidence(context.Background(), testCloudAwsArgs(world, release))
	if err != nil {
		t.Fatal(err)
	}
	if verified.Label != ComputeLabelAp || verified.Profile != world.profile || verified.ReleaseVersion != testCloudReleaseVersion ||
		verified.PolicyVersion != world.policy.Version || verified.Snp == nil || verified.Snp.Signer != AttestSnpSignerVlek ||
		verified.Tdx != nil || verified.Vtpm != nil || verified.Endorsed != nil {
		t.Fatalf("the admission %+v", verified)
	}

	want := func(label string, err error, reason error, check string) {
		t.Helper()
		switch {
		case err == nil:
			t.Errorf("%s: admitted", label)
		case reason != nil && !errors.Is(err, reason):
			t.Errorf("%s: %v, want %v", label, err, reason)
		case check != "" && AttestTeeCheckOf(err) != check:
			t.Errorf("%s: %v, want the %s check", label, err, check)
		}
	}
	admit := func(edit func(args *CloudEnclaveEvidenceArgs)) error {
		args := testCloudAwsArgs(world, release)
		edit(args)
		verified, err := VerifyCloudEnclaveEvidence(context.Background(), args)
		if verified != nil {
			t.Errorf("an incarnation was admitted beside %v", err)
		}
		return err
	}

	otherRelease := newTestCloudRelease(t, testCloudReleaseManifestText(strings.Repeat("66", 48)))
	want("a measurement the release does not hold", admit(func(args *CloudEnclaveEvidenceArgs) {
		args.Release, args.ReleaseKeys = otherRelease.files, otherRelease.keys
	}), errCloudReleaseUnlisted, "")
	want("a machine type the release does not list", admit(func(args *CloudEnclaveEvidenceArgs) { args.MachineType = "m6a.2xlarge" }), errCloudReleaseUnlisted, "")
	want("another vCPU count", admit(func(args *CloudEnclaveEvidenceArgs) { args.Vcpus = 4 }), errCloudReleaseUnlisted, "")
	want("the release's measurement for another machine type", admit(func(args *CloudEnclaveEvidenceArgs) {
		args.MachineType, args.Vcpus = "m6a.xlarge", 4
	}), errCloudReleaseUnlisted, "")
	want("a release that does not verify", admit(func(args *CloudEnclaveEvidenceArgs) {
		files := *args.Release
		files.Signatures = nil
		args.Release = &files
	}), ErrCloudReleaseRefused, "")
	want("another release's version", admit(func(args *CloudEnclaveEvidenceArgs) { args.ReleaseVersion = "2026.12.17-1" }), errCloudReleaseSignature, "")
	want("collateral through the broker's cache", admit(func(args *CloudEnclaveEvidenceArgs) { args.Collateral = world.client }), errCloudReleaseCollateral, "")
	want("a TDX quote on AWS", admit(func(args *CloudEnclaveEvidenceArgs) { args.Cpu = ComputePolicyCpuTdx }), ErrAttestTeeUnverified, AttestTeeCheckPolicy)
	want("a cloud the wizard does not know", admit(func(args *CloudEnclaveEvidenceArgs) { args.Cloud = "azure" }), ErrAttestTeeUnverified, AttestTeeCheckPolicy)
	want("no binding check", admit(func(args *CloudEnclaveEvidenceArgs) { args.SnpBinding = nil }), ErrAttestTeeUnverified, AttestTeeCheckBinding)

	// the policy's profile no longer holding the measurement, the release still listing it
	world.profile.Measurement = strings.Repeat("66", 48)
	want("a measurement the policy does not hold", admit(func(args *CloudEnclaveEvidenceArgs) {}), ErrAttestTeeUnverified, AttestTeeCheckMeasurement)
	world.profile.Measurement = measurement

	// AWS's shared tenancy signs with its VLEK alone
	vcek := newTestSnpKeyHoldingWorld(t)
	vcek.provider.Id = CloudReleaseCloudAws
	vcek.serve()
	vcekArgs := testCloudAwsArgs(vcek, release)
	vcekArgs.CertificateTable = nil
	_, err = VerifyCloudEnclaveEvidence(context.Background(), vcekArgs)
	want("a VCEK-signed report on AWS", err, ErrAttestTeeUnverified, AttestTeeCheckSignature)

	world.policy.Providers = nil
	want("a policy without the cloud's line", admit(func(args *CloudEnclaveEvidenceArgs) {}), ErrAttestTeeUnverified, AttestTeeCheckPolicy)
}

// A Google TDX VM's quote passes the endorsement and every TDX check through the device's entry, and is still refused,
// closed: no release yet lists the image's own registers beside Google's firmware measurement (enc-m14-08's enclave
// measurement manifest), so the release does not hold what the policy pins.
func TestCloudReleaseRefusesGoogleUntilImageMeasurementsShip(t *testing.T) {
	endorser := newTestGceEndorser(t)
	world := newTestTdxWorld(t)
	world.profile.Endorsement = ComputePolicyEndorsementGce
	world.profile.Mrtd = ""
	world.provider.Id = CloudReleaseCloudGcp
	world.provider.Roots = endorser.provider().Roots
	world.serve()
	quote := world.quote(4)
	golden := endorser.golden()
	golden.tdxMrtds = [][]byte{world.body.mrTd[:]}
	release := newTestCloudRelease(t, testCloudReleaseManifestText(strings.Repeat("55", 48)))
	bootstrapSha256 := sha256.Sum256(world.bootstrap)
	args := &CloudEnclaveEvidenceArgs{
		Cloud:           CloudReleaseCloudGcp,
		MachineType:     "c3-standard-4",
		Vcpus:           4,
		Cpu:             ComputePolicyCpuTdx,
		Quote:           quote,
		Endorsement:     endorser.endorse(t, golden),
		ReleaseVersion:  testCloudReleaseVersion,
		Release:         release.files,
		ReleaseKeys:     release.keys,
		Policy:          world.policy,
		TdxBinding:      world.args(quote).Binding,
		BootstrapSha256: bootstrapSha256[:],
		Collateral:      testCloudEgressCollateral{AttestCollateralClient: world.client},
		Now:             world.clock.Now(),
		Settings:        world.settings,
	}
	verified, err := VerifyCloudEnclaveEvidence(context.Background(), args)
	if verified != nil || !errors.Is(err, errCloudReleaseUnlisted) {
		t.Fatalf("a Google incarnation: %+v, %v", verified, err)
	}

	// a release that lists the image's registers admits it, labeled A1 as the policy's line is, only by those very
	// registers; no release of ours carries them yet. An own cloud's enclave binds B in its report data, so its RTMR3 is
	// the image's own, as a release lists it, and no event of the boot's
	bootstrapBound := args.BootstrapSha256
	replayed := world.profile.Replayed
	args.BootstrapSha256 = nil
	world.profile.Rtmr3, world.profile.Replayed = hex.EncodeToString(world.body.rtmrs[3][:]), nil
	world.profile.PayloadRootSha256 = strings.Repeat("7", 64)
	for _, listed := range []struct {
		label    string
		rtmr2    string
		admitted bool
	}{
		{label: "the registers", rtmr2: hex.EncodeToString(world.body.rtmrs[2][:]), admitted: true},
		{label: "another image's RTMR2", rtmr2: strings.Repeat("66", 48)},
	} {
		listing, measured := newTestCloudRelease(t, testCloudReleaseManifestText(strings.Repeat("55", 48))), *world.profile
		measured.Rtmr2 = listed.rtmr2
		listing.signWith(t, listing.files.Manifest, testCloudReleaseMeasurements(t, testCloudReleaseVersion, &measured, "c3-standard-4", 4))
		args.Release, args.ReleaseKeys = listing.files, listing.keys
		verified, err := VerifyCloudEnclaveEvidence(context.Background(), args)
		switch {
		case listed.admitted && (err != nil || verified.Label != ComputeLabelA1 || verified.Tdx == nil || verified.Endorsed == nil):
			t.Fatalf("%s: %+v, %v", listed.label, verified, err)
		case !listed.admitted && (verified != nil || !errors.Is(err, errCloudReleaseUnlisted)):
			t.Fatalf("%s: %+v, %v", listed.label, verified, err)
		}
	}
	args.Release, args.ReleaseKeys = release.files, release.keys
	args.BootstrapSha256 = bootstrapBound
	world.profile.Rtmr3, world.profile.Replayed = "", replayed

	// the quote's own refusals come first: another bootstrap in RTMR3
	other := sha256.Sum256([]byte("another bootstrap"))
	args.BootstrapSha256 = other[:]
	if _, err := VerifyCloudEnclaveEvidence(context.Background(), args); AttestTeeCheckOf(err) != AttestTeeCheckReplay {
		t.Fatalf("another bootstrap: %v", err)
	}
}

// A cloud enclave's collateral client asks no cache and has an egress of its own (QD-1536): a cache url, a cache
// client or no egress is refused, and a client with a cache does not pass for one.
func TestCloudReleaseCollateralThroughOwnEgress(t *testing.T) {
	egress := &testCollateralEgress{}
	client, err := NewCloudAttestCollateralClient(&AttestCollateralClientArgs{Egress: egress, Clock: newTestAttestClock(testAttestNow)})
	if err != nil || !client.cloudEgressOnly() {
		t.Fatalf("a client with its own egress alone: %v", err)
	}
	for label, args := range map[string]*AttestCollateralClientArgs{
		"nothing":     nil,
		"a cache url": {CacheUrl: "https://broker.example", Egress: egress},
		"no egress":   {},
	} {
		if client, err := NewCloudAttestCollateralClient(args); client != nil || !errors.Is(err, errCloudReleaseCollateral) {
			t.Errorf("%s: %v", label, err)
		}
	}
	cached, err := NewAttestCollateralClient(&AttestCollateralClientArgs{CacheUrl: "https://broker.example", Egress: egress})
	if err != nil {
		t.Fatal(err)
	}
	if cached.cloudEgressOnly() {
		t.Fatal("a client asking the broker's cache passed for one with its own egress alone")
	}
}
