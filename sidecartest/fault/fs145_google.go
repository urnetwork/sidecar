//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// FS-145's world on Google Cloud's SEV-SNP machines, which are EPYC 7003 (Milan) alone (DESIGN-COMPUTE §4.3.1, §5.3,
// §11.3, §11.7; QD-1538, QD-1667, QD-2043; INTEGRATION.md TEE-10 and SCOPE-4). The person's device holds each VM to
// everything a Google machine has to show: AMD's report, Google's endorsement of the firmware it names, the Shielded
// VM's vTPM quote with the guest's keys in it, and the release's signed files, which her policy's profile must agree
// with. The device asks AMD and Google itself, and no cache of ours.
//
// Milan's reports can be forged by whoever holds the machine, so such a VM holds an enclave only where a custodian is
// named for it: Google Cloud, in the person's own project. cloud_enclave_aws_custody_test.go has AWS's.
//
// computetest's FakeGce stands for Google and for the release; no release publishes its measurements yet, and none of
// this reaches Google.

package fault

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/google/go-tpm/tpm2/transport"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// What the sheet and the card of an enclave on such a machine read.
const fs145GoogleCustodian = "AP · custodian: Google Cloud, us-central1"

// The images the VMs boot, by the names their vTPMs' events are drawn from.
const (
	fs145GoogleImage = "ur-enclave"
	fs145OtherImage  = "another image"
)

// Google Cloud under the world's VMs.
type fs145Google struct {
	tee *fs145Tee
	gce *computetest.FakeGce
	// what Google's firmware measures to at the shape's two vCPUs
	firmware [48]byte
}

// Offers Google Cloud's SEV-SNP machines in place of its TDX ones: the policy's gcp line pins Google's roots and the
// image by its vTPM's registers, and the device reads a signed release that lists the image on both clouds' machines.
func fs145OfferGoogleSnp(world *fs145World, policy *sidecar.ComputePolicy, settings *sidecartest.CloudWorldSettings) {
	if err := fs145GoogleSnp(world, policy, settings); err != nil {
		fsTeamFailer{}.Fatal(err)
	}
}

// See fs145OfferGoogleSnp, whose errors it answers.
func fs145GoogleSnp(world *fs145World, policy *sidecar.ComputePolicy, settings *sidecartest.CloudWorldSettings) error {
	tee := world.tee.tee
	gce, err := tee.NewGce(nil)
	if err != nil {
		return err
	}
	google := &fs145Google{tee: world.tee, gce: gce, firmware: tee.SnpImage("fs145 google firmware")}
	if err := gce.Endorse(&computetest.FakeGceFirmware{Snp: map[uint32][48]byte{2: google.firmware, 4: tee.SnpImage("fs145 google firmware on 4 vcpus")}}); err != nil {
		return err
	}
	gcp, aws := policy.Provider(sidecar.EnclaveProviderGcp), policy.Provider(sidecar.EnclaveProviderAws)
	profile := gce.SnpProfile("gcp-snp-"+fs145ImageVersion, fs145GoogleImage)
	profile.GuestVersion, profile.PayloadRootSha256 = fs145ImageVersion, gcp.Profiles[0].PayloadRootSha256
	gcp.Cpus, gcp.Roots, gcp.Profiles = []string{sidecar.ComputePolicyCpuSnp}, gce.Roots(), []*sidecar.ComputePolicyProfile{profile}
	gcp.Label = sidecar.ComputeLabelAp

	settings.Cloud, settings.OfferedMachines = sidecar.DefaultCloudSettings(), true
	release, err := gce.Release(&computetest.FakeGceReleaseArgs{Version: fs145ImageVersion, Machines: []*computetest.FakeGceReleaseMachine{
		{Cloud: sidecar.CloudReleaseCloudGcp, MachineType: settings.Cloud.Clouds[sidecar.CloudGcp].ShapeMachineTypes["cpu-2"], Vcpus: 2, Profile: profile},
		{Cloud: sidecar.CloudReleaseCloudAws, MachineType: settings.Cloud.Clouds[sidecar.CloudAws].ShapeMachineTypes["cpu-2"], Vcpus: 2, Profile: aws.Profiles[0]},
	}})
	if err != nil {
		return err
	}
	if settings.Enclaves.Release, err = release.Source(); err != nil {
		return err
	}
	settings.Enclaves.ReleaseKeys = release.Keys
	settings.Enclaves.Vtpm = google.vtpm
	if settings.Enclaves.Collateral, err = gce.CollateralClient(tee.Clock()); err != nil {
		return err
	}
	world.tee.google = google
	return nil
}

// The vTPM of stackId's VM, booted from the policy's image, or from another where the VM's fault says so.
func (self *fs145Google) vtpm(stackId sidecar.Id) (transport.TPM, error) {
	image := fs145GoogleImage
	if self.tee.faultOf(stackId).image {
		image = fs145OtherImage
	}
	return self.gce.Vtpm(stackId.String(), image)
}

// The report of a VM on machine, a Milan chip of its own, signed by the chip's own key as Google's are.
func (self *fs145Google) quote(tee *computetest.FakeTeeEvidence, machine string, reportData [64]byte, vectors []computetest.FakeTeeFault) (*sidecar.EnclaveGuestQuote, error) {
	report, err := tee.SnpReport(&computetest.FakeSnpReportArgs{
		Chip: machine, Family: sidecar.ComputePolicyAmdMilan, Signer: sidecar.AttestSnpSignerVcek, Measurement: &self.firmware,
		ReportData: reportData, Faults: vectors,
	})
	if err != nil {
		return nil, err
	}
	return &sidecar.EnclaveGuestQuote{Provider: fs145QuoteSnp, Evidence: report.Report, CertificateTable: report.CertificateTable}, nil
}

// The device checked its enclaves with the vendors themselves: it asked Google for an endorsement, and our cache, whose
// holder would learn that she has an enclave, nothing.
func fs145AskedVendors(world *fs145World) *Step {
	return fsCloudDo("device", world.fsCloudWorld, func(context.Context) error {
		tee, endorsements := world.tee.tee, 0
		for _, request := range tee.Requests() {
			switch request.Host {
			case tee.Settings().CollateralHost:
				return fmt.Errorf("the device asked our cache for %s", request.Path)
			case computetest.DefaultFakeGceSettings().EndorsementHost:
				endorsements += 1
			}
		}
		if endorsements == 0 {
			return errors.New("the device asked Google for no endorsement")
		}
		return nil
	})
}

// name's card reads as the sheet did when she picked the machine.
func fs145GoogleCard(world *fs145World, name string) *Step {
	return fsCloudDo("person", world.fsCloudWorld, func(context.Context) error {
		return tee3Card(world, name, fs145GoogleCustodian)
	})
}

// INTEGRATION.md TEE-10, step 3: her enclave on a Milan machine in her own Google Cloud project passes at the family's
// lowest firmware and names its custodian, on the sheet, on its card and in her list. Under that custodian every other
// rule stands: firmware Google did not endorse, another image, firmware below the floor or without its mitigation, SMT,
// another VM's evidence and no evidence are each refused by name, the VM deleted. A Milan chip on AWS in a region
// where nobody is named is refused. The device's daemon restarts before the refusal restartAt counts from 0, and never for one past
// them.
func Tee10MilanCustodian(net *Net, restartAt int) *Schedule {
	world := &fs145World{fsCloudWorld: newFsCloudWorld(), refused: map[sidecar.Id]bool{}}
	world.offer = func(policy *sidecar.ComputePolicy, settings *sidecartest.CloudWorldSettings) {
		fs145OfferGoogleSnp(world, policy, settings)
		delete(settings.Cloud.Enclave.AwsRegionPlaces, fs145UnnamedRegion)
	}
	steps := []*Step{
		fs145Setup(world),
		tee3Sheet(world, sidecar.CloudKindAgentsEnclave, fs145GoogleCustodian),
		fs145Admitted(world, sidecar.CloudGcp, sidecar.CloudKindAgentsEnclave, "milan"),
		fs145GoogleCard(world, "milan"),
	}
	for index, refusal := range []struct {
		cloud string
		fault fs145Fault
	}{
		{cloud: sidecar.CloudGcp, fault: fs145Fault{vector: computetest.FakeTeeFaultMeasurement, check: sidecar.AttestTeeCheckCollateral}},
		{cloud: sidecar.CloudGcp, fault: fs145Fault{image: true, check: sidecar.AttestTeeCheckReplay}},
		{cloud: sidecar.CloudGcp, fault: fs145Fault{vector: computetest.FakeTeeFaultTcbStale, check: sidecar.AttestTeeCheckFirmware}},
		{cloud: sidecar.CloudGcp, fault: fs145Fault{vector: computetest.FakeTeeFaultMitigationMissing, check: sidecar.AttestTeeCheckFirmware}},
		{cloud: sidecar.CloudGcp, fault: fs145Fault{vector: computetest.FakeTeeFaultSmt, check: sidecar.AttestTeeCheckPlatformInfo}},
		{cloud: sidecar.CloudGcp, fault: fs145Fault{copiedOf: "milan", check: sidecar.AttestTeeCheckBinding}},
		{cloud: sidecar.CloudGcp, fault: fs145Fault{plain: true}},
		{cloud: sidecar.CloudAws, fault: fs145Fault{family: sidecar.ComputePolicyAmdMilan, region: fs145UnnamedRegion, check: sidecar.AttestTeeCheckPolicy}},
	} {
		if index == restartAt {
			steps = append(steps, fsCloudDo("device", world.fsCloudWorld, func(context.Context) error {
				world.world.DropWizard()
				return nil
			}))
		}
		steps = append(steps, fs145Refused(world, refusal.cloud, fmt.Sprintf("refused%d", index), refusal.fault))
	}
	steps = append(steps,
		fs145Admitted(world, sidecar.CloudGcp, sidecar.CloudKindIndexerEnclave, "indexer"),
		fs145GoogleCard(world, "milan"),
		fs145AskedVendors(world),
		fs145Teardown(world),
	)
	return &Schedule{Id: "TEE-10", Steps: steps, Check: []Invariant{FI(35), fs145Deletes(world)}, Tiers: []Tier{TierT2, TierT3}}
}

// The Google Cloud region TEE-12's custodian stands in, in Hong Kong, which the Data Security Program counts with China
// (DESIGN-COMPUTE §4.3.1).
const tee12ConcernRegion = "asia-east2"

// INTEGRATION.md TEE-12, step 3: a custodian whose evidence places it in a country of concern is refused. The one
// custodian a device reads evidence of is Google Cloud in the person's own project, so this wizard also offers a region
// in Hong Kong, which no build's does. In the plan's own region her enclave is admitted under Google Cloud. In Hong Kong
// the same machine, whose evidence is as sound, is refused by the rule, which names no place, and its VM deleted, each
// time she asks. One more is then admitted in the plan's own region. Her daemon restarts before the checkpoint restartAt
// counts from 0, and never for one past them.
func Tee12CustodianPlace(net *Net, restartAt int) *Schedule {
	world := &fs145World{fsCloudWorld: newFsCloudWorld(), refused: map[sidecar.Id]bool{}}
	world.offer = func(policy *sidecar.ComputePolicy, settings *sidecartest.CloudWorldSettings) {
		fs145OfferGoogleSnp(world, policy, settings)
		offer := settings.Cloud.Clouds[sidecar.CloudGcp]
		for kind, regions := range offer.KindRegions {
			offer.KindRegions[kind] = append(slices.Clone(regions), tee12ConcernRegion)
		}
		settings.Cloud.Enclave.GcpRegionPlaces[tee12ConcernRegion] = sidecar.CloudRegionPlace{Country: "HK"}
	}
	restart := func(checkpoint int) *Step {
		return fsCloudDo("person", world.fsCloudWorld, func(context.Context) error {
			if checkpoint == restartAt {
				world.world.DropWizard()
			}
			return nil
		})
	}
	concern := fs145Fault{region: tee12ConcernRegion, check: sidecar.AttestTeeCheckPolicy, reason: "a paid host is excluded by the country-of-concern rule"}
	return &Schedule{Id: "TEE-12", Steps: []*Step{
		fs145Setup(world),
		fs145Admitted(world, sidecar.CloudGcp, sidecar.CloudKindAgentsEnclave, "allowed"),
		fs145GoogleCard(world, "allowed"),
		restart(0),
		fs145Refused(world, sidecar.CloudGcp, "concern", concern),
		restart(1),
		fs145Refused(world, sidecar.CloudGcp, "again", concern),
		fs145Admitted(world, sidecar.CloudGcp, sidecar.CloudKindIndexerEnclave, "indexer"),
		fs145GoogleCard(world, "allowed"),
		fs145Teardown(world),
	}, Check: []Invariant{FI(35), fs145Deletes(world)}, Tiers: []Tier{TierT2, TierT3}}
}

// INTEGRATION.md SCOPE-4, step 1, on Google Cloud's SEV-SNP machine (scope4.go has its TDX one and AWS's): her device
// holds a signed policy and never got a freshness ticket, which her own cloud does not ask for, and her enclave there is
// made and admitted by the machine's report, its vTPM and the signed release. A machine whose firmware Google did not
// endorse and one that booted another image are refused. Restarted, an enclave is the next incarnation, whose vTPM starts
// anew and binds the new keys, and one that comes up on another image is refused. Once the policy's own end passed none
// is made or restarted at all. Her daemon restarts before the checkpoint restartAt counts from 0, the last in the middle
// of the enclave's restart, and never for one past them.
func Scope4GoogleSnpPolicy(net *Net, restartAt int) *Schedule {
	policy := &scope4Policy{}
	world := &fs145World{fsCloudWorld: newFsCloudWorld(), refused: map[sidecar.Id]bool{}}
	world.offer = func(offered *sidecar.ComputePolicy, settings *sidecartest.CloudWorldSettings) {
		fs145OfferGoogleSnp(world, offered, settings)
		policy.install(net, world, offered, settings)
	}
	restart := func(checkpoint int) *Step {
		return fsCloudDo("person", world.fsCloudWorld, func(context.Context) error {
			if checkpoint == restartAt {
				world.world.DropWizard()
			}
			return nil
		})
	}
	return &Schedule{Id: "SCOPE-4", Steps: []*Step{
		fs145Setup(world),
		policy.refused(world, sidecar.ComputeRemoteLapseTicketUnavailable),
		fs145Admitted(world, sidecar.CloudGcp, sidecar.CloudKindIndexerEnclave, "indexer"),
		restart(0),
		fs145Admitted(world, sidecar.CloudGcp, sidecar.CloudKindAgentsEnclave, "agents"),
		fs145Refused(world, sidecar.CloudGcp, "firmware not endorsed", fs145Fault{vector: computetest.FakeTeeFaultMeasurement, check: sidecar.AttestTeeCheckCollateral}),
		restart(1),
		fs145Refused(world, sidecar.CloudGcp, "wrong image", fs145Fault{image: true, check: sidecar.AttestTeeCheckReplay}),
		scope4Restarted(world, sidecar.CloudGcp, sidecar.CloudKindIndexerEnclave, "indexer", func() bool { return restartAt == 3 }),
		scope4RestartRefused(world, sidecar.CloudGcp, "agents", fs145Fault{image: true, check: sidecar.AttestTeeCheckReplay}),
		fs145AskedVendors(world),
		policy.refused(world, sidecar.ComputeRemoteLapseTicketUnavailable),
		policy.expire(world),
		restart(2),
		policy.refused(world, sidecar.ComputeRemoteLapsePolicyExpired),
		scope4Expired(world, sidecar.CloudGcp, sidecar.CloudKindAgentsEnclave, "late"),
		scope4RestartExpired(world, sidecar.CloudGcp, sidecar.CloudKindIndexerEnclave, "indexer"),
		fs145Teardown(world),
	}, Check: []Invariant{FI(35), fs145Deletes(world)}, Tiers: []Tier{TierT2, TierT3}}
}
