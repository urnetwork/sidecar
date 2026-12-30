//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// FS-145 at T2 (§7, §11; DESIGN-COMPUTE §11.3, §11.7's steps in the person's own cloud, §5.4, §18's attestation
// vectors; owner decision 817; D-ENC-19, D-ENC-20; STORAGE-814 T71's held part, QD-1880 item b): cloud enclaves'
// evidence, on the cloud world with enclaves (sidecartest/cloud_fake_tee.go). Each create is the person's confirmed
// cloud.create on the device's daemon; the wizard, its enclave provider, ENC-M14-07's verifier and ENC-M14-09's
// admitter are the product's, and each VM is the real cloud guest (sidecar.EnclaveGuestCloud) on a fake TEE:
// computetest's FakeTeeEvidence, Intel TDX quotes for GCP and AMD SEV-SNP reports signed by the family's VLEK for AWS,
// under test roots the policy pins and nothing else trusts. The device holds each quote and report to the image's signed
// release too, computetest's FakeCloudRelease: read through its own egress, by the product's own source and collateral
// client (cloud_enclave_release.go), and checked by VerifyCloudEnclaveEvidence. FI-35 is checked after every step, beside
// FI-2's cloud share as an enclave reads it (fs145Deletes).
//
//	unmade   before any VM, a release with one fault each: a file it lacks, one key's signature missing, another's
//	         keys, a file its sums do not list as it is, no measurement for enclaves, and other images' measurements: each
//	         create is refused CLOUD_EVIDENCE with nothing made and no invite, and the person deletes the record. The
//	         daemon restarts after each, since it keeps a release that verified: the last two are signed as sound ones are
//	gcp      an indexer enclave on GCP's TDX: the device makes B for the cloud and the nonce, the VM's guest frames its
//	         quote over them and its keys onto the serial console and enrolls with its invite, and the device verifies
//	         the quote itself against the policy's ur-enclave profile, matches it to the sidecar the boot line names,
//	         admits that sidecar with bit 4, sends it its settings sealed to P over the overlay, which the guest takes
//	         once before it mounts its data disk and joins, and designates it at network scope; the device's support
//	         log holds one evidence_verified line
//	refused  on GCP, a quote whose MRTD is outside the profile, one with debug on, one under a stale TCB, one whose
//	         report data binds another nonce or key, one under a chain no pinned root signs, and a plain VM offering no
//	         report; and a sound quote whose firmware Google endorses not at all, under another root, or for another
//	         firmware: each create is refused CLOUD_EVIDENCE with the device's evidence_refused line, the alarm, its VM
//	         deleted with the empty data disk the create made, its enrolled sidecar never admitted or designated; the
//	         person then deletes the stack
//	kept     the first of those again, over a data disk that was there before the create, one made from a snapshot, one
//	         on another machine too, one taken off a machine before, another one under its name, and one the cloud says
//	         nothing of: the VM goes alone, and cloud.status names the disk that is left and where
//	aws      an agents' enclave on AWS's SEV-SNP from a VLEK-signed report and its certificate table, verified the
//	         same way, admitted with bits 3 and 4, its settings taken, designated nothing
//
// The `enclaves` feature: this build registers no reader of it yet (AuthFeaturesImplemented lacks it, so every log
// refuses an enclave's admission, as ENC-M14-03 has it until then), and QD-1672 turns it on from a network's creation
// once a release implements it. The run adds it to the process's implemented set through the root's sidecar_testhooks
// seam before the world's network is created (fs145_testhooks.go), so FS-145 runs under that build alone and fails at
// its setup without it (fs145_untagged.go). QD-1890 (question cloud-fake-tee-fs145-enclaves-feature-unregistered):
// a CACL/ENC track registers it, after auditing every reader this build ships, for the release that ships cloud
// enclaves; until then this run and T75's on T3 take the seam.
//
// What T2 leaves out here, each named so no reader takes it for covered:
//
//   - Google's SEV-SNP machines, whose evidence is a Shielded VM's too: fs145_google.go's schedules.
//   - A real release's registers for Google's machines, which build's cloud/gcpmeasure writes from recorded boots of the
//     image (enclave-measurements.json). A release without them makes no Google enclave.
//   - Which chips AWS's machines have. The AWS VM here is on an AMD Genoa chip, as the wizard's m6a is not:
//     cloud_enclave_aws_custody_test.go has a Milan's.
//   - Recorded reports from the clouds: the TEE here is synthetic; 22.9's clouds row runs the real ones (T4).
//   - The lifecycle clauses. A restart is scope4_restart.go's schedule, and an image update's planned move, make before
//     break (cloud_enclave_update.go), is fs145_app_update.go's. A delete of a VM that holds the store, refused
//     until the store moved (FS-132) or the person, offered an export (FS-138), confirmed losing it, is
//     TestCloudEnclaveDeleteKeepsStoreChoice's; it and the checks the catalog names, FI-31's local store and FI-33's
//     migration witness, join this schedule when they land.
//
// T3 (STORAGE-814 T75) runs this builder in server's sidecart3 (TestFs145OnT3, RunRow) over t3-sidecars-seam, the
// device and each guest Sidecars of the Net's sidecar tier. There the device's overlay session to a guest that has just
// come Online forms over server's exchange, as real I/O, so a create whose settings send found no session yet is rerun
// once, as the person reruns it (fs145CreateWithRerun).

package fault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

var Fs145 = Register("FS-145", "", []Tier{TierT2, TierT3}, Fs145Evidence)

// The ur-enclave release the policy pins on both clouds, a version as ur's releases have one, since it names the signed
// release that must hold the image (§11.5).
const fs145ImageVersion = "2026.12.19-145"

// Google's least machine with TDX, which has four vCPUs.
const fs145TdxMachine = "c3-standard-4"

// configfs-tsm's provider names a guest's quote carries: identifiers.
const (
	fs145QuoteTdx = "tdx_guest"
	fs145QuoteSnp = "sev_guest"
)

// The two personal disclosures the device must cover before it can create these enclaves.
var fs145DisclosureIds = []string{"enclave:" + sidecar.EnclaveProviderGcp, "enclave:" + sidecar.EnclaveProviderAws}

// What the next VM's TEE does wrong, or nothing.
type fs145Fault struct {
	// one of §18's negative vectors, computetest's
	vector computetest.FakeTeeFault
	// the quote signed under another TEE's chain, whose root the policy does not pin
	forged bool
	// no report at all, as a plain VM gives
	plain bool
	// a sound quote, and this wrong with what the device reads beside it
	release computetest.FakeCloudReleaseFault
	// what the VM's data disk is, "" for the empty one the create made
	disk sidecartest.FakeCloudDisk
	// AWS's alone: the chip's family, empty for Genoa, and whether the report is one the host made with a VCEK whose key
	// is public, on a chip the policy revokes, in place of the family's VLEK
	family     string
	publicVcek bool
	// the evidence another VM gave in place of this VM's own, by the name a step gave its stack and the stack itself,
	// which the step that arms the fault looks up; empty and zero for its own
	copiedOf string
	copied   sidecar.Id
	// Google Cloud's SEV-SNP alone (fs145_google.go): the VM booted another image, which only its vTPM shows
	image bool
	// the check the person's refusal names, empty where a caller asks for none
	check string
	// what the refusal says beside its check, empty where the check alone tells it apart
	reason string
	// the region she picks for the VM, empty for the plan's own
	region string
}

// The chip whose VCEK key is public, which the policy revokes by its id.
const fs145PublicChip = "fs145 public vcek"

// The fake TEE under the world's VMs (sidecartest.CloudFakeTee): GCP's VMs each on an Intel TDX platform of its own
// and AWS's each on an AMD Genoa chip of its own, its report signed by the family's VLEK as AWS's are, so a fault of one
// VM's collateral marks no other's. A fault armed (arm) goes to the next VM that quotes.
type fs145Tee struct {
	tee    *computetest.FakeTeeEvidence
	forged *computetest.FakeTeeEvidence
	tdx    *computetest.FakeTdxMeasurements
	snp    [48]byte
	// Google Cloud's SEV-SNP machines in place of its TDX ones (fs145_google.go), nil for TDX
	google *fs145Google
	// the signed releases the images are from, and Google's endorsements, as the device reads them
	release *computetest.FakeCloudRelease

	stateLock sync.Mutex
	// the policy the world's enclaves verify under, a new one at each release
	policy *sidecar.ComputePolicy
	next   *fs145Fault
	faults map[sidecar.Id]fs145Fault
	// the last evidence each VM gave, by its stack
	quotes map[sidecar.Id]*sidecar.EnclaveGuestQuote
	// the image each stack's next VM boots, where it is not the first release's
	images map[sidecar.Id]*fs145Image
}

// One ur-enclave release as the world's machines measure it.
type fs145Image struct {
	version string
	tdx     *computetest.FakeTdxMeasurements
	snp     [48]byte
}

// The TEE, its forger, and the world's enclave settings: a policy from computetest's FakeComputePolicy pinning the
// TEE's roots, listing gcp's TDX and aws's SEV-SNP for ur-enclave-v1 with one profile each of fs145ImageVersion, and
// ATTEST's front door over it and the TEE's collateral. Both fakes end with the Net.
func newFs145Tee(net *Net, policies *computetest.FakeComputePolicy) (*fs145Tee, *sidecartest.CloudWorldEnclaves, error) {
	clock := net.Clock()
	settings := computetest.DefaultFakeTeeEvidenceSettings()
	// a Milan chip at the lowest firmware §5.3 passes for its family
	milan := settings.SnpTcbs[sidecar.ComputePolicyAmdMilan]
	milan.SnpSpl = 0x1f
	settings.SnpTcbs[sidecar.ComputePolicyAmdMilan] = milan
	tee, err := computetest.NewFakeTeeEvidence(&computetest.FakeTeeEvidenceArgs{Seed: "fs145", Clock: clock, Settings: settings})
	if err != nil {
		return nil, nil, err
	}
	context.AfterFunc(net.Context(), tee.Close)
	forged, err := computetest.NewFakeTeeEvidence(&computetest.FakeTeeEvidenceArgs{Seed: "fs145 forged", Clock: clock})
	if err != nil {
		return nil, nil, err
	}
	context.AfterFunc(net.Context(), forged.Close)
	self := &fs145Tee{
		tee: tee, forged: forged, tdx: tee.TdxImage("fs145 ur-enclave"), snp: tee.SnpImage("fs145 ur-enclave"),
		faults: map[sidecar.Id]fs145Fault{}, quotes: map[sidecar.Id]*sidecar.EnclaveGuestQuote{}, images: map[sidecar.Id]*fs145Image{},
	}
	root := sha256.Sum256([]byte("fs145 ur-enclave payload"))
	tdxProfile := tee.TdxProfile("gcp-tdx-"+fs145ImageVersion, self.tdx, false)
	snpProfile := tee.SnpProfile("aws-snp-"+fs145ImageVersion, self.snp)
	for _, profile := range []*sidecar.ComputePolicyProfile{tdxProfile, snpProfile} {
		profile.GuestVersion, profile.PayloadRootSha256 = fs145ImageVersion, hex.EncodeToString(root[:])
	}
	// the firmware is whatever Google endorses, under the root the policy pins below
	tdxProfile.Mrtd, tdxProfile.Endorsement = "", sidecar.ComputePolicyEndorsementGce
	self.release, err = computetest.NewFakeCloudRelease(tee, &computetest.FakeCloudReleaseArgs{
		Version: fs145ImageVersion, PayloadRootSha256: tdxProfile.PayloadRootSha256,
		Tdx: self.tdx, TdxMachines: map[string]uint32{fs145TdxMachine: 4}, Snp: self.snp, SnpMachines: fs145AwsMachines(),
	})
	if err != nil {
		return nil, nil, err
	}
	policy := policies.NewPolicy(1)
	tee.ApplyPolicy(policy)
	publicChipId, err := tee.SnpChipId(fs145PublicChip, sidecar.ComputePolicyAmdGenoa)
	if err != nil {
		return nil, nil, err
	}
	policy.Revoked.Chips = append(policy.Revoked.Chips, &sidecar.ComputePolicyChip{Kind: sidecar.ComputePolicyChipAmdChipId, Id: publicChipId})
	for _, id := range fs145DisclosureIds {
		policy.Disclosures = append(policy.Disclosures, policies.Disclosure(id, 1, clock.Now()))
	}
	schemes := []string{sidecar.ComputePolicySchemeEnclave, sidecar.ComputePolicySchemeEnclaveSession, sidecar.ComputePolicySchemeEnclaveSshSetup}
	policy.Providers = append(policy.Providers,
		&sidecar.ComputePolicyProvider{
			Id: sidecar.EnclaveProviderGcp, Cpus: []string{sidecar.ComputePolicyCpuTdx}, Schemes: schemes, Label: sidecar.ComputeLabelAp,
			Roots:  []*sidecar.ComputePolicyProviderRoot{{Name: sidecar.ComputePolicyRootGceEndorsement, Sha256: self.release.GoogleRootSha256()}},
			Models: []*sidecar.ComputePolicyModel{}, Profiles: []*sidecar.ComputePolicyProfile{tdxProfile},
		},
		&sidecar.ComputePolicyProvider{
			Id: sidecar.EnclaveProviderAws, Cpus: []string{sidecar.ComputePolicyCpuSnp}, Schemes: schemes, Label: sidecar.ComputeLabelAp,
			Roots: []*sidecar.ComputePolicyProviderRoot{}, Models: []*sidecar.ComputePolicyModel{}, Profiles: []*sidecar.ComputePolicyProfile{snpProfile},
		},
	)
	self.policy = policy
	current := func() (*sidecar.ComputePolicy, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.policy, nil
	}
	attest, err := tee.Verifier(current, clock)
	if err != nil {
		return nil, nil, err
	}
	source, err := self.release.Source()
	if err != nil {
		return nil, nil, err
	}
	collateral, err := self.release.Collateral(clock)
	if err != nil {
		return nil, nil, err
	}
	return self, &sidecartest.CloudWorldEnclaves{
		Tee: self, Attest: attest, Policy: current, Release: source, ReleaseKeys: self.release.Keys(), Collateral: collateral,
	}, nil
}

// The vCPU count of each machine type the wizard makes on AWS, as a release lists them.
func fs145AwsMachines() map[string]uint32 {
	machines := map[string]uint32{}
	for shape, machine := range sidecar.DefaultCloudSettings().Clouds[sidecar.CloudAws].ShapeMachineTypes {
		vcpus := uint32(0)
		fmt.Sscanf(shape, "cpu-%d", &vcpus)
		machines[machine] = vcpus
	}
	return machines
}

// The next VM that quotes takes fault, and the device reads the release with its fault until the next call.
func (self *fs145Tee) arm(fault fs145Fault) {
	self.release.SetFault(fault.release)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.next = &fault
}

// stackId's VM, which ran before, takes fault from its next boot on.
func (self *fs145Tee) armStack(stackId sidecar.Id, fault fs145Fault) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.faults[stackId] = fault
}

// A newer ur-enclave release, version, signed as the first: the policy pins it on both clouds before the ones it pinned,
// for the same machines.
func (self *fs145Tee) publish(version string) (*fs145Image, error) {
	image := &fs145Image{version: version, tdx: self.tee.TdxImage("fs145 ur-enclave " + version), snp: self.tee.SnpImage("fs145 ur-enclave " + version)}
	root := sha256.Sum256([]byte("fs145 ur-enclave payload " + version))
	if err := self.release.Publish(&computetest.FakeCloudReleaseArgs{
		Version: version, PayloadRootSha256: hex.EncodeToString(root[:]),
		Tdx: image.tdx, TdxMachines: map[string]uint32{fs145TdxMachine: 4}, Snp: image.snp, SnpMachines: fs145AwsMachines(),
	}); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	policy := *self.policy
	policy.Version += 1
	policy.Providers = slices.Clone(policy.Providers)
	for index, provider := range policy.Providers {
		if provider.Id != sidecar.EnclaveProviderGcp && provider.Id != sidecar.EnclaveProviderAws {
			continue
		}
		newer := []*sidecar.ComputePolicyProfile{}
		for _, cpu := range provider.Cpus {
			profile := self.tee.SnpProfile(provider.Id+"-snp-"+version, image.snp)
			if cpu == sidecar.ComputePolicyCpuTdx {
				// its firmware is Google's to endorse, as the first's
				profile = self.tee.TdxProfile(provider.Id+"-tdx-"+version, image.tdx, false)
				profile.Mrtd, profile.Endorsement = "", sidecar.ComputePolicyEndorsementGce
			}
			profile.GuestVersion, profile.PayloadRootSha256 = version, hex.EncodeToString(root[:])
			newer = append(newer, profile)
		}
		pinned := *provider
		pinned.Profiles = append(newer, provider.Profiles...)
		policy.Providers[index] = &pinned
	}
	self.policy = &policy
	return image, nil
}

// The next VM of stackId boots image; nil is the first release's.
func (self *fs145Tee) boots(stackId sidecar.Id, image *fs145Image) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.images[stackId] = image
}

// The fault of stackId's VM: the one armed when it first quoted, kept for its later quotes.
func (self *fs145Tee) faultOf(stackId sidecar.Id) fs145Fault {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if fault, ok := self.faults[stackId]; ok {
		return fault
	}
	fault := fs145Fault{}
	if self.next != nil {
		fault, self.next = *self.next, nil
	}
	self.faults[stackId] = fault
	return fault
}

// See sidecartest.CloudFakeTee.
func (self *fs145Tee) Quote(ctx context.Context, cloud string, stackId sidecar.Id, reportData [64]byte) (*sidecar.EnclaveGuestQuote, error) {
	fault := self.faultOf(stackId)
	quote, err := self.quote(cloud, stackId, fault, reportData)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.quotes[stackId] = quote
	return quote, nil
}

// What stackId's VM says of reportData in fault.
func (self *fs145Tee) quote(cloud string, stackId sidecar.Id, fault fs145Fault, reportData [64]byte) (*sidecar.EnclaveGuestQuote, error) {
	if fault.copied != (sidecar.Id{}) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		quote := self.quotes[fault.copied]
		if quote == nil {
			return nil, fmt.Errorf("the VM of %s gave no evidence to copy", fault.copied)
		}
		return quote, nil
	}
	if fault.plain {
		// A plain VM can send text but has no report. Use the verifier's
		// "no quote" vector. An empty answer stops the guest before enrollment
		// and never tests the device's refusal or its cleanup of the VM.
		return &sidecar.EnclaveGuestQuote{Evidence: []byte("no quote")}, nil
	}
	tee := self.tee
	if fault.forged {
		tee = self.forged
	}
	vectors := []computetest.FakeTeeFault{}
	if fault.vector != "" {
		vectors = append(vectors, fault.vector)
	}
	machine, tdx, snp := "fs145 "+stackId.String(), self.tdx, self.snp
	self.stateLock.Lock()
	if image := self.images[stackId]; image != nil {
		// an image update's VM is another machine
		machine, tdx, snp = machine+" "+image.version, image.tdx, image.snp
	}
	self.stateLock.Unlock()
	if cloud == sidecar.CloudGcp && self.google != nil {
		return self.google.quote(tee, machine, reportData, vectors)
	}
	switch cloud {
	case sidecar.CloudGcp:
		quote, err := tee.TdxQuote(&computetest.FakeTdxQuoteArgs{Platform: machine, Measurements: tdx, ReportData: reportData, Faults: vectors})
		if err != nil {
			return nil, err
		}
		return &sidecar.EnclaveGuestQuote{Provider: fs145QuoteTdx, Evidence: quote}, nil
	case sidecar.CloudAws:
		measurement := snp
		family, signer := fault.family, sidecar.AttestSnpSignerVlek
		if family == "" {
			family = sidecar.ComputePolicyAmdGenoa
		}
		if fault.publicVcek {
			machine, signer = fs145PublicChip, sidecar.AttestSnpSignerVcek
		}
		report, err := tee.SnpReport(&computetest.FakeSnpReportArgs{
			Chip: machine, Family: family, Signer: signer, Measurement: &measurement,
			ReportData: reportData, Faults: vectors,
		})
		if err != nil {
			return nil, err
		}
		return &sidecar.EnclaveGuestQuote{Provider: fs145QuoteSnp, Evidence: report.Report, CertificateTable: report.CertificateTable}, nil
	}
	return nil, fmt.Errorf("no TEE under a VM of %s", cloud)
}

// FS-145's world: the cloud world, its TEE, and the stacks whose VMs the device was to delete after a refusal.
type fs145World struct {
	*fsCloudWorld
	tee *fs145Tee
	// ends the enclaves feature's addition (fs145ImplementEnclaves)
	restoreFeatures func()
	approvals       *sidecartest.ApprovalWorld
	removeGate      func()
	// what the clouds offer past FS-145's own, on the policy and the settings the world is made with; nil for nothing
	offer func(policy *sidecar.ComputePolicy, settings *sidecartest.CloudWorldSettings)
	// the shape each cloud's enclaves are planned at, where it is not the least
	shapes map[string]string
	// the region the daemon's next enclave is planned in, where it is not the plan's own
	region string
	// the app the person works in, whose creates and deletes the steps make; nil for the daemon's own calls
	app Fs145App
	// the Net the world runs on, from its setup
	net *Net

	stateLock sync.Mutex
	refused   map[sidecar.Id]bool
	// the stacks whose enclave the person stopped, and has not started again
	stopped map[sidecar.Id]bool
	// the VMs an image update ends, by name
	given map[string]bool
}

// Notes that an image update ends the VM called name, which the device then deletes: the one it replaces, or its own
// where the evidence is refused.
func (self *fs145World) give(name string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.given == nil {
		self.given = map[string]bool{}
	}
	self.given[name] = true
}

// See give.
func (self *fs145World) wasGiven(name string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.given[name]
}

// Notes that the device deletes stackId's VM for its evidence.
func (self *fs145World) refuse(stackId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refused[stackId] = true
}

// Notes whether the person stopped stackId's enclave, or started it again.
func (self *fs145World) setStopped(stackId sidecar.Id, stopped bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stopped == nil {
		self.stopped = map[sidecar.Id]bool{}
	}
	self.stopped[stackId] = stopped
}

// See setStopped.
func (self *fs145World) wasStopped(stackId sidecar.Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stopped[stackId]
}

func (self *fs145World) wasRefused(stackId sidecar.Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.refused[stackId]
}

// FI-2's cloud share as an enclave reads it: a stack's delete names one the person asked to delete, and a VM deleted
// alone one whose evidence the device refused (D-ENC-19) or one an image update replaced (D-ENC-22); only a refused one's
// data disk may go after it.
func fs145Deletes(world *fs145World) Invariant {
	return NewInvariant("FI-2/cloud-enclave-unknown", func(ctx context.Context, oracle *Oracle) error {
		if world.world == nil {
			return nil
		}
		for _, call := range world.world.Calls() {
			if call.Outcome == sidecartest.CloudWorldRefused {
				continue
			}
			switch {
			case call.Op == "delete" && !world.wasAsked(call.StackId):
				return fmt.Errorf("%s deleted stack %s, which the person did not ask to delete", call.Cloud, call.StackId)
			case call.Op == "delete_vm" && !world.wasRefused(call.StackId) && !world.wasGiven(call.Vm):
				return fmt.Errorf("%s deleted the VM %s of stack %s, whose evidence nothing refused", call.Cloud, call.Vm, call.StackId)
			case call.Op == "delete_disk" && !world.wasRefused(call.StackId):
				return fmt.Errorf("%s deleted the data disk of stack %s, whose evidence nothing refused", call.Cloud, call.StackId)
			}
		}
		return nil
	})
}

// The enclave plan of kind on cloud, its least shape, in a region the wizard offers it.
func fs145Plan(cloud string, kind string) sidecar.CloudPlanArgs {
	plan := fsCloudPlan(cloud)
	plan.Kind = kind
	return plan
}

// The person's confirmed cloud.create on the device's daemon of the stack a step named name, or a new one of cloud's
// of kind where none is: its result, or the daemon's error.
func fs145Create(ctx context.Context, world *fs145World, cloud string, kind string, name string) (*sidecar.CloudCreateResult, error) {
	plan := fs145Plan(cloud, kind)
	if shape := world.shapes[cloud]; shape != "" {
		plan.Shape = shape
	}
	if world.region != "" {
		plan.Region = world.region
	}
	if world.app != nil {
		return fs145AppCreate(ctx, world, &plan, name)
	}
	params := &sidecar.DaemonCloudCreateParams{CloudCreateParams: sidecar.CloudCreateParams{Plan: plan}}
	stackId, known := world.lookup(name)
	if !known {
		var err error
		stackId, err = fs145ApproveCreate(ctx, world, params, name)
		if err != nil {
			return nil, err
		}
	}
	params.StackId = &stackId
	result := &sidecar.CloudCreateResult{}
	if err := world.world.Call(sidecar.DaemonMethodCloudCreate, params, result); err != nil {
		return nil, err
	}
	return result, nil
}

// name's create (fs145Create), run once more where its answer is the incarnation's settings refused because the
// device's session to it over the overlay did not form within the call's time (fs145SessionNotFormed): the person's
// rerun, which resumes from the stack record and sends the same sealed bytes (cloud_enclave_create.go;
// DESIGN-COMPUTE §11.7's rerun). On T3 the guest's client has only just come Online on
// server's exchange and the session's handshake with it is real I/O there, which no barrier orders: in one of T3's 100
// seeds, on a loaded machine, it had not formed within DefaultCallTimeout's 15 s and that seed passed alone three times.
// Any other answer, and the same refusal twice, fail the step.
func fs145CreateWithRerun(ctx context.Context, world *fs145World, cloud string, kind string, name string) (*sidecar.CloudCreateResult, error) {
	result, err := fs145Create(ctx, world, cloud, kind, name)
	if fs145SessionNotFormed(err) {
		return fs145Create(ctx, world, cloud, kind, name)
	}
	return result, err
}

// Whether err is the daemon's answer to a create whose settings send found no session to the incarnation: the
// provider's ErrCloudEnclaveSettings over the Subprotocol's UNAVAILABLE with reason encryption, and nothing else.
func fs145SessionNotFormed(err error) bool {
	var rpcError *sidecar.DaemonRpcError
	if !errors.As(err, &rpcError) || rpcError.Code != sidecar.DaemonRpcFailed {
		return false
	}
	unavailable := &sidecar.SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE, Reason: sidecar.SubprotocolReasonEncryption}
	return rpcError.Message == fmt.Sprintf("%s: %s", sidecar.ErrCloudEnclaveSettings, unavailable)
}

// The capabilities the network's newest state admits sidecarId with, and whether it admits it.
func fs145Capabilities(world *fs145World, sidecarId sidecar.Id) (uint32, bool) {
	world.world.Settle()
	admitted := world.world.Admission().State().Sidecar(sidecarId)
	if admitted == nil || admitted.Row == nil {
		return 0, false
	}
	return admitted.Row.GetCapabilities(), true
}

// Whether the log designates sidecarId as an indexer at network scope: by its own id, or as the running incarnation
// of the network's indexer enclave its designation names by enclave_id (ConfigState.EnclaveIndexer).
func fs145Designated(world *fs145World, sidecarId sidecar.Id) bool {
	state := world.world.Admission().State()
	if enclave, ok := state.EnclaveIndexer(state.TimeMs(), 0, nil); ok && enclave.HasRunning && enclave.Running == sidecarId {
		return true
	}
	return slices.ContainsFunc(state.Indexers(), func(indexer sidecar.ConfigIndexer) bool {
		return indexer.SidecarId == sidecarId && indexer.Scope == protocol.IndexerScope_INDEXER_SCOPE_NETWORK
	})
}

// How many of the device's verifier's support log lines are code.
func fs145Outcomes(world *fs145World, code sidecar.SupportLogCode) int {
	count := 0
	for _, outcome := range world.world.EnclaveOutcomes() {
		if outcome == code {
			count += 1
		}
	}
	return count
}

// The device creates name's enclave of kind on cloud, signed in first, to its end: a create waiting for its admission
// goes on once every reader applied it, on the wizard that filed it. Then the enclave stands as FS-145's admission
// says: its enrolled sidecar admitted with bit 4, and bit 3 for an agents' enclave alone; the indexer enclave designated
// at network scope and an agents' enclave not; the guest took its settings, mounted its disk and joined; and the
// device's verifier logged one more pass and no refusal.
func fs145Admitted(world *fs145World, cloud string, kind string, name string) *Step {
	return fsCloudDo("device", world.fsCloudWorld, func(ctx context.Context) error {
		passed := fs145Outcomes(world, sidecar.SupportLogCodeEnclaveEvidenceVerified)
		refused := fs145Outcomes(world, sidecar.SupportLogCodeEnclaveEvidenceRefused)
		if err := world.world.SignIn(cloud, sidecar.Id{}); err != nil {
			return err
		}
		world.tee.release.SetFault("")
		result, err := fs145CreateWithRerun(ctx, world, cloud, kind, name)
		if err != nil {
			return fmt.Errorf("the create of %s: %w", name, err)
		}
		if err := world.name(name, cloud); err != nil {
			return err
		}
		for tries := 0; result.Pending == "admission" && tries < 2; tries += 1 {
			world.world.Settle()
			if result, err = fs145CreateWithRerun(ctx, world, cloud, kind, name); err != nil {
				return fmt.Errorf("%s's create once admitted: %w", name, err)
			}
		}
		if result.Pending != "" {
			return fmt.Errorf("%s's create waits for %q", name, result.Pending)
		}
		if err := fs145Stands(ctx, world, kind, name); err != nil {
			return err
		}
		if fs145Outcomes(world, sidecar.SupportLogCodeEnclaveEvidenceVerified) != passed+1 || fs145Outcomes(world, sidecar.SupportLogCodeEnclaveEvidenceRefused) != refused {
			return fmt.Errorf("%s's verification logged %v", name, world.world.EnclaveOutcomes())
		}
		return nil
	})
}

// name's enclave of kind runs as its record's incarnation: admitted with its bits, designated where it is the indexer,
// and its guest settled, on its disk and joined.
func fs145Stands(ctx context.Context, world *fs145World, kind string, name string) error {
	stackId, err := world.stack(name)
	if err != nil {
		return err
	}
	record := world.world.Stacks().Record(stackId)
	if record == nil || record.SidecarId == nil || record.EnclaveId == nil || record.Prior != nil || record.Step != sidecar.CloudStepDesignate {
		return fmt.Errorf("%s's record is not done: %+v", name, record)
	}
	capabilities, admitted := fs145Capabilities(world, *record.SidecarId)
	persistent := capabilities&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PERSISTENT_DISK) != 0
	agents := capabilities&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE) != 0
	if !admitted || !persistent || agents != (kind == sidecar.CloudKindAgentsEnclave) {
		return fmt.Errorf("%s's sidecar is admitted %t with capabilities %#x", name, admitted, capabilities)
	}
	if designated := fs145Designated(world, *record.SidecarId); designated != (kind == sidecar.CloudKindIndexerEnclave) {
		return fmt.Errorf("%s's sidecar designated %t", name, designated)
	}
	if err := fs145Kept(ctx, world, record); err != nil {
		return fmt.Errorf("%s's settings: %w", name, err)
	}
	vm, err := world.world.AwaitEnclaveBoot(ctx, stackId)
	if err != nil {
		return err
	}
	if vm.SidecarId != *record.SidecarId || !vm.SettingsTaken || !vm.Mounted || !vm.Joined || vm.BootErr != nil {
		return fmt.Errorf("%s's guest: %+v", name, vm)
	}
	return nil
}

// The member's vault names a made agents' enclave under its own name, running as the stack's sidecar with each of its
// incarnations kept, and holds nothing of an indexer enclave, which reads no vault.
func fs145Kept(ctx context.Context, world *fs145World, record *sidecar.CloudStackRecord) error {
	read, err := world.world.EnclaveFiles().Read(ctx, *record.EnclaveId)
	if err != nil {
		return err
	}
	file := read.File
	if record.Kind != sidecar.CloudKindAgentsEnclave {
		if file != nil {
			return errors.New("an indexer enclave has a file")
		}
		return nil
	}
	if file == nil || file.Name == "" || file.Name != record.Name || file.Provider != record.Cloud || file.Label == "" ||
		len(file.Incarnations) != int(max(record.Incarnation, 1)) {
		return fmt.Errorf("the file is %+v", file)
	}
	incarnation := file.Incarnations[len(file.Incarnations)-1]
	if incarnation.Step != sidecar.EnclaveStepRunning || incarnation.SidecarId == nil || *incarnation.SidecarId != *record.SidecarId ||
		!bytes.Equal(incarnation.Bootstrap, record.Bootstrap) {
		return fmt.Errorf("the incarnation is at step %d as %v", incarnation.Step, incarnation.SidecarId)
	}
	if found, err := world.world.EnclaveFiles().ResolveName(ctx, record.Name); err != nil || found != *record.EnclaveId {
		return fmt.Errorf("its name finds %s: %w", found, err)
	}
	return nil
}

// The device creates name's enclave of kind on cloud, signed in first, while it reads a release with fault: the create is
// refused CLOUD_EVIDENCE before the person is asked, with no invite, no call that makes anything and no line in the
// support log, since there was no evidence. Then the person deletes the record. It runs before any enclave is made, on a
// daemon that has just started and that is started again after it: a release that verified is kept, whatever images it
// names, and its bytes cannot change under their version.
func fs145Unmade(world *fs145World, cloud string, kind string, name string, fault computetest.FakeCloudReleaseFault) *Step {
	return fsCloudDo("device", world.fsCloudWorld, func(ctx context.Context) error {
		world.world.DropWizard()
		if err := world.world.SignIn(cloud, sidecar.Id{}); err != nil {
			return err
		}
		made := func() int {
			count := 0
			for _, call := range world.world.Calls() {
				if call.Op == "create" {
					count += 1
				}
			}
			return count
		}
		before, invites, outcomes := made(), len(world.world.Invites()), len(world.world.EnclaveOutcomes())
		reads := len(world.tee.release.Reads())
		world.tee.release.SetFault(fault)
		result, createErr := fs145Create(ctx, world, cloud, kind, name)
		world.tee.release.SetFault("")
		if createErr == nil || !strings.Contains(createErr.Error(), sidecar.CloudCodeEvidence) {
			return fmt.Errorf("%s's create under %s: %+v, %v", name, fault, result, createErr)
		}
		if len(world.tee.release.Reads()) == reads {
			return fmt.Errorf("%s was refused under %s with no release read: %w", name, fault, createErr)
		}
		if made() != before || len(world.world.Invites()) != invites || len(world.world.EnclaveOutcomes()) != outcomes {
			return fmt.Errorf("%s was begun under %s", name, fault)
		}
		if err := world.name(name, cloud); err != nil {
			return err
		}
		stackId, err := world.stack(name)
		if err != nil {
			return err
		}
		if record := world.world.Stacks().Record(stackId); record == nil || record.Step != sidecar.CloudStepNone || record.Resources != nil || record.EnclaveId != nil {
			return fmt.Errorf("%s's record under %s: %+v", name, fault, record)
		}
		world.ask(stackId)
		if err := fs145Delete(ctx, world, stackId, false); err != nil {
			return fmt.Errorf("cloud.delete of %s: %w", name, err)
		}
		world.world.DropWizard()
		return nil
	})
}

// The device creates name's indexer enclave on cloud, signed in first, its VM's TEE doing fault: the create is refused
// CLOUD_EVIDENCE, naming the check where fault names one, with one more evidence_refused line, the VM deleted, its data
// disk too only where the create made it, else named by cloud.status as left, its enrolled sidecar neither admitted nor
// designated, and nothing more is filed. Then the person deletes the stack.
func fs145Refused(world *fs145World, cloud string, name string, fault fs145Fault) *Step {
	return fsCloudDo("device", world.fsCloudWorld, func(ctx context.Context) error {
		refused := fs145Outcomes(world, sidecar.SupportLogCodeEnclaveEvidenceRefused)
		passed := fs145Outcomes(world, sidecar.SupportLogCodeEnclaveEvidenceVerified)
		if err := world.world.SignIn(cloud, sidecar.Id{}); err != nil {
			return err
		}
		before := map[sidecar.Id]bool{}
		for _, stackId := range world.world.Stacks().StackIds() {
			before[stackId] = true
		}
		if fault.copiedOf != "" {
			var err error
			if fault.copied, err = world.stack(fault.copiedOf); err != nil {
				return err
			}
		}
		// the stack the next create makes, which the device deletes the VM of
		world.tee.arm(fault)
		world.world.Cloud(cloud).SetNextDisk(fault.disk)
		world.region = fault.region
		defer func() { world.region = "" }()
		result, createErr := fs145Create(ctx, world, cloud, sidecar.CloudKindIndexerEnclave, name)
		if err := world.name(name, cloud); err != nil {
			return fmt.Errorf("%s: %w (the create: %+v, %v)", name, err, result, createErr)
		}
		stackId, err := world.stack(name)
		if err != nil {
			return err
		}
		if before[stackId] {
			return fmt.Errorf("%s names an older stack", name)
		}
		world.refuse(stackId)
		if createErr == nil || !strings.Contains(createErr.Error(), sidecar.CloudCodeEvidence) {
			return fmt.Errorf("%s's create: %+v, %v", name, result, createErr)
		}
		if fault.check != "" && !strings.Contains(createErr.Error(), "refused by the check "+fault.check+":") {
			return fmt.Errorf("%s's refusal names another check than %s: %v", name, fault.check, createErr)
		}
		if !strings.Contains(createErr.Error(), fault.reason) {
			return fmt.Errorf("%s's refusal does not say %q: %v", name, fault.reason, createErr)
		}
		if fault.region != "" && strings.Contains(createErr.Error(), fault.region) {
			return fmt.Errorf("%s's refusal names the region, not the rule alone: %v", name, createErr)
		}
		if fs145Outcomes(world, sidecar.SupportLogCodeEnclaveEvidenceRefused) != refused+1 || fs145Outcomes(world, sidecar.SupportLogCodeEnclaveEvidenceVerified) != passed {
			return fmt.Errorf("%s's refusal logged %v", name, world.world.EnclaveOutcomes())
		}
		_, held, err := fsCloudStackOf(world.fsCloudWorld, cloud, name)
		if err != nil || held == nil || !held.VmDeleted || held.State == sidecartest.FakeCloudGone {
			return fmt.Errorf("%s's VM and disk after the refusal: %+v, %v", name, held, err)
		}
		status := &sidecar.CloudStackStatus{}
		if err := world.world.Call(sidecar.DaemonMethodCloudStatus, &sidecar.DaemonCloudStackParams{StackId: stackId}, status); err != nil {
			return fmt.Errorf("cloud.status of %s: %w", name, err)
		}
		if made := fault.disk == ""; held.DiskDeleted != made || (status.Left == nil) != made {
			return fmt.Errorf("%s's data disk (%q) after the refusal: deleted %t, left %+v", name, fault.disk, held.DiskDeleted, status.Left)
		}
		if left, resources := status.Left, held.Resources; left != nil && (left.Cloud != cloud || left.Account != resources.Account ||
			left.Region != resources.Region || left.Disk != resources.Names[sidecar.CloudNameDisk] || left.Disk == "" || left.Vm != "") {
			return fmt.Errorf("%s's status says %+v is left of %+v", name, left, resources)
		}
		vm := world.world.EnclaveVm(stackId)
		if vm == nil || !vm.Ended || vm.SettingsTaken || vm.Joined {
			return fmt.Errorf("%s's guest after the refusal: %+v", name, vm)
		}
		record := world.world.Stacks().Record(stackId)
		if record == nil || record.SidecarId == nil || *record.SidecarId != vm.SidecarId {
			return fmt.Errorf("%s's record names no VM it enrolled: %+v", name, record)
		}
		if _, admitted := fs145Capabilities(world, vm.SidecarId); admitted || fs145Designated(world, vm.SidecarId) {
			return fmt.Errorf("%s's refused sidecar was admitted or designated", name)
		}
		// the person deletes what is left of the stack
		world.ask(stackId)
		if err := fs145Delete(ctx, world, stackId, false); err != nil {
			return fmt.Errorf("cloud.delete of %s: %w", name, err)
		}
		if _, held, err := fsCloudStackOf(world.fsCloudWorld, cloud, name); err != nil || held == nil || held.State != sidecartest.FakeCloudGone {
			return fmt.Errorf("%s after its delete: %+v, %v", name, held, err)
		}
		return nil
	})
}

// The person deletes the stack, from the app where the world has one.
func fs145Delete(ctx context.Context, world *fs145World, stackId sidecar.Id, deleteStore bool) error {
	if world.app != nil {
		return fs145AppDelete(ctx, world, stackId, deleteStore)
	}
	return world.world.Call(sidecar.DaemonMethodCloudDelete, &sidecar.DaemonCloudDeleteParams{StackId: stackId, DeleteStore: deleteStore}, nil)
}

// Makes the world: the enclaves feature, the TEE under the policy, the clouds, the person's two disclosures and her
// approval.
func fs145Setup(world *fs145World) *Step {
	return &Step{Actor: "setup", Action: func(ctx context.Context, net *Net) error {
		return fsTeamCatch(func() error {
			restore, err := fs145ImplementEnclaves(net)
			if err != nil {
				return err
			}
			world.restoreFeatures, world.net = restore, net
			policies, err := computetest.NewFakeComputePolicy(&computetest.FakeComputePolicyArgs{Seed: "fs145", Clock: net.Clock()})
			if err != nil {
				return err
			}
			tee, enclaves, err := newFs145Tee(net, policies)
			if err != nil {
				return err
			}
			world.tee = tee
			world.settings = sidecartest.DefaultCloudWorldSettings()
			world.settings.Enclaves = enclaves
			policy, err := enclaves.Policy()
			if err != nil {
				return err
			}
			// a release lists its images by machine type, so a plan names the wizard's own
			tee3Offer(policy, world.settings)
			if world.offer != nil {
				world.offer(policy, world.settings)
			}
			world.world = sidecartest.NewCloudWorld(fsTeamFailer{}, net, world.settings)
			if !world.world.Enclaves() {
				return errors.New("the cloud world makes no enclave")
			}
			if err := fs145ConfirmDisclosures(ctx, world, policies); err != nil {
				return err
			}
			return fs145InstallApproval(net, world)
		})
	}}
}

// Ends the world.
func fs145Teardown(world *fs145World) *Step {
	return &Step{Actor: "setup", Action: func(ctx context.Context, net *Net) error {
		if world.removeGate != nil {
			world.removeGate()
		}
		if world.world != nil {
			world.world.Close()
		}
		if world.restoreFeatures != nil {
			world.restoreFeatures()
		}
		return nil
	}}
}

// See the file header.
func Fs145Evidence(net *Net) *Schedule {
	world := &fs145World{fsCloudWorld: newFsCloudWorld(), refused: map[sidecar.Id]bool{}}
	steps := []*Step{
		fs145Setup(world),
	}
	// unmade: each fault of the release alone, on both clouds in turn
	for index, fault := range computetest.FakeCloudReleaseFileFaults {
		cloud, kind := sidecar.CloudGcp, sidecar.CloudKindIndexerEnclave
		if index%2 == 1 {
			cloud, kind = sidecar.CloudAws, sidecar.CloudKindAgentsEnclave
		}
		steps = append(steps, fs145Unmade(world, cloud, kind, fmt.Sprintf("unmade%d", index), fault))
	}
	// gcp: the indexer enclave, verified, admitted, provisioned and designated
	steps = append(steps, fs145Admitted(world, sidecar.CloudGcp, sidecar.CloudKindIndexerEnclave, "indexer"))
	// refused: each of §18's vectors FS-145 names, and a plain VM; the stale TCB last, since it marks collateral
	for index, fault := range []fs145Fault{
		{vector: computetest.FakeTeeFaultMeasurement},
		{vector: computetest.FakeTeeFaultDebug},
		{vector: computetest.FakeTeeFaultReportData},
		{forged: true},
		{plain: true},
		{release: computetest.FakeCloudReleaseFaultNoEndorsement},
		{release: computetest.FakeCloudReleaseFaultForgedEndorsement},
		{release: computetest.FakeCloudReleaseFaultOtherFirmware},
		{vector: computetest.FakeTeeFaultTcbStale},
	} {
		steps = append(steps, fs145Refused(world, sidecar.CloudGcp, fmt.Sprintf("refused%d", index), fault))
	}
	// kept: every disk but the one the create made
	for index, disk := range []sidecartest.FakeCloudDisk{
		sidecartest.FakeCloudDiskFound, sidecartest.FakeCloudDiskCopied, sidecartest.FakeCloudDiskShared,
		sidecartest.FakeCloudDiskMoved, sidecartest.FakeCloudDiskReplaced, sidecartest.FakeCloudDiskUnread,
	} {
		steps = append(steps, fs145Refused(world, sidecar.CloudGcp, fmt.Sprintf("kept%d", index), fs145Fault{vector: computetest.FakeTeeFaultMeasurement, disk: disk}))
	}
	// aws: an agents' enclave from a VLEK-signed report
	steps = append(steps,
		fs145Admitted(world, sidecar.CloudAws, sidecar.CloudKindAgentsEnclave, "agents"),
		fs145Teardown(world),
	)
	return &Schedule{Id: "FS-145", Steps: steps, Check: []Invariant{FI(35), fs145Deletes(world)}, Tiers: []Tier{TierT2, TierT3}}
}

// The AWS region whose country no device's settings hold, in which a machine has no custodian to name (DESIGN-COMPUTE
// §4.3.1's first row).
const tee10UnplacedRegion = "eu-central-1"

// What the card of an enclave on AWS in the person's own account reads, in the plan's own region.
const fs145AwsCustodian = "AP · custodian: AWS, us-east-2"

// Has the wizard offer cloud's enclaves in region too, which no build's does.
func fs145OfferRegion(settings *sidecartest.CloudWorldSettings, cloud string, region string) {
	offer := settings.Cloud.Clouds[cloud]
	for kind, regions := range offer.KindRegions {
		offer.KindRegions[kind] = append(slices.Clone(regions), region)
	}
}

// The SEV-SNP states an enclave's device refuses in the person's own cloud (DESIGN-COMPUTE §5.3, D-TEE-13;
// INTEGRATION.md TEE-10): each an indexer enclave on AWS, one state at a time, refused by the check beside it, after one
// in none of them that passes and before another. An enclave's guest holds keys, so SMT is refused here at a microcode
// level that would pass it for any other guest. A Milan chip is refused where the device has no custodian to name for it,
// in a region of no country it knows; in the person's own account in a region it knows AWS is the custodian (§4.3.1, owner
// decision 1593), and the last enclave, on such a chip, passes and names it. The device's daemon restarts before the state
// restartAt counts from 0, and never for one past them.
func Fs145SnpFloors(net *Net, restartAt int) *Schedule {
	world := &fs145World{fsCloudWorld: newFsCloudWorld(), refused: map[sidecar.Id]bool{}}
	world.offer = func(policy *sidecar.ComputePolicy, settings *sidecartest.CloudWorldSettings) {
		fs145OfferRegion(settings, sidecar.CloudAws, tee10UnplacedRegion)
	}
	steps := []*Step{fs145Setup(world), fs145Admitted(world, sidecar.CloudAws, sidecar.CloudKindIndexerEnclave, "sound")}
	for index, fault := range []fs145Fault{
		{vector: computetest.FakeTeeFaultPageSwap, check: sidecar.AttestTeeCheckGuestPolicy},
		{vector: computetest.FakeTeeFaultAliasCheck, check: sidecar.AttestTeeCheckPlatformInfo},
		{vector: computetest.FakeTeeFaultMicrocodeLow, check: sidecar.AttestTeeCheckFirmware},
		{vector: computetest.FakeTeeFaultMitigationMissing, check: sidecar.AttestTeeCheckFirmware},
		{vector: computetest.FakeTeeFaultHostRequested, check: sidecar.AttestTeeCheckVmpl},
		{vector: computetest.FakeTeeFaultSmt, check: sidecar.AttestTeeCheckPlatformInfo},
		{publicVcek: true, check: sidecar.AttestTeeCheckChipRevoked},
		{family: sidecar.ComputePolicyAmdMilan, region: tee10UnplacedRegion, check: sidecar.AttestTeeCheckPolicy},
	} {
		if index == restartAt {
			steps = append(steps, fsCloudDo("device", world.fsCloudWorld, func(context.Context) error {
				world.world.DropWizard()
				return nil
			}))
		}
		steps = append(steps, fs145Refused(world, sidecar.CloudAws, fmt.Sprintf("refused%d", index), fault))
	}
	steps = append(steps,
		fsCloudDo("device", world.fsCloudWorld, func(context.Context) error {
			world.tee.arm(fs145Fault{family: sidecar.ComputePolicyAmdMilan})
			return nil
		}),
		fs145Admitted(world, sidecar.CloudAws, sidecar.CloudKindAgentsEnclave, "agents"),
		fsCloudDo("person", world.fsCloudWorld, func(context.Context) error {
			return tee3Card(world, "agents", fs145AwsCustodian)
		}),
		fs145Teardown(world),
	)
	return &Schedule{Id: "TEE-10", Steps: steps, Check: []Invariant{FI(35), fs145Deletes(world)}, Tiers: []Tier{TierT2, TierT3}}
}
