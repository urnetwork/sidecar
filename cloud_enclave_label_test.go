//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

// The policy's label on the machine a stack's plan names (cloud_enclave_label.go).

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A plan carries the policy's label for the machine it names, with its holder and line, and none for a cloud indexer or
// a machine the policy pins no image on; a stack carries the label and the holder only once its evidence was verified.
func TestCloudEnclaveLabelIsThePolicys(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	provider := world.verify.provider
	pinned := provider.Label
	defer func() { provider.Label = pinned }()
	for _, test := range []struct {
		kind    string
		machine string
		label   ComputeLabel
		want    ComputeLabel
	}{
		{kind: CloudKindAgentsEnclave, machine: "c3-standard-4", label: ComputeLabelA1, want: ComputeLabelA1},
		{kind: CloudKindIndexerEnclave, machine: "c3-standard-4", label: ComputeLabelA1, want: ComputeLabelA1},
		{kind: CloudKindIndexer, machine: "c3-standard-4", label: ComputeLabelA1},
		// the world's policy pins TDX alone, so an SEV-SNP machine has no label whatever its name
		{kind: CloudKindAgentsEnclave, machine: "n2d-standard-2", label: ComputeLabelAp},
		{kind: CloudKindAgentsEnclave, machine: "n2d-standard-2", label: ComputeLabelA1},
		{kind: CloudKindAgentsEnclave, machine: "e2-standard-2", label: ComputeLabelA1},
	} {
		provider.Label = test.label
		label, holder, line := world.wizard.enclaveLabel(test.kind, CloudGcp, test.machine)
		if label != test.want || (holder == "Google Cloud") != (test.want != "") || (line != "") != (test.want != "") {
			t.Errorf("a %s on %s under %s is labeled %q by %q: %q", test.kind, test.machine, test.label, label, holder, line)
		}
	}
	// one policy row holds both of Google's machines under its best label, which an SEV-SNP machine never takes
	provider.Label = ComputeLabelA1
	cpus, profiles := provider.Cpus, provider.Profiles
	snp := *world.verify.profile
	snp.Id, snp.Cpu = "a synthetic snp profile", ComputePolicyCpuSnp
	provider.Cpus, provider.Profiles = append(slices.Clone(cpus), ComputePolicyCpuSnp), append(slices.Clone(profiles), &snp)
	for machine, want := range map[string]ComputeLabel{"c3-standard-4": ComputeLabelA1, "n2d-standard-2": ComputeLabelAp} {
		label, _, line := world.wizard.enclaveLabel(CloudKindAgentsEnclave, CloudGcp, machine)
		if label != want || line == "" || cloudMachineLabel(provider.Label, CloudGcp, machine) != want {
			t.Errorf("%s is labeled %q, wanted %q: %q", machine, label, want, line)
		}
	}
	provider.Cpus, provider.Profiles = cpus, profiles
	record := &CloudStackRecord{Cloud: CloudGcp, Kind: CloudKindAgentsEnclave, MachineType: "c3-standard-4"}
	for _, step := range cloudSteps {
		record.Step = step
		want, wantHolder := ComputeLabel(""), ""
		if step == CloudStepEvidence || step == CloudStepAdmit || step == CloudStepDesignate {
			want, wantHolder = ComputeLabelA1, "Google Cloud"
		}
		if label, holder := world.wizard.verifiedLabel(record); label != want || holder != wantHolder {
			t.Errorf("after the step %q the card says %q by %q, wanted %q by %q", step, label, holder, want, wantHolder)
		}
	}
}
