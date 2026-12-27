//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What an enclave in the person's own cloud still lacks before its evidence can pass (CloudEnclaveProviderArgs.
// ReleaseMissing), which the wizard's one rule asks before it offers or makes one (CloudWizard.canMake):
//
//	check    the device can read and check the image's signed release (releaseCheckMissing, cloud_enclave_release.go)
//	proof    a machine offered in that cloud can prove what the check asks of it (cloudEnclaveProofMissing)
//	release  the release of the policy's newest image was read, verified, and lists that image for such a machine, with
//	         the measurement the policy pins
//
// Today the proof is missing on AWS's machines, so no enclave opens there, whatever a release or the policy says.

package sidecar

import (
	"maps"
	"slices"
)

// What no enclave on machineType in cloud can prove yet, whatever its release says, "" for nothing. Each is a refusal of
// the check that every incarnation would meet after its VM was made and paid for.
func cloudEnclaveProofMissing(cloud string, machineType string) string {
	switch machine := CloudEnclaveMachine(cloud, machineType); {
	case cloud == CloudGcp && machine != "":
		// an AMD machine's boot is proved by its Shielded VM's quote, which the guest sends beside its report
		return ""
	case cloud == CloudAws && machine == "sev-snp":
		// every AWS family with SEV-SNP is Milan, which passes only with a proof of custody (attest_verifier.go)
		return "nothing proves yet who holds the AMD chip of an AWS computer"
	}
	return "no enclave runs on the computers offered there"
}

// What is still missing before the evidence of an enclave in cloud, on one of the offered shapes' machine types, is judged
// against a signed release that lists its image and can pass, "" where nothing is (CloudEnclaveProviderArgs.
// ReleaseMissing). It never waits: where the release of the machines' newest image wasn't read yet it says so and reads it
// in the background, at most one at a time and one each FetchMinInterval, so a later answer knows it.
func (self *CloudEnclaveProvider) releaseMissing(cloud string, shapeMachineTypes map[string]string) string {
	if missing := self.releaseCheckMissing(cloud); missing != "" {
		return missing
	}
	missing := "no enclave runs on the computers offered there"
	machineTypes := []string{}
	for _, shape := range slices.Sorted(maps.Keys(shapeMachineTypes)) {
		if proofMissing := cloudEnclaveProofMissing(cloud, shapeMachineTypes[shape]); proofMissing != "" {
			missing = proofMissing
			continue
		}
		machineTypes = append(machineTypes, shapeMachineTypes[shape])
	}
	if len(machineTypes) == 0 {
		return missing
	}
	policy, err := self.args.Policy()
	if err != nil {
		return cloudEnclavePolicyMissing(err)
	}
	rules, err := NewEnclaveProviderRules(policy, cloud, self.clock.Now())
	if err != nil || len(rules.Images) == 0 {
		return "the policy pins no enclave image there"
	}
	missing = "the policy pins no enclave image there"
	// each machine boots the newest image pinned for its own CPU type (CloudEnclaveProvider.image)
	unread := ""
	for _, machineType := range machineTypes {
		images := rules.ImagesFor(cloudEnclaveCpu(&CloudStackRecord{Cloud: cloud, MachineType: machineType}))
		if len(images) == 0 {
			continue
		}
		missing = "the signed release doesn't list the enclaves' image there"
		manifest := self.keptManifest(images[0].Version)
		if manifest == nil {
			unread = images[0].Version
			continue
		}
		if cloudReleaseAndPolicyHold(manifest, rules, images[0], machineType) == nil {
			return ""
		}
	}
	if unread != "" {
		self.beginReadRelease(unread)
		return "the signed release of the enclaves' image isn't read yet"
	}
	return missing
}
