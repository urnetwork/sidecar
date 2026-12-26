//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What an enclave in the person's own cloud still lacks before its evidence can pass (CloudEnclaveProviderArgs.
// ReleaseMissing), which the wizard's one rule asks before it offers or makes one (CloudWizard.canMake):
//
//	check    the device can read and check the image's signed release (releaseCheckMissing, cloud_enclave_release.go)
//	proof    a machine offered in that cloud can prove what the check asks of it (cloudEnclaveProofMissing)
//	release  the release of the policy's newest image was read, verified, and lists that image for such a machine, with
//	         the measurement the policy pins
//
// Today the proof is missing on every machine offered, so no enclave opens, whatever a release or the policy says.

package sidecar

import (
	"maps"
	"slices"
)

// What no enclave on machineType in cloud can prove yet, whatever its release says, "" for nothing. Each is a refusal of
// the check that every incarnation would meet after its VM was made and paid for.
func cloudEnclaveProofMissing(cloud string, machineType string) string {
	switch machine := CloudEnclaveMachine(cloud, machineType); {
	case cloud == CloudGcp && machine == "tdx":
		return ""
	case cloud == CloudGcp && machine == "sev-snp":
		// the guest makes no Shielded VM quote, and its answer has no field for one (cloud_release.go)
		return "an enclave on Google's AMD computers doesn't send the proof of its boot yet"
	case cloud == CloudAws && machine == "sev-snp":
		// every AWS family with SEV-SNP is Milan, which passes only with a proof of custody (attest_verifier.go)
		return "nothing proves yet who holds the AMD chip of an AWS computer"
	}
	return "no enclave runs on the computers offered there"
}

// What is still missing before the evidence of an enclave in cloud, on one of the offered shapes' machine types, is judged
// against a signed release that lists its image and can pass, "" where nothing is (CloudEnclaveProviderArgs.
// ReleaseMissing). It never waits: where the release of the policy's newest image wasn't read yet it says so and reads it
// in the background, at most one at a time and one each FetchMinInterval, so a later answer knows it.
func (self *CloudEnclaveProvider) releaseMissing(cloud string, shapeMachineTypes map[string]string) string {
	if missing := self.releaseCheckMissing(cloud); missing != "" {
		return missing
	}
	missing := "no enclave runs on the computers offered there"
	shapes := []string{}
	for _, shape := range slices.Sorted(maps.Keys(shapeMachineTypes)) {
		if proofMissing := cloudEnclaveProofMissing(cloud, shapeMachineTypes[shape]); proofMissing != "" {
			missing = proofMissing
			continue
		}
		shapes = append(shapes, shape)
	}
	if len(shapes) == 0 {
		return missing
	}
	policy, err := self.args.Policy()
	if err != nil {
		return "no current policy names the enclaves' images"
	}
	rules, err := NewEnclaveProviderRules(policy, cloud, self.clock.Now())
	if err != nil || len(rules.Images) == 0 {
		return "the policy pins no enclave image there"
	}
	image := rules.Images[0]
	manifest := self.keptManifest(image.Version)
	if manifest == nil {
		self.beginReadRelease(image.Version)
		return "the signed release of the enclaves' image isn't read yet"
	}
	for _, shape := range shapes {
		if cloudReleaseAndPolicyHold(manifest, rules, image, shapeMachineTypes[shape], cloudShapeVcpus(shape)) == nil {
			return ""
		}
	}
	return "the signed release doesn't list the enclaves' image there"
}
