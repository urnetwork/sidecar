//go:build !ios_extension && !sidecar_http

// A cloud's launch endorsement in the signed policy: the pipeline signs a profile that takes its firmware measurement
// from one (ComputePolicyProfile.Endorsement) only where it is given a real endorsement of that cloud's, which the
// device's own reader takes under the roots of the very policy that is to be signed. So nobody signs what no device
// was ever seen to read: before the first machine there is none to give, and after it the recorded file is the proof
// (build/cloud/prove-own-cloud.zsh records it).

package sidecar

// Refuses policy if a profile takes its firmware measurement from a launch endorsement and either
// CloudEndorsementSignable is off or none of the builder's endorsements proves the reader for that profile's CPU. It
// names the first such profile and its provider by their ids alone, as checkTeeTransport does.
func (self *ComputePolicyBuilder) checkCloudEndorsement(policy *ComputePolicy) error {
	for _, provider := range policy.Providers {
		proven := map[string]bool{}
		for _, profile := range provider.Profiles {
			if profile.Endorsement == "" || proven[profile.Cpu] {
				continue
			}
			if !self.settings.CloudEndorsementSignable {
				return computePolicyBuildError(errComputePolicyBuildCloudEndorsement,
					"profile %s of %s takes an endorsement while CloudEndorsementSignable is off", profile.Id, provider.Id)
			}
			if err := self.provesEndorsement(provider, profile.Cpu); err != nil {
				return computePolicyBuildError(errComputePolicyBuildCloudEndorsement,
					"profile %s of %s takes an endorsement, and no given one of the cloud's reads for %s: %v", profile.Id, provider.Id, profile.Cpu, err)
			}
			proven[profile.Cpu] = true
		}
	}
	return nil
}

// Nil where one of the endorsements this builder was given verifies under provider for cpu, as a device verifies it.
func (self *ComputePolicyBuilder) provesEndorsement(provider *ComputePolicyProvider, cpu string) error {
	err := computePolicyFormatError("none was given")
	for _, endorsement := range self.cloudEndorsements {
		endorsed, readErr := attestVerifyGceEndorsement(&attestGceEndorsementArgs{
			Cpu: cpu, Endorsement: endorsement, Provider: provider, Now: self.clock.Now(), Settings: self.settings.Attest,
		})
		switch {
		case readErr != nil:
			err = readErr
		case cpu == ComputePolicyCpuTdx && 0 < len(endorsed.TdxMrtds) || cpu == ComputePolicyCpuSnp && 0 < len(endorsed.SnpMeasurements):
			return nil
		default:
			err = computePolicyFormatError("it lists no measurement for %s", cpu)
		}
	}
	return err
}
