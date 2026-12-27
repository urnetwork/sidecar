//go:build !ios_extension && !sidecar_http

// The signed policy's community_build mark (DESIGN-COMPUTE §5.4, §48.12; UI-72; QD-1882), which the price list shows
// beside a private model's name.
package sidecar

// Whether the TEE provider's row for providerModelId is marked a community build. Only a verified policy marks one:
// an unsigned policy, a provider or model it does not hold, and a direct provider's row answer false.
func (self *ComputePolicy) CommunityBuild(provider string, providerModelId string) bool {
	if self == nil || len(self.signature) == 0 {
		return false
	}
	tee := self.Provider(provider)
	if tee == nil {
		return false
	}
	for _, model := range tee.Models {
		if model != nil && model.ProviderModelId == providerModelId {
			return model.CommunityBuild
		}
	}
	return false
}
