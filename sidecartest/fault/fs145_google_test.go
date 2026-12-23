//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package fault

import (
	"testing"
)

// A Milan machine holds the person's enclave under the custodian her own Google Cloud project names and nowhere else,
// each thing that does not hold refused by its check, with her daemon restarted among the refusals and without
// (INTEGRATION.md TEE-10).
func TestTee10MilanNeedsNamedCustodian(t *testing.T) {
	for _, restartAt := range []int{-1, 5} {
		fsCloudRun(t, "TEE-10", func(net *Net) *Schedule { return Tee10MilanCustodian(net, restartAt) })
	}
}

// A custodian in a country of concern is refused by the rule while the same machine elsewhere is admitted, with her daemon
// restarted before either refusal and without (INTEGRATION.md TEE-12).
func TestTee12CustodianInCountryOfConcernRefused(t *testing.T) {
	for _, restartAt := range []int{-1, 0, 1} {
		fsCloudRun(t, "TEE-12", func(net *Net) *Schedule { return Tee12CustodianPlace(net, restartAt) })
	}
}

// Her own Google Cloud's SEV-SNP machine is held to the policy, the release and its evidence, and never to a freshness
// ticket (INTEGRATION.md SCOPE-4).
func TestScope4GoogleSnpNeedsPolicyNotTicket(t *testing.T) {
	for _, restartAt := range []int{-1, 0, 1, 2, 3} {
		fsCloudRun(t, "SCOPE-4", func(net *Net) *Schedule { return Scope4GoogleSnpPolicy(net, restartAt) })
	}
}
