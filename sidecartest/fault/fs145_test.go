//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// FS-145 on T2 (fs145.go): TestFs145 is the convention's test, the case under every rule §22.8 gives it; the other runs
// the fixed schedule once, on a fresh Net.

package fault

import (
	"testing"
)

// Cloud enclaves' evidence verified by the approving device itself, under FI-35.
func TestFs145(t *testing.T) {
	RunRow(t, "FS-145", "", nil)
}

// An indexer enclave on GCP's TDX and an agents' enclave on AWS's SEV-SNP admitted with bit 4 once the device verified
// their evidence against the policy and the signed release; nine made and refused, each VM deleted with the disk its
// create made and nothing admitted; six more refused whose disk is any other, kept and named to the person; and eleven
// never made, for a fault of the release.
func TestFs145CloudEnclavesAdmittedOnlyOnVerifiedEvidence(t *testing.T) {
	fsCloudRun(t, "FS-145", Fs145Evidence)
}

// The SEV-SNP states an enclave's device refuses, each naming its check, with the device's daemon restarted among them
// and without (INTEGRATION.md TEE-10).
func TestFs145SnpFloorsRefusedByTheirChecks(t *testing.T) {
	for _, restartAt := range []int{-1, 3} {
		fsCloudRun(t, "TEE-10", func(net *Net) *Schedule { return Fs145SnpFloors(net, restartAt) })
	}
}
