//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package fault

import (
	"testing"
)

// An own-cloud enclave's sheet and card name Google Cloud as its custodian, with the person's daemon restarted before
// each checkpoint and without (INTEGRATION.md TEE-3).
func TestTee3OwnCloudHolderNamedOnceVerified(t *testing.T) {
	for _, restartAt := range []int{-1, 0, 1} {
		fsCloudRun(t, "TEE-3", func(net *Net) *Schedule { return Tee3OwnCloudHolder(net, restartAt) })
	}
}
