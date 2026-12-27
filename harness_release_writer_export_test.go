//go:build !ios_extension && !sidecar_http && !js

// What harness_release_record_test.go, in sidecar_test, reaches of a release's proofs.

package sidecar

import (
	"context"
)

// How many writes the record proves files' runs made.
func (self *SidecarRecord) HarnessReleaseWritesForTest(ctx context.Context, vault, owner, device Id, files []*RunFile) (int, error) {
	proofs, _, err := self.harnessReleaseWrites(ctx, vault, &enclaveSettingsPlace{memberId: owner, sidecarId: device, vaultId: vault}, files)
	return len(proofs), err
}
