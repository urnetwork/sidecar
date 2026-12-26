//go:build !sidecar_testhooks

package cli

import (
	"github.com/urnetwork/sidecar"
)

// Only a build with the test hooks can say.
func testVaultTextHold(running *sidecar.Sidecar, vaultId sidecar.Id) string {
	return ""
}
