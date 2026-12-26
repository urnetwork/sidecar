//go:build sidecar_testhooks

package cli

import (
	"github.com/urnetwork/sidecar"
)

// Why running still keeps a chat's text of the vault, for the message of a test that waits for it elsewhere.
func testVaultTextHold(running *sidecar.Sidecar, vaultId sidecar.Id) string {
	return running.SessionTextHoldForTest(vaultId)
}
