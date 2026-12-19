// The engine world's exchange follows the service's vault-only treatment of signed runners (QD-1987).

package enginenet

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest"
)

// A runner's token names no member and carries only the scope of the sponsor's actual vault.
func TestEnginesAgentsVaultScopes(t *testing.T) {
	world := newEnginesTestWorld(t)
	vaultId, runner := world.network.AdmitVaultRunner()
	world.sync()
	write := enginesTestScope(vaultId, "rw")
	admin := enginesTestScope(vaultId, "admin")
	for _, audience := range []string{"evs", "gkm"} {
		grant, err := world.ask(&runner.SidecarId, audience, write, admin)
		if err != nil || grant.MemberId != nil || grant.ProjVersion != world.network.Tip().GetVersion() ||
			!slices.Equal(grant.Scopes, []string{write}) {
			t.Fatalf("%s: wrong runner grant %+v, %v", audience, grant, err)
		}
		world.refused("no vault admin", sidecartest.ErrFakeApiInvalidScope, &runner.SidecarId, audience, admin)
	}
	world.refused("no other audience", sidecartest.ErrFakeApiInvalidGrant, &runner.SidecarId, "sockets")
}
