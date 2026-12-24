//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension

// A held store's gate follows the store's own log (storage_service.go's gate row): what the log's answer says stands is
// what evs, gkm and the peers' classifier judge by from then on, with no poll and no request that asks for a load. On
// FS-128's islands, whose gates neither poll nor back off.

package fault

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Lands a statement signed by the island's owner device on the island's own log.
func (self *fs128World) post(ctx context.Context, island *fs128Island, signed []byte) error {
	logClient, err := island.handle.LogClient()
	if err != nil {
		return err
	}
	pin, err := logClient.PostConfigDelta(ctx, signed)
	if err != nil {
		return err
	}
	island.world.SetTip(pin)
	island.tip = pin.GetVersion()
	return nil
}

// A repo made after the gate loaded is placed and read at once.
func TestStorageServiceGateServesARepoAsItsCreateIsAnswered(t *testing.T) {
	world := newFs128World()
	RunTest(t, &Schedule{Id: "FS-128", Tiers: []Tier{TierT2}, Steps: []*Step{
		{Actor: "phone", Action: world.device("phone", nil)},
		{Actor: "phone", Action: world.firstUse(0, true)},
		// the gate holds base 1, which knows no repo of the device's
		{Actor: "phone", Action: world.load(0)},
		{Actor: "phone", Action: world.createRepo(0)},
		{Actor: "phone", Action: world.ownRepo(0)},
	}}, nil)
}

// A device the owner admits writes and reads a repo of its own from its admission's answer on, and neither from its
// removal's.
func TestStorageServiceGateFollowsAnAdmissionAndItsRevocation(t *testing.T) {
	world := newFs128World()
	// the other device's own repo on the phone's store: its placement, a write, and its read
	repoId := sidecar.NewEvsRepoId()
	at := func(status int, text string) func(context.Context, *Net) error {
		return func(ctx context.Context, net *Net) error {
			island, other := world.islands[0], world.islands[1]
			transport := island.service.Transport(&sidecar.StoragePeer{
				NetworkId: world.networkId, ClientId: other.peer.ClientId, SidecarId: other.peer.SidecarId,
				IdentityPublicKey: other.world.OwnerIdentityPublicKey(), MemberId: world.memberId,
			})
			if idle, ok := transport.(interface{ CloseIdleConnections() }); ok {
				defer idle.CloseIdleConnections()
			}
			if err := fs128CheckCalls(ctx, transport,
				fs128Call{method: http.MethodPut, path: fs128EvsRepoPath(repoId), status: status, text: text},
				fs128Call{method: http.MethodGet, path: fs128EvsRepoPath(repoId), status: status, text: text},
			); err != nil {
				return fmt.Errorf("the other device: %w", err)
			}
			return nil
		}
	}
	refused := at(http.StatusForbidden, "storage peer refused")
	RunTest(t, &Schedule{Id: "FS-128", Tiers: []Tier{TierT2}, Steps: []*Step{
		{Actor: "phone", Action: world.device("phone", nil)},
		{Actor: "phone", Action: world.firstUse(0, true)},
		{Actor: "phone", Action: world.createRepo(0)},
		{Actor: "phone", Action: world.load(0)},
		{Actor: "phone", Action: world.ownRepo(0)},
		{Actor: "tablet", Action: world.device("tablet", nil)},
		{Actor: "tablet", Action: refused},
		{Actor: "phone", Action: func(ctx context.Context, net *Net) error {
			island, other := world.islands[0], world.islands[1]
			return world.post(ctx, island, island.world.SignAsOwner(bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
				Header:            island.world.Header(),
				NetworkId:         world.networkId.Bytes(),
				SidecarId:         other.peer.SidecarId.Bytes(),
				IdentityPublicKey: other.world.OwnerIdentityPublicKey(),
				IdentityAlg:       "mldsa65-ed25519",
				MemberId:          world.memberId.Bytes(),
			}))
		}},
		{Actor: "tablet", Action: func(ctx context.Context, net *Net) error {
			island, other := world.islands[0], world.islands[1]
			return world.post(ctx, island, other.world.SignAsOwner(bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
				Header: island.world.Header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
			}))
		}},
		{Actor: "tablet", Action: at(http.StatusOK, "")},
		{Actor: "phone", Action: func(ctx context.Context, net *Net) error {
			island, other := world.islands[0], world.islands[1]
			return world.post(ctx, island, island.world.SignAsOwner(bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
				Header:    island.world.Header(),
				SidecarId: other.peer.SidecarId.Bytes(),
				Reason:    bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
			}))
		}},
		{Actor: "tablet", Action: refused},
	}}, nil)
}
