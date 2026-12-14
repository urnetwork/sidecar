// A held store's authenticator beside the exchange (D-EVS-74: "the scopes the exchange would mint by the same code"),
// both over one gate: each admitted device's Principal carries what the exchange grants it when it asks each scope
// alone, at evs and at gkm, at the same position and naming the same member; a device the exchange refuses, not
// admitted or revoked, the authenticator refuses too.

package enginenet

import (
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestStorageAuthScopesAreTheExchanges(t *testing.T) {
	world := newEnginesTestWorld(t)
	network := world.network
	owner := network.Owner()
	phone := network.Device("storage auth phone", owner.MemberId)
	network.AdmitDevice(owner, phone, 0)
	stranger := network.Device("storage auth stranger", owner.MemberId)
	world.sync()
	gate := world.engines.Gate()
	classifier := sidecar.NewStoragePeerClassifier(network.NetworkId(), gate, world.net.Clock(), nil)
	authenticator := sidecar.NewStorageAuthenticator(network.NetworkId(), classifier, world.net.Clock(), nil)
	authenticate := func(device *sidecartest.AdmissionDevice, audience string) (*sidecar.Principal, error) {
		return authenticator.Authenticate(sidecar.WithStoragePeer(world.ctx, &sidecar.StoragePeer{
			NetworkId:         network.NetworkId(),
			ClientId:          sidecar.NewId(),
			SidecarId:         device.SidecarId,
			IdentityPublicKey: device.PublicKey(),
			MemberId:          device.MemberId,
		}), audience, "")
	}
	// what the exchange grants, asked one scope at a time, in the authenticator's order
	exchanged := func(device *sidecartest.AdmissionDevice, audience string) []string {
		snapshot, _ := gate.State(network.NetworkId())
		scopes := []string{}
		for _, repoId := range snapshot.Acl.RepoIds() {
			for _, role := range []string{"deposit", "r", "rw", "admin"} {
				grant, err := world.ask(&device.SidecarId, audience, enginesTestScope(repoId, role))
				if errors.Is(err, sidecartest.ErrFakeApiInvalidScope) {
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				scopes = append(scopes, grant.Scopes...)
			}
		}
		return scopes
	}
	for _, device := range []*sidecartest.AdmissionDevice{owner, phone} {
		for _, audience := range []string{"evs", "gkm"} {
			principal, err := authenticate(device, audience)
			if err != nil {
				t.Fatalf("%s at %s: %v", device.SidecarId, audience, err)
			}
			want := exchanged(device, audience)
			if len(want) == 0 || !slices.Equal(principal.Scopes, want) {
				t.Errorf("%s at %s: scopes %v, the exchange's %v", device.SidecarId, audience, principal.Scopes, want)
			}
			if principal.ProjVersion != network.Tip().GetVersion() || principal.MemberId == nil || *principal.MemberId != connect.Id(device.MemberId) {
				t.Errorf("%s at %s: at %d naming %v, want %d naming %s", device.SidecarId, audience, principal.ProjVersion, principal.MemberId, network.Tip().GetVersion(), device.MemberId)
			}
		}
	}
	// the device that is not admitted, and the phone once revoked
	network.MustLand(network.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, network.Revocation(phone, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED, 0)))
	world.sync()
	for _, device := range []*sidecartest.AdmissionDevice{stranger, phone} {
		for _, audience := range []string{"evs", "gkm"} {
			world.refused("the exchange", sidecartest.ErrFakeApiInvalidGrant, &device.SidecarId, audience, enginesTestScope(network.ConfigRepoId(), "r"))
			if principal, err := authenticate(device, audience); !errors.Is(err, sidecar.ErrAuthenticationRefused) {
				t.Errorf("%s at %s: %+v, %v", device.SidecarId, audience, principal, err)
			}
		}
	}
}
