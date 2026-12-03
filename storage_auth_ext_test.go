//go:build !sidecar_http && !sidecar_page && !ios_extension

// The held store's authenticator as a host composes it: ServiceHost.Authenticate over StorageAuthenticator over the
// real gate cache, §8.9's AclGateCache reading the store's own log objects (AclGateDirectSource), as a holder's evs and
// gkm read them (storage-engine-local's NewLocalEvs). A store's network the cache has not loaded answers unavailable
// and starts the load; once loaded, an admitted device's empty bearer authenticates as the device its stream bound,
// with the exchange's scopes; a revocation reaches the next request and the revocation reader at the next load.

package sidecar_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestStorageAuthThroughTheHostOverTheGateCache(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	faults := sidecartest.NewFaultQueue()
	blobs := sidecartest.NewFakeBlobs(clock, faults, nil, sidecartest.DefaultFakeBlobsSettings())
	cluster, err := blobs.FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	admission := sidecartest.NewAdmissionNet(t, &sidecartest.AdmissionTier{
		Cluster: cluster,
		Clock:   clock,
		NewApi: func(clock sidecar.Clock, cluster sidecar.BlobCluster) sidecartest.AdmissionApi {
			return sidecartest.FakeApiAdmission(sidecartest.NewFakeApi(ctx, clock, faults, nil, cluster, nil))
		},
	})
	t.Cleanup(admission.Close)
	owner := admission.Owner()
	phone := admission.Device("storage phone", owner.MemberId)
	admission.AdmitDevice(owner, phone, 0)
	networkId := admission.NetworkId()

	loads := make(chan *bridge.AuthPin, 16)
	gateSettings := sidecar.DefaultAclGateSettings()
	gateSettings.Log = sidecar.NewNoopLogger()
	gateSettings.PollInterval = 0
	gateSettings.FailureBackoff = 0
	gateSettings.OnLoad = func(loadedId sidecar.Id, pin *bridge.AuthPin, err error) {
		if err == nil && loadedId == networkId {
			loads <- pin
		}
	}
	redis := sidecartest.NewFakeRedis(ctx, clock, faults, nil, nil)
	gate := sidecar.NewAclGateCache(ctx, sidecar.NewAclGateDirectSource(redis, blobs, gateSettings), clock, gateSettings)
	t.Cleanup(gate.CloseAndWait)
	classifier := sidecar.NewStoragePeerClassifier(networkId, gate, clock, nil)
	authenticator := sidecar.NewStorageAuthenticator(networkId, classifier, clock, nil)
	host := &sidecar.ServiceHost{Authenticator: authenticator}
	peer := &sidecar.StoragePeer{
		NetworkId:         networkId,
		ClientId:          sidecar.NewId(),
		SidecarId:         phone.SidecarId,
		IdentityPublicKey: phone.PublicKey(),
		MemberId:          phone.MemberId,
	}
	peerCtx := sidecar.WithStoragePeer(ctx, peer)

	// not loaded: no answer, and the load starts
	if _, err := host.Authenticate(peerCtx, "evs", ""); err == nil || errors.Is(err, sidecar.ErrAuthenticationRefused) {
		t.Fatalf("before the load: %v", err)
	}
	if pin := storageTestReceive(t, loads); pin.GetVersion() != admission.Tip().GetVersion() {
		t.Fatalf("loaded %d, the tip is %d", pin.GetVersion(), admission.Tip().GetVersion())
	}
	principal, err := host.Authenticate(peerCtx, "evs", "")
	if err != nil {
		t.Fatal(err)
	}
	configRead := "repo:" + admission.ConfigRepoId().String() + ":r"
	if principal.SidecarId == nil || *principal.SidecarId != connect.Id(phone.SidecarId) || principal.ClientId != connect.Id(peer.ClientId) ||
		principal.ProjVersion != admission.Tip().GetVersion() || !slices.Contains(principal.Scopes, configRead) {
		t.Fatalf("the phone's principal %+v", principal)
	}
	snapshot, _ := gate.State(networkId)
	if want, err := sidecar.StorageExchangeScopes(snapshot, phone.SidecarId, sidecar.AclTokenAudienceEvs, clock.Now()); err != nil || !slices.Equal(principal.Scopes, want) {
		t.Fatalf("scopes %v, the exchange's %v (%v)", principal.Scopes, want, err)
	}
	if err := authenticator.Check(ctx, principal); err != nil {
		t.Fatalf("checked: %v", err)
	}
	// the host holds the answer to its own rules: another audience's principal is refused there
	if _, err := host.Authenticate(peerCtx, "", ""); !errors.Is(err, sidecar.ErrAuthenticationRefused) {
		t.Fatalf("no audience: %v", err)
	}

	// the phone revoked: once the gate loads the new state, its stream is refused and what it held is void
	admission.MustLand(admission.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, admission.Revocation(phone, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED, 0)))
	gate.Changed(networkId)
	for {
		pin := storageTestReceive(t, loads)
		if pin.GetVersion() == admission.Tip().GetVersion() {
			break
		}
	}
	if _, err := host.Authenticate(peerCtx, "evs", ""); !errors.Is(err, sidecar.ErrAuthenticationRefused) {
		t.Fatalf("a revoked phone: %v", err)
	}
	if err := authenticator.Check(ctx, principal); !errors.Is(err, sidecar.ErrRevocationVoidsToken) {
		t.Fatalf("a revoked phone's principal: %v", err)
	}
	// the owner's device stands
	ownerCtx := sidecar.WithStoragePeer(ctx, &sidecar.StoragePeer{NetworkId: networkId, ClientId: sidecar.NewId(), SidecarId: owner.SidecarId, IdentityPublicKey: owner.PublicKey()})
	if _, err := host.Authenticate(ownerCtx, "gkm", ""); err != nil {
		t.Fatalf("the owner's device: %v", err)
	}
}
