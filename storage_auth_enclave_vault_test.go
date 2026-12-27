//go:build !sidecar_http && !sidecar_page && !ios_extension

// A held store verifies the runner's admitted identity and exposes the sponsor's vault scopes and the config's r only (QD-1987).

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// The caller is a vault reader and writer and a config reader at evs and gkm. It reaches no other store role or owner operation.
func TestStorageAgentsVaultBinding(t *testing.T) {
	net := newTestEnclaveNet(t)
	vaultId, runner := net.sponsorVaultRunner(true)
	peer := &StoragePeer{
		NetworkId: net.networkId, ClientId: testConfigId("test vault runner client"), SidecarId: runner.sidecarId,
		IdentityPublicKey: runner.publicKey(), Tagged: true,
	}
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		states := &storageAuthTestStates{}
		states.install(t, phase.state)
		clock := &storageAuthTestClock{now: time.UnixMilli(phase.state.TimeMs())}
		classifier := NewStoragePeerClassifier(net.networkId, states, clock, &StoragePeerClassifierDeps{})
		auth := NewStorageAuthenticator(net.networkId, classifier, clock, nil)
		classified, err := classifier.Classify(peer)
		if err != nil || classified.Class != StoragePeerAgentsVault || !StorageRouteScoped.allows(classified.Class) {
			t.Fatalf("%s: runner class %+v, %v", phase.name, classified, err)
		}
		for _, route := range []StorageRouteAccess{StorageRoutePreAdmission, StorageRoutePairing, StorageRouteDriver, StorageRoutePairedMail} {
			if route.allows(classified.Class) {
				t.Errorf("%s: runner got route %v", phase.name, route)
			}
		}
		other := peer.clone()
		other.IdentityPublicKey = net.sponsorDevice.publicKey()
		if _, err := classifier.Classify(other); !errors.Is(err, ErrStoragePeerRefused) {
			t.Errorf("%s: accepted the sponsor's key as the incarnation's, %v", phase.name, err)
		}
		ctx := WithStoragePeer(context.Background(), peer)
		configRepoId, err := IdFromBytes(phase.state.Genesis().GetConfigRepoId())
		if err != nil {
			t.Fatal(err)
		}
		want := []string{aclExchangeScope(vaultId, "deposit"), aclExchangeScope(vaultId, "r"), aclExchangeScope(vaultId, "rw"),
			aclExchangeScope(configRepoId, "r")}
		slices.Sort(want)
		for _, audience := range []string{"evs", "gkm"} {
			principal, err := auth.Authenticate(ctx, audience, "")
			if err != nil || principal.MemberId != nil || principal.SidecarId == nil || Id(*principal.SidecarId) != runner.sidecarId ||
				!slices.Equal(principal.Scopes, want) {
				t.Fatalf("%s: %s scope or binding mismatch, %v", phase.name, audience, err)
			}
			if err := auth.Check(ctx, principal); err != nil {
				t.Fatalf("%s: standing runner refused at %s, %v", phase.name, audience, err)
			}
			clock.set(time.UnixMilli(phase.state.SidecarRow(runner.sidecarId).GetNotAfter()))
			if err := auth.Check(ctx, principal); !errors.Is(err, ErrRevocationVoidsToken) {
				t.Errorf("%s: %s accepted expired runner, %v", phase.name, audience, err)
			}
			if _, err := auth.Authenticate(ctx, audience, ""); !errors.Is(err, ErrAuthenticationRefused) {
				t.Errorf("%s: %s returned cached scopes after expiry, %v", phase.name, audience, err)
			}
			clock.set(time.UnixMilli(phase.state.TimeMs()))
		}
	}
}
