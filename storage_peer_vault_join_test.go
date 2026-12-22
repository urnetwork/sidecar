//go:build !sidecar_http && !sidecar_page && !ios_extension

// A sponsor's vault and a paired join use distinct peer classes and share no route (QD-1987, QD-2028).

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The complete route matrix, including an unknown peer and an unknown route.
func TestStoragePeerVaultAndJoinRoutes(t *testing.T) {
	wanted := map[StoragePeerClass][]StorageRouteAccess{
		StoragePeerAdmitted:     {StorageRouteScoped, StorageRoutePreAdmission, StorageRoutePairing, StorageRouteDriver},
		StoragePeerUnadmitted:   {StorageRouteScoped, StorageRoutePreAdmission, StorageRoutePairing},
		StoragePeerMemberDevice: {StorageRoutePairing},
		StoragePeerPaired:       {StorageRoutePairing, StorageRoutePairedMail},
		StoragePeerAgentsVault:  {StorageRouteScoped},
		StoragePeerJoining:      {StorageRoutePreAdmission},
		0:                       nil,
	}
	for class, grants := range wanted {
		for _, route := range []StorageRouteAccess{StorageRouteScoped, StorageRoutePreAdmission, StorageRoutePairing, StorageRoutePairedMail, StorageRouteDriver, 0} {
			if route.allows(class) != slices.Contains(grants, route) {
				t.Errorf("%s route %d: allowed %t", class, route, route.allows(class))
			}
		}
	}
}

// A stale sponsor grant alongside a pairing mark denies both roles, including a cached vault token.
func TestStoragePeerRefusesSponsorVaultWithPairingMark(t *testing.T) {
	net := newTestEnclaveNet(t)
	_, runner := net.sponsorVaultRunner(true)
	peer := &StoragePeer{
		NetworkId: net.networkId, ClientId: testConfigId("mixed runner client"), SidecarId: runner.sidecarId,
		IdentityPublicKey: runner.publicKey(), Tagged: true,
	}
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		states := &storageAuthTestStates{}
		states.install(t, phase.state)
		clock := &storageAuthTestClock{now: time.UnixMilli(phase.state.TimeMs())}
		network := false
		deps := &StoragePeerClassifierDeps{NetworkStore: func(*ConfigState) bool { return network }}
		classifier := NewStoragePeerClassifier(net.networkId, states, clock, deps)
		auth := NewStorageAuthenticator(net.networkId, classifier, clock, nil)
		ctx := WithStoragePeer(context.Background(), peer)
		principal, err := auth.Authenticate(ctx, "evs", "")
		if err != nil || principal == nil || len(principal.Scopes) == 0 {
			t.Fatalf("%s: expected a signed runner with a vault, got %v", phase.name, err)
		}
		// Keep the signed ACL's sponsor eligibility while presenting a conflicting admission.
		// Neither the production log nor a previously verified row is changed.
		mixed := configCopyState(phase.state)
		mixed.sidecars = configCloneMap(phase.state.sidecars)
		row := proto.Clone(mixed.sidecars[runner.sidecarId]).(*bridge.SidecarRow)
		row.Capabilities |= configCapabilityPaired
		mixed.sidecars[runner.sidecarId] = row
		states.snapshot.Config = mixed
		if !states.snapshot.Acl.HoldsSponsorVault(runner.sidecarId, clock.Now()) {
			t.Fatal("the fixture lost the conflicting sponsor grant")
		}
		for _, service := range []bool{false, true} {
			network = service
			if _, err := classifier.Classify(peer); !errors.Is(err, ErrStoragePeerRefused) {
				t.Fatalf("%s: classified a pairing with sponsor rights on network=%t: %v", phase.name, service, err)
			}
			for _, audience := range []string{"evs", "gkm"} {
				if _, err := auth.Authenticate(ctx, audience, ""); !errors.Is(err, ErrAuthenticationRefused) {
					t.Fatalf("%s: mixed admission at %s gave %v", phase.name, audience, err)
				}
			}
			if err := auth.Check(ctx, principal); !errors.Is(err, ErrRevocationVoidsToken) {
				t.Fatalf("%s: previous vault token remained valid: %v", phase.name, err)
			}
		}
	}
}
