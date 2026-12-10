//go:build !sidecar_http && !sidecar_page && !ios_extension

// StorageWakeEngines over a held store's own authenticator (D-PROTO-24, FS-129's phone clause): the engines'
// authenticator names each admitted caller's sidecar to the wake, so a client that reached evs and opened no hints
// stream, or whose stream the router has forgotten, is asked for by its sidecar at the next evs hint; a caller the
// store refuses and one it does not admit name no one; the engines still read revocations from the host's
// authenticator; and the holder's own sidecar is never asked for. Internal, since the network is the config tests'
// own, as storage_auth_test.go's is: its clock's timers never fire, so the wake's batch waits and what waits is read.

package sidecar

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What the wake holds to ask api for.
func storageWakeTestPending(wake *StorageWake) map[storageWakeKey]uint64 {
	wake.stateLock.Lock()
	defer wake.stateLock.Unlock()
	versions := make(map[storageWakeKey]uint64, len(wake.pending))
	for key, pending := range wake.pending {
		versions[key] = pending.version
	}
	return versions
}

// A phone that reached evs and opened no hints stream is asked for by the sidecar the store's authenticator named;
// the holder's own device, a refused peer and an unadmitted one are not.
func TestStorageWakeEnginesNameEachAdmittedCallerToTheWake(t *testing.T) {
	ctx := t.Context()
	net := newStorageAuthTestNet(t)
	wake, err := NewStorageWake(ctx, &StorageWakeArgs{
		Send: func(ctx context.Context, items []*SidecarHintItem) ([]*SidecarHintItemResult, error) {
			return nil, errors.New("no call goes while the batch waits")
		},
		Clock:        net.clock,
		OwnSidecarId: func() Id { return net.owner.sidecarId },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wake.Close)
	router := NewStorageHintRouter(net.clock, nil)
	host := &ServiceHost{Authenticator: net.authenticator, Push: router}
	var built *ServiceHost
	engines := StorageWakeEngines(func(host *ServiceHost) (HttpEngine, HttpEngine, error) {
		built = host
		return nil, nil, nil
	}, wake, nil)
	if _, _, err := engines(host); err != nil {
		t.Fatal(err)
	}
	push, ok := host.Push.(*StorageWakePush)
	if built != host || !ok || push.Router() != router {
		t.Fatalf("the engines' Push is %T", host.Push)
	}
	// what cli's engines take from the host's authenticator
	revocations, ok := host.Authenticator.(interface {
		Check(ctx context.Context, principal *Principal) error
	})
	if !ok {
		t.Fatalf("the engines' authenticator %T reads no revocations", host.Authenticator)
	}

	phone := net.peer(net.phone)
	principal, err := host.Authenticate(WithStoragePeer(ctx, phone), "evs", "")
	if err != nil {
		t.Fatal(err)
	}
	want, err := net.authenticate(phone, "evs")
	if err != nil {
		t.Fatal(err)
	}
	if principal.ClientId != want.ClientId || principal.SidecarId == nil || *principal.SidecarId != *want.SidecarId || !slices.Equal(principal.Scopes, want.Scopes) {
		t.Fatalf("the engines' principal %+v, the store's %+v", principal, want)
	}
	if err := revocations.Check(ctx, principal); err != nil {
		t.Fatalf("the phone's principal checked: %v", err)
	}
	owner := net.peer(net.owner)
	if _, err := host.Authenticate(WithStoragePeer(ctx, owner), "gkm", ""); err != nil {
		t.Fatal(err)
	}
	// refused: another network's peer; unadmitted: a device joining the network store, which gets its member's
	// recovery wraps at gkm and names no sidecar
	refused := net.peer(net.readOnly)
	refused.NetworkId = NewId()
	if _, err := host.Authenticate(WithStoragePeer(ctx, refused), "evs", ""); !errors.Is(err, ErrAuthenticationRefused) {
		t.Fatalf("another network's peer: %v", err)
	}
	joining := net.peer(net.device("storage wake joining device", net.ownerMemberId))
	net.networkStore = true
	if principal, err := host.Authenticate(WithStoragePeer(ctx, joining), "gkm", ""); err != nil || principal.SidecarId != nil {
		t.Fatalf("an unadmitted client: %+v %v", principal, err)
	}
	if targetCount, _ := push.Stats(); targetCount != 2 {
		t.Fatalf("%d clients named, want the phone and the owner's device", targetCount)
	}

	// no stream was ever opened: the phone is asked for by its sidecar, the holder's own device never, and the two
	// the authenticator did not name are counted
	topic := PushTopicEvs(NewId())
	clientIds := []connect.Id{connect.Id(phone.ClientId), connect.Id(owner.ClientId), connect.Id(refused.ClientId), connect.Id(joining.ClientId)}
	if err := host.Push.Hint(ctx, clientIds, &ClientHint{Topic: topic, Version: 9, Kind: 7}); err != nil {
		t.Fatal(err)
	}
	if pending, want := storageWakeTestPending(wake), (map[storageWakeKey]uint64{{topic: topic, sidecarId: phone.SidecarId}: 9}); !maps.Equal(pending, want) {
		t.Fatalf("waiting %v, want %v", pending, want)
	}
	if _, unresolvedCount := push.Stats(); unresolvedCount != 2 {
		t.Errorf("%d clients nothing had named, want 2", unresolvedCount)
	}

	// revoked: the store's authenticator refuses it through the engines' too, and its principal is void
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.phone, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	net.sync(t)
	if _, err := host.Authenticate(WithStoragePeer(ctx, phone), "evs", ""); !errors.Is(err, ErrAuthenticationRefused) {
		t.Fatalf("a revoked phone: %v", err)
	}
	if err := revocations.Check(ctx, principal); !errors.Is(err, ErrRevocationVoidsToken) {
		t.Fatalf("a revoked phone's principal checked: %v", err)
	}
}

// A host whose authenticator is not the store's own keeps it: only the Push is replaced.
func TestStorageWakeEnginesLeaveAnotherAuthenticatorAlone(t *testing.T) {
	net := newStorageAuthTestNet(t)
	wake, err := NewStorageWake(t.Context(), &StorageWakeArgs{
		Send: func(ctx context.Context, items []*SidecarHintItem) ([]*SidecarHintItemResult, error) {
			return nil, errors.New("no call goes while the batch waits")
		},
		Clock: net.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wake.Close)
	other := scriptedAuthenticator{principal: namedPrincipal()}
	host := &ServiceHost{Authenticator: other, Push: NewStorageHintRouter(net.clock, nil)}
	engines := StorageWakeEngines(func(host *ServiceHost) (HttpEngine, HttpEngine, error) { return nil, nil, nil }, wake, nil)
	if _, _, err := engines(host); err != nil {
		t.Fatal(err)
	}
	if _, ok := host.Push.(*StorageWakePush); !ok {
		t.Fatalf("the engines' Push is %T", host.Push)
	}
	if _, ok := host.Authenticator.(scriptedAuthenticator); !ok {
		t.Fatalf("the engines' authenticator is %T", host.Authenticator)
	}
}
