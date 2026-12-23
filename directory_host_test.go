//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

// HostDirectory and FollowDirectory: whose log and evs client the directory stands on.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A second host takes the directory over from the first, whose end then ends nothing of the second's; with the last
// one gone the directory reads as unavailable, and a host with no log or no evs client is refused.
func TestHostDirectoryEndsOnlyItsOwnHost(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	sidecar := &Sidecar{instance: instance, settings: validSidecarSettings()}
	networkId := testNetworkId
	sidecar.networkId = &networkId
	sidecar.identity = &SidecarIdentity{NetworkId: networkId, SidecarId: NewId(), IdentityPublicKey: make([]byte, bridge.SigningPublicKeySize)}
	world := newTestConfigClientWorld(t)
	config := world.client(nil)
	evs := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client

	for _, args := range []*DirectoryHostArgs{nil, {Evs: evs}, {Config: config}} {
		if _, err := sidecar.HostDirectory(args); !errors.Is(err, ErrDirectoryHostUnavailable) {
			t.Fatalf("a host over %+v: %v", args, err)
		}
	}
	host := func(harness string) func() {
		t.Helper()
		end, err := sidecar.HostDirectory(&DirectoryHostArgs{Config: config, Evs: evs, Harnesses: func() []string { return []string{harness} }})
		if err != nil {
			t.Fatal(err)
		}
		return end
	}
	endFirst, endSecond := host("first"), host("second")
	client, err := sidecar.DirectoryClient()
	if err != nil {
		t.Fatal(err)
	}
	standing := client.part(directoryHostPartName, func() any { return nil }).(*directoryHost)
	endFirst()
	if args, err := standing.hosted(); err != nil || args.Harnesses()[0] != "second" {
		t.Fatalf("after the first host's end: %+v, %v", args, err)
	}
	if sidecar.effectLookup(SidecarActionAccessRequest) == nil {
		t.Fatal("the first host's end took the second's lookup of an uncertain endorsement")
	}
	endSecond()
	endSecond()
	if args, err := standing.hosted(); args != nil || !errors.Is(err, ErrDirectoryHostUnavailable) {
		t.Fatalf("after the last host's end: %+v, %v", args, err)
	}
	if _, named := standing.auth().Directory(); named || sidecar.effectLookup(SidecarActionAccessRequest) != nil {
		t.Fatal("the directory stands with no host")
	}
}

// A network whose log names no team directory hosts none, and the wait for one ends with its context.
func TestFollowDirectoryHostsNoneInAPersonalNetwork(t *testing.T) {
	sidecar := &Sidecar{settings: validSidecarSettings()}
	if err := sidecar.FollowDirectory(t.Context(), nil); !errors.Is(err, ErrDirectoryHostUnavailable) {
		t.Fatalf("a wait with no log: %v", err)
	}
	world := newTestConfigClientWorld(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	// hosting anything would ask this Sidecar, which has no identity, for its record, and fail
	if err := sidecar.FollowDirectory(ctx, &DirectoryHostArgs{Config: world.client(nil)}); err != nil {
		t.Fatalf("a personal network's wait: %v", err)
	}
}
