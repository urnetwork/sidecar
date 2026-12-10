//go:build !ios_extension

// The ledger's derivation check (bridge_ledger.go's CheckCommunityBridgeClaim; BridgeLedgerReader's CommunityNetworkId):
// on cross-island inputs always, within a store only under a reader's Community marker.

package sidecar

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

// A paired device's or an asker's address is taken only as a derivation of its claimant's id in the network's derived
// block: another sidecar's derivation, an address outside the block, its upper /17 or its services are refused.
func TestBridgeCommunityCrossIslandClaimIsADerivation(t *testing.T) {
	block := CommunityBridgeBlock(testCommunityNetworkId).GetAddress()
	for i := range CommunityBridgeDerivationCount {
		hostBits, _ := CommunityBridgeAddress(testCommunityNetworkId, testCommunitySidecarId, i)
		if got, err := CheckCommunityBridgeClaim(testCommunityNetworkId, testCommunitySidecarId, block|hostBits); err != nil || got != i {
			t.Errorf("derivation %d: %d %v", i, got, err)
		}
	}
	hostBits, _ := CommunityBridgeAddress(testCommunityNetworkId, testCommunitySidecarId, 0)
	other := Id{0x0f}
	for name, ipv4 := range map[string]uint32{
		"another sidecar's": block | hostBits,
		"outside the block": (block + 1<<16) | hostBits,
		"the upper /17":     block | 0x8000 | hostBits,
		"the block's .0/24": block | 0x35,
	} {
		claimant := testCommunitySidecarId
		if name == "another sidecar's" {
			claimant = other
		}
		if _, err := CheckCommunityBridgeClaim(testCommunityNetworkId, claimant, ipv4); !errors.Is(err, ErrBridgeAddressNotDerived) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Within a store: a host's claim of an address that is no derivation of its id stands for a reader with no Community
// marker, the first claim winning as on Pro, and is refused by a reader carrying one; a derived claim stands for both.
func TestBridgeCommunityLedgerChecksWithinAStoreOnlyUnderTheMarker(t *testing.T) {
	ctx := context.Background()
	open := func(world *testBridgeFileWorld, marked bool) *BridgeLedger {
		state := world.net.log.State()
		reader := &BridgeLedgerReader{State: state, RepoKeyAt: testConfigSealKeyAt(testConfigSealKey(1))}
		if marked {
			networkId := world.net.networkId
			reader.CommunityNetworkId = &networkId
		}
		return state.Bridge().Open(reader)
	}

	chosen := newTestBridgeFileWorld(t, false)
	if _, err := chosen.filer.ClaimAddress(ctx, chosen.confirmed(), netip.MustParseAddr("100.80.3.7")); err != nil {
		t.Fatal(err)
	}
	if open(chosen, false).Address(chosen.hostId) == nil {
		t.Error("an unmarked reader refused the first claim")
	}
	if open(chosen, true).Address(chosen.hostId) != nil {
		t.Error("a marked reader holds an address that is no derivation")
	}

	derived := newTestBridgeFileWorld(t, false)
	derived.community()
	if _, err := derived.filer.ClaimAddress(ctx, derived.confirmed(), netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	for _, marked := range []bool{false, true} {
		address := open(derived, marked).Address(derived.hostId)
		if address == nil || bridgeAddressOf(testBridgeIpv4(100, 80, 0, 0)|address.HostBits) != derived.derived(derived.hostId, 0) {
			t.Errorf("a derived claim, marked %v: %+v", marked, address)
		}
	}
}
