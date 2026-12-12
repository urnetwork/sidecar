// §17.4's Community derivations (bridge_address_derive.go): fixed vectors for i = 0 to 7 and for the block, and the
// shape every derivation keeps. On every leg, as the file it tests.

package sidecar

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"
)

// The vectors' network and sidecar: fixed ids, so the vectors are the format.
var (
	testCommunityNetworkId = Id{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe}
	testCommunitySidecarId = Id{0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01}
)

func testCommunityPrefix(address uint32, length uint32) string {
	return fmt.Sprintf("%s/%d", bridgeAddressOf(address), length)
}

// The proposed block and the eight derivations of the vectors' sidecar, as SHA-256 over the labels gives them.
func TestBridgeAddressDeriveVectors(t *testing.T) {
	block := CommunityBridgeBlock(testCommunityNetworkId)
	if got := testCommunityPrefix(block.GetAddress(), block.GetLength()); got != testCommunityBlockVector {
		t.Errorf("the block: %s, want %s", got, testCommunityBlockVector)
	}
	for i, want := range testCommunityAddressVectors {
		hostBits, err := CommunityBridgeAddress(testCommunityNetworkId, testCommunitySidecarId, i)
		if err != nil {
			t.Fatal(err)
		}
		if got := bridgeAddressOf(block.GetAddress() | hostBits).String(); got != want {
			t.Errorf("derivation %d: %s, want %s", i, got, want)
		}
		if of, err := CommunityBridgeDerivationOf(testCommunityNetworkId, testCommunitySidecarId, block.GetAddress()|hostBits); err != nil || of != i {
			t.Errorf("derivation %d recovered as %d: %v", i, of, err)
		}
	}
}

// Every derivation lies in the lower /17 outside <block>.0.0/24 and never ends in 0 or 255; i outside 0 to 7 has none;
// an address no derivation gives is refused; and every derived block is one of the 62, never 100.64/16 or 100.100/16.
func TestBridgeAddressDeriveShape(t *testing.T) {
	for n := range 512 {
		networkId := Id{byte(n), byte(n >> 8), 0x5a}
		sidecarId := Id{0xa5, byte(n), byte(n >> 8)}
		block := CommunityBridgeBlock(networkId)
		second := block.GetAddress() >> 16 & 0xff
		if block.GetAddress()>>24 != 100 || second < 65 || 127 < second || second == 100 || block.GetLength() != 16 || block.GetAddress()&0xffff != 0 {
			t.Fatalf("a derived block %s", testCommunityPrefix(block.GetAddress(), block.GetLength()))
		}
		for i := range CommunityBridgeDerivationCount {
			hostBits, err := CommunityBridgeAddress(networkId, sidecarId, i)
			if err != nil {
				t.Fatal(err)
			}
			if hostBits < 0x100 || bridgeUpperHostBits <= hostBits || !bridgeHostBitsValid(hostBits) {
				t.Fatalf("derivation %d of %d: host bits %#x", i, n, hostBits)
			}
		}
	}
	for _, i := range []int{-1, CommunityBridgeDerivationCount} {
		if _, err := CommunityBridgeAddress(testCommunityNetworkId, testCommunitySidecarId, i); !errors.Is(err, ErrBridgeAddressNotDerived) {
			t.Errorf("derivation %d: %v", i, err)
		}
	}
	address, _ := bridgeIpv4Of(netip.MustParseAddr(testCommunityAddressVectors[0]))
	if _, err := CommunityBridgeDerivationOf(testCommunityNetworkId, testCommunityNetworkId, address); !errors.Is(err, ErrBridgeAddressNotDerived) {
		t.Errorf("another sidecar's derivation: %v", err)
	}
}

// The vectors, computed apart from this package from the design's formulas.
var (
	testCommunityBlockVector    = "100.67.0.0/16"
	testCommunityAddressVectors = []string{
		"100.67.60.104", "100.67.106.166", "100.67.24.44", "100.67.23.1",
		"100.67.73.115", "100.67.14.118", "100.67.66.206", "100.67.16.243",
	}
)
