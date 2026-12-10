// §17.4's Community addresses (owner decision 816's answer 19; D-BRIDGE-29, decided; D-BRIDGE-30, adopted by the
// owner 2026-12-02, QD-1681) as pure functions: with no store indexer each island holds its own config, so a Community
// network's block and its sidecars' addresses are derived, never drawn, and every island, the network store and any
// device agree on them with no state they share.
//
//	block    the j-th, from 0, of the 62 /16s the Block row allows, in ascending order (100.65.0.0/16 to
//	         100.127.0.0/16 but 100.100.0.0/16): j = D("urnetwork-sidecar-v1/bridge-block" ‖ 0x00 ‖ network_id) mod 62
//	         (CommunityBridgeBlock)
//	address  a sidecar's i-th derivation, i from 0 to 7: k = D("urnetwork-sidecar-v1/bridge-address" ‖ 0x00 ‖
//	         network_id ‖ sidecar_id ‖ i as one byte) mod 32,258, the host <block>.(1 + k div 254).(1 + k mod 254), so
//	         in the lower /17 outside <block>.0.0/24 and never x.y.z.0 or x.y.z.255 (CommunityBridgeAddress)
//	claim    BridgeAddressBody carries only the address, so a reader recovers i from it and the claimant's verified
//	         sidecar_id (CommunityBridgeDerivationOf)
//
// D being the first 8 bytes of SHA-256 read big-endian. Untagged, on every leg, so the VPN component's compile can
// check a paired peer's address. The policy that uses these is bridge_address_policy.go.

package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// The derivations' domains. Format values.
	communityBridgeBlockLabel   = "urnetwork-sidecar-v1/bridge-block"
	communityBridgeAddressLabel = "urnetwork-sidecar-v1/bridge-address"
	// How many derivations a sidecar has, i from 0 to 7 (§17.4's address row).
	CommunityBridgeDerivationCount = 8
)

// No derivation: i outside 0 to 7, or an address that is none of a sidecar's derivations.
var ErrBridgeAddressNotDerived = errors.New("bridge address is not the sidecar's derivation")

// D: the first 8 bytes of SHA-256 over parts, read big-endian.
func communityBridgeDigest(parts ...[]byte) uint64 {
	hash := sha256.New()
	for _, part := range parts {
		hash.Write(part)
	}
	return binary.BigEndian.Uint64(hash.Sum(nil)[:8])
}

// The /16s a Community block is derived from, ascending: 100.65.0.0/16 to 100.127.0.0/16 but 100.100.0.0/16, the 62
// ChooseBridgeBlock draws from.
func communityBridgeBlocks() []uint32 {
	blocks := make([]uint32, 0, 62)
	for secondOctet := uint32(65); secondOctet < 128; secondOctet += 1 {
		if secondOctet != 100 {
			blocks = append(blocks, 100<<24|secondOctet<<16)
		}
	}
	return blocks
}

// A Community network's block (§17.4's Community addresses, block): every island takes it at its Genesis, in its
// first head's block record, and the network store keeps it.
func CommunityBridgeBlock(networkId Id) *bridge.BridgeIpv4Prefix {
	blocks := communityBridgeBlocks()
	j := communityBridgeDigest([]byte(communityBridgeBlockLabel), []byte{0}, networkId.Bytes()) % uint64(len(blocks))
	return &bridge.BridgeIpv4Prefix{Address: blocks[j], Length: bridgeBlockPrefixLength}
}

// A sidecar's i-th derivation as host bits, the low 16 of its address in any block (§17.4's Community addresses,
// address): in the lower /17, outside <block>.0.0/24, never ending in 0 or 255. ErrBridgeAddressNotDerived for an i
// outside 0 to 7.
func CommunityBridgeAddress(networkId Id, sidecarId Id, i int) (uint32, error) {
	if i < 0 || CommunityBridgeDerivationCount <= i {
		return 0, ErrBridgeAddressNotDerived
	}
	k := communityBridgeDigest([]byte(communityBridgeAddressLabel), []byte{0}, networkId.Bytes(), sidecarId.Bytes(), []byte{byte(i)}) % bridgeLowerHostCount
	return (1+uint32(k/254))<<8 | (1 + uint32(k%254)), nil
}

// The i whose derivation for sidecarId an address is, by its host bits: the first such i, where two derivations meet.
// ErrBridgeAddressNotDerived where it is none of them.
func CommunityBridgeDerivationOf(networkId Id, sidecarId Id, ipv4 uint32) (int, error) {
	for i := range CommunityBridgeDerivationCount {
		hostBits, _ := CommunityBridgeAddress(networkId, sidecarId, i)
		if hostBits == ipv4&0xffff {
			return i, nil
		}
	}
	return 0, ErrBridgeAddressNotDerived
}
