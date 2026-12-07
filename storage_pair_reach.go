//go:build !ios_extension

// The pairing route's reach answer (§7.9's pair row; D-ACL-29): what a paired device takes from this one, and only
// what reach needs.
//
//	Address     this device's derived overlay address (§17.4's Community addresses) and Derivation, its i
//	Routes      the subnet routes this device serves that the island's policy lets the asker route through it, at
//	            any port: a rule limited to ports lists none, the closed direction
//	Sockets     for each blinded name this device listens on that the policy lets the asker dial, the name and its
//	            token path, both paths through a K_sock rotation
//
// Never K_sock, a key, the config or the policy: the answer's type has no field that could carry one, and the reach
// test checks its JSON's fields alone. Listed services' entries and badges come by the live LISTENERS ask, never here.
//
// The routes and sockets are the legs' with sockets and a policy (storage_pair_route.go's pairReachPolicy); elsewhere
// the answer carries none, the closed direction.

package sidecar

import (
	"errors"
)

// One blinded name a paired device may dial, with its token paths.
type PairReachSocket struct {
	Name string `json:"name"`
	// The token path now, newest first, and through a K_sock rotation the previous one too.
	TokenPaths [][]byte `json:"token_paths"`
}

// What a paired device takes from this one (see the file's comment). The JSON's fields are exactly these.
type PairReach struct {
	Address    string             `json:"address"`
	Derivation int                `json:"derivation"`
	Routes     []string           `json:"routes"`
	Sockets    []*PairReachSocket `json:"sockets"`
}

// No derived address: not Community, or no identity.
var ErrPairReachNoAddress = errors.New("pair reach: this device has no derived address")

// The legs with sockets and a policy set this: the subnet routes this device serves that the island's policy lets
// askerId use, and the blinded names it listens on that the policy lets askerId dial.
var pairReachPolicyFor func(sidecar *Sidecar, askerId Id) (routes []string, sockets []*PairReachSocket)

// This device's derived address as a paired peer takes it: the block's first derivation whose host bits name this
// sidecar, i from 0.
func pairReachAddress(networkId Id, sidecarId Id) (string, int, error) {
	block := CommunityBridgeBlock(networkId)
	hostBits, err := CommunityBridgeAddress(networkId, sidecarId, 0)
	if err != nil {
		return "", 0, err
	}
	ipv4 := block.GetAddress() | hostBits
	i, err := CommunityBridgeDerivationOf(networkId, sidecarId, ipv4)
	if err != nil {
		return "", 0, err
	}
	return bridgeAddressOf(ipv4).String(), i, nil
}

// The reach answer for askerId, a device this island is paired with.
func (self *Sidecar) pairReach(askerId Id) (*PairReach, error) {
	identity := self.currentIdentity()
	if identity == nil || self.StorageMode() == StorageModeHosted {
		return nil, ErrPairReachNoAddress
	}
	address, i, err := pairReachAddress(identity.NetworkId, identity.SidecarId)
	if err != nil {
		return nil, err
	}
	reach := &PairReach{Address: address, Derivation: i, Routes: []string{}, Sockets: []*PairReachSocket{}}
	if pairReachPolicyFor != nil {
		routes, sockets := pairReachPolicyFor(self, askerId)
		reach.Routes = append(reach.Routes, routes...)
		for _, socket := range sockets {
			if socket != nil && socket.Name != "" && 0 < len(socket.TokenPaths) {
				reach.Sockets = append(reach.Sockets, socket)
			}
		}
	}
	return reach, nil
}
