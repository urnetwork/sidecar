//go:build !ios_extension

// The pairing route's reach answer (§7.9's pair row; D-ACL-29): what a paired device takes from this one, and only
// what reach needs.
//
//	Address     this device's derived overlay address (§17.4's Community addresses) and Derivation, its i, from
//	            its verified bridge ledger when an address has been claimed
//	Routes      the subnet routes this device serves that the island's policy lets the asker route through it, at
//	            any port: a rule limited to ports lists none, the closed direction
//	Sockets     for each blinded name this device listens on that the policy lets the asker dial, the name and its
//	            token path, both paths through a K_sock rotation
//	Signed      the address, i and routes above signed for the asker, a Signed PairedReach bound to the pairing
//	            (pairing_statement.go): the asker hands it to its VPN component, which the answering stream proves
//	            nothing to. The sockets are in no signed part, so none is ever handed on
//
// Never K_sock, a key, the config or the policy: the answer's type has no field that could carry one, and the reach
// test checks its JSON's fields alone. Listed services' entries and badges come by the live LISTENERS ask, never here.
//
// The routes and sockets are the legs' with sockets and a policy (storage_pair_route.go's pairReachPolicy); elsewhere
// the answer carries none, the closed direction.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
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
	Signed     []byte             `json:"signed"`

	// The answering device's forwarding Delegation in force and its key's hash, as Signed states them and read from it
	// alone; both empty for none (§18.6).
	ForwardDelegationId []byte `json:"-"`
	ForwardKeySha256    []byte `json:"-"`
}

// No derived address: not Community, or no identity.
var ErrPairReachNoAddress = errors.New("pair reach: this device has no derived address")

// The legs with sockets and a policy set this: the subnet routes this device serves that the island's policy lets
// askerId use, and the blinded names it listens on that the policy lets askerId dial.
var pairReachPolicyFor func(sidecar *Sidecar, askerId Id) (routes []string, sockets []*PairReachSocket)

// The device's verified live claim, or its first derivation when it has no claim.
func pairReachAddress(networkId Id, sidecarId Id, view *bridgeFileView) (string, int, error) {
	block := CommunityBridgeBlock(networkId)
	if view != nil {
		if held := view.ledger.Address(sidecarId); held != nil {
			prefix := view.block.GetIpv4Prefix()
			if prefix.GetAddress() != block.GetAddress() || prefix.GetLength() != block.GetLength() {
				return "", 0, ErrPairReachNoAddress
			}
			ipv4 := block.GetAddress() | held.HostBits
			i, err := CommunityBridgeDerivationOf(networkId, sidecarId, ipv4)
			if err != nil {
				return "", 0, err
			}
			return bridgeAddressOf(ipv4).String(), i, nil
		}
		for _, entry := range view.ledger.Entries() {
			if entry.Disposition == BridgeDispositionPending && entry.Statement.SignedType == bridge.SignedType_SIGNED_BRIDGE_ADDRESS &&
				entry.Statement.Subject == sidecarId {
				return "", 0, ErrPairReachNoAddress
			}
		}
	}
	hostBits, err := CommunityBridgeAddress(networkId, sidecarId, 0)
	if err != nil {
		return "", 0, err
	}
	return bridgeAddressOf(block.GetAddress() | hostBits).String(), 0, nil
}

// The reach answer for askerId, a device this island is paired with.
func (self *Sidecar) pairReach(ctx context.Context, askerId Id) (*PairReach, error) {
	identity := self.currentIdentity()
	if identity == nil || self.StorageMode() != StorageModeIsland {
		return nil, ErrPairReachNoAddress
	}
	var view *bridgeFileView
	if follower := self.ConfigFollower(); follower != nil {
		client := follower.Client()
		if client == nil || client.Fork() != nil {
			return nil, ErrPairReachNoAddress
		}
		filer, err := NewBridgeFiler(&BridgeFilerArgs{Sidecar: self, Config: client, Heads: follower.Heads()})
		if err != nil {
			return nil, err
		}
		view, err = filer.view(ctx)
		if err != nil {
			return nil, err
		}
		if view.self != identity.SidecarId || view.state.NetworkId() != identity.NetworkId || follower.Client() != client {
			return nil, ErrPairReachNoAddress
		}
	}
	address, i, err := pairReachAddress(identity.NetworkId, identity.SidecarId, view)
	if err != nil {
		return nil, err
	}
	// the asker is one this island's standing paired admission names, and the answer is signed for it alone
	parties, err := self.pairedParties(askerId)
	if err != nil {
		return nil, err
	}
	reach := &PairReach{Address: address, Derivation: i, Routes: []string{}, Sockets: []*PairReachSocket{}}
	if pairReachPolicyFor != nil {
		self.awaitPairReachPolicy(ctx)
		routes, sockets := pairReachPolicyFor(self, askerId)
		reach.Routes = append(reach.Routes, routes...)
		for _, socket := range sockets {
			if socket != nil && socket.Name != "" && 0 < len(socket.TokenPaths) {
				reach.Sockets = append(reach.Sockets, socket)
			}
		}
	}
	pairing, err := sidecarPairingDigest(parties.networkId, parties.signerKeySha256, parties.peerKeySha256)
	if err != nil {
		return nil, err
	}
	if view != nil {
		if delegationId, publicKey, ok := view.state.ForwardingKey(parties.signerId); ok {
			keyHash := bridge.SigningKeyHash(publicKey)
			reach.ForwardDelegationId, reach.ForwardKeySha256 = delegationId, keyHash[:]
		}
	}
	reach.Signed, err = self.signPairedStatement(pairedReachPurpose, bridge.SignedType_SIGNED_PAIRED_REACH, &bridge.PairedReach{
		NetworkId:     parties.networkId.Bytes(),
		PairingSha256: pairing[:],
		SidecarId:     parties.signerId.Bytes(),
		PeerSidecarId: parties.peerId.Bytes(),
		Address:       reach.Address,
		Derivation:    uint32(reach.Derivation),
		Routes:        slices.Clone(reach.Routes),
		IssuedMs:      self.clock.Now().UnixMilli(),

		ForwardDelegationId: reach.ForwardDelegationId,
		ForwardKeySha256:    reach.ForwardKeySha256,
	})
	if err != nil {
		return nil, err
	}
	return reach, nil
}

// Waits until the policy engine holds the log as far as the authority, which the asker's admission was just read from:
// the engine follows the authority, and asked in between it knows no such device and lets it reach nothing. Past
// ReachPolicyWait the policy answers as it stands, the closed direction.
func (self *Sidecar) awaitPairReachPolicy(ctx context.Context) {
	follower, authority := self.ConfigFollower(), self.authority()
	if follower == nil || authority == nil {
		return
	}
	engine := follower.AclEngine()
	if engine == nil {
		return
	}
	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := self.clock.AfterFunc(self.storageSettings().Pairing.ReachPolicyWait, cancel)
	defer stop()
	position := authority.Pin().GetVersion()
	if !engine.WaitPosition(waitCtx, position) {
		self.log.Infof("[sockets]a paired device's reach is answered at the policy's position %d, short of %d\n", engine.Pin().GetVersion(), position)
	}
}

// pairReach for the pairing stream, whose asker is told no more than that it was refused: this device's log says why.
func (self *Sidecar) answerPairReach(ctx context.Context, askerId Id) (*PairReach, error) {
	reach, err := self.pairReach(ctx, askerId)
	if err != nil {
		self.log.Infof("[sockets]the paired device %s was given no reach: %s\n", askerId, err)
	}
	return reach, err
}

// This device and peerId as the parties of what this device states: its own identity, and the peer's key by the hash
// this island's standing paired admission holds.
func (self *Sidecar) pairedParties(peerId Id) (*pairedStatementParties, error) {
	identity := self.currentIdentity()
	admission := self.islandPairingAdmission(peerId)
	if identity == nil || !admission.standing {
		return nil, ErrIslandPairingUnknown
	}
	return &pairedStatementParties{
		networkId:       identity.NetworkId,
		signerId:        identity.SidecarId,
		signerKeySha256: bridge.SigningKeyHash(identity.IdentityPublicKey),
		peerId:          peerId,
		peerKeySha256:   admission.identityKeySha256,
	}, nil
}

// statement signed by this device's identity key, as a marshalled Signed that carries the key.
func (self *Sidecar) signPairedStatement(purpose string, signedType bridge.SignedType, statement pairedStatement) ([]byte, error) {
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(statement)
	if err != nil {
		return nil, err
	}
	signed, err := self.Sign(purpose, signedType, body, nil)
	if err != nil {
		return nil, err
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(signed)
}

// The signed part of a paired device's answer, checked against the pairing and held to the answer beside it, so what
// this device reads of it and what its VPN component reads are one answer. reach takes the forwarding key it states.
func checkPairReachSigned(parties *pairedStatementParties, reach *PairReach) error {
	signed, err := parties.reach(reach.Signed)
	if err != nil {
		return err
	}
	if signed.GetAddress() != reach.Address || int(signed.GetDerivation()) != reach.Derivation || !slices.Equal(signed.GetRoutes(), reach.Routes) {
		return fmt.Errorf("%w: it states another answer", ErrPairedStatementRefused)
	}
	reach.ForwardDelegationId, reach.ForwardKeySha256 = signed.GetForwardDelegationId(), signed.GetForwardKeySha256()
	return nil
}
