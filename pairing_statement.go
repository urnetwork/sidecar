// What one of two devices paired across islands states of itself for the other, signed (§7.9's pair row; §5.6;
// D-ACL-29; HOME-2, BOT-5): its reach, and its device SSH key. The pairing route proves both on its own stream, by the
// Hello that carries it, and that proof stays with the stream; these travel past it, to the asker's VPN component over
// the device RPC (bridge_forward_community.go) and to an SSH handshake (ssh_keys.go), which check them again with
// nothing but their own verified rows:
//
//	signer   the stating device's identity key, Ed25519 and ML-DSA-65 both, carried in Signed.public_key and held to the
//	         hash the checking island's bit-5 row of that device names
//	pairing  the digest the pairing number's digits are of, over the network and both identity keys' hashes, recomputed
//	         here from the checker's rows: a statement made for another pairing, or for another device, checks nowhere
//	parties  the network, the stating device and the one peer it is for, each compared with what the checker expects
//	order    issued_ms: of two statements of one device the later stands. A statement names no end of its own. The
//	         unpairing, the row's revocation and the stating device's own policy end what it says, as they end a paired
//	         device's reach
//
// Neither grants anything: whether a peer is paired, and what a rule opens to it, the checker's island alone says.
// Pure. On every leg, the ios_extension legs' included, with no connect import: the forwarding role checks a reach.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The pairing number's domain (§5.6's pairing row).
const sidecarPairingNumberDomain = "urnetwork-sidecar-v1/pairing-number"

// The purposes a paired device's two statements are signed under (§6.11).
const (
	pairedReachPurpose  = "paired-reach"
	pairedSshKeyPurpose = "paired-ssh-key"
)

// A paired device's statement that does not check: another signer, pairing, network or device than the verifier's
// rows name, or a body past its bounds.
var ErrPairedStatementRefused = errors.New("paired device's statement refused")

// A pairing number needs two distinct identity keys' hashes.
var ErrSidecarPairingNumber = errors.New("a pairing number needs two distinct identity keys' hashes")

// The digest a pairing number's digits are of, over networkId and the two identity keys' hashes in either order. A
// zero hash names no key, and two equal hashes name one device.
func sidecarPairingDigest(networkId Id, identityKeySha256A [bridge.SigningKeyHashSize]byte, identityKeySha256B [bridge.SigningKeyHashSize]byte) ([sha256.Size]byte, error) {
	if identityKeySha256A == ([bridge.SigningKeyHashSize]byte{}) || identityKeySha256B == ([bridge.SigningKeyHashSize]byte{}) ||
		identityKeySha256A == identityKeySha256B {
		return [sha256.Size]byte{}, ErrSidecarPairingNumber
	}
	low, high := identityKeySha256A, identityKeySha256B
	if 0 < bytes.Compare(low[:], high[:]) {
		low, high = high, low
	}
	hash := sha256.New()
	hash.Write([]byte(sidecarPairingNumberDomain))
	hash.Write([]byte{0x00})
	hash.Write(networkId.Bytes())
	hash.Write(low[:])
	hash.Write(high[:])
	return [sha256.Size]byte(hash.Sum(nil)), nil
}

// The two devices of a pairing as one side's own verified rows name them: the one that states and the one it is for,
// each by its id and its identity key's hash.
type pairedStatementParties struct {
	networkId       Id
	signerId        Id
	signerKeySha256 [bridge.SigningKeyHashSize]byte
	peerId          Id
	peerKeySha256   [bridge.SigningKeyHashSize]byte
}

// What both statements carry beside what they state.
type pairedStatement interface {
	proto.Message
	GetNetworkId() []byte
	GetPairingSha256() []byte
	GetSidecarId() []byte
	GetPeerSidecarId() []byte
	GetIssuedMs() int64
}

// Checks signedBytes, a marshalled Signed of signedType under purpose, and reads its body into statement (the file's
// signer, pairing and parties rows). ErrPairedStatementRefused for one that does not hold.
func (self *pairedStatementParties) verify(signedBytes []byte, purpose string, signedType bridge.SignedType, statement pairedStatement) error {
	pairing, err := sidecarPairingDigest(self.networkId, self.signerKeySha256, self.peerKeySha256)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPairedStatementRefused, err)
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		return fmt.Errorf("%w: it does not parse", ErrPairedStatementRefused)
	}
	if !bytes.Equal(signed.GetSignerId(), self.signerId.Bytes()) || len(signed.GetKeyId()) != 0 {
		return fmt.Errorf("%w: another signer", ErrPairedStatementRefused)
	}
	// the row's hash is the key's record: the key the statement carries is taken only where it hashes to it
	if err := bridge.VerifySigned(signed, purpose, signedType, bridge.SignedKeyAlgSigning, self.signerKeySha256[:]); err != nil {
		return fmt.Errorf("%w: %w", ErrPairedStatementRefused, err)
	}
	if err := proto.Unmarshal(signed.GetBody(), statement); err != nil {
		return fmt.Errorf("%w: its body does not parse", ErrPairedStatementRefused)
	}
	switch {
	case !bytes.Equal(statement.GetNetworkId(), self.networkId.Bytes()):
		return fmt.Errorf("%w: another network", ErrPairedStatementRefused)
	case !bytes.Equal(statement.GetPairingSha256(), pairing[:]):
		return fmt.Errorf("%w: another pairing", ErrPairedStatementRefused)
	case !bytes.Equal(statement.GetSidecarId(), self.signerId.Bytes()) || !bytes.Equal(statement.GetPeerSidecarId(), self.peerId.Bytes()):
		return fmt.Errorf("%w: another device", ErrPairedStatementRefused)
	case statement.GetIssuedMs() <= 0:
		return fmt.Errorf("%w: no time of issue", ErrPairedStatementRefused)
	}
	return nil
}

// A paired device's signed reach, checked. Its address, derivation and routes are still to be held to the block and
// this island's own routes, as any reach answer's are (bridge_community_paired.go).
func (self *pairedStatementParties) reach(signedBytes []byte) (*bridge.PairedReach, error) {
	reach := &bridge.PairedReach{}
	if err := self.verify(signedBytes, pairedReachPurpose, bridge.SignedType_SIGNED_PAIRED_REACH, reach); err != nil {
		return nil, err
	}
	if _, ok := bridgePairedIpv4(reach.GetAddress()); !ok || CommunityBridgeDerivationCount <= reach.GetDerivation() {
		return nil, fmt.Errorf("%w: no derived address", ErrPairedStatementRefused)
	}
	if slices.Contains(reach.GetRoutes(), "") {
		return nil, fmt.Errorf("%w: a route that names nothing", ErrPairedStatementRefused)
	}
	if id, key := len(reach.GetForwardDelegationId()), len(reach.GetForwardKeySha256()); (id != 0 || key != 0) &&
		(id != sha256.Size || key != bridge.SigningKeyHashSize) {
		return nil, fmt.Errorf("%w: a forwarding key of %d and %d bytes", ErrPairedStatementRefused, id, key)
	}
	return reach, nil
}

// The bytes of an Ed25519 public key, as a config's SSH key row holds one.
const pairedSshPublicKeyByteCount = 32

// A paired device's signed SSH key, checked: 32 bytes, or none where the device says that none of its own stands.
func (self *pairedStatementParties) sshKey(signedBytes []byte) (*bridge.PairedSshKey, error) {
	key := &bridge.PairedSshKey{}
	if err := self.verify(signedBytes, pairedSshKeyPurpose, bridge.SignedType_SIGNED_PAIRED_SSH_KEY, key); err != nil {
		return nil, err
	}
	if count := len(key.GetSshPublicKey()); count != 0 && count != pairedSshPublicKeyByteCount {
		return nil, fmt.Errorf("%w: an SSH key of %d bytes", ErrPairedStatementRefused, count)
	}
	return key, nil
}
