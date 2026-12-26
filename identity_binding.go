// The identity binding (§5.5, X10, D-CORE-5): one client generation of a sidecar, naming its network, sidecar_id,
// client id, generation, both public keys and its time, signed by the ClientKey and by the identity key, so a peer
// resolves a client to its sidecar from signed bytes and a copied token cannot bind a key of its own. POST
// /sidecar/bind appends each to a never-reaped log, §6's Hello checks it before any other byte (D-PROTO-13), and
// §17.9 resolves subjects through it.
//
// The wire is plan-CORE-binding-wire #1's: SignedSidecarIdentityBinding{body, client_signature,
// identity_signature} in protocol/bridge/auth.proto, body being a SidecarIdentityBinding's bytes, each signature over
// §6.9's signed bytes of body with type SIGNED_SIDECAR_BINDING: purpose binding-client by the ClientKey, an Ed25519
// signature, and binding-identity by the identity key, the double signature, Ed25519 and ML-DSA-65, both of which must
// verify (§6.9, owner decision 821). The body keeps the identity key's whole 1,984 bytes, which the signature needs
// (§6.4), so a binding is about 5.5 KB. A verifier checks the body as received, never a re-marshal, and takes only the
// canonical encoding of either message, so one binding has one byte string, which api stores verbatim and compares for
// a retry (plan-CORE-binding-wire #5). The identity signature's ML-DSA half is hedged, so a sidecar keeps the bytes it
// bound and posts them again, never a binding signed anew.
//
// VerifySidecarIdentityBinding is exported and connect-free, because server, §6's Hello and §17.9 call it. It
// checks the binding's own signatures and nothing about who may hold the keys: a caller compares the identity key
// with its pin or the config's SidecarAdmit, and the client id and public key with the session or token it has. The
// binding carries the whole identity key, which its signature needs; a pin and an admission row hold the key's hash
// alone (bridge.SigningKeyHash, §6.9's key hash; D-TEAM-44), which IdentityKeySha256 answers, so they compare by it.
// Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// §5.5's binding purposes (plan-CORE-binding-wire #1): the ClientKey's signature and the identity key's.
const (
	sidecarBindingClientPurpose   = "binding-client"
	sidecarBindingIdentityPurpose = "binding-identity"
)

// The enclosing binding's size limit, independent of the fixed public key and signature widths.
type SidecarIdentityBindingSettings struct {
	// A canonical binding takes about 5.5 KB. The default decoder accepts up to 8 KiB.
	MaxByteCount int
}

// The default size limit for a signed binding, a fresh value each call.
func DefaultSidecarIdentityBindingSettings() *SidecarIdentityBindingSettings {
	return &SidecarIdentityBindingSettings{MaxByteCount: 8 * 1024}
}

// A binding that does not decode, is not canonical, has a field out of its format, or whose signatures do not
// verify. The error says which and never repeats the bytes.
var ErrSidecarBindingInvalid = errors.New("sidecar identity binding invalid")

// Signs binding with both keys and answers the marshalled SignedSidecarIdentityBinding, the bytes Hello and POST
// /sidecar/bind carry. identitySeed is the identity key's 32-byte seed, the double key's, and clientKeySeed the
// ClientKey's Ed25519 seed, both read and not kept. The binding's public keys are those the seeds make: one left
// empty is filled in, and one that differs is refused. Every id must be set, generation must be at least 1 and
// IssuedAt must be set, as VerifySidecarIdentityBinding requires. The identity signature's ML-DSA half is hedged.
func NewSidecarIdentityBinding(binding *SidecarIdentityBinding, identitySeed []byte, clientKeySeed []byte) ([]byte, error) {
	return newSidecarIdentityBinding(binding, identitySeed, clientKeySeed, false)
}

// NewSidecarIdentityBinding, the identity signature's ML-DSA half deterministic when deterministic is set: for
// testdata/binding's vectors only, which every leg rebuilds to the byte.
func newSidecarIdentityBinding(binding *SidecarIdentityBinding, identitySeed []byte, clientKeySeed []byte, deterministic bool) ([]byte, error) {
	if binding == nil || len(identitySeed) != bridge.SigningKeySeedSize || len(clientKeySeed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%w: a binding needs both 32-byte seeds", ErrSidecarBindingInvalid)
	}
	// one seed as both would make the ClientKey's private key the identity seed itself (D-CORE-6)
	if bytes.Equal(identitySeed, clientKeySeed) {
		return nil, fmt.Errorf("%w: one seed as both keys", ErrSidecarBindingInvalid)
	}
	identityKey, err := bridge.NewSigningKey(identitySeed)
	if err != nil {
		return nil, fmt.Errorf("%w: the identity seed", ErrSidecarBindingInvalid)
	}
	clientKey := ed25519.NewKeyFromSeed(clientKeySeed)
	defer clear(clientKey)
	identityPublicKey := identityKey.PublicKey()
	clientPublicKey := clientKey.Public().(ed25519.PublicKey)
	if 0 < len(binding.IdentityPublicKey) && !bytes.Equal(binding.IdentityPublicKey, identityPublicKey) {
		return nil, fmt.Errorf("%w: the identity public key is not the identity seed's", ErrSidecarBindingInvalid)
	}
	if 0 < len(binding.ClientPublicKey) && !bytes.Equal(binding.ClientPublicKey, clientPublicKey) {
		return nil, fmt.Errorf("%w: the client public key is not the ClientKey seed's", ErrSidecarBindingInvalid)
	}
	body := &bridge.SidecarIdentityBinding{
		NetworkId:         binding.NetworkId.Bytes(),
		SidecarId:         binding.SidecarId.Bytes(),
		ClientId:          binding.ClientId.Bytes(),
		Generation:        binding.Generation,
		ClientPublicKey:   clientPublicKey,
		IdentityPublicKey: identityPublicKey,
		IssuedAtMs:        binding.IssuedAt.UnixMilli(),
		Browser:           binding.Browser,
	}
	if err := checkSidecarBindingBody(body); err != nil {
		return nil, err
	}
	bodyBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("%w: the body does not encode", ErrSidecarBindingInvalid)
	}
	identitySignedBytes := bridge.SignedBytes(sidecarBindingIdentityPurpose, bridge.SignedType_SIGNED_SIDECAR_BINDING, bodyBytes)
	var identitySignature []byte
	if deterministic {
		identitySignature, err = identityKey.SignMessageDeterministic(identitySignedBytes)
	} else {
		identitySignature, err = identityKey.SignMessage(identitySignedBytes)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: the identity key does not sign", ErrSidecarBindingInvalid)
	}
	signed := &bridge.SignedSidecarIdentityBinding{
		Body: bodyBytes,
		ClientSignature: ed25519.Sign(clientKey,
			bridge.SignedBytes(sidecarBindingClientPurpose, bridge.SignedType_SIGNED_SIDECAR_BINDING, bodyBytes)),
		IdentitySignature: identitySignature,
	}
	signedBinding, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return nil, fmt.Errorf("%w: the binding does not encode", ErrSidecarBindingInvalid)
	}
	// what a verifier would refuse is never handed out
	if _, err := VerifySidecarIdentityBinding(signedBinding); err != nil {
		return nil, err
	}
	return signedBinding, nil
}

// Checks signedBinding, the marshalled SignedSidecarIdentityBinding as received, and answers what it binds. nil
// says both signatures verify over the received body under the keys the body names, both halves of the identity
// key's, every field has its format, and both messages are in their canonical encoding with nothing unknown. It says
// nothing about whether those keys belong to this sidecar_id: the caller checks the identity key against its pin or
// the config, and the client id and key against the session or token it holds (§6.4, §5.15).
func VerifySidecarIdentityBinding(signedBinding []byte) (*SidecarIdentityBinding, error) {
	return DefaultSidecarIdentityBindingSettings().Verify(signedBinding)
}

// Checks the binding under these settings. A nil or non-positive setting uses the default bound.
func (self *SidecarIdentityBindingSettings) Verify(signedBinding []byte) (*SidecarIdentityBinding, error) {
	if self == nil || self.MaxByteCount <= 0 {
		self = DefaultSidecarIdentityBindingSettings()
	}
	if len(signedBinding) == 0 || self.MaxByteCount < len(signedBinding) {
		return nil, fmt.Errorf("%w: its size", ErrSidecarBindingInvalid)
	}
	signed := &bridge.SignedSidecarIdentityBinding{}
	if err := proto.Unmarshal(signedBinding, signed); err != nil {
		return nil, fmt.Errorf("%w: it does not decode", ErrSidecarBindingInvalid)
	}
	if !isCanonicalSidecarBindingMessage(signed, signedBinding) {
		return nil, fmt.Errorf("%w: it is not in its canonical encoding", ErrSidecarBindingInvalid)
	}
	body := &bridge.SidecarIdentityBinding{}
	if err := proto.Unmarshal(signed.GetBody(), body); err != nil {
		return nil, fmt.Errorf("%w: its body does not decode", ErrSidecarBindingInvalid)
	}
	if !isCanonicalSidecarBindingMessage(body, signed.GetBody()) {
		return nil, fmt.Errorf("%w: its body is not in its canonical encoding", ErrSidecarBindingInvalid)
	}
	if err := checkSidecarBindingBody(body); err != nil {
		return nil, err
	}
	clientSignedBytes := bridge.SignedBytes(sidecarBindingClientPurpose, bridge.SignedType_SIGNED_SIDECAR_BINDING, signed.GetBody())
	if !ed25519.Verify(body.GetClientPublicKey(), clientSignedBytes, signed.GetClientSignature()) {
		return nil, fmt.Errorf("%w: the ClientKey's signature", ErrSidecarBindingInvalid)
	}
	identitySignedBytes := bridge.SignedBytes(sidecarBindingIdentityPurpose, bridge.SignedType_SIGNED_SIDECAR_BINDING, signed.GetBody())
	if err := bridge.VerifyMessage(body.GetIdentityPublicKey(), identitySignedBytes, signed.GetIdentitySignature()); err != nil {
		return nil, fmt.Errorf("%w: the identity key's signature", ErrSidecarBindingInvalid)
	}
	// every id was checked to decode
	networkId, _ := IdFromBytes(body.GetNetworkId())
	sidecarId, _ := IdFromBytes(body.GetSidecarId())
	clientId, _ := IdFromBytes(body.GetClientId())
	return &SidecarIdentityBinding{
		NetworkId:         networkId,
		SidecarId:         sidecarId,
		ClientId:          clientId,
		Generation:        body.GetGeneration(),
		ClientPublicKey:   bytes.Clone(body.GetClientPublicKey()),
		IdentityPublicKey: bytes.Clone(body.GetIdentityPublicKey()),
		IssuedAt:          time.UnixMilli(body.GetIssuedAtMs()).UTC(),
		Browser:           body.GetBrowser(),
	}, nil
}

// Whether a binding that this device made and kept says that it runs in a browser. Its signatures were checked before it
// was kept (persistSidecarIdentity).
func sidecarKeptBindingBrowser(signedBinding []byte) bool {
	signed, body := &bridge.SignedSidecarIdentityBinding{}, &bridge.SidecarIdentityBinding{}
	return proto.Unmarshal(signedBinding, signed) == nil && proto.Unmarshal(signed.GetBody(), body) == nil && body.GetBrowser()
}

// The hash of the binding's identity key, bridge.SigningKeyHash: the 32 bytes a first-use pin and an admission row hold
// for the key, and the safety number's input (§5.6's safety row; QD-1731).
func (self *SidecarIdentityBinding) IdentityKeySha256() [bridge.SigningKeyHashSize]byte {
	return bridge.SigningKeyHash(self.IdentityPublicKey)
}

// Whether every field of body has its format: three set 16-byte ids, a generation of at least 1, the ClientKey's
// 32-byte Ed25519 public key and the identity key's 1,984 bytes, the ClientKey not the identity key's Ed25519 half,
// since the ClientKey must never stand for the identity key (D-CORE-6), and a time.
func checkSidecarBindingBody(body *bridge.SidecarIdentityBinding) error {
	for _, idBytes := range [][]byte{body.GetNetworkId(), body.GetSidecarId(), body.GetClientId()} {
		id, err := IdFromBytes(idBytes)
		if err != nil || id == (Id{}) {
			return fmt.Errorf("%w: an id is not set", ErrSidecarBindingInvalid)
		}
	}
	if body.GetGeneration() < 1 {
		return fmt.Errorf("%w: the generation is below 1", ErrSidecarBindingInvalid)
	}
	if len(body.GetClientPublicKey()) != ed25519.PublicKeySize || len(body.GetIdentityPublicKey()) != bridge.SigningPublicKeySize {
		return fmt.Errorf("%w: a public key of another length", ErrSidecarBindingInvalid)
	}
	if bytes.Equal(body.GetClientPublicKey(), body.GetIdentityPublicKey()[:ed25519.PublicKeySize]) {
		return fmt.Errorf("%w: the ClientKey is the identity key's Ed25519 half", ErrSidecarBindingInvalid)
	}
	if body.GetIssuedAtMs() <= 0 {
		return fmt.Errorf("%w: no time", ErrSidecarBindingInvalid)
	}
	return nil
}

// Whether encoded is message's canonical encoding: nothing unknown, and the bytes a deterministic marshal gives,
// which for these messages of scalars and bytes in field order is the one encoding.
func isCanonicalSidecarBindingMessage(message proto.Message, encoded []byte) bool {
	if len(message.ProtoReflect().GetUnknown()) != 0 {
		return false
	}
	canonical, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
	return err == nil && bytes.Equal(canonical, encoded)
}
