// Checks a typed Signed (§6.9, D-PROTO-7). Every statement a client acts on passes through VerifySigned
// (I-4), and it lives here so the keyless device role verifies without linking protocol (§4.4).
//
// Signatures cover the bytes as received, never a re-marshal (§22.6): VerifySigned reads Signed.body and
// parses nothing inside it, and a caller parses that body only after it returns nil, only as the
// message its type registers. They cover purpose, type and body and nothing else of a Signed, so what
// names a statement comes from those three (SignedBytesSha256), never from the Signed around them.
//
// No key is created, derived or unwrapped here, since these checks take public keys only, so nothing
// calls testHookSecret. Package-level functions are safe for concurrent use.

package bridge

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strings"
)

// Starts every signed bytes (§6.9).
const signedBytesPrefix = "urnetwork-sidecar-v1/"

// Names the countersigned bytes' domain and is no §6.11 purpose, so signed bytes never reach it.
const presenceActPurpose = "presence-act"

// Names what a passkey signs for the key origin's own sheet (KeyOriginUnlockBytes), and is no purpose either.
const keyOriginUnlockPurpose = "key-origin-unlock"

// The purposes of what the authorization log carries: §7.9's records, §8.8's statements and §17.8's.
const (
	SignedPurposeAuthority = "authority"
	SignedPurposeAcl       = "acl"
	SignedPurposeBridge    = "bridge"
)

// The purpose of a presence key's own signature over the KeyRegister that registers it (§16.6's register row; QD-086),
// under type SIGNED_KEY_REGISTER: the one statement VerifySigned takes from a presence key (D-MCP-43).
const SignedPurposeKeyProof = "key-proof"

var (
	// No Signed was given.
	ErrSignedMissing = errors.New("no signed statement")
	// The expected type is 0 or outside SignedType (§6.11).
	ErrSignedTypeUnknown = errors.New("signed type unknown")
	// The purpose is empty, holds a 0x00, which would make the signed bytes ambiguous, or is
	// "presence-act", which would reach the countersigned bytes' domain (§6.9).
	ErrSignedPurpose = errors.New("signed purpose refused")
	// Signed.type is not the expected type.
	ErrSignedTypeMismatch = errors.New("signed type mismatch")
	// The evidence does not fit the signer, or for a WebAuthn profile does not pass (§6.9, §16.6).
	ErrSignedEvidence = errors.New("signed evidence refused")
	// An act's size, index or inclusion path cannot be an act's, whatever it hashes to (§7.9).
	ErrSignedAct = errors.New("signed act refused")
	// The key algorithm is unknown or signs nothing alone at this purpose and type (a presence key's, D-MCP-43),
	// the public key is malformed for it, or a key the statement carries is not the one its row binds.
	ErrSignedKey = errors.New("signed key refused")
	// The signature does not verify.
	ErrSignedSignature = errors.New("signed signature refused")
)

// The algorithm of the key record that Signed.key_id names. That record fixes it, never the message
// (§6.9). Zero is no algorithm, so an unset value fails closed.
type SignedKeyAlg int

const (
	// 1 was an Ed25519 key signing alone, withdrawn with owner decision 821: no single-signature form of any statement
	// is accepted, by any verifier (§2.6's Algorithms, D-TRUST-14), so VerifySigned refuses 1 as it refuses any value it
	// does not name. The number stays unused, since a DisclosedKey's alg holds these values and an old one must not
	// come to mean another algorithm. A socket ticket's Ed25519 signature, the one left on a Signed's bytes, is
	// evidence and checks by VerifyTicketEvidence.
	_ SignedKeyAlg = iota + 1
	// A P-256 public key as a SEC 1 uncompressed point of 65 bytes, with a DER signature over the signed
	// bytes (§16.6's ecdsa-p256-sha256). A presence key's, which signs no statement alone (D-MCP-43; owner
	// decision 821's answer 2): VerifySigned takes it only for its KeyRegister's own proof, and everywhere else it
	// countersigns an act beside the deciding device's double signature (VerifyPresenceCountersign).
	SignedKeyAlgEcdsaP256
	// A P-256 public key as for SignedKeyAlgEcdsaP256, with a DER signature over authenticator data and
	// client data (§16.6's webauthn-es256). A presence key's, as SignedKeyAlgEcdsaP256's is.
	SignedKeyAlgWebAuthnEs256
	// A double signing key (D-PROTO-27; signing_key.go): Ed25519 and ML-DSA-65, both of which must verify. Its
	// record holds either the 1,984-byte key, which the check uses, or the key's 32-byte hash (SigningKeyHash),
	// in which case the check takes the key from Signed.public_key and refuses one whose hash differs. Identity,
	// recovery, Delegation, forwarding and share keys all sign with it, each kind having switched as its track
	// landed, the identity key last (sig-switch-identity); a recovery key's statements check by VerifyRecoverySigned.
	SignedKeyAlgDouble
	// An RSA public key as its modulus alone (presenceRsaKey), with a signature over authenticator data and client data
	// as SignedKeyAlgWebAuthnEs256 has them (§16.6's webauthn-rs256): Windows Hello makes no other kind on many
	// computers. A presence key's, as SignedKeyAlgEcdsaP256's is.
	SignedKeyAlgWebAuthnRs256
)

// A webauthn-rs256 key's modulus: 2,048 bits at least, and an upper bound so that a check stays cheap. The exponent is
// no part of the key, since every authenticator uses the one below, and neither is the padding: the profile has one.
const (
	presenceRsaMinBitCount = 2048
	presenceRsaMaxBitCount = 4096
	presenceRsaExponent    = 65537
)

// What a signature covers (§6.9): "urnetwork-sidecar-v1/" || purpose || 0x00 || u32be(type) || body.
// Signers call this too, so one definition serves both ends. VerifySigned refuses a purpose this
// encoding cannot keep apart.
func SignedBytes(purpose string, signedType SignedType, body []byte) []byte {
	signedBytes := make([]byte, 0, len(signedBytesPrefix)+len(purpose)+1+4+len(body))
	signedBytes = appendSignedBytesFraming(signedBytes, purpose, signedType)
	return append(signedBytes, body...)
}

// Appends the bytes before the original body in a signed transcript.
func appendSignedBytesFraming(dst []byte, purpose string, signedType SignedType) []byte {
	dst = append(dst, signedBytesPrefix...)
	dst = append(dst, purpose...)
	dst = append(dst, 0x00)
	return binary.BigEndian.AppendUint32(dst, uint32(signedType))
}

// The signed bytes' SHA-256: ECDSA's digest, WebAuthn's challenge and an act's leaf (§7.9), and the one hash of a
// statement that its signature fixes, so what refuses a repeat keys on this.
//
// A hash of the Signed is no identity. No signature covers its signer_id, key_id, webauthn or unknown fields, or
// the way it is encoded, §7.9 ignores a countersignature it does not require, and ECDSA takes (r, n - s) as well as
// (r, s), so a relay can write one statement as any number of Signeds that all verify and all hash apart. §7.9's
// replay row, keyed on such a hash, would pass each as new.
func SignedBytesSha256(purpose string, signedType SignedType, body []byte) [sha256.Size]byte {
	var framing [sha256.BlockSize]byte
	digest := sha256.New()
	digest.Write(appendSignedBytesFraming(framing[:0], purpose, signedType))
	digest.Write(body)
	var sum [sha256.Size]byte
	return [sha256.Size]byte(digest.Sum(sum[:0]))
}

// Refuses a type other than expectedType, then checks the signature over the signed bytes. Returns nil
// only when signed verifies under publicKey as that type. A nil says that of the purpose, type and body,
// and nothing of the rest of signed (SignedBytesSha256).
//
// Callers resolve Signed.key_id to its key record for keyAlg and publicKey, and pass the purpose and
// type their position expects, or for a recovery key, which has no such record, call VerifyRecoverySigned.
// A purpose and type that were not signed together fail the signature, since both are in the signed bytes.
// A heterogeneous list (deltas) maps each Signed.type to its purpose and parser before calling this (§6.11).
//
// Evidence must fit: without its key_id only for a WebAuthn signer, and with it, a countersignature,
// only beside a double signature, which is as near as this comes to knowing an identity key. A
// countersignature is never checked here: nil says nothing about one, so a caller holding a statement
// §7.9's presence row covers, or a presence decision (§16.6), must check it apart with
// VerifyPresenceCountersign, and any other caller ignores it.
//
// A statement's signer is a double key, both halves of which must verify (§6.9, D-PROTO-27): no algorithm here takes
// an Ed25519 signature alone, whatever key or record a caller passes (§2.6's Algorithms, D-TRUST-14).
//
// A presence key, ecdsa-p256-sha256, webauthn-es256 or webauthn-rs256, signs nothing alone (D-MCP-43; owner
// decision 821's answer 2): each algorithm is refused, ErrSignedKey, at every purpose and type but
// SignedPurposeKeyProof's SIGNED_KEY_REGISTER, a KeyRegister's own proof (§16.6's register row; QD-086). For that
// proof's WebAuthn profiles this checks everything §16.6 asks that needs no state: the rp id hash, UP and UV,
// the client data's type and challenge, its origin against the per-platform list (webAuthnOrigins, QD-073),
// and the signature. A registration compares no signCount.
func VerifySigned(signed *Signed, purpose string, expectedType SignedType, keyAlg SignedKeyAlg, publicKey []byte) error {
	return verifySigned(signed, purpose, expectedType, keyAlg, publicKey, webAuthnOrigins)
}

// VerifySigned for a passkey's own signature that ur.io's key origin asked for itself, and nobody else (asKeyOrigin):
// what a browser's new key proves itself with. A platform key, whose signature names no origin, is refused.
func VerifyKeyOriginSigned(signed *Signed, purpose string, expectedType SignedType, keyAlg SignedKeyAlg, publicKey []byte) error {
	if err := checkKeyOriginAlg(keyAlg); err != nil {
		return err
	}
	return verifySignedMessage(signed, purpose, expectedType, keyAlg, publicKey, (*webAuthnClientData).asKeyOrigin, func() ([]byte, error) {
		return SignedBytes(purpose, expectedType, signed.GetBody()), nil
	})
}

// Checks the same identity signature as VerifySigned and returns the verified SignedBytesSha256. The caller
// supplies the envelope without Body and a size-checked section of the original wire bytes. The current pure
// signature providers still require one contiguous message. Read directly into it after the domain prefix.
func VerifySignedIdentityFrom(signed *Signed, purpose string, expectedType SignedType, keyAlg SignedKeyAlg, publicKey []byte, body *io.SectionReader) ([sha256.Size]byte, error) {
	if keyAlg != SignedKeyAlgDouble {
		return [sha256.Size]byte{}, fmt.Errorf("%w: identity algorithm %d", ErrSignedKey, int(keyAlg))
	}
	if body == nil || signed.GetBody() != nil {
		return [sha256.Size]byte{}, fmt.Errorf("%w: expected one detached body", ErrSignedMissing)
	}
	var message []byte
	err := verifySignedMessage(signed, purpose, expectedType, keyAlg, publicKey, nil, func() ([]byte, error) {
		prefix := SignedBytes(purpose, expectedType, nil)
		if body.Size() < 0 || int64(math.MaxInt-len(prefix)) < body.Size() {
			return nil, fmt.Errorf("%w: invalid signed body length", ErrSignedMissing)
		}
		message = make([]byte, len(prefix)+int(body.Size()))
		copy(message, prefix)
		_, err := io.ReadFull(io.NewSectionReader(body, 0, body.Size()), message[len(prefix):])
		return message, err
	})
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(message), nil
}

// VerifySigned's checks with origins in place of webAuthnOrigins. Only tests pass another list, the fixture
// origins in testdata/, so no test needs a release's value (QD-073).
func verifySigned(
	signed *Signed,
	purpose string,
	expectedType SignedType,
	keyAlg SignedKeyAlg,
	publicKey []byte,
	origins []string,
) error {
	return verifySignedMessage(signed, purpose, expectedType, keyAlg, publicKey, func(clientData *webAuthnClientData) bool {
		return clientData.asTopDocument(origins)
	}, func() ([]byte, error) {
		return SignedBytes(purpose, expectedType, signed.GetBody()), nil
	})
}

// Resolve the envelope and trusted record before reading the identity signature's message. Both body
// sources use the same evidence, key binding and pure signature checks.
func verifySignedMessage(
	signed *Signed,
	purpose string,
	expectedType SignedType,
	keyAlg SignedKeyAlg,
	publicKey []byte,
	allowed func(clientData *webAuthnClientData) bool,
	identityMessage func() ([]byte, error),
) error {
	if signed == nil {
		return ErrSignedMissing
	}
	if !signedTypeRegistered(expectedType) {
		return fmt.Errorf("%w: %d", ErrSignedTypeUnknown, int32(expectedType))
	}
	if !signedPurposeUsable(purpose) {
		return fmt.Errorf("%w: %q", ErrSignedPurpose, purpose)
	}
	if signed.GetType() != uint32(expectedType) {
		return fmt.Errorf("%w: got %d, expected %d", ErrSignedTypeMismatch, signed.GetType(), int32(expectedType))
	}

	evidence := signed.GetWebauthn()

	switch keyAlg {
	case SignedKeyAlgDouble:
		if evidence != nil && len(evidence.GetKeyId()) == 0 {
			return fmt.Errorf("%w: webauthn evidence beside a double signature", ErrSignedEvidence)
		}
		doubleKey, err := signedDoubleKey(signed, publicKey)
		if err != nil {
			return err
		}
		message, err := identityMessage()
		if err != nil {
			return err
		}
		return verifyDouble(doubleKey, message, signed.GetSignature())

	case SignedKeyAlgEcdsaP256:
		if err := checkPresenceKeySigns(purpose, expectedType); err != nil {
			return err
		}
		if evidence != nil {
			return fmt.Errorf("%w: evidence beside an ecdsa-p256-sha256 signature", ErrSignedEvidence)
		}
		digest := SignedBytesSha256(purpose, expectedType, signed.GetBody())
		return verifyP256Signature(publicKey, digest[:], signed.GetSignature())

	case SignedKeyAlgWebAuthnEs256, SignedKeyAlgWebAuthnRs256:
		if err := checkPresenceKeySigns(purpose, expectedType); err != nil {
			return err
		}
		if evidence == nil {
			return fmt.Errorf("%w: a WebAuthn signature without evidence", ErrSignedEvidence)
		}
		if len(evidence.GetKeyId()) != 0 {
			return fmt.Errorf("%w: a countersignature beside a WebAuthn signature", ErrSignedEvidence)
		}
		// Only a countersignature uses these, and no signature here covers them.
		if len(evidence.GetSignature()) != 0 || evidence.GetActSize() != 0 || evidence.GetActIndex() != 0 ||
			len(evidence.GetActPath()) != 0 {
			return fmt.Errorf("%w: countersignature fields without a key_id", ErrSignedEvidence)
		}

		// The challenge is the SHA-256 of the signed bytes, so it covers the type.
		signedBytes := SignedBytes(purpose, expectedType, signed.GetBody())
		if err := checkWebAuthnAssertion(evidence, signedBytes, allowed); err != nil {
			return err
		}
		return verifyWebAuthnSignature(evidence, signed.GetSignature(), keyAlg, publicKey)

	default:
		return fmt.Errorf("%w: algorithm %d", ErrSignedKey, int(keyAlg))
	}
}

// The double key a check runs under (§6.9's "the key"): the record's own 1,984-byte key, which a Signed.public_key
// beside it must equal, or for a record holding the key's hash, Signed.public_key once its hash matches.
func signedDoubleKey(signed *Signed, recordKey []byte) ([]byte, error) {
	carried := signed.GetPublicKey()
	switch len(recordKey) {
	case SigningPublicKeySize:
		if len(carried) != 0 && !bytes.Equal(carried, recordKey) {
			return nil, fmt.Errorf("%w: a carried key that is not the record's", ErrSignedKey)
		}
		return recordKey, nil
	case SigningKeyHashSize:
		if len(carried) != SigningPublicKeySize {
			return nil, fmt.Errorf("%w: a carried double key of %d bytes", ErrSignedKey, len(carried))
		}
		carriedHash := SigningKeyHash(carried)
		if !bytes.Equal(carriedHash[:], recordKey) {
			return nil, fmt.Errorf("%w: a carried key whose hash is not the record's", ErrSignedKey)
		}
		return carried, nil
	default:
		return nil, fmt.Errorf("%w: a double key record of %d bytes", ErrSignedKey, len(recordKey))
	}
}

// Whether §6.11 registers the value as a statement's type, 0 being none.
func signedTypeRegistered(signedType SignedType) bool {
	_, ok := SignedType_name[int32(signedType)]
	return ok && signedType != SignedType_SIGNED_TYPE_NONE
}

// Whether the purpose keeps a statement's signed bytes apart from every other's: a 0x00 would let two purposes and
// types encode alike, and "presence-act" would reach the countersigned bytes' domain.
func signedPurposeUsable(purpose string) bool {
	return purpose != "" && purpose != presenceActPurpose && purpose != keyOriginUnlockPurpose && strings.IndexByte(purpose, 0x00) < 0
}

// Refuses a presence key's signature anywhere but its KeyRegister's own proof, purpose key-proof and type
// SIGNED_KEY_REGISTER: a presence key never signs a statement alone, a decision least of all, and countersigns
// beside an identity key's double signature instead (D-MCP-43; owner decision 821's answer 2).
func checkPresenceKeySigns(purpose string, expectedType SignedType) error {
	if purpose != SignedPurposeKeyProof || expectedType != SignedType_SIGNED_KEY_REGISTER {
		return fmt.Errorf("%w: a presence key signs nothing alone but its KeyRegister's own proof", ErrSignedKey)
	}
	return nil
}

// Checks a DER signature over digest, under a key as SignedKeyAlgEcdsaP256 holds it.
func verifyP256Signature(publicKey []byte, digest []byte, signature []byte) error {
	ecdsaKey, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), publicKey)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSignedKey, err)
	}
	if !ecdsa.VerifyASN1(ecdsaKey, digest, signature) {
		return ErrSignedSignature
	}
	return nil
}

// A webauthn-rs256 key, its public key being the modulus, big-endian with its top bit set: so one key has one form, and
// its length is its strength.
func presenceRsaKey(publicKey []byte) (*rsa.PublicKey, error) {
	bitCount := 8 * len(publicKey)
	if bitCount < presenceRsaMinBitCount || presenceRsaMaxBitCount < bitCount || publicKey[0]&0x80 == 0 {
		return nil, fmt.Errorf("%w: an RSA modulus of %d bytes, of %d to %d bits with the top one set", ErrSignedKey,
			len(publicKey), presenceRsaMinBitCount, presenceRsaMaxBitCount)
	}
	if publicKey[len(publicKey)-1]&0x01 == 0 {
		return nil, fmt.Errorf("%w: an even RSA modulus", ErrSignedKey)
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(publicKey), E: presenceRsaExponent}, nil
}

// Checks an RSASSA-PKCS1-v1_5 signature over digest, a SHA-256, under a key as SignedKeyAlgWebAuthnRs256 holds it. No
// other padding is taken, so nothing about a signature says which one it has.
func verifyRsaSignature(publicKey []byte, digest []byte, signature []byte) error {
	rsaKey, err := presenceRsaKey(publicKey)
	if err != nil {
		return err
	}
	if err := rsa.VerifyPKCS1v15(rsaKey, crypto.SHA256, digest, signature); err != nil {
		return ErrSignedSignature
	}
	return nil
}

// Whether publicKey is a presence key of keyAlg in its one form (§16.6's profiles): a P-256 point of 65 bytes, or an RSA
// modulus. ErrSignedKey for any other, and for an algorithm that is no presence key's.
func CheckPresencePublicKey(keyAlg SignedKeyAlg, publicKey []byte) error {
	switch keyAlg {
	case SignedKeyAlgEcdsaP256, SignedKeyAlgWebAuthnEs256:
		if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), publicKey); err != nil {
			return fmt.Errorf("%w: %w", ErrSignedKey, err)
		}
		return nil
	case SignedKeyAlgWebAuthnRs256:
		_, err := presenceRsaKey(publicKey)
		return err
	default:
		return fmt.Errorf("%w: algorithm %d is no presence key's", ErrSignedKey, int(keyAlg))
	}
}

// Checks a statement a member's recovery key signed (§7.9's Recovery), before or after its device is admitted. The
// key has no record to resolve: a RecoveryBind seals it and rows keep only its hash, so the statement carries the
// 1,984-byte double key in Signed.public_key and its hash (SigningKeyHash) in Signed.key_id (§6.9's signers), and
// recoveryKeySha256 is the MemberRow.recovery_key_sha256 of the member its signer_id names. key_id must be that hash
// and the carried key must hash to it: that match is what vouches for the key, so nothing parses the body first, and
// VerifySigned then holds it to every rule as a double signer, both halves. An empty recoveryKeySha256, a member with
// no binding, refuses.
//
// Which statements a recovery key may sign, and whether the binding may still act, are the caller's, as a signer's
// role is for VerifySigned. WebAuthn evidence is reserved for a presence key's own proof or an identity signer.
func VerifyRecoverySigned(signed *Signed, purpose string, expectedType SignedType, recoveryKeySha256 []byte) error {
	if signed == nil {
		return ErrSignedMissing
	}
	if len(recoveryKeySha256) != SigningKeyHashSize {
		return fmt.Errorf("%w: a recovery key hash of %d bytes", ErrSignedKey, len(recoveryKeySha256))
	}
	if !bytes.Equal(signed.GetKeyId(), recoveryKeySha256) {
		return fmt.Errorf("%w: not the member's recovery key", ErrSignedKey)
	}
	if signed.GetWebauthn() != nil {
		return fmt.Errorf("%w: evidence beside a recovery signature", ErrSignedEvidence)
	}
	return VerifySigned(signed, purpose, expectedType, SignedKeyAlgDouble, recoveryKeySha256)
}
