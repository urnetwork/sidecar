package bridge

import (
	"bytes"
	"errors"
	"testing"
)

// A seam key's statement carrying its key: the hash a row holds takes it, another hash, a missing key, a key whose
// hash differs and an algorithm that carries none refuse, and the answer is the carried key.
func TestVerifySignedByHashSeamKey(t *testing.T) {
	key := TestSigningKey("by-hash-signer")
	other := TestSigningKey("by-hash-other")
	body := []byte("synthetic-body")
	signedType := SignedType_SIGNED_SIDECAR_ADMIT
	signed := &Signed{
		Type:      uint32(signedType),
		Body:      body,
		Signature: key.Sign(SignedPurposeAuthority, signedType, body),
		PublicKey: key.PublicKey(),
	}
	hash := SigningKeyHash(key.PublicKey())
	got, err := VerifySignedByHash(signed, SignedPurposeAuthority, signedType, SignedKeyAlgSigning, hash[:])
	if err != nil || !bytes.Equal(got, key.PublicKey()) {
		t.Fatalf("got %x, %v", got, err)
	}

	otherHash := SigningKeyHash(other.PublicKey())
	if _, err := VerifySignedByHash(signed, SignedPurposeAuthority, signedType, SignedKeyAlgSigning, otherHash[:]); !errors.Is(err, ErrSignedKey) {
		t.Errorf("another hash: %v", err)
	}
	plainHash := SigningPublicKeyHash(key.PublicKey())
	if _, err := VerifySignedByHash(signed, SignedPurposeAuthority, signedType, SignedKeyAlgSigning, plainHash[:]); !errors.Is(err, ErrSignedKey) {
		t.Errorf("the plain hash is not the record's: %v", err)
	}
	if _, err := VerifySignedByHash(signed, SignedPurposeAuthority, signedType, SignedKeyAlgSigning, hash[:16]); !errors.Is(err, ErrSignedKey) {
		t.Errorf("a short hash: %v", err)
	}
	if _, err := VerifySignedByHash(signed, SignedPurposeAuthority, signedType, SignedKeyAlgEcdsaP256, hash[:]); !errors.Is(err, ErrSignedKey) {
		t.Errorf("p256: %v", err)
	}
	if _, err := VerifySignedByHash(nil, SignedPurposeAuthority, signedType, SignedKeyAlgSigning, hash[:]); !errors.Is(err, ErrSignedMissing) {
		t.Errorf("nil: %v", err)
	}

	bare := &Signed{Type: signed.Type, Body: signed.Body, Signature: signed.Signature}
	if _, err := VerifySignedByHash(bare, SignedPurposeAuthority, signedType, SignedKeyAlgSigning, hash[:]); !errors.Is(err, ErrSignedKey) {
		t.Errorf("no carried key: %v", err)
	}
	swapped := &Signed{Type: signed.Type, Body: signed.Body, Signature: signed.Signature, PublicKey: other.PublicKey()}
	if _, err := VerifySignedByHash(swapped, SignedPurposeAuthority, signedType, SignedKeyAlgSigning, hash[:]); !errors.Is(err, ErrSignedKey) {
		t.Errorf("a swapped key: %v", err)
	}
	forged := &Signed{Type: signed.Type, Body: []byte("another-body"), Signature: signed.Signature, PublicKey: key.PublicKey()}
	if _, err := VerifySignedByHash(forged, SignedPurposeAuthority, signedType, SignedKeyAlgSigning, hash[:]); !errors.Is(err, ErrSignedSignature) {
		t.Errorf("another body: %v", err)
	}
}

// A double key's statement checks against its hash as VerifySigned's record would.
func TestVerifySignedByHashDoubleKey(t *testing.T) {
	key, err := NewSigningKey(bytes.Repeat([]byte{0x42}, SigningKeySeedSize))
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("synthetic-body")
	signedType := SignedType_SIGNED_SIDECAR_ADMIT
	signature, err := key.Sign(SignedPurposeAuthority, signedType, body)
	if err != nil {
		t.Fatal(err)
	}
	signed := &Signed{Type: uint32(signedType), Body: body, Signature: signature, PublicKey: key.PublicKey()}
	hash := SigningKeyHash(key.PublicKey())
	got, err := VerifySignedByHash(signed, SignedPurposeAuthority, signedType, SignedKeyAlgDouble, hash[:])
	if err != nil || !bytes.Equal(got, key.PublicKey()) {
		t.Fatalf("%v", err)
	}
	hash[0] ^= 1
	if _, err := VerifySignedByHash(signed, SignedPurposeAuthority, signedType, SignedKeyAlgDouble, hash[:]); !errors.Is(err, ErrSignedKey) {
		t.Errorf("another hash: %v", err)
	}
}
