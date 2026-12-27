package bridge

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

// A wallet's double key is its seed's alone: the seed gives the same key again, and neither the wallet's public key nor
// another domain's derivation over the same seed does.
func TestWalletSignInKeyComesFromTheSeedAlone(t *testing.T) {
	seed := sha256.Sum256([]byte("a synthetic wallet's seed"))
	wallet := ed25519.NewKeyFromSeed(seed[:])
	key, err := NewWalletSignInKey(wallet.Seed())
	if err != nil {
		t.Fatal(err)
	}
	again, err := NewWalletSignInKey(seed[:])
	if err != nil || !bytes.Equal(again.PublicKey(), key.PublicKey()) {
		t.Fatalf("the seed gave another key: %v", err)
	}
	plain, err := NewSigningKey(seed[:])
	if err != nil || bytes.Equal(plain.PublicKey(), key.PublicKey()) {
		t.Fatalf("the wallet's seed is itself a double key's seed: %v", err)
	}
	fromPublic, err := NewWalletSignInKey(wallet.Public().(ed25519.PublicKey))
	if err != nil || bytes.Equal(fromPublic.PublicKey(), key.PublicKey()) {
		t.Fatalf("the wallet's public key gives its double key: %v", err)
	}
	if bytes.Equal(key.PublicKey()[:ed25519.PublicKeySize], wallet.Public().(ed25519.PublicKey)) {
		t.Fatal("the double key's Ed25519 half is the wallet's own key")
	}
	for _, size := range []int{0, 31, 33, ed25519.PrivateKeySize} {
		if _, err := NewWalletSignInKey(make([]byte, size)); !errors.Is(err, ErrSigningKeySeed) {
			t.Fatalf("a seed of %d bytes: %v", size, err)
		}
	}
}

// The derivation and the signed bytes, fixed: an agent that calls the api without ur makes them itself from
// DESIGN-MCP.md §51.5.
func TestWalletSignInVector(t *testing.T) {
	seed := make([]byte, SigningKeySeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	key, err := NewWalletSignInKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	publicKeySha256 := sha256.Sum256(key.PublicKey())
	signedBytes, err := walletSignInBytes("FAe4sisG95oZ42w7buUn5qEE4TAnfTTFPiguZUHmhiF", "Sign in to URnetwork\nChallenge: nonce for api.example\nTimestamp: 1")
	if err != nil {
		t.Fatal(err)
	}
	signedSha256 := sha256.Sum256(signedBytes)
	if got, want := hex.EncodeToString(publicKeySha256[:]), "11305fd74cf039e96c935aab3ef5b9f60e0647b574198bef5f1397618b9d3246"; got != want {
		t.Errorf("the key's SHA-256 is %s, want %s", got, want)
	}
	if got, want := hex.EncodeToString(signedSha256[:]), "f691a64c4107262fe1c443cd7c43db3a0d900f45c3b24ab732b2d8613642e023"; got != want {
		t.Errorf("the signed bytes' SHA-256 is %s, want %s", got, want)
	}
}

// A signature serves one key, one wallet address and one challenge, and no other statement of a double key.
func TestWalletSignInSignatureServesNothingElse(t *testing.T) {
	key := testDoubleKey(t, "wallet sign-in")
	other := testDoubleKey(t, "another wallet sign-in")
	const address, message = "SyntheticAddress", "Sign in to URnetwork\nChallenge: a for api.example\nTimestamp: 1"
	signature, err := key.SignWalletSignIn(address, message)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyWalletSignIn(key.PublicKey(), address, message, signature); err != nil {
		t.Fatal(err)
	}
	plain, err := key.SignMessage([]byte(message))
	if err != nil {
		t.Fatal(err)
	}
	for name, verify := range map[string]error{
		"another key":                       VerifyWalletSignIn(other.PublicKey(), address, message, signature),
		"another address":                   VerifyWalletSignIn(key.PublicKey(), "OtherAddress", message, signature),
		"another challenge":                 VerifyWalletSignIn(key.PublicKey(), address, message+"0", signature),
		"the message alone":                 VerifyMessage(key.PublicKey(), []byte(message), signature),
		"the message signed alone":          VerifyWalletSignIn(key.PublicKey(), address, message, plain),
		"a statement of the same name":      Verify(key.PublicKey(), "wallet-sign-in", SignedType_SIGNED_TYPE_NONE, []byte(address+"\x00"+message), signature),
		"the Ed25519 half alone":            VerifyWalletSignIn(key.PublicKey(), address, message, signature[:ed25519.SignatureSize]),
		"the halves the other way":          VerifyWalletSignIn(key.PublicKey(), address, message, append(bytes.Clone(signature[ed25519.SignatureSize:]), signature[:ed25519.SignatureSize]...)),
		"an address that ends in the label": VerifyWalletSignIn(key.PublicKey(), address+"\x00", message, signature),
	} {
		if verify == nil {
			t.Errorf("%s verifies", name)
		}
	}
	if _, err := key.SignWalletSignIn("", message); !errors.Is(err, ErrSignedPurpose) {
		t.Errorf("no address: %v", err)
	}
}
