// The double key beside a chain wallet that signs in (§2.6; DESIGN-MCP.md §51.5; CO-148, owner decision 821). An agent
// signs itself up with its own wallet key and no person, and a chain wallet signs with a 256-bit curve alone, so its
// network holds a double key too and api asks for both signatures at every way in by that wallet. ur and api both take
// the key's derivation and its signed bytes from here.
//
// The key comes from the wallet's own 32-byte seed, so the wallet's exported secret recovers the network and nothing
// more is stored. Whoever finds the wallet's private key from its public key finds the scalar RFC 8032 (section 5.1.5)
// takes from the first half of SHA-512(seed), and with it the nonces of the signatures it made. The seed is that
// hash's preimage, 256 random bits, which a quantum computer searches no faster than an AES-256 key. So this holds for
// a seed drawn at random, and for no wallet whose secret is an expanded key without its seed.

package bridge

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
	"strings"
)

const (
	// The HKDF info that takes a wallet's seed to its double key's seed.
	walletSignInKeyInfo = "urnetwork-sidecar-v1/wallet-sign-in-key"
	// The label that keeps these signed bytes apart from every other the double keys sign.
	walletSignInLabel = "urnetwork-sidecar-v1/wallet-sign-in"
)

// The double key of the wallet whose 32-byte Ed25519 seed is walletSeed: NewSigningKey over
// HKDF-SHA256(walletSeed, salt empty, "urnetwork-sidecar-v1/wallet-sign-in-key", 32 B).
func NewWalletSignInKey(walletSeed []byte) (*SigningKey, error) {
	if len(walletSeed) != SigningKeySeedSize {
		return nil, fmt.Errorf("%w: a wallet's seed of %d bytes", ErrSigningKeySeed, len(walletSeed))
	}
	seed, err := hkdf.Key(sha256.New, walletSeed, nil, walletSignInKeyInfo, SigningKeySeedSize)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return NewSigningKey(seed)
}

// The bytes a wallet's double key signs: the label || 0x00 || the wallet's address || 0x00 || message. message is the
// api's challenge, byte for byte what the wallet itself signs. It names the operator and holds the single-use nonce, so
// the signature serves one wallet, one operator and one use.
func walletSignInBytes(walletAddress string, message string) ([]byte, error) {
	if walletAddress == "" || strings.IndexByte(walletAddress, 0x00) != -1 {
		return nil, fmt.Errorf("%w: a wallet sign-in's address", ErrSignedPurpose)
	}
	signedBytes := &bytes.Buffer{}
	signedBytes.WriteString(walletSignInLabel)
	signedBytes.WriteByte(0x00)
	signedBytes.WriteString(walletAddress)
	signedBytes.WriteByte(0x00)
	signedBytes.WriteString(message)
	return signedBytes.Bytes(), nil
}

// This key's double signature, 3,373 B, over a wallet's sign-in challenge.
func (key *SigningKey) SignWalletSignIn(walletAddress string, message string) ([]byte, error) {
	signedBytes, err := walletSignInBytes(walletAddress, message)
	if err != nil {
		return nil, err
	}
	return key.SignMessage(signedBytes)
}

// Checks SignWalletSignIn's signature under a 1,984-byte public key, both halves. The caller checks the wallet's own
// signature, that the challenge is its own and unused, and that the key is the one the wallet's network holds.
func VerifyWalletSignIn(publicKey []byte, walletAddress string, message string, signature []byte) error {
	signedBytes, err := walletSignInBytes(walletAddress, message)
	if err != nil {
		return err
	}
	return VerifyMessage(publicKey, signedBytes, signature)
}
