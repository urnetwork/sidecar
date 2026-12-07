//go:build !ios_extension

// §5.6's pairing number (owner decision 816's answer 19; §7.9's pair row; D-TEAM-42; D-CORE-27): the number two
// Community islands' devices both show, which the person compares on the two screens before either island admits the
// other device for reach alone.
//
//	digest  SHA-256("urnetwork-sidecar-v1/pairing-number" || 0x00 || network_id || the two identity public keys, the
//	        lower in byte order first)
//	number  the digest read big-endian, mod 10^60, zero-padded to 60 decimal digits, shown as the safety number is
//	        (FormatSafetyNumber: 12 groups of 5 in three lines of 4)
//
// Each side computes it alone from its own key and the key the pairing stream's Hello verified for the other, so it
// is never sent: a server that substitutes either key shows the person two different numbers. Untagged, so §22.5's
// vector runs on every leg.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"math/big"
	"strings"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The pairing number's domain (§5.6's pairing row).
const sidecarPairingNumberDomain = "urnetwork-sidecar-v1/pairing-number"

// A pairing number needs two distinct 32-byte identity keys.
var ErrSidecarPairingNumber = errors.New("a pairing number needs two distinct 32-byte identity keys")

// The pairing number of two devices of networkId, keyA and keyB being their identity public keys as each stream's Hello
// verified them, in either order: 60 decimal digits. FormatSafetyNumber shows it.
func PairingNumber(networkId Id, keyA []byte, keyB []byte) (string, error) {
	if len(keyA) != bridge.SigningPublicKeyByteCount || len(keyB) != bridge.SigningPublicKeyByteCount || bytes.Equal(keyA, keyB) {
		return "", ErrSidecarPairingNumber
	}
	low, high := keyA, keyB
	if 0 < bytes.Compare(low, high) {
		low, high = high, low
	}
	hash := sha256.New()
	hash.Write([]byte(sidecarPairingNumberDomain))
	hash.Write([]byte{0x00})
	hash.Write(networkId.Bytes())
	hash.Write(low)
	hash.Write(high)
	number := new(big.Int).SetBytes(hash.Sum(nil))
	modulus := new(big.Int).Exp(big.NewInt(10), big.NewInt(sidecarSafetyNumberDigitCount), nil)
	number.Mod(number, modulus)
	digits := number.String()
	return strings.Repeat("0", sidecarSafetyNumberDigitCount-len(digits)) + digits, nil
}
