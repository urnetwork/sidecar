//go:build !ios_extension

// §5.6's pairing number (owner decision 816's answer 19; §7.9's pair row; D-TEAM-42; D-CORE-27): the number two
// Community islands' devices both show, which the person compares on the two screens before either island admits the
// other device for reach alone. It takes the two identity keys by their hashes, as the safety number does (question
// sig-plan-safety-number-input, QD-1731):
//
//	digest  SHA-256("urnetwork-sidecar-v1/pairing-number" || 0x00 || network_id || the two identity keys' hashes, the
//	        lower in byte order first)
//	number  the digest read big-endian, mod 10^60, zero-padded to 60 decimal digits, shown as the safety number is
//	        (FormatSafetyNumber: 12 groups of 5 in three lines of 4)
//
// A key's hash is bridge.SigningKeyHash (§6.9's key hash), the 32 bytes rows, pins and links hold (owner decision 821;
// D-TEAM-44), so the input keeps its size whatever the keys' size. Each side computes it alone, from its own key and
// the key the pairing stream's Hello verified for the other, each hashed, so it is never sent: a server that
// substitutes either key shows the person two different numbers. The digest is pairing_statement.go's, which what a
// paired device signs for the other names. Every leg but the iOS extension's, which pairs nothing
// and links only the forwarding role's closure (check/testdata/ios_extension_leg.txt), so §22.5's vector runs on each
// leg that pairs, the page Worker's included.

package sidecar

import (
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The pairing number of two devices of networkId, identityKeySha256A and identityKeySha256B being the hashes,
// bridge.SigningKeyHash, of their identity keys as each pairing stream's Hello verified them, in either order: 60
// decimal digits, which FormatSafetyNumber shows. A hash is its own type, so a whole key is never taken for one; a
// zero hash names no key, and two equal hashes name one device.
func PairingNumber(networkId Id, identityKeySha256A [bridge.SigningKeyHashSize]byte, identityKeySha256B [bridge.SigningKeyHashSize]byte) (string, error) {
	digest, err := sidecarPairingDigest(networkId, identityKeySha256A, identityKeySha256B)
	if err != nil {
		return "", err
	}
	return sidecarNumberDigits(digest[:]), nil
}
