//go:build !ios_extension

// §5.6's pairing number over the two identity keys' hashes (QD-1731): §22.5's vector on every leg that pairs, the same
// digits whichever side computes it, and different digits for a substituted key or another network.

package sidecar

import (
	"bytes"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The vectors, computed apart from this code: network id 00..0f with the hashes 0x02 x 32 and 0x01 x 32, and with the
// hashes of two double keys' 1,984 bytes of 0xa1 and of 0xa2.
func TestPairingNumberVector(t *testing.T) {
	var networkId Id
	for i := range networkId {
		networkId[i] = byte(i)
	}
	for _, vector := range []struct {
		name              string
		keySha256A        [bridge.SigningKeyHashSize]byte
		keySha256B        [bridge.SigningKeyHashSize]byte
		number, formatted string
	}{
		{
			name:       "the hashes 0x02 and 0x01",
			keySha256A: [bridge.SigningKeyHashSize]byte(bytes.Repeat([]byte{0x02}, bridge.SigningKeyHashSize)),
			keySha256B: [bridge.SigningKeyHashSize]byte(bytes.Repeat([]byte{0x01}, bridge.SigningKeyHashSize)),
			number:     "918110145818857810575826152177919931701515307842972392244563",
			formatted:  "91811 01458 18857 81057\n58261 52177 91993 17015\n15307 84297 23922 44563",
		},
		{
			name:       "two double keys' hashes",
			keySha256A: bridge.SigningKeyHash(bytes.Repeat([]byte{0xa1}, bridge.SigningPublicKeySize)),
			keySha256B: bridge.SigningKeyHash(bytes.Repeat([]byte{0xa2}, bridge.SigningPublicKeySize)),
			number:     "646163504692382265893363902757367829360826079201795689200752",
			formatted:  "64616 35046 92382 26589\n33639 02757 36782 93608\n26079 20179 56892 00752",
		},
	} {
		number, err := PairingNumber(networkId, vector.keySha256A, vector.keySha256B)
		if err != nil {
			t.Fatalf("%s: %v", vector.name, err)
		}
		if number != vector.number {
			t.Errorf("%s: %s, want %s", vector.name, number, vector.number)
		}
		// either side computes it alone, its own key first
		if other, _ := PairingNumber(networkId, vector.keySha256B, vector.keySha256A); other != vector.number {
			t.Errorf("%s: the other side's number %s", vector.name, other)
		}
		if formatted := FormatSafetyNumber(number); formatted != vector.formatted {
			t.Errorf("%s: formatted %q", vector.name, formatted)
		}
	}
}

// A substituted key, or another network, shows the person different digits.
func TestPairingNumberSubstitutedKeyDiffers(t *testing.T) {
	networkId := NewId()
	keySha256A := bridge.SigningKeyHash(bytes.Repeat([]byte{0x0a}, bridge.SigningPublicKeyByteCount))
	keySha256B := bridge.SigningKeyHash(bytes.Repeat([]byte{0x0b}, bridge.SigningPublicKeyByteCount))
	forged := bridge.SigningKeyHash(bytes.Repeat([]byte{0x0c}, bridge.SigningPublicKeyByteCount))
	honest, err := PairingNumber(networkId, keySha256A, keySha256B)
	if err != nil {
		t.Fatal(err)
	}
	// a server in the middle: A sees the forged key for B, B the forged key for A
	seenByA, _ := PairingNumber(networkId, keySha256A, forged)
	seenByB, _ := PairingNumber(networkId, forged, keySha256B)
	if seenByA == honest || seenByB == honest || seenByA == seenByB {
		t.Fatal("a substituted key gave a matching number")
	}
	if other, _ := PairingNumber(NewId(), keySha256A, keySha256B); other == honest {
		t.Fatal("another network gave the same number")
	}
}

// A zero hash, which names no key, and two equal hashes, which name one device, are refused.
func TestPairingNumberRefusesBadHashes(t *testing.T) {
	keySha256 := bridge.SigningKeyHash(bytes.Repeat([]byte{0x0a}, bridge.SigningPublicKeyByteCount))
	for _, pair := range [][2][bridge.SigningKeyHashSize]byte{{keySha256, keySha256}, {keySha256, {}}, {{}, keySha256}, {{}, {}}} {
		if _, err := PairingNumber(NewId(), pair[0], pair[1]); !errors.Is(err, ErrSidecarPairingNumber) {
			t.Errorf("err %v", err)
		}
	}
}
