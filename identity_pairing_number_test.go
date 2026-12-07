//go:build !ios_extension

// §5.6's pairing number: §22.5's vector on every leg, the same digits whichever side computes it, and different digits
// for a substituted key or another network.

package sidecar

import (
	"bytes"
	"errors"
	"testing"
)

// The vector: network id 00..0f, keys 0x01 x 32 and 0x02 x 32, the digest computed independently.
func TestPairingNumberVector(t *testing.T) {
	var networkId Id
	for i := range networkId {
		networkId[i] = byte(i)
	}
	keyA := bytes.Repeat([]byte{0x02}, 32)
	keyB := bytes.Repeat([]byte{0x01}, 32)
	const want = "918110145818857810575826152177919931701515307842972392244563"
	number, err := PairingNumber(networkId, keyA, keyB)
	if err != nil {
		t.Fatal(err)
	}
	if number != want {
		t.Fatalf("pairing number %s, want %s", number, want)
	}
	// either side computes it alone, its own key first
	if other, _ := PairingNumber(networkId, keyB, keyA); other != want {
		t.Fatalf("the other side's number %s, want %s", other, want)
	}
	if formatted := FormatSafetyNumber(number); formatted != "91811 01458 18857 81057\n58261 52177 91993 17015\n15307 84297 23922 44563" {
		t.Fatalf("formatted %q", formatted)
	}
}

// A substituted key, or another network, shows the person different digits.
func TestPairingNumberSubstitutedKeyDiffers(t *testing.T) {
	networkId := NewId()
	keyA := bytes.Repeat([]byte{0x0a}, 32)
	keyB := bytes.Repeat([]byte{0x0b}, 32)
	forged := bytes.Repeat([]byte{0x0c}, 32)
	honest, err := PairingNumber(networkId, keyA, keyB)
	if err != nil {
		t.Fatal(err)
	}
	// a server in the middle: A sees the forged key for B, B the forged key for A
	seenByA, _ := PairingNumber(networkId, keyA, forged)
	seenByB, _ := PairingNumber(networkId, forged, keyB)
	if seenByA == honest || seenByB == honest || seenByA == seenByB {
		t.Fatal("a substituted key gave a matching number")
	}
	if other, _ := PairingNumber(NewId(), keyA, keyB); other == honest {
		t.Fatal("another network gave the same number")
	}
}

// Short, long and equal keys are refused.
func TestPairingNumberRefusesBadKeys(t *testing.T) {
	key := bytes.Repeat([]byte{0x0a}, 32)
	for _, pair := range [][2][]byte{{key, key}, {key, key[:31]}, {nil, key}, {append(key, 0), bytes.Repeat([]byte{1}, 32)}} {
		if _, err := PairingNumber(NewId(), pair[0], pair[1]); !errors.Is(err, ErrSidecarPairingNumber) {
			t.Fatalf("err %v", err)
		}
	}
}
