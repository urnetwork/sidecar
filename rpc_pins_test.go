//go:build !sidecar_http && !js

// M1's first-use pin holds the identity key's hash (owner decision 821; D-TEAM-44): its file's vector, 46 bytes
// whatever the key's size, and its compare with an admission, hash to hash, which asks no key store.

package sidecar

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The pin file's vectors, computed apart from this code: "URPIN", version 1, the key's hash and generation 3, for the
// 32 bytes 0x21..0x40, an Ed25519 key's size, and for a double key's 1,984 bytes of 0xa1: the file is the same size
// whatever the key's.
func TestIdentityPinVector(t *testing.T) {
	shortKey := make([]byte, 32)
	for i := range shortKey {
		shortKey[i] = byte(0x21 + i)
	}
	for _, vector := range []struct {
		name string
		key  []byte
		file string
	}{
		{name: "a 32-byte key", key: shortKey, file: "555250494e019ee10ff9cb499ab59dde27d57ef404783c9f4e0377770594d55da396da1c9a230000000000000003"},
		{
			name: "a double key",
			key:  bytes.Repeat([]byte{0xa1}, bridge.SigningPublicKeySize),
			file: "555250494e01306404575c1daa208e954da5dab1daac7eb5853192145fa40efc023800f0c8d20000000000000003",
		},
	} {
		pin := newIdentityPin(vector.key, 3)
		encoded := pin.encode()
		if got := hex.EncodeToString(encoded); got != vector.file || len(encoded) != identityPinByteCount || identityPinByteCount != 46 {
			t.Errorf("%s: the file %s, want %s", vector.name, got, vector.file)
		}
		decoded, err := decodeIdentityPin(encoded)
		if err != nil || *decoded != *pin {
			t.Fatalf("%s: decoded %+v: %v", vector.name, decoded, err)
		}
		other := bytes.Clone(vector.key)
		other[0] ^= 1
		if !decoded.holds(vector.key) || decoded.holds(other) {
			t.Errorf("%s: holds the wrong key", vector.name)
		}
	}
	for name, encoded := range map[string][]byte{
		"a short file":     newIdentityPin(shortKey, 3).encode()[:45],
		"another version":  append([]byte("URPIN\x02"), make([]byte, 40)...),
		"generation 0":     append(append([]byte("URPIN\x01"), make([]byte, 32)...), make([]byte, 8)...),
		"a key, not a pin": append(append([]byte("URPIN\x01"), bytes.Repeat([]byte{0xa1}, bridge.SigningPublicKeySize)...), 0, 0, 0, 0, 0, 0, 0, 3),
	} {
		if _, err := decodeIdentityPin(encoded); !errors.Is(err, ErrSidecarStoreFailed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A pin and an admission compare by the hash the admission's row holds, so a view whose key store holds no key for the
// row still names the pinned key; a Genesis owner's row, which may hold no hash, names the key the Genesis does.
func TestIdentityPinNamedByTheAdmissionsHash(t *testing.T) {
	key := bytes.Repeat([]byte{0x0a}, bridge.SigningPublicKeyByteCount)
	otherKey := bytes.Repeat([]byte{0x0b}, bridge.SigningPublicKeyByteCount)
	pin := newIdentityPin(key, 1)
	for _, admission := range []struct {
		name      string
		admission *AclSidecar
		names     bool
	}{
		{name: "the row's hash, the key with it", admission: &AclSidecar{Row: &bridge.SidecarRow{IdentityKeySha256: testSigningKeyHash(key)}, IdentityKey: key}, names: true},
		{name: "the row's hash, no key in the view", admission: &AclSidecar{Row: &bridge.SidecarRow{IdentityKeySha256: testSigningKeyHash(key)}}, names: true},
		{name: "another key's hash", admission: &AclSidecar{Row: &bridge.SidecarRow{IdentityKeySha256: testSigningKeyHash(otherKey)}, IdentityKey: otherKey}},
		{name: "a hashless row, the Genesis's key", admission: &AclSidecar{Row: &bridge.SidecarRow{}, IdentityKey: key}, names: true},
		{name: "a hashless row, another key", admission: &AclSidecar{Row: &bridge.SidecarRow{}, IdentityKey: otherKey}},
		{name: "a hashless row, no key", admission: &AclSidecar{Row: &bridge.SidecarRow{}}},
		{name: "a hash of another width", admission: &AclSidecar{Row: &bridge.SidecarRow{IdentityKeySha256: testSigningKeyHash(key)[:31]}, IdentityKey: key}},
		{name: "no row", admission: &AclSidecar{IdentityKey: key}},
		{name: "no admission"},
	} {
		if names := pin.namedBy(admission.admission); names != admission.names {
			t.Errorf("%s: names the pin %t", admission.name, names)
		}
	}
}
