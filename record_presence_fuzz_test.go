//go:build !js

// FuzzAttestationObject (MCP-M3-08): the canonical CBOR reader and the authenticator data's parser under arbitrary
// bytes, seeded from a create ceremony's object. Off the js legs, whose Worker has no file system for a seed corpus.

package sidecar

import (
	"errors"
	"testing"
)

// Total and memory-bounded: any input gets an answer, never a panic, and what decodes holds no more items than it has
// bytes, so nothing a declared count says is allocated ahead of the bytes that back it. Each input is read as an
// attestation object and as authenticator data.
func FuzzAttestationObject(f *testing.F) {
	settings := testAttestSettings()
	credential, _ := testAttestCredentials(f)
	authData := testAttestAuthData(credential, testAttestFlags)
	f.Add(authData)
	f.Add(testAttestObject("none", testCborMap{}, authData))
	f.Add([]byte{0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{0xbb, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, input []byte) {
		if item, err := presenceCborDecodeAll(input, settings.CborMaxDepth); err == nil && len(input) < item.count() {
			t.Errorf("%d items from %d bytes", item.count(), len(input))
		}
		parsed, err := parsePresenceAuthData(input, settings)
		if (err == nil) != (parsed != nil) {
			t.Errorf("%+v with error %v", parsed, err)
		}
		if err != nil && !errors.Is(err, ErrPresenceAttestation) {
			t.Errorf("an unnamed refusal: %v", err)
		}
	})
}
