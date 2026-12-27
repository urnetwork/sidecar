//go:build !ios_extension

// The authenticator data of a create ceremony (WebAuthn §6.1, §6.5.1), as PresenceKeyFromWebAuthnCreation reads it from
// an app's platform for §16.6's webauthn-es256 profile: rp ur.io, UP and UV set, and one ES256 credential key, its
// COSE_Key read by record_presence_cbor.go. mail_passkey.go writes the same layout for a site's passkey. No attestation
// statement is read here or anywhere: clients ask for attestation none (owner decision 608).

package sidecar

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// The create ceremony's answer is no ES256 credential for ur.io with user verification.
var ErrPresenceAttestation = errors.New("presence attestation refused")

// §16.6's bounds on what a create ceremony answers (QD-702): the formats' own values.
type PresenceAttestationSettings struct {
	// The attestation object and the client data, each at most: 64 KiB, many times what a platform sends.
	AttestationMaxByteCount int
	// A credential id, at most: 1,023 bytes (WebAuthn §6.5.1).
	CredentialIdMaxByteCount int
	// CBOR nesting, at most: 16. The deepest a registration has is its authenticator data's extensions and their own
	// maps; anything near this is no attestation.
	CborMaxDepth int
}

// The formats' values. A fresh value each call.
func DefaultPresenceAttestationSettings() *PresenceAttestationSettings {
	return &PresenceAttestationSettings{
		AttestationMaxByteCount:  64 * 1024,
		CredentialIdMaxByteCount: 1023,
		CborMaxDepth:             16,
	}
}

// WebAuthn's authenticator data flags (WebAuthn §6.1): user present, user verified, attested credential data, extension
// data.
const (
	presenceAuthFlagUserPresent   byte = 0x01
	presenceAuthFlagUserVerified  byte = 0x04
	presenceAuthFlagAttestedData  byte = 0x40
	presenceAuthFlagExtensionData byte = 0x80
	// The layout before the credential id: the rp id hash, the flags and the counter, then the aaguid.
	presenceAuthDataFixedSize = 32 + 1 + 4
	presenceAuthAaguidSize    = 16
)

// COSE's values for an ES256 key (RFC 9053): kty EC2, alg ES256, crv P-256.
const (
	presenceCoseKeyTypeEc2 = 2
	presenceCoseAlgEs256   = -7
	presenceCoseCurveP256  = 1
)

// What a new credential's authenticator data holds (WebAuthn §6.1, §6.5.1), but its aaguid, which names the
// authenticator's model and which nothing here reads.
type presenceAuthData struct {
	// The opaque authenticator credential id for the new key.
	credentialId []byte
	// The credential key as a SEC 1 uncompressed point.
	credentialPublicKey []byte
}

// Parses authenticator data that must carry an ES256 credential for rp ur.io, with UP and UV, and nothing after its
// extensions.
func parsePresenceAuthData(authData []byte, settings *PresenceAttestationSettings) (*presenceAuthData, error) {
	if len(authData) < presenceAuthDataFixedSize+presenceAuthAaguidSize+2 {
		return nil, fmt.Errorf("%w: authenticator data of %d bytes", ErrPresenceAttestation, len(authData))
	}
	rpIdHash := sha256.Sum256([]byte("ur.io"))
	if !bytes.Equal(authData[:32], rpIdHash[:]) {
		return nil, fmt.Errorf("%w: rp id hash", ErrPresenceAttestation)
	}
	flags := authData[32]
	required := presenceAuthFlagUserPresent | presenceAuthFlagUserVerified | presenceAuthFlagAttestedData
	if flags&required != required {
		return nil, fmt.Errorf("%w: UP, UV or attested credential data unset", ErrPresenceAttestation)
	}
	rest := authData[presenceAuthDataFixedSize:]
	parsed := &presenceAuthData{}
	rest = rest[presenceAuthAaguidSize:]
	credentialIdSize := int(binary.BigEndian.Uint16(rest[:2]))
	rest = rest[2:]
	if credentialIdSize == 0 || settings.CredentialIdMaxByteCount < credentialIdSize || len(rest) < credentialIdSize {
		return nil, fmt.Errorf("%w: a credential id of %d bytes", ErrPresenceAttestation, credentialIdSize)
	}
	parsed.credentialId = rest[:credentialIdSize]
	rest = rest[credentialIdSize:]

	coseKey, rest, err := presenceCborDecode(rest, settings.CborMaxDepth)
	if err != nil {
		return nil, fmt.Errorf("%w: credential key: %w", ErrPresenceAttestation, err)
	}
	if flags&presenceAuthFlagExtensionData != 0 {
		extensions, extensionsRest, err := presenceCborDecode(rest, settings.CborMaxDepth)
		if err != nil {
			return nil, fmt.Errorf("%w: extensions: %w", ErrPresenceAttestation, err)
		}
		if extensions.kind != presenceCborMap {
			return nil, fmt.Errorf("%w: extensions are no map", ErrPresenceAttestation)
		}
		rest = extensionsRest
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: %d bytes after the authenticator data", ErrPresenceAttestation, len(rest))
	}

	// exactly kty, alg, crv, x and y, as an ES256 credential key has them
	if coseKey.kind != presenceCborMap || len(coseKey.keys) != 5 {
		return nil, fmt.Errorf("%w: a credential key that is no ES256 key", ErrPresenceAttestation)
	}
	intOf := func(key int64) (int64, bool) {
		value, ok := coseKey.intKey(key)
		if !ok {
			return 0, false
		}
		return value.int64Value()
	}
	bytesOf := func(key int64) []byte {
		value, ok := coseKey.intKey(key)
		if !ok || value.kind != presenceCborBytes {
			return nil
		}
		return value.content
	}
	keyType, keyTypeOk := intOf(1)
	alg, algOk := intOf(3)
	curve, curveOk := intOf(-1)
	x, y := bytesOf(-2), bytesOf(-3)
	if !keyTypeOk || keyType != presenceCoseKeyTypeEc2 || !algOk || alg != presenceCoseAlgEs256 || !curveOk ||
		curve != presenceCoseCurveP256 || len(x) != 32 || len(y) != 32 {
		return nil, fmt.Errorf("%w: a credential key that is no ES256 key", ErrPresenceAttestation)
	}
	parsed.credentialPublicKey = slices.Concat([]byte{0x04}, x, y)
	if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), parsed.credentialPublicKey); err != nil {
		return nil, fmt.Errorf("%w: credential key: %w", ErrPresenceAttestation, err)
	}
	return parsed, nil
}
